import asyncio
import secrets
import uuid
from datetime import timedelta
from email.message import EmailMessage
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr
from sqlalchemy import select

from ngome.auth import providers, service
from ngome.auth.models import Account, AuthEvent, AuthEventKind, Device, RefreshToken
from ngome.core.config import Settings
from ngome.core.security import hash_refresh_token, utcnow
from ngome.db.migrate import upgrade_to_head
from ngome.db.session import create_engine, create_sessionmaker
from tests.conftest import EMAIL, OTHER_EMAIL, FakeMail, bearer, make_settings, sign_in
from tests.test_migrate import ALEMBIC_INI, POSTGRES_URL, postgres


async def _events(app: FastAPI) -> list[AuthEventKind]:
    async with app.state.sessionmaker() as session:
        result = await session.scalars(select(AuthEvent.kind).order_by(AuthEvent.created_at))
        return list(result)


async def test_email_sign_up_then_sign_in_reuses_account(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    first = await sign_in(client, mail)
    second = await sign_in(client, mail, device="Second phone")

    assert first["account_id"] == second["account_id"]
    assert first["device_id"] != second["device_id"]
    # Addresses are trimmed and lower-cased so one mailbox is one account.
    assert mail.sent[0][0] == "wanjiku@example.com"
    assert await _events(app) == [AuthEventKind.SIGN_UP, AuthEventKind.SIGN_IN]


async def test_contact_is_stored_only_as_a_hash(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    await sign_in(client, mail)
    async with app.state.sessionmaker() as session:
        account = await session.scalar(select(Account))
    assert account is not None
    assert "wanjiku" not in account.contact_hash
    assert len(account.contact_hash) == 64


async def test_invalid_email_is_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post("/v1/auth/email/start", json={"email": "not an address"})
    assert response.status_code == 422


async def test_wrong_code_locks_challenge_after_max_attempts(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    start = await client.post("/v1/auth/email/start", json={"email": EMAIL})
    challenge_id = start.json()["challenge_id"]
    real = mail.last_code()
    wrong = "000000" if real != "000000" else "111111"

    for _ in range(5):
        response = await client.post(
            "/v1/auth/email/verify",
            json={"challenge_id": challenge_id, "code": wrong, "device_name": "Test phone"},
        )
        assert response.status_code == 401

    locked = await client.post(
        "/v1/auth/email/verify",
        json={"challenge_id": challenge_id, "code": real, "device_name": "Test phone"},
    )
    assert locked.status_code == 401


async def test_code_cannot_be_used_twice(client: httpx.AsyncClient, mail: FakeMail) -> None:
    start = await client.post("/v1/auth/email/start", json={"email": EMAIL})
    body = {
        "challenge_id": start.json()["challenge_id"],
        "code": mail.last_code(),
        "device_name": "x",
    }
    assert (await client.post("/v1/auth/email/verify", json=body)).status_code == 200
    assert (await client.post("/v1/auth/email/verify", json=body)).status_code == 401


async def test_code_requests_are_rate_limited(client: httpx.AsyncClient) -> None:
    for _ in range(5):
        assert (await client.post("/v1/auth/email/start", json={"email": EMAIL})).status_code == 202
    limited = await client.post("/v1/auth/email/start", json={"email": EMAIL})
    assert limited.status_code == 429
    other = await client.post("/v1/auth/email/start", json={"email": OTHER_EMAIL})
    assert other.status_code == 202


async def test_refresh_rotates_and_reuse_revokes_device(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    tokens = await sign_in(client, mail)
    rotated = await client.post("/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert rotated.status_code == 200
    new = rotated.json()
    assert new["refresh_token"] != tokens["refresh_token"]
    assert (await client.get("/v1/auth/devices", headers=bearer(new))).status_code == 200

    replay = await client.post("/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert replay.status_code == 401
    assert (await client.get("/v1/auth/devices", headers=bearer(new))).status_code == 401
    after = await client.post("/v1/auth/refresh", json={"refresh_token": new["refresh_token"]})
    assert after.status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)


# Made-up tokens of the shape the app makes: 32 bytes as 43 URL-safe characters.
NEXT = "app-made-next-token-0001-aaaaaaaaaaaaaaaaaA"
OTHER_NEXT = "app-made-next-token-0002-bbbbbbbbbbbbbbbbbA"
THIRD_NEXT = "app-made-next-token-0003-cccccccccccccccccA"


async def _refresh(
    client: httpx.AsyncClient, token: str, next_token: str | None = None
) -> httpx.Response:
    body = {"refresh_token": token}
    if next_token is not None:
        body["next_refresh_token"] = next_token
    return await client.post("/v1/auth/refresh", json=body)


async def _unused_tokens(app: FastAPI) -> int:
    async with app.state.sessionmaker() as session:
        unused = await session.scalars(select(RefreshToken).where(RefreshToken.used_at.is_(None)))
        return len(list(unused))


async def test_refresh_rotates_to_the_token_the_app_chose(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    tokens = await sign_in(client, mail)

    rotated = await _refresh(client, tokens["refresh_token"], NEXT)

    assert rotated.status_code == 200
    assert rotated.json()["refresh_token"] == NEXT
    assert (await client.get("/v1/auth/devices", headers=bearer(rotated.json()))).status_code == 200
    # It is the device's token now: it rotates like one of ours.
    after = await _refresh(client, NEXT, OTHER_NEXT)
    assert after.status_code == 200
    assert after.json()["refresh_token"] == OTHER_NEXT


async def test_refresh_asked_again_after_a_lost_answer_gets_the_same_answer(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    """The app never saw our answer (no signal, or it was closed for an update)."""
    tokens = await sign_in(client, mail)
    lost = await _refresh(client, tokens["refresh_token"], NEXT)
    assert lost.status_code == 200

    # Twice: a second answer can be lost too.
    for _ in range(2):
        again = await _refresh(client, tokens["refresh_token"], NEXT)
        assert again.status_code == 200
        assert again.json()["refresh_token"] == NEXT
        assert again.json()["device_id"] == tokens["device_id"]
        assert (
            await client.get("/v1/auth/devices", headers=bearer(again.json()))
        ).status_code == 200

    assert AuthEventKind.REFRESH_REUSE not in await _events(app)
    assert (await _events(app)).count(AuthEventKind.REFRESH_REPEATED) == 2
    # Nothing new was issued: the chain carries on from the one next token.
    assert await _unused_tokens(app) == 1
    onward = await _refresh(client, NEXT, OTHER_NEXT)
    assert onward.status_code == 200


async def test_asking_again_ends_once_the_next_token_has_been_used(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    tokens = await sign_in(client, mail)
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    onward = await _refresh(client, NEXT, OTHER_NEXT)
    assert onward.status_code == 200

    # Whoever still holds the first pair is behind the phone: that is reuse.
    stale = await _refresh(client, tokens["refresh_token"], NEXT)

    assert stale.status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    assert (await client.get("/v1/auth/devices", headers=bearer(onward.json()))).status_code == 401


async def _device_revoked(app: FastAPI, device_id: str) -> bool:
    async with app.state.sessionmaker() as session:
        device = await session.get(Device, uuid.UUID(device_id))
        assert device is not None
        return device.revoked_at is not None


async def test_a_copied_pair_is_reuse_once_the_phone_has_renewed(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    """Someone copies the phone's storage, the current and the next token, then the phone renews.

    Getting our answer does not use the next token, so the server cannot tell the copy from
    the phone asking again until the phone uses it. The app does, in a second rotation shortly
    after each renewal: this is the phone's renewal as the app makes it.
    """
    signed_in = await sign_in(client, mail)
    assert (await _refresh(client, signed_in["refresh_token"], NEXT)).status_code == 200
    copied = (NEXT, OTHER_NEXT)  # the phone's storage now: its token and the next one
    renewed = await _refresh(client, NEXT, OTHER_NEXT)
    assert renewed.json()["refresh_token"] == OTHER_NEXT
    used = await _refresh(client, OTHER_NEXT, THIRD_NEXT)
    assert used.status_code == 200

    replay = await _refresh(client, *copied)

    assert replay.status_code == 401
    assert await _events(app) == [AuthEventKind.SIGN_UP, AuthEventKind.REFRESH_REUSE]
    assert await _device_revoked(app, signed_in["device_id"])
    assert (await client.get("/v1/auth/devices", headers=bearer(used.json()))).status_code == 401
    assert (await _refresh(client, THIRD_NEXT, secrets.token_urlsafe(32))).status_code == 401


async def test_what_a_copied_pair_gets_before_the_phone_uses_the_next_token(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail, settings: Settings
) -> None:
    """Until then it is answered like the phone asking again: within the limit, and recorded."""
    signed_in = await sign_in(client, mail)
    assert (await _refresh(client, signed_in["refresh_token"], NEXT)).status_code == 200
    assert (await _refresh(client, NEXT, OTHER_NEXT)).status_code == 200

    answers = [
        await _refresh(client, NEXT, OTHER_NEXT) for _ in range(settings.refresh_repeat_limit)
    ]

    assert [answer.status_code for answer in answers] == [200] * settings.refresh_repeat_limit
    assert {answer.json()["refresh_token"] for answer in answers} == {OTHER_NEXT}
    assert (await _events(app)).count(AuthEventKind.REFRESH_REPEATED) == len(answers)
    assert not await _device_revoked(app, signed_in["device_id"])
    # Once the phone uses the next token, the copy is reuse.
    assert (await _refresh(client, OTHER_NEXT, THIRD_NEXT)).status_code == 200
    assert (await _refresh(client, NEXT, OTHER_NEXT)).status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    assert await _device_revoked(app, signed_in["device_id"])


async def test_a_copied_pair_sent_before_the_phone_renews_is_an_ordinary_rotation(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    """The phone's own renewal is then answered as a repeat, and recorded, not taken for theft."""
    signed_in = await sign_in(client, mail)
    assert (await _refresh(client, signed_in["refresh_token"], NEXT)).status_code == 200

    copy = await _refresh(client, NEXT, OTHER_NEXT)
    phone = await _refresh(client, NEXT, OTHER_NEXT)

    assert copy.status_code == phone.status_code == 200
    assert phone.json()["refresh_token"] == OTHER_NEXT
    assert await _events(app) == [AuthEventKind.SIGN_UP, AuthEventKind.REFRESH_REPEATED]
    # Renewing with the next token as well is found out when the phone uses it.
    assert (await _refresh(client, OTHER_NEXT, secrets.token_urlsafe(32))).status_code == 200
    assert (await _refresh(client, OTHER_NEXT, THIRD_NEXT)).status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    assert await _device_revoked(app, signed_in["device_id"])


@pytest.mark.parametrize("guess", [None, OTHER_NEXT])
async def test_a_used_token_without_the_next_one_still_revokes_the_device(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail, guess: str | None
) -> None:
    """A thief with an old token does not know the token it was rotated to."""
    tokens = await sign_in(client, mail)
    rotated = await _refresh(client, tokens["refresh_token"], NEXT)
    assert rotated.status_code == 200

    replay = await _refresh(client, tokens["refresh_token"], guess)

    assert replay.status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    assert (await client.get("/v1/auth/devices", headers=bearer(rotated.json()))).status_code == 401
    assert (await _refresh(client, NEXT, OTHER_NEXT)).status_code == 401


async def test_another_devices_token_is_no_proof_for_asking_again(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    phone = await sign_in(client, mail)
    other = await sign_in(client, mail, device="Second phone")
    assert (await _refresh(client, phone["refresh_token"], NEXT)).status_code == 200

    replay = await _refresh(client, phone["refresh_token"], other["refresh_token"])

    assert replay.status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    # The other phone is untouched.
    assert (await _refresh(client, other["refresh_token"])).status_code == 200


async def test_a_next_token_that_is_already_a_token_is_not_taken(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    phone = await sign_in(client, mail)
    other = await sign_in(client, mail, device="Second phone")

    rotated = await _refresh(client, phone["refresh_token"], other["refresh_token"])

    assert rotated.status_code == 200
    ours = rotated.json()["refresh_token"]
    assert ours not in {other["refresh_token"], phone["refresh_token"]}
    assert rotated.json()["device_id"] == phone["device_id"]
    # Each phone keeps its own token.
    assert (await _refresh(client, ours)).status_code == 200
    kept = await _refresh(client, other["refresh_token"])
    assert kept.status_code == 200
    assert kept.json()["device_id"] == other["device_id"]


@pytest.mark.parametrize(
    "bad",
    [
        "short",
        "x" * 42,
        "has spaces " + "x" * 32,
        # Not what 32 bytes encode to: the last character carries only 4 bits.
        "x" * 43,
        NEXT[:-1] + "B",
        # Longer, padded, or the other base64 alphabet.
        secrets.token_urlsafe(33),
        NEXT + "=",
        NEXT[:-2] + "+A",
        "x" * 129,
    ],
)
async def test_a_malformed_next_token_is_refused_and_changes_nothing(
    client: httpx.AsyncClient, mail: FakeMail, bad: str
) -> None:
    tokens = await sign_in(client, mail)

    refused = await _refresh(client, tokens["refresh_token"], bad)

    assert refused.status_code == 422
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200


async def test_a_next_token_of_the_shape_the_app_makes_is_taken(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    """32 random bytes as unpadded URL-safe base64, as both the app and ``token_urlsafe`` make."""
    tokens = await sign_in(client, mail)
    for _ in range(20):
        next_token = secrets.token_urlsafe(32)
        rotated = await _refresh(client, tokens["refresh_token"], next_token)
        assert rotated.status_code == 200
        assert rotated.json()["refresh_token"] == next_token
        tokens = rotated.json()


async def test_asking_again_stops_when_the_next_token_expires(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    tokens = await sign_in(client, mail)
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    async with app.state.sessionmaker() as session:
        newest = await session.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(NEXT))
        )
        assert newest is not None
        newest.expires_at = utcnow() - timedelta(seconds=1)
        await session.commit()

    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 401


@pytest.mark.parametrize(("hours_ago", "answered"), [(167, True), (168, False)])
async def test_asking_again_is_answered_only_within_the_window(
    app: FastAPI,
    client: httpx.AsyncClient,
    mail: FakeMail,
    settings: Settings,
    hours_ago: int,
    answered: bool,
) -> None:
    """A week by default: long enough for a phone to be opened again after an update."""
    assert settings.refresh_repeat_window_hours == 168
    tokens = await sign_in(client, mail)
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    async with app.state.sessionmaker() as session:
        used = await session.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(tokens["refresh_token"])
            )
        )
        assert used is not None
        used.used_at = utcnow() - timedelta(hours=hours_ago)
        await session.commit()

    again = await _refresh(client, tokens["refresh_token"], NEXT)

    if answered:
        assert again.status_code == 200
        assert again.json()["refresh_token"] == NEXT
        assert AuthEventKind.REFRESH_REUSE not in await _events(app)
    else:
        assert again.status_code == 401
        assert AuthEventKind.REFRESH_REUSE in await _events(app)
        assert (await _refresh(client, NEXT, OTHER_NEXT)).status_code == 401


async def test_asking_again_is_answered_a_few_times_then_it_is_reuse(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail, settings: Settings
) -> None:
    """Three lost answers in a row; the app waits 15 minutes after a failed renewal."""
    assert settings.refresh_repeat_limit == 3
    tokens = await sign_in(client, mail)
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    for _ in range(settings.refresh_repeat_limit):
        assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    assert AuthEventKind.REFRESH_REUSE not in await _events(app)
    assert (await _events(app)).count(AuthEventKind.REFRESH_REPEATED) == 3

    once_more = await _refresh(client, tokens["refresh_token"], NEXT)

    assert once_more.status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    assert (await _refresh(client, NEXT, OTHER_NEXT)).status_code == 401


async def test_an_older_token_is_refused_even_with_the_newest_one(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    """Only the token just rotated can be sent again, never one from further back."""
    tokens = await sign_in(client, mail)
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    newest = await _refresh(client, NEXT, OTHER_NEXT)
    assert newest.status_code == 200

    stolen = await _refresh(client, tokens["refresh_token"], OTHER_NEXT)

    assert stolen.status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)
    assert (await client.get("/v1/auth/devices", headers=bearer(newest.json()))).status_code == 401


async def test_a_token_used_before_repeats_existed_cannot_be_sent_again(
    app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
) -> None:
    tokens = await sign_in(client, mail)
    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 200
    async with app.state.sessionmaker() as session:
        used = await session.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(tokens["refresh_token"])
            )
        )
        assert used is not None
        used.successor_id = None  # as rows rotated by an earlier release are
        await session.commit()

    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 401
    assert AuthEventKind.REFRESH_REUSE in await _events(app)


async def test_asking_again_cannot_bring_back_a_signed_out_device(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    tokens = await sign_in(client, mail)
    rotated = await _refresh(client, tokens["refresh_token"], NEXT)
    assert (
        await client.post("/v1/auth/sign-out", headers=bearer(rotated.json()))
    ).status_code == 204

    assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 401
    assert (await _refresh(client, NEXT, OTHER_NEXT)).status_code == 401


class TestRepeatsTurnedOff:
    @pytest.fixture
    def settings(self, tmp_path: Path) -> Settings:
        return make_settings(tmp_path, refresh_repeat_limit=0)

    async def test_every_second_use_signs_the_device_out(
        self, app: FastAPI, client: httpx.AsyncClient, mail: FakeMail
    ) -> None:
        tokens = await sign_in(client, mail)
        rotated = await _refresh(client, tokens["refresh_token"], NEXT)
        assert rotated.status_code == 200
        assert rotated.json()["refresh_token"] == NEXT

        assert (await _refresh(client, tokens["refresh_token"], NEXT)).status_code == 401
        assert AuthEventKind.REFRESH_REUSE in await _events(app)


@pytest.mark.postgres
@postgres
async def test_the_same_refresh_sent_several_times_at_once_gets_one_answer(
    tmp_path: Path,
) -> None:
    """A retry can arrive while a slow first try is still running, on another instance."""
    assert POSTGRES_URL is not None
    engine = create_engine(POSTGRES_URL)
    try:
        await upgrade_to_head(engine, ALEMBIC_INI)
        maker = create_sessionmaker(engine)
        settings = make_settings(tmp_path, database_url=POSTGRES_URL)
        async with maker() as session:
            signed_in = await service.google_sign_in(
                session, settings, f"made-up-subject-{secrets.token_hex(8)}", "Test phone"
            )
        next_token = secrets.token_urlsafe(32)

        async def ask() -> service.IssuedTokens:
            async with maker() as session:
                return await service.refresh_tokens(
                    session, settings, signed_in.refresh_token, next_token
                )

        answers = await asyncio.gather(*(ask() for _ in range(4)))

        assert {answer.refresh_token for answer in answers} == {next_token}
        async with maker() as session:
            device = await session.get(Device, signed_in.device_id)
            assert device is not None
            assert device.revoked_at is None
            unused = await session.scalars(
                select(RefreshToken).where(
                    RefreshToken.device_id == device.id, RefreshToken.used_at.is_(None)
                )
            )
            assert len(list(unused)) == 1
            await service.delete_account(session, signed_in.account_id)
    finally:
        await engine.dispose()


async def test_sign_out_ends_access(client: httpx.AsyncClient, mail: FakeMail) -> None:
    tokens = await sign_in(client, mail)
    assert (await client.post("/v1/auth/sign-out", headers=bearer(tokens))).status_code == 204
    assert (await client.get("/v1/auth/devices", headers=bearer(tokens))).status_code == 401
    refresh = await client.post("/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refresh.status_code == 401


async def test_remote_sign_out_of_another_device(client: httpx.AsyncClient, mail: FakeMail) -> None:
    phone_a = await sign_in(client, mail, device="Phone A")
    phone_b = await sign_in(client, mail, device="Phone B")

    listed = await client.get("/v1/auth/devices", headers=bearer(phone_a))
    assert [(d["name"], d["current"]) for d in listed.json()] == [
        ("Phone A", True),
        ("Phone B", False),
    ]

    revoked = await client.delete(
        f"/v1/auth/devices/{phone_b['device_id']}", headers=bearer(phone_a)
    )
    assert revoked.status_code == 204
    assert (await client.get("/v1/vault/backups", headers=bearer(phone_b))).status_code == 401
    listed = await client.get("/v1/auth/devices", headers=bearer(phone_a))
    assert [d["name"] for d in listed.json()] == ["Phone A"]


async def test_cannot_revoke_someone_elses_device(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    mine = await sign_in(client, mail)
    theirs = await sign_in(client, mail, email=OTHER_EMAIL)
    response = await client.delete(f"/v1/auth/devices/{theirs['device_id']}", headers=bearer(mine))
    assert response.status_code == 404


async def test_rejects_garbage_bearer_token(client: httpx.AsyncClient) -> None:
    response = await client.get("/v1/auth/devices", headers={"Authorization": "Bearer not-a-jwt"})
    assert response.status_code == 401


async def test_google_sign_in(client: httpx.AsyncClient) -> None:
    body = {"id_token": "valid:google-subject-1", "device_name": "Pixel"}
    first = await client.post("/v1/auth/google", json=body)
    second = await client.post("/v1/auth/google", json=body)
    assert first.status_code == 200
    assert first.json()["account_id"] == second.json()["account_id"]

    bad = await client.post("/v1/auth/google", json={"id_token": "forged", "device_name": "Pixel"})
    assert bad.status_code == 401


async def test_google_sign_in_can_be_disabled(app: FastAPI, client: httpx.AsyncClient) -> None:
    app.state.settings = app.state.settings.model_copy(update={"google_sign_in_enabled": False})
    response = await client.post(
        "/v1/auth/google", json={"id_token": "valid:google-subject-1", "device_name": "Pixel"}
    )
    assert response.status_code == 404


async def test_email_case_and_spaces_reach_the_same_account(
    client: httpx.AsyncClient, mail: FakeMail
) -> None:
    first = await sign_in(client, mail, email=" WANJIKU@example.com")
    second = await sign_in(client, mail, email="wanjiku@EXAMPLE.COM")
    assert first["account_id"] == second["account_id"]


async def test_smtp_sender_uses_starttls_and_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    delivered: list[EmailMessage] = []

    class FakeSmtp:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            calls.append(f"connect {host}:{port}")

        def __enter__(self) -> "FakeSmtp":
            return self

        def __exit__(self, *_: object) -> None:
            calls.append("quit")

        def starttls(self, context: object) -> None:
            calls.append("starttls")

        def login(self, user: str, password: str) -> None:
            calls.append(f"login {user}")

        def send_message(self, message: EmailMessage) -> None:
            delivered.append(message)

    monkeypatch.setattr("ngome.auth.providers.smtplib.SMTP", FakeSmtp)
    settings = make_settings(
        tmp_path,
        email_provider="smtp",
        smtp_host="smtp-relay.example.com",
        smtp_port=587,
        smtp_timeout_seconds=5,
        smtp_username="relay-user",
        smtp_password=SecretStr("relay-password"),
        email_from="Pesa Clarity <codes@example.com>",
    )
    await providers.build_email_sender(settings).send("a@example.com", "Hi", "Body")

    assert calls == [
        "connect smtp-relay.example.com:587",
        "starttls",
        "login relay-user",
        "quit",
    ]
    assert delivered[0]["To"] == "a@example.com"
    assert delivered[0]["From"] == "Pesa Clarity <codes@example.com>"
