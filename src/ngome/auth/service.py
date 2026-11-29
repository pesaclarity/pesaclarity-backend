"""Sign-up, sign-in, token rotation and device management."""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ngome.auth.models import (
    Account,
    AuthEvent,
    AuthEventKind,
    ContactKind,
    Device,
    OtpChallenge,
    RefreshToken,
)
from ngome.auth.providers import EmailSender
from ngome.core.config import Settings
from ngome.core.logging import get_logger
from ngome.core.security import (
    constant_time_equals,
    create_access_token,
    generate_otp,
    hash_contact,
    hash_otp,
    hash_refresh_token,
    new_refresh_token,
    utcnow,
)
from ngome.integrity import service as integrity_service
from ngome.vault import service as vault_service

log = get_logger(__name__)


class InvalidEmailError(Exception):
    pass


class RateLimitedError(Exception):
    pass


class InvalidCodeError(Exception):
    pass


class InvalidRefreshTokenError(Exception):
    pass


class DeviceNotFoundError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    expires_in: int
    account_id: uuid.UUID
    device_id: uuid.UUID


def normalise_email(raw: str) -> str:
    """One canonical form per mailbox, so the same address always hashes the same way."""
    try:
        result = validate_email(raw.strip(), check_deliverability=False)
    except EmailNotValidError as exc:
        raise InvalidEmailError from exc
    return result.normalized.lower()


async def start_email_sign_in(
    session: AsyncSession, settings: Settings, mail: EmailSender, raw_email: str
) -> OtpChallenge:
    """Create and email a one-time code. Behaves the same whether or not an account exists."""
    email = normalise_email(raw_email)
    contact_hash = hash_contact(settings, ContactKind.EMAIL, email)
    now = utcnow()

    recent = await session.scalar(
        select(func.count())
        .select_from(OtpChallenge)
        .where(
            OtpChallenge.contact_hash == contact_hash,
            OtpChallenge.created_at > now - timedelta(hours=1),
        )
    )
    if (recent or 0) >= settings.otp_max_per_hour:
        raise RateLimitedError

    challenge_id = uuid.uuid4()
    code = generate_otp(settings.otp_length)
    challenge = OtpChallenge(
        id=challenge_id,
        contact_hash=contact_hash,
        code_hash=hash_otp(settings, challenge_id, code),
        created_at=now,
        expires_at=now + timedelta(seconds=settings.otp_ttl_seconds),
    )
    session.add(challenge)
    await session.commit()

    # Settings validation guarantees both templates exist and format cleanly.
    values = {"code": code, "minutes": settings.otp_ttl_seconds // 60}
    await mail.send(
        email,
        str(settings.email_code_subject).format(**values),
        str(settings.email_code_body).format(**values),
    )
    log.info("otp.issued", challenge_id=str(challenge_id))
    return challenge


async def verify_email_sign_in(
    session: AsyncSession,
    settings: Settings,
    challenge_id: uuid.UUID,
    code: str,
    device_name: str,
) -> IssuedTokens:
    now = utcnow()
    challenge = await session.get(OtpChallenge, challenge_id, with_for_update=True)
    if (
        challenge is None
        or challenge.consumed_at is not None
        or challenge.expires_at <= now
        or challenge.attempts >= settings.otp_max_attempts
    ):
        raise InvalidCodeError

    challenge.attempts += 1
    if not constant_time_equals(challenge.code_hash, hash_otp(settings, challenge_id, code)):
        await session.commit()
        raise InvalidCodeError

    challenge.consumed_at = now
    return await _sign_in(session, settings, ContactKind.EMAIL, challenge.contact_hash, device_name)


async def google_sign_in(
    session: AsyncSession, settings: Settings, subject: str, device_name: str
) -> IssuedTokens:
    contact_hash = hash_contact(settings, ContactKind.GOOGLE, subject)
    return await _sign_in(session, settings, ContactKind.GOOGLE, contact_hash, device_name)


async def _sign_in(
    session: AsyncSession,
    settings: Settings,
    kind: ContactKind,
    contact_hash: str,
    device_name: str,
) -> IssuedTokens:
    account = await session.scalar(
        select(Account).where(Account.contact_kind == kind, Account.contact_hash == contact_hash)
    )
    event_kind = AuthEventKind.SIGN_IN
    if account is None:
        account = Account(contact_kind=kind, contact_hash=contact_hash)
        session.add(account)
        await session.flush()
        event_kind = AuthEventKind.SIGN_UP

    device = Device(account_id=account.id, name=device_name)
    session.add(device)
    await session.flush()
    session.add(AuthEvent(account_id=account.id, device_id=device.id, kind=event_kind))

    tokens = _issue_tokens(session, settings, account.id, device.id)
    await session.commit()
    log.info("auth.signed_in", kind=event_kind.value, account_id=str(account.id))
    return tokens


def _issue_tokens(
    session: AsyncSession,
    settings: Settings,
    account_id: uuid.UUID,
    device_id: uuid.UUID,
    *,
    refresh: str | None = None,
    token_id: uuid.UUID | None = None,
) -> IssuedTokens:
    """Issue an access token and a refresh token: ``refresh`` when given, else a new one."""
    now = utcnow()
    refresh = refresh or new_refresh_token()
    session.add(
        RefreshToken(
            id=token_id or uuid.uuid4(),
            device_id=device_id,
            token_hash=hash_refresh_token(refresh),
            created_at=now,
            expires_at=now + timedelta(days=settings.refresh_token_ttl_days),
        )
    )
    return IssuedTokens(
        access_token=create_access_token(settings, account_id, device_id, now=now),
        refresh_token=refresh,
        expires_in=settings.access_token_ttl_seconds,
        account_id=account_id,
        device_id=device_id,
    )


async def refresh_tokens(
    session: AsyncSession, settings: Settings, token: str, next_token: str | None = None
) -> IssuedTokens:
    """Rotate a refresh token. A reused token means theft, so the whole device is revoked.

    ``next_token`` is the refresh token the app chose to rotate to, saved on the phone before
    it asked. An app that never got our answer (no signal, a slow start here, the app closed
    for an update) asks again with the same two tokens; without that the phone is left
    holding a used token and its next refresh signs it out.

    The same answer is given again, and recorded as ``refresh_repeated``, only while all of
    this holds:

    - ``next_token`` is the very token ``token`` was rotated to, on the same device;
    - it has not been used and has not expired;
    - ``token`` was rotated less than ``refresh_repeat_window_hours`` ago;
    - the answer was repeated fewer than ``refresh_repeat_limit`` times.

    A repeat gives an access token and no new refresh token. Nothing here tells the phone
    asking again from someone who copied both tokens off it, and receiving our answer does
    not use ``next_token``: the phone uses it at its next ordinary renewal, and makes none
    sooner, since that would make a slow copy of its renewal a reuse. Until then a copy is
    answered too, within the limits above and each time recorded, so it gets at most
    ``refresh_repeat_limit`` access tokens; sent before the phone renews, it is an ordinary
    rotation, and the phone's renewal is then answered as a repeat. A repeat never gives a
    refresh token the phone does not hold. Once the phone has used ``next_token``, the copy
    is a reuse like any other: every other second use of a token revokes the device and is
    recorded as ``refresh_reuse``.
    """
    now = utcnow()
    stored = await _token(session, token, lock=True)
    if stored is None:
        raise InvalidRefreshTokenError
    device = await session.get(Device, stored.device_id)
    if device is None or device.revoked_at is not None:
        raise InvalidRefreshTokenError

    if stored.used_at is not None:
        if next_token is not None and await _is_repeat(session, settings, stored, next_token, now):
            stored.repeats += 1
            device.last_seen_at = now
            session.add(
                AuthEvent(
                    account_id=device.account_id,
                    device_id=device.id,
                    kind=AuthEventKind.REFRESH_REPEATED,
                )
            )
            await session.commit()
            log.info("auth.refresh_repeated", device_id=str(device.id), repeats=stored.repeats)
            return IssuedTokens(
                access_token=create_access_token(settings, device.account_id, device.id, now=now),
                refresh_token=next_token,
                expires_in=settings.access_token_ttl_seconds,
                account_id=device.account_id,
                device_id=device.id,
            )
        device.revoked_at = now
        session.add(
            AuthEvent(
                account_id=device.account_id, device_id=device.id, kind=AuthEventKind.REFRESH_REUSE
            )
        )
        await session.commit()
        log.warning("auth.refresh_reuse", device_id=str(device.id))
        raise InvalidRefreshTokenError
    if stored.expires_at <= now:
        raise InvalidRefreshTokenError

    if next_token is not None and await _token(session, next_token) is not None:
        # Already a token here, this one included: issue one of ours instead.
        next_token = None
    stored.used_at = now
    stored.successor_id = uuid.uuid4()
    device.last_seen_at = now
    tokens = _issue_tokens(
        session,
        settings,
        device.account_id,
        device.id,
        refresh=next_token,
        token_id=stored.successor_id,
    )
    await session.commit()
    return tokens


async def _token(session: AsyncSession, token: str, *, lock: bool = False) -> RefreshToken | None:
    query = select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(token))
    return await session.scalar(query.with_for_update() if lock else query)


async def _is_repeat(
    session: AsyncSession,
    settings: Settings,
    used: RefreshToken,
    next_token: str,
    now: datetime,
) -> bool:
    """Whether a second use of ``used`` is the phone asking again for an answer it lost."""
    if (
        used.successor_id is None
        or used.used_at is None
        or used.repeats >= settings.refresh_repeat_limit
        or now - used.used_at >= timedelta(hours=settings.refresh_repeat_window_hours)
    ):
        return False
    # Locked, so a rotation of the successor that is under way is seen: used means reuse.
    successor = await _token(session, next_token, lock=True)
    return (
        successor is not None
        and successor.id == used.successor_id
        and successor.device_id == used.device_id
        and successor.used_at is None
        and successor.expires_at > now
    )


async def list_devices(session: AsyncSession, account_id: uuid.UUID) -> list[Device]:
    result = await session.scalars(
        select(Device)
        .where(Device.account_id == account_id, Device.revoked_at.is_(None))
        .order_by(Device.created_at)
    )
    return list(result)


async def revoke_device(
    session: AsyncSession,
    account_id: uuid.UUID,
    device_id: uuid.UUID,
    *,
    kind: AuthEventKind = AuthEventKind.DEVICE_REVOKED,
) -> None:
    device = await session.get(Device, device_id)
    if device is None or device.account_id != account_id or device.revoked_at is not None:
        raise DeviceNotFoundError
    device.revoked_at = utcnow()
    session.add(AuthEvent(account_id=account_id, device_id=device_id, kind=kind))
    await session.commit()


async def delete_account(session: AsyncSession, account_id: uuid.UUID) -> None:
    """Erase the account and everything tied to it, immediately and in one transaction."""
    account = await session.get(Account, account_id)
    if account is None:
        return
    device_ids = select(Device.id).where(Device.account_id == account_id)
    await session.execute(delete(RefreshToken).where(RefreshToken.device_id.in_(device_ids)))
    await vault_service.queue_account_deletions(session, account_id)
    await integrity_service.delete_account_keys(session, account_id)
    await session.execute(delete(AuthEvent).where(AuthEvent.account_id == account_id))
    await session.execute(delete(Device).where(Device.account_id == account_id))
    await session.execute(
        delete(OtpChallenge).where(OtpChallenge.contact_hash == account.contact_hash)
    )
    await session.execute(delete(Account).where(Account.id == account_id))
    await session.commit()
    log.info("account.deleted")
