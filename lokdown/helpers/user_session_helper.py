"""Create, list, and revoke signed-in sessions, and tie JWTs to them."""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone as dt_timezone
from importlib import import_module
from typing import Any

from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.contrib.auth.models import User
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.tokens import RefreshToken, Token

from lokdown.helpers.device_info_helper import device_info
from lokdown.helpers.session_settings_helper import (
    accept_untracked_tokens,
    last_seen_interval_seconds,
    revoke_sessions_on_credential_change,
)
from lokdown.models import DeviceApprovalRequest, LoginSession, RememberedDevice, UserSession, UserTokenCutoff

SESSION_CLAIM = "sid"
BROWSER_SESSION_ID = "lokdown_user_session_id"
SESSION_REVOKED_MESSAGE = "Session has been revoked or has expired"

_session_to_keep: ContextVar[UserSession | None] = ContextVar("lokdown_session_to_keep", default=None)


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------


def _unexpired() -> Q:
    return Q(revoked_at__isnull=True) & (Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()))


def get_active_session(session_id: Any) -> UserSession | None:
    """Return an unrevoked, unexpired session together with its user, in one query."""
    try:
        session_uuid = uuid.UUID(str(session_id))
    except ValueError:
        return None
    return UserSession.objects.select_related("user").filter(_unexpired(), pk=session_uuid).first()


def get_current_session(request) -> UserSession | None:
    """The active session behind this request's JWT. None for API keys and tokens without a session."""
    token = getattr(request, "auth", None)
    if not isinstance(token, Token) or SESSION_CLAIM not in token:
        return None
    session = get_active_session(token[SESSION_CLAIM])
    return session if session and session.user_id == request.user.pk else None


def _django_session_store(session_key: str | None = None):
    return import_module(settings.SESSION_ENGINE).SessionStore(session_key)


def _still_signed_in(session: UserSession) -> bool:
    """
    Whether a session has unexpired tokens or a live Django session behind it.

    A browser sign-in ends when its Django session does, so record that when it is noticed.
    """
    if session.expires_at and session.expires_at > timezone.now():
        return True
    if _django_session_store(session.django_session_key).load():
        return True
    UserSession.objects.filter(pk=session.pk, revoked_at__isnull=True).update(revoked_at=timezone.now())
    return False


def _possibly_active() -> Q:
    return _unexpired() | (Q(revoked_at__isnull=True) & ~Q(django_session_key=""))


def list_active_sessions(user: User) -> list[UserSession]:
    sessions = UserSession.objects.filter(_possibly_active(), user=user).select_related("remembered_device")
    return [session for session in sessions if _still_signed_in(session)]


def end_abandoned_browser_sessions(unused_since: datetime) -> None:
    """Close records whose Django session expired without the user signing out."""
    for session in UserSession.objects.filter(
        ~Q(django_session_key=""), revoked_at__isnull=True, last_seen_at__lt=unused_since
    ).iterator():
        _still_signed_in(session)


def count_active_sessions(user: User) -> int:
    return len(list_active_sessions(user))


def clear_fresh_checks(user: User) -> None:
    """
    Make every session confirm again before its next security change.

    Called when a method is added: earlier checks may have used only the password.
    """
    UserSession.objects.filter(user=user, verified_at__isnull=False).update(verified_at=None)


def touch_session(session: UserSession) -> None:
    """Record activity, at most once per ``LOKDOWN_SESSION_LAST_SEEN_INTERVAL``."""
    now = timezone.now()
    if now - session.last_seen_at >= timedelta(seconds=last_seen_interval_seconds()):
        UserSession.objects.filter(pk=session.pk).update(last_seen_at=now)


# ---------------------------------------------------------------------------
# JWTs
# ---------------------------------------------------------------------------


def _token_time(token: Token, claim: str) -> datetime:
    return datetime.fromtimestamp(token[claim], tz=dt_timezone.utc)


def bind_to_new_session(
    refresh: RefreshToken,
    user: User,
    request=None,
    *,
    remembered_device: RememberedDevice | None = None,
    device_name: str = "",
) -> UserSession:
    """Create the session for a newly issued refresh token and store its id in the token."""
    info = device_info(request)
    if device_name:
        info["device_name"] = device_name
    session = UserSession.objects.create(
        user=user,
        expires_at=_token_time(refresh, "exp"),
        remembered_device=remembered_device,
        **info,
    )
    refresh[SESSION_CLAIM] = str(session.pk)
    return session


def bind_social_sign_in(refresh: RefreshToken, user: User, request) -> UserSession:
    """
    Tie social sign-in tokens to the browser session behind them, or raise ``TokenError`` if it was revoked.

    Sharing one record means a revoked device cannot trade its cookie for new tokens, and
    reloading the callback page adds no duplicates.
    """
    session = resolve_browser_session(request, user) if hasattr(request, "session") else None
    if session is None:
        return bind_to_new_session(refresh, user, request)
    session.expires_at = _token_time(refresh, "exp")
    session.save(update_fields=["expires_at"])
    refresh[SESSION_CLAIM] = str(session.pk)
    return session


def is_before_token_cutoff(token: Token, user_id: Any) -> bool:
    cutoff = UserTokenCutoff.objects.filter(user_id=user_id).first()
    return cutoff is not None and token.get("iat", 0) <= int(cutoff.valid_after.timestamp())


def session_for_refresh(refresh: RefreshToken, request=None) -> UserSession:
    """
    Resolve the session a refresh token belongs to, or raise ``TokenError``.

    Tokens from before session tracking are adopted: they get a session on first refresh, keyed
    by the token's own id so that reusing the same token never creates a second one.
    """
    user_id = refresh.get(api_settings.USER_ID_CLAIM)
    if SESSION_CLAIM in refresh:
        session = get_active_session(refresh[SESSION_CLAIM])
    else:
        user = User.objects.filter(**{api_settings.USER_ID_FIELD: user_id}).first()
        if user is None or not accept_untracked_tokens() or is_before_token_cutoff(refresh, user.pk):
            raise TokenError(SESSION_REVOKED_MESSAGE)
        adopted, _created = UserSession.objects.get_or_create(
            adopted_jti=refresh[api_settings.JTI_CLAIM],
            defaults={"user": user, "expires_at": _token_time(refresh, "exp"), **device_info(request)},
        )
        session = get_active_session(adopted.pk)

    if session is None or str(getattr(session.user, api_settings.USER_ID_FIELD)) != str(user_id):
        raise TokenError(SESSION_REVOKED_MESSAGE)
    return session


def extend_session(session: UserSession, refresh: Token) -> None:
    """Move the session's expiry to that of its latest refresh token, unless it was just revoked."""
    updated = UserSession.objects.filter(pk=session.pk, revoked_at__isnull=True).update(
        expires_at=_token_time(refresh, "exp"),
        last_seen_at=timezone.now(),
    )
    if not updated:
        raise TokenError(SESSION_REVOKED_MESSAGE)


# ---------------------------------------------------------------------------
# Browser (Django) sessions
# ---------------------------------------------------------------------------


def _tracked_browser_session(request, user: User) -> UserSession | None:
    """The unrevoked record named in the Django session, following it if Django moved it to a new key."""
    session_id = request.session.get(BROWSER_SESSION_ID)
    if not session_id:
        return None
    session = UserSession.objects.filter(pk=session_id, user=user, revoked_at__isnull=True).first()
    key = request.session.session_key or ""
    if session and key and session.django_session_key != key:
        session.django_session_key = key
        session.save(update_fields=["django_session_key"])
    return session


def _create_browser_session(request, user: User) -> UserSession | None:
    if not request.session.session_key:
        request.session.save()
    key = request.session.session_key or ""
    if not key or len(key) > 40:  # signed_cookies sessions have no server-side record to revoke
        return None
    kind = UserSession.Kind.ADMIN if user.is_staff else UserSession.Kind.BROWSER
    session = UserSession.objects.create(user=user, kind=kind, django_session_key=key, **device_info(request))
    request.session[BROWSER_SESSION_ID] = str(session.pk)
    return session


def resolve_browser_session(request, user: User) -> UserSession | None:
    """
    The record behind a signed-in Django session, or raise ``TokenError`` if it was revoked.

    Sign-ins from before session tracking have no record. They get one, unless the user has
    signed out everywhere since. None means the session engine cannot be tracked.
    """
    session = _tracked_browser_session(request, user)
    if session:
        return session
    if request.session.get(BROWSER_SESSION_ID) or UserTokenCutoff.objects.filter(user=user).exists():
        raise TokenError(SESSION_REVOKED_MESSAGE)
    return _create_browser_session(request, user)


def track_browser_sign_in(sender, request, user, **kwargs) -> None:
    """
    ``user_logged_in`` receiver covering lokdown's admin login, Django's own, and social sign-in.

    Projects may also send this signal for token logins, which leave no user in the Django session.
    """
    if getattr(request, "session", None) is None or request.session.get(SESSION_KEY) != str(user.pk):
        return
    if _tracked_browser_session(request, user) is None:
        _create_browser_session(request, user)


def end_browser_session(sender, request, user, **kwargs) -> None:
    """``user_logged_out`` receiver. Tokens issued from the same sign-in stay valid and listed."""
    session_id = request.session.get(BROWSER_SESSION_ID) if hasattr(request, "session") else None
    if not session_id:
        return
    sessions = UserSession.objects.filter(pk=session_id, revoked_at__isnull=True)
    if not sessions.filter(expires_at__gt=timezone.now()).update(django_session_key=""):
        sessions.update(revoked_at=timezone.now())


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------


@transaction.atomic
def _revoke(sessions: list[UserSession], *, keep_device_id: int | None = None) -> int:
    now = timezone.now()
    count = UserSession.objects.filter(pk__in=[s.pk for s in sessions], revoked_at__isnull=True).update(revoked_at=now)
    device_ids = {s.remembered_device_id for s in sessions if s.remembered_device_id} - {keep_device_id}
    RememberedDevice.objects.filter(pk__in=device_ids, revoked_at__isnull=True).update(revoked_at=now)
    for session in sessions:
        if session.django_session_key:
            _django_session_store().delete(session.django_session_key)
    return count


def revoke_session(user: User, session_id: uuid.UUID) -> bool:
    """Sign out one of the user's own sessions and forget its remembered device."""
    session = UserSession.objects.filter(_possibly_active(), user=user, pk=session_id).first()
    return session is not None and _revoke([session]) > 0


def end_device_sessions(device_id: int, *, keep: UserSession | None = None) -> None:
    """Sign out the sessions of one remembered device."""
    sessions = UserSession.objects.filter(remembered_device_id=device_id, revoked_at__isnull=True)
    if keep is not None:
        sessions = sessions.exclude(pk=keep.pk)
    _revoke(list(sessions), keep_device_id=device_id)


def forget_remembered_devices(user: User, *, keep_id: int | None = None) -> None:
    devices = RememberedDevice.objects.filter(user=user, revoked_at__isnull=True)
    if keep_id is not None:
        devices = devices.exclude(pk=keep_id)
    devices.update(revoked_at=timezone.now())


@transaction.atomic
def revoke_all_sessions(user: User, *, keep: UserSession | None = None) -> int:
    """
    Sign out everywhere except ``keep``.

    Also refuses older tokens that have no session record, and cancels open device approvals.
    """
    UserTokenCutoff.objects.update_or_create(user=user, defaults={"valid_after": timezone.now()})
    DeviceApprovalRequest.objects.filter(
        user=user,
        status__in=[
            DeviceApprovalRequest.Status.OFFERED,
            DeviceApprovalRequest.Status.CLAIMED,
            DeviceApprovalRequest.Status.APPROVED,
        ],
    ).update(status=DeviceApprovalRequest.Status.DENIED)
    sessions = UserSession.objects.filter(user=user, revoked_at__isnull=True)
    if keep is not None:
        sessions = sessions.exclude(pk=keep.pk)
    keep_device_id = keep.remembered_device_id if keep else None
    forget_remembered_devices(user, keep_id=keep_device_id)
    return _revoke(list(sessions), keep_device_id=keep_device_id)


@contextmanager
def keep_session(session: UserSession | None):
    """
    Keep one session signed in through a password change made inside this block::

        with keep_session(get_current_session(request)):
            user.set_password(new_password)
            user.save()
    """
    reset_token = _session_to_keep.set(session)
    try:
        yield
    finally:
        _session_to_keep.reset(reset_token)


def handle_credential_change(user: User, *, keep: UserSession | None = None) -> None:
    """After a password change or two-factor reset: end pending sign-ins, remembered devices, and sessions."""
    # A sign-in waiting for its second step was started with the old credentials.
    LoginSession.objects.filter(user=user, is_authenticated=False).update(expires_at=timezone.now())
    forget_remembered_devices(user)
    if revoke_sessions_on_credential_change():
        keep = keep or _session_to_keep.get()
        revoke_all_sessions(user, keep=keep if keep and keep.user_id == user.pk else None)
