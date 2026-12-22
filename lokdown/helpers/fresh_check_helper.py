"""Fresh identity checks for sensitive actions on an already signed-in session."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.contrib.auth.models import User
from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response

from lokdown.helpers.auth_flow_helper import (
    begin_passkey_authentication,
    create_authentication_session,
    validate_login_session,
    verify_second_factor,
)
from lokdown.helpers.rate_limit_helper import check_dual_auth_rate_limit
from lokdown.helpers.session_settings_helper import security_change_requires_2fa
from lokdown.helpers.twofa_helper import is_2fa_enabled
from lokdown.helpers.user_session_helper import get_current_session
from lokdown.models import UserSession

FRESH_CHECK_LIFETIME = timedelta(minutes=5)


def error_with_code(message: str, code: str, http_status: int = status.HTTP_403_FORBIDDEN) -> Response:
    return Response({"error": message, "code": code}, status=http_status)


def session_required_response() -> Response:
    return error_with_code(
        "This action needs a signed-in session. API keys cannot be used; "
        "if you signed in before session tracking was added, refresh your token and try again.",
        "session_required",
    )


def begin_passkey_check(user: User, request) -> dict[str, Any] | Response:
    session = validate_login_session(create_authentication_session(user, request))
    if isinstance(session, Response):
        return session
    options = begin_passkey_authentication(session, request)
    if isinstance(options, Response):
        return options
    return {"session_id": session.session_id, **options}


def _check_second_factor(user: User, data: dict[str, Any], request) -> Response | None:
    session_id = data.get("session_id") if data.get("passkey_response") else None
    session_id = session_id or create_authentication_session(user, request)
    pending = validate_login_session(session_id)
    if isinstance(pending, Response):
        return pending
    if pending.user_id != user.pk:
        return Response({"error": "Invalid or expired session"}, status=status.HTTP_400_BAD_REQUEST)

    result = verify_second_factor(
        pending.session_id, data.get("totp_token"), data.get("passkey_response"), data.get("backup_code"), request
    )
    if isinstance(result, Response):
        return result
    result.is_authenticated = True  # single use
    result.save(update_fields=["is_authenticated"])
    return None


def _check_password(user: User, password: str | None, request) -> Response | None:
    if not user.has_usable_password():
        return error_with_code("Set a password or two-factor method first", "no_verification_method")
    rate_limited = check_dual_auth_rate_limit(
        request, group="confirm_password", username=user.get_username(), setting_name="LOGIN_INIT_RATE_LIMIT"
    )
    if rate_limited:
        return rate_limited
    if not password or not user.check_password(password):
        return Response({"error": "Invalid password"}, status=status.HTTP_401_UNAUTHORIZED)
    return None


def complete_fresh_check(request, data: dict[str, Any]) -> Response | None:
    """Check a second factor, or the password when the user has none. Returns an error response or None."""
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    if is_2fa_enabled(request.user):
        error = _check_second_factor(request.user, data, request)
    else:
        error = _check_password(request.user, data.get("password"), request)
    if error:
        return error
    UserSession.objects.filter(pk=session.pk).update(verified_at=timezone.now())
    return None


def use_fresh_check(request, *, consume: bool = True) -> Response | None:
    """Accept a recent check on this session. ``consume`` makes it cover this one action only."""
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    recent = UserSession.objects.filter(pk=session.pk, verified_at__gte=timezone.now() - FRESH_CHECK_LIFETIME)
    if recent.update(verified_at=None) if consume else recent.exists():
        return None
    return error_with_code("Confirm your identity first (POST auth/confirm)", "verification_required")


def require_fresh_check(request, *, consume: bool = True) -> Response | None:
    """Guard a change to two-factor methods. Users without two-factor have nothing to protect yet."""
    if not security_change_requires_2fa() or not is_2fa_enabled(request.user):
        return None
    return use_fresh_check(request, consume=consume)
