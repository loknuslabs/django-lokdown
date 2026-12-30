"""Remember a device so that password sign-in can skip the two-factor step on it."""

from __future__ import annotations

import secrets
from datetime import timedelta
from typing import Any

from django.contrib.auth.models import User
from django.utils import timezone
from rest_framework.response import Response

from lokdown.helpers.device_info_helper import device_info, hash_device_secret
from lokdown.helpers.feature_settings_helper import admin_2fa_required
from lokdown.helpers.session_settings_helper import (
    remember_device_cookie_name,
    remember_device_cookie_samesite,
    remember_device_cookie_secure,
    remember_device_days,
)
from lokdown.helpers.user_session_helper import end_device_sessions
from lokdown.models import RememberedDevice, UserSession

DEVICE_TOKEN_HEADER = "X-Lokdown-Device"
_HASH_PURPOSE = "remembered_device"


def remember_device_available(user: User) -> bool:
    """Staff never skip two-factor while ``ADMIN_2FA_REQUIRED`` is on."""
    return remember_device_days() > 0 and not (user.is_staff and admin_2fa_required())


def _presented_token(request) -> str | None:
    if request is None:
        return None
    header = request.META.get(f"HTTP_{DEVICE_TOKEN_HEADER.upper().replace('-', '_')}")
    return header or request.COOKIES.get(remember_device_cookie_name())


def list_remembered_devices(user: User) -> list[RememberedDevice]:
    """
    Devices that can still skip two-factor. Lowering the setting shortens existing devices too.

    Saved devices that sign in with a key are apart: see ``device_key_helper``.
    """
    if not remember_device_available(user):
        return []
    now = timezone.now()
    return list(
        RememberedDevice.objects.filter(
            user=user,
            signs_in=False,
            revoked_at__isnull=True,
            expires_at__gt=now,
            created_at__gt=now - timedelta(days=remember_device_days()),
        )
    )


def find_remembered_device(user: User, request) -> RememberedDevice | None:
    """The user's remembered device that sent this request, if its token is still valid."""
    token = _presented_token(request)
    if not token or not remember_device_available(user):
        return None
    token_hash = hash_device_secret(_HASH_PURPOSE, token)
    device = next((d for d in list_remembered_devices(user) if d.token_hash == token_hash), None)
    if device:
        RememberedDevice.objects.filter(pk=device.pk).update(last_used_at=timezone.now())
    return device


def remember_device(user: User, request) -> tuple[RememberedDevice, str]:
    """Remember the requesting device. Returns the record and its raw token, which is not stored."""
    previous = find_remembered_device(user, request)
    if previous:
        forget_device(user, previous.pk)
    token = secrets.token_urlsafe(32)
    device = RememberedDevice.objects.create(
        user=user,
        token_hash=hash_device_secret(_HASH_PURPOSE, token),
        expires_at=timezone.now() + timedelta(days=remember_device_days()),
        **device_info(request),
    )
    return device, token


def forget_device(user: User, device_id: int, *, keep_session: UserSession | None = None) -> bool:
    """Forget a device. One that signs in with a key is signed out too, except for ``keep_session``."""
    device = RememberedDevice.objects.filter(pk=device_id, user=user, revoked_at__isnull=True).first()
    if device is None:
        return False
    updated = RememberedDevice.objects.filter(pk=device_id, revoked_at__isnull=True).update(revoked_at=timezone.now())
    if device.signs_in:
        end_device_sessions(device_id, keep=keep_session)
    return updated > 0


def respond_with_remembered_device(serializer_class, payload: dict[str, Any], *, transport: str) -> Response:
    """Build the sign-in response, moving ``device_token`` to an HTTP-only cookie unless asked for in the body."""
    payload = dict(payload)
    token = payload.get("device_token")
    if token and transport == "cookie":
        del payload["device_token"]
        response = Response(serializer_class(payload).data)
        response.set_cookie(
            remember_device_cookie_name(),
            token,
            max_age=remember_device_days() * 24 * 60 * 60,
            httponly=True,
            secure=remember_device_cookie_secure(),
            samesite=remember_device_cookie_samesite(),
        )
        return response
    return Response(serializer_class(payload).data)
