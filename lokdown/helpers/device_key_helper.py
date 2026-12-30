"""
Sign in on a saved device with a key of its own, in place of the password and second factor.

The device keeps the key behind its own lock, such as a face or fingerprint. The key changes at every
sign-in. An older key can only come from a copy, so using one cancels the device.

A key is ``<family>.<secret>``. The family stays the same for as long as the device is saved, which is
how an old key is told apart from a made-up one: nobody can cancel a device by guessing.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import timedelta

from django.contrib.auth.models import User
from django.db import transaction
from django.db.models import Q
from django.db.models.functions import Coalesce
from django.utils import timezone
from django.utils.crypto import constant_time_compare

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload, staff_must_setup_2fa
from lokdown.helpers.device_info_helper import device_info, hash_device_secret
from lokdown.helpers.feature_settings_helper import admin_2fa_required
from lokdown.helpers.session_settings_helper import (
    device_key_allows_staff,
    device_key_enabled,
    remember_device_days,
)
from lokdown.helpers.user_session_helper import end_device_sessions
from lokdown.models import RememberedDevice, SecurityEvent, UserSession

# How long the key before the current one still works, for an answer that got lost on the way.
RETRY_WINDOW = timedelta(seconds=60)
# A sign-in this recent stands for the identity check before a device is saved.
RECENT_SIGN_IN = timedelta(minutes=10)


@dataclass
class SavedDevice:
    device: RememberedDevice
    key: str


def device_key_available(user: User) -> bool:
    if not device_key_enabled() or remember_device_days() == 0 or staff_must_setup_2fa(user):
        return False
    return not (user.is_staff and admin_2fa_required()) or device_key_allows_staff()


def _hash_family(family: str) -> str:
    return hash_device_secret("device_key_family", family)


def _hash_key(key: str) -> str:
    return hash_device_secret("device_key", key)


def _new_key(family: str) -> str:
    return f"{family}.{secrets.token_urlsafe(32)}"


def _still_saved() -> Q:
    """Counted from the last use. Lowering the setting shortens devices saved before it too."""
    now = timezone.now()
    return Q(signs_in=True, revoked_at__isnull=True, expires_at__gt=now) & Q(
        used_at__gt=now - timedelta(days=remember_device_days())
    )


def _devices():
    return RememberedDevice.objects.annotate(used_at=Coalesce("last_used_at", "created_at"))


def list_saved_devices(user: User) -> list[RememberedDevice]:
    if not device_key_available(user):
        return []
    return list(_devices().filter(_still_saved(), user=user))


def _log(event: str, device: RememberedDevice, request) -> None:
    info = device_info(request)
    SecurityEvent.objects.create(
        user=device.user,
        event=event,
        ip_address=info["ip_address"],
        user_agent=info["user_agent"],
        details={"device_id": device.pk, "device_name": device.device_name},
    )


def is_recent_sign_in(session: UserSession) -> bool:
    return session.created_at >= timezone.now() - RECENT_SIGN_IN


@transaction.atomic
def save_device(session: UserSession, request) -> SavedDevice:
    """Save the device behind ``session``. Replaces what was remembered for it before."""
    if session.remembered_device_id:
        RememberedDevice.objects.filter(pk=session.remembered_device_id, revoked_at__isnull=True).update(
            revoked_at=timezone.now()
        )
    family = secrets.token_urlsafe(16)
    key = _new_key(family)
    info = device_info(request)
    device = RememberedDevice.objects.create(
        user=session.user,
        signs_in=True,
        token_hash=_hash_key(key),
        key_family_hash=_hash_family(family),
        key_changed_at=timezone.now(),
        expires_at=timezone.now() + timedelta(days=remember_device_days()),
        **info,
    )
    UserSession.objects.filter(pk=session.pk).update(remembered_device=device)
    _log(SecurityEvent.Event.DEVICE_KEY_SAVED, device, request)
    return SavedDevice(device, key)


def _cancel(device: RememberedDevice, request) -> None:
    RememberedDevice.objects.filter(pk=device.pk, revoked_at__isnull=True).update(revoked_at=timezone.now())
    end_device_sessions(device.pk)
    _log(SecurityEvent.Event.DEVICE_KEY_REUSED, device, request)


def _is_retry(device: RememberedDevice, key_hash: str) -> bool:
    return (
        bool(device.previous_key_hash)
        and constant_time_compare(key_hash, device.previous_key_hash)
        and device.key_changed_at is not None
        and device.key_changed_at > timezone.now() - RETRY_WINDOW
    )


@transaction.atomic
def sign_in_with_device_key(key: str, request) -> dict | None:
    """Trade a key for tokens and the next key. None when it does not work, for whatever reason."""
    family = key.partition(".")[0]
    device = _devices().select_for_update().filter(_still_saved(), key_family_hash=_hash_family(family)).first()
    if device is None or not device.user.is_active or not device_key_available(device.user):
        return None
    key_hash = _hash_key(key)
    if not constant_time_compare(key_hash, device.token_hash) and not _is_retry(device, key_hash):
        _cancel(device, request)
        return None

    now = timezone.now()
    next_key = _new_key(family)
    device.previous_key_hash = device.token_hash
    device.token_hash = _hash_key(next_key)
    device.key_changed_at = device.last_used_at = now
    device.expires_at = now + timedelta(days=remember_device_days())
    device.save(
        update_fields=["previous_key_hash", "token_hash", "key_changed_at", "last_used_at", "expires_at"],
    )
    # One device, one session: the one before this ended, or is about to.
    end_device_sessions(device.pk)
    tokens = build_jwt_token_payload(device.user, request, remembered_device=device, device_name=device.device_name)
    return {**tokens, "device_key": next_key, "username": device.user.get_username()}
