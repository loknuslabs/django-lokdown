"""Settings for session tracking, device approval, and remembered devices."""

from __future__ import annotations

from typing import Literal

from django.conf import settings


def last_seen_interval_seconds() -> int:
    """Minimum gap between ``last_seen_at`` writes, so requests do not each cost a write."""
    return int(getattr(settings, "LOKDOWN_SESSION_LAST_SEEN_INTERVAL", 300))


def accept_untracked_tokens() -> bool:
    """Accept JWTs issued before session tracking and adopt them on their next refresh."""
    return bool(getattr(settings, "LOKDOWN_ACCEPT_UNTRACKED_TOKENS", True))


def revoke_sessions_on_credential_change() -> bool:
    """Revoke every session on password change and two-factor reset."""
    return bool(getattr(settings, "LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE", True))


def security_change_requires_2fa() -> bool:
    """Require a fresh two-factor check before changing an account's two-factor methods."""
    return bool(getattr(settings, "LOKDOWN_SECURITY_CHANGE_REQUIRES_2FA", True))


def device_approval_enabled() -> bool:
    return bool(getattr(settings, "LOKDOWN_DEVICE_APPROVAL_ENABLED", False))


def device_approval_timeout_seconds() -> int:
    return int(getattr(settings, "LOKDOWN_DEVICE_APPROVAL_TIMEOUT", 120))


def device_approval_url() -> str:
    """Project page the QR code opens. Empty means the QR code holds only the code."""
    return str(getattr(settings, "LOKDOWN_DEVICE_APPROVAL_URL", "") or "")


def device_approval_requires_verification() -> bool:
    """Require a fresh two-factor (or password) check on top of number matching."""
    return bool(getattr(settings, "LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION", False))


def remember_device_days() -> int:
    """Days a device may skip two-factor. 0 turns the feature off."""
    return max(0, int(getattr(settings, "LOKDOWN_REMEMBER_DEVICE_DAYS", 30)))


def device_key_enabled() -> bool:
    """Let a saved device sign in with its own key instead of the password and second factor."""
    return bool(getattr(settings, "LOKDOWN_DEVICE_KEY_ENABLED", False))


def device_key_allows_staff() -> bool:
    """Let staff use a device key while ``ADMIN_2FA_REQUIRED`` is on. Django admin still asks for two-factor."""
    return bool(getattr(settings, "LOKDOWN_DEVICE_KEY_ALLOW_STAFF", False))


def remember_device_cookie_name() -> str:
    return getattr(settings, "LOKDOWN_REMEMBER_DEVICE_COOKIE_NAME", "lokdown_device")


def remember_device_cookie_samesite() -> Literal["Lax", "Strict", "None"]:
    return getattr(settings, "LOKDOWN_REMEMBER_DEVICE_COOKIE_SAMESITE", "Lax")


def remember_device_cookie_secure() -> bool:
    return bool(getattr(settings, "LOKDOWN_REMEMBER_DEVICE_COOKIE_SECURE", not settings.DEBUG))
