"""Describe the device behind a request, and hash the secrets issued to it."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from django.utils.crypto import salted_hmac

from lokdown.helpers.common_helper import get_client_ip

DEVICE_NAME_MAX_LENGTH = 100

# Order matters: Edge and Opera also claim to be Chrome, and Chrome claims to be Safari.
_BROWSERS = (
    ("Edg", "Edge"),
    ("OPR/", "Opera"),
    ("Firefox/", "Firefox"),
    ("FxiOS/", "Firefox"),
    ("CriOS/", "Chrome"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
)
_PLATFORMS = (
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Android", "Android"),
    ("Windows", "Windows"),
    ("Mac OS X", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
)


def hash_device_secret(purpose: str, value: str) -> str:
    """Keyed hash, so a leaked database cannot be searched for short codes without ``SECRET_KEY``."""
    return salted_hmac(f"lokdown.{purpose}", value, algorithm="sha256").hexdigest()


def describe_user_agent(user_agent: str) -> str:
    browser = next((label for marker, label in _BROWSERS if marker in user_agent), None)
    platform = next((label for marker, label in _PLATFORMS if marker in user_agent), None)
    if browser and platform:
        return f"{browser} on {platform}"
    return browser or platform or "Unknown device"


def _valid_ip(request) -> str | None:
    """Client IP, or None when a proxy header holds something that is not an address."""
    try:
        return str(ipaddress.ip_address((get_client_ip(request) or "").strip()))
    except ValueError:
        return None


def _requested_device_name(request) -> str:
    data = getattr(request, "data", None)
    name = data.get("device_name") if isinstance(data, Mapping) else None
    if not isinstance(name, str):
        return ""
    return re.sub(r"[^\w .,'()&+-]", "", name).strip()[:DEVICE_NAME_MAX_LENGTH]


def device_info(request) -> dict[str, Any]:
    """Model fields describing the requesting device. Clients may name themselves with ``device_name``."""
    if request is None:
        return {"device_name": "", "ip_address": None, "user_agent": ""}
    user_agent = request.META.get("HTTP_USER_AGENT", "")
    return {
        "device_name": _requested_device_name(request) or describe_user_agent(user_agent),
        "ip_address": _valid_ip(request),
        "user_agent": user_agent,
    }
