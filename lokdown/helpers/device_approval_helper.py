"""
Sign in on a new device by approving it from a signed-in one.

The new device holds a long secret and shows a short code. A signed-in user enters the code, which
binds the request to them and reveals a number on the new device. Typing that number approves it,
and the new device trades its secret for tokens, once.

It also works the other way round. A signed-in session offers a code, usually as a QR code. The new
device trades the code for a secret, the session allows it by name, and the rest is the same.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import quote

from django.contrib.auth.models import User
from django.utils import timezone
from django.utils.crypto import constant_time_compare

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload, staff_must_setup_2fa
from lokdown.helpers.device_info_helper import device_info, hash_device_secret
from lokdown.helpers.session_settings_helper import (
    device_approval_timeout_seconds,
    device_approval_url,
)
from lokdown.helpers.totp_helper import render_qr_code
from lokdown.helpers.user_session_helper import get_active_session
from lokdown.models import DeviceApprovalRequest, SecurityEvent, UserSession

Status = DeviceApprovalRequest.Status

# No 0/O, 1/I/L, or U, which people misread or mistype.
CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_LENGTH = 8
STATUS_INTERVAL_SECONDS = 3
# Time for the new device to collect its tokens after approval. The code itself no longer works.
COLLECTION_WINDOW = timedelta(seconds=60)


@dataclass
class StartedRequest:
    code: str
    device_secret: str
    approval_url: str
    qr_code: str


@dataclass
class Offer:
    approval: DeviceApprovalRequest
    code: str


def _hash_offer(code: str) -> str:
    return hash_device_secret("device_offer_code", code)


def _hash_code(code: str) -> str:
    normalized = "".join(ch for ch in code.upper() if ch.isalnum())
    return hash_device_secret("device_approval_code", normalized)


def _hash_secret(secret: str) -> str:
    return hash_device_secret("device_approval_secret", secret)


def _approval_link(code: str) -> str:
    base = device_approval_url()
    if not base:
        return ""
    if "{code}" in base:
        return base.replace("{code}", quote(code))
    return f"{base}{'&' if '?' in base else '?'}code={quote(code)}"


def start_request(request) -> StartedRequest:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    code = f"{raw[:4]}-{raw[4:]}"
    device_secret = secrets.token_urlsafe(32)
    DeviceApprovalRequest.objects.create(
        code_hash=_hash_code(code),
        secret_hash=_hash_secret(device_secret),
        expires_at=timezone.now() + timedelta(seconds=device_approval_timeout_seconds()),
        **device_info(request),
    )
    link = _approval_link(code)
    return StartedRequest(
        code=code, device_secret=device_secret, approval_url=link, qr_code=render_qr_code(link or code)
    )


def claim_request(user: User, code: str) -> DeviceApprovalRequest | None:
    """
    Open a request by its code and bind it to ``user``.

    The number is created here, not at the start, so it cannot be sent along with the code.
    """
    code_hash = _hash_code(code)
    DeviceApprovalRequest.objects.filter(
        code_hash=code_hash, status=Status.PENDING, expires_at__gt=timezone.now()
    ).update(status=Status.CLAIMED, user=user, match_number=f"{secrets.randbelow(90) + 10}")
    return DeviceApprovalRequest.objects.filter(
        code_hash=code_hash, status=Status.CLAIMED, user=user, expires_at__gt=timezone.now()
    ).first()


def _log(event: str, approval: DeviceApprovalRequest, user: User, request) -> None:
    info = device_info(request)
    SecurityEvent.objects.create(
        user=user,
        event=event,
        ip_address=info["ip_address"],
        user_agent=info["user_agent"],
        details={
            "request_id": str(approval.pk),
            "new_device_name": approval.device_name,
            "new_device_ip": approval.ip_address,
        },
    )


def get_claimed_request(user: User, request_id: Any) -> DeviceApprovalRequest | None:
    return DeviceApprovalRequest.objects.filter(
        pk=request_id, user=user, status=Status.CLAIMED, offered_by=None, expires_at__gt=timezone.now()
    ).first()


def offer_sign_in(session: UserSession) -> Offer:
    """Start from the signed-in side. The code works once and says nothing about the account."""
    # One open offer per session: closing the window and starting again leaves no working code behind.
    DeviceApprovalRequest.objects.filter(offered_by=session, status__in=[Status.OFFERED, Status.CLAIMED]).update(
        status=Status.DENIED
    )
    code = secrets.token_urlsafe(32)
    approval = DeviceApprovalRequest.objects.create(
        user=session.user,
        offered_by=session,
        status=Status.OFFERED,
        code_hash=_hash_offer(code),
        # Replaced by the real one once a device uses the code.
        secret_hash=_hash_secret(secrets.token_urlsafe(32)),
        expires_at=timezone.now() + timedelta(seconds=device_approval_timeout_seconds()),
    )
    return Offer(approval, code)


def accept_offer(code: str, request) -> str | None:
    """Called by the new device. Returns its secret, the first time only."""
    device_secret = secrets.token_urlsafe(32)
    accepted = DeviceApprovalRequest.objects.filter(
        code_hash=_hash_offer(code), status=Status.OFFERED, expires_at__gt=timezone.now()
    ).update(
        status=Status.CLAIMED,
        secret_hash=_hash_secret(device_secret),
        expires_at=timezone.now() + timedelta(seconds=device_approval_timeout_seconds()),
        **device_info(request),
    )
    return device_secret if accepted else None


def get_offer(session: UserSession, request_id: Any) -> DeviceApprovalRequest | None:
    return DeviceApprovalRequest.objects.filter(pk=request_id, offered_by=session).first()


def offer_status(approval: DeviceApprovalRequest) -> str:
    decided = approval.status in (Status.DENIED, Status.COLLECTED)
    return "expired" if not decided and approval.expires_at <= timezone.now() else approval.status


def allow_offer(approval: DeviceApprovalRequest, session: UserSession, request) -> bool:
    if approval.expires_at <= timezone.now():
        return False
    approved = _decide(
        approval, status=Status.APPROVED, approved_by=session, expires_at=timezone.now() + COLLECTION_WINDOW
    )
    if approved:
        _log(SecurityEvent.Event.DEVICE_APPROVED, approval, session.user, request)
    return approved


def refuse_offer(approval: DeviceApprovalRequest, session: UserSession, request) -> None:
    """Refuse the device, or take back a code that nothing has used yet."""
    if DeviceApprovalRequest.objects.filter(pk=approval.pk, status=Status.OFFERED).update(status=Status.DENIED):
        return
    if _decide(approval, status=Status.DENIED):
        _log(SecurityEvent.Event.DEVICE_DENIED, approval, session.user, request)


def _decide(approval: DeviceApprovalRequest, **changes) -> bool:
    """Apply a decision only if none has been made yet."""
    return bool(DeviceApprovalRequest.objects.filter(pk=approval.pk, status=Status.CLAIMED).update(**changes))


def approve_request(approval: DeviceApprovalRequest, match_number: str, session: UserSession, request) -> bool:
    """Approve when the number matches. One wrong number ends the request."""
    if not constant_time_compare(match_number.strip(), approval.match_number):
        if _decide(approval, status=Status.DENIED):
            _log(SecurityEvent.Event.DEVICE_NUMBER_MISMATCH, approval, session.user, request)
        return False
    approved = _decide(
        approval, status=Status.APPROVED, approved_by=session, expires_at=timezone.now() + COLLECTION_WINDOW
    )
    if approved:
        _log(SecurityEvent.Event.DEVICE_APPROVED, approval, session.user, request)
    return approved


def deny_request(approval: DeviceApprovalRequest, user: User, request) -> bool:
    denied = _decide(approval, status=Status.DENIED)
    if denied:
        _log(SecurityEvent.Event.DEVICE_DENIED, approval, user, request)
    return denied


def _may_sign_in(approval: DeviceApprovalRequest) -> bool:
    """Re-check at collection: the approver may have been signed out or disabled since."""
    user = approval.user
    return (
        user is not None
        and user.is_active
        and not staff_must_setup_2fa(user)
        and approval.approved_by_id is not None
        and get_active_session(approval.approved_by_id) is not None
    )


def check_request(device_secret: str, request) -> dict[str, Any] | None:
    """Status for the device that started the request, with tokens the first time it is approved."""
    approval = (
        DeviceApprovalRequest.objects.select_related("user").filter(secret_hash=_hash_secret(device_secret)).first()
    )
    if approval is None:
        return None
    if approval.status == Status.DENIED:
        return {"status": "denied"}
    if approval.status == Status.COLLECTED or approval.expires_at <= timezone.now():
        return {"status": "expired"}
    if approval.status == Status.PENDING:
        return {"status": "pending"}
    if approval.status == Status.CLAIMED:
        # A number is only compared when the new device started it.
        return {"status": "claimed", **({"match_number": approval.match_number} if approval.match_number else {})}

    if not _may_sign_in(approval):
        DeviceApprovalRequest.objects.filter(pk=approval.pk).update(status=Status.DENIED)
        return {"status": "denied"}
    approved = DeviceApprovalRequest.objects.filter(pk=approval.pk, status=Status.APPROVED)
    if not approved.update(status=Status.COLLECTED):  # another status check collected the tokens first
        return {"status": "expired"}
    assert approval.user is not None
    # The session keeps the name the user saw when approving.
    tokens = build_jwt_token_payload(approval.user, request, device_name=approval.device_name)
    return {"status": "approved", "username": approval.user.get_username(), **tokens}
