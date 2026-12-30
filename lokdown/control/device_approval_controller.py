from functools import wraps

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from lokdown.helpers.auth_flow_helper import staff_must_setup_2fa
from lokdown.helpers.device_approval_helper import (
    STATUS_INTERVAL_SECONDS,
    accept_offer,
    allow_offer,
    approve_request,
    check_request,
    claim_request,
    deny_request,
    get_claimed_request,
    get_offer,
    offer_sign_in,
    offer_status,
    refuse_offer,
    start_request,
)
from lokdown.helpers.feature_settings_helper import feature_disabled_message
from lokdown.helpers.fresh_check_helper import error_with_code, session_required_response, use_fresh_check
from lokdown.helpers.rate_limit_helper import check_device_approval_rate_limit
from lokdown.helpers.session_settings_helper import (
    device_approval_enabled,
    device_approval_requires_verification,
    device_approval_timeout_seconds,
)
from lokdown.helpers.user_session_helper import get_current_session
from lokdown.serializers import (
    DeviceApprovalApproveRequestSerializer,
    DeviceApprovalDetailsResponseSerializer,
    DeviceApprovalLookupRequestSerializer,
    DeviceApprovalStartRequestSerializer,
    DeviceApprovalStartResponseSerializer,
    DeviceApprovalStatusRequestSerializer,
    DeviceApprovalStatusResponseSerializer,
    DeviceOfferAcceptRequestSerializer,
    DeviceOfferAcceptResponseSerializer,
    DeviceOfferDetailsResponseSerializer,
    DeviceOfferResponseSerializer,
    ErrorCodeResponseSerializer,
    ErrorResponseSerializer,
    MessageResponseSerializer,
)

NOT_FOUND = "Request not found or expired"


def _error(message: str, http_status: int) -> Response:
    return Response(ErrorResponseSerializer({"error": message}).data, status=http_status)


def _feature_required(view):
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not device_approval_enabled():
            return _error(feature_disabled_message("Device approval"), status.HTTP_403_FORBIDDEN)
        return view(request, *args, **kwargs)

    return wrapper


@extend_schema(
    summary="Start signing in a new device",
    description="Called by the new device. Show `code` and `qr_code`, then check `auth/device/status`.",
    tags=["Device approval"],
    request=DeviceApprovalStartRequestSerializer,
    responses={
        201: DeviceApprovalStartResponseSerializer,
        403: ErrorResponseSerializer,
        429: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@_feature_required
def start(request):
    rate_limited = check_device_approval_rate_limit(request, action="start")
    if rate_limited:
        return rate_limited
    serializer = DeviceApprovalStartRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    started = start_request(request)
    payload = {
        "code": started.code,
        "device_secret": started.device_secret,
        "qr_code": started.qr_code,
        "approval_url": started.approval_url,
        "expires_in": device_approval_timeout_seconds(),
        "interval": STATUS_INTERVAL_SECONDS,
    }
    return Response(DeviceApprovalStartResponseSerializer(payload).data, status=status.HTTP_201_CREATED)


@extend_schema(
    summary="Check a new device's request",
    description=(
        "Called by the new device every few seconds. When `claimed`, show `match_number`. "
        "Tokens are returned once, the first time the status is `approved`."
    ),
    tags=["Device approval"],
    request=DeviceApprovalStatusRequestSerializer,
    responses={
        200: DeviceApprovalStatusResponseSerializer,
        403: ErrorResponseSerializer,
        404: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@throttle_classes([])  # polled every few seconds; the 256-bit secret cannot be guessed
@_feature_required
def check_status(request):
    serializer = DeviceApprovalStatusRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    result = check_request(serializer.validated_data["device_secret"], request)
    if result is None:
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return Response(DeviceApprovalStatusResponseSerializer(result).data)


@extend_schema(
    summary="Look up a new device by its code",
    description="Called by the signed-in device. The request then belongs to this user only.",
    tags=["Device approval"],
    request=DeviceApprovalLookupRequestSerializer,
    responses={
        200: DeviceApprovalDetailsResponseSerializer,
        403: ErrorCodeResponseSerializer,
        404: ErrorResponseSerializer,
        429: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@_feature_required
def lookup(request):
    if get_current_session(request) is None:
        return session_required_response()
    if staff_must_setup_2fa(request.user):
        return error_with_code("Set up two-factor before approving devices", "two_factor_setup_required")
    rate_limited = check_device_approval_rate_limit(request, action="lookup")
    if rate_limited:
        return rate_limited
    serializer = DeviceApprovalLookupRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    approval = claim_request(request.user, serializer.validated_data["code"])
    if approval is None:
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    approval.requires_verification = device_approval_requires_verification()
    return Response(DeviceApprovalDetailsResponseSerializer(approval).data)


@extend_schema(
    summary="Approve a new device",
    description="Send the number shown on the new device. One wrong number ends the request.",
    tags=["Device approval"],
    request=DeviceApprovalApproveRequestSerializer,
    responses={
        200: MessageResponseSerializer,
        400: ErrorCodeResponseSerializer,
        403: ErrorCodeResponseSerializer,
        404: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@_feature_required
def approve(request, request_id):
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    serializer = DeviceApprovalApproveRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    approval = get_claimed_request(request.user, request_id)
    if approval is None:
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if device_approval_requires_verification():
        error_response = use_fresh_check(request)
        if error_response:
            return error_response
    if not approve_request(approval, serializer.validated_data["match_number"], session, request):
        return error_with_code(
            "The numbers do not match. Start again on the new device.",
            "number_mismatch",
            status.HTTP_400_BAD_REQUEST,
        )
    return Response(MessageResponseSerializer({"message": "Device approved"}).data)


@extend_schema(
    summary="Deny a new device",
    tags=["Device approval"],
    request=None,
    responses={200: MessageResponseSerializer, 403: ErrorCodeResponseSerializer, 404: ErrorResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@_feature_required
def deny(request, request_id):
    if get_current_session(request) is None:
        return session_required_response()
    approval = get_claimed_request(request.user, request_id)
    if approval is None or not deny_request(approval, request.user, request):
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return Response(MessageResponseSerializer({"message": "Device denied"}).data)


# ---------------------------------------------------------------------------
# Started by the signed-in session
# ---------------------------------------------------------------------------


@extend_schema(
    summary="Offer to sign in a new device",
    description=(
        "Called by a signed-in session. Show `code` as a QR code together with your server's address, then check "
        "`auth/device/offer/{id}`. Takes back the session's previous offer."
    ),
    tags=["Device approval"],
    request=None,
    responses={201: DeviceOfferResponseSerializer, 403: ErrorCodeResponseSerializer, 429: ErrorResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@_feature_required
def offer(request):
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    if staff_must_setup_2fa(request.user):
        return error_with_code("Set up two-factor before approving devices", "two_factor_setup_required")
    rate_limited = check_device_approval_rate_limit(request, action="offer")
    if rate_limited:
        return rate_limited
    if device_approval_requires_verification():
        error_response = use_fresh_check(request)
        if error_response:
            return error_response
    offered = offer_sign_in(session)
    payload = {
        "id": offered.approval.pk,
        "code": offered.code,
        "expires_in": device_approval_timeout_seconds(),
        "interval": STATUS_INTERVAL_SECONDS,
    }
    return Response(DeviceOfferResponseSerializer(payload).data, status=status.HTTP_201_CREATED)


@extend_schema(
    summary="Accept an offer on the new device",
    description="Trades the scanned code for a secret, once. Then check `auth/device/status` with it.",
    tags=["Device approval"],
    request=DeviceOfferAcceptRequestSerializer,
    responses={
        200: DeviceOfferAcceptResponseSerializer,
        403: ErrorResponseSerializer,
        404: ErrorResponseSerializer,
        429: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@_feature_required
def accept(request):
    rate_limited = check_device_approval_rate_limit(request, action="accept")
    if rate_limited:
        return rate_limited
    serializer = DeviceOfferAcceptRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    device_secret = accept_offer(serializer.validated_data["code"], request)
    if device_secret is None:
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    payload = {
        "device_secret": device_secret,
        "expires_in": device_approval_timeout_seconds(),
        "interval": STATUS_INTERVAL_SECONDS,
    }
    return Response(DeviceOfferAcceptResponseSerializer(payload).data)


@extend_schema(
    methods=["GET"],
    summary="Check an offer",
    description="When `claimed`, show `device_name` and ask whether to allow it.",
    tags=["Device approval"],
    responses={
        200: DeviceOfferDetailsResponseSerializer,
        403: ErrorCodeResponseSerializer,
        404: ErrorResponseSerializer,
    },
)
@extend_schema(
    methods=["DELETE"],
    summary="Refuse the device, or take the offer back",
    tags=["Device approval"],
    responses={200: MessageResponseSerializer, 403: ErrorCodeResponseSerializer, 404: ErrorResponseSerializer},
)
@api_view(["GET", "DELETE"])
@permission_classes([IsAuthenticated])
@throttle_classes([])  # polled every few seconds, and only by the session that made the offer
@_feature_required
def offer_details(request, request_id):
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    approval = get_offer(session, request_id)
    if approval is None:
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if request.method == "DELETE":
        refuse_offer(approval, session, request)
        return Response(MessageResponseSerializer({"message": "Device denied"}).data)
    payload = {
        "status": offer_status(approval),
        "device_name": approval.device_name,
        "ip_address": approval.ip_address,
    }
    return Response(DeviceOfferDetailsResponseSerializer(payload).data)


@extend_schema(
    summary="Allow the device that used the offer",
    tags=["Device approval"],
    request=None,
    responses={200: MessageResponseSerializer, 403: ErrorCodeResponseSerializer, 404: ErrorResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@_feature_required
def allow(request, request_id):
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    approval = get_offer(session, request_id)
    if approval is None or not allow_offer(approval, session, request):
        return _error(NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return Response(MessageResponseSerializer({"message": "Device approved"}).data)
