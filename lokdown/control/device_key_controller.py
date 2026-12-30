from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from lokdown.helpers.device_key_helper import (
    device_key_available,
    is_recent_sign_in,
    save_device,
    sign_in_with_device_key,
)
from lokdown.helpers.feature_settings_helper import feature_disabled_message
from lokdown.helpers.fresh_check_helper import error_with_code, session_required_response, use_fresh_check
from lokdown.helpers.rate_limit_helper import check_device_key_rate_limit
from lokdown.helpers.session_settings_helper import device_key_enabled
from lokdown.helpers.user_session_helper import get_current_session
from lokdown.serializers import (
    DeviceKeyResponseSerializer,
    DeviceKeySaveRequestSerializer,
    DeviceKeySignInRequestSerializer,
    DeviceKeySignInResponseSerializer,
    ErrorCodeResponseSerializer,
    ErrorResponseSerializer,
)


def _turned_off() -> Response:
    return error_with_code(feature_disabled_message("Saved device"), "device_key_unavailable")


@extend_schema(
    summary="Save this device",
    description=(
        "Gives the current session's device a key that signs it in without the password or second factor. "
        "Needs a sign-in from the last 10 minutes, or a fresh check (`POST auth/confirm`)."
    ),
    tags=["Saved devices"],
    request=DeviceKeySaveRequestSerializer,
    responses={201: DeviceKeyResponseSerializer, 403: ErrorCodeResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def save(request):
    session = get_current_session(request)
    if session is None:
        return session_required_response()
    if not device_key_available(request.user):
        return _turned_off()
    serializer = DeviceKeySaveRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    if not is_recent_sign_in(session):
        error_response = use_fresh_check(request)
        if error_response:
            return error_response
    saved = save_device(session, request)
    payload = {"id": saved.device.pk, "device_key": saved.key, "expires_at": saved.device.expires_at}
    return Response(DeviceKeyResponseSerializer(payload).data, status=status.HTTP_201_CREATED)


@extend_schema(
    summary="Sign in with a saved device's key",
    description=(
        "Returns tokens and the next key. The key that was sent stops working, apart from a minute for a retry "
        "when the answer did not arrive. Using an older key cancels the device and signs it out."
    ),
    tags=["Saved devices"],
    request=DeviceKeySignInRequestSerializer,
    responses={
        200: DeviceKeySignInResponseSerializer,
        401: ErrorCodeResponseSerializer,
        403: ErrorCodeResponseSerializer,
        429: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def sign_in(request):
    if not device_key_enabled():
        return _turned_off()
    rate_limited = check_device_key_rate_limit(request)
    if rate_limited:
        return rate_limited
    serializer = DeviceKeySignInRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    result = sign_in_with_device_key(serializer.validated_data["device_key"], request)
    if result is None:
        # The same answer for every reason, so it says nothing about the account.
        return error_with_code(
            "This device is no longer saved. Sign in another way.", "device_key_invalid", status.HTTP_401_UNAUTHORIZED
        )
    return Response(DeviceKeySignInResponseSerializer(result).data)
