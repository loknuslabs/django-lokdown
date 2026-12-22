from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from lokdown.helpers.auth_flow_helper import disable_user_2fa
from lokdown.helpers.fresh_check_helper import require_fresh_check
from lokdown.helpers.totp_helper import get_or_create_totp, has_totp_enabled
from lokdown.helpers.user_session_helper import get_current_session
from lokdown.models import UserTimeBasedOneTimePasswords
from lokdown.serializers import (
    DisableTwoFAResponseSerializer,
    ErrorCodeResponseSerializer,
    TwoFactorStatusResponseSerializer,
)


@extend_schema(
    summary="Get 2FA status",
    tags=["2FA"],
    responses={200: TwoFactorStatusResponseSerializer},
)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def get_2fa_status(request):
    if has_totp_enabled(request.user):
        two_fa = get_or_create_totp(request.user)
    else:
        two_fa = UserTimeBasedOneTimePasswords(user=request.user)
    return Response(TwoFactorStatusResponseSerializer(two_fa).data)


@extend_schema(
    summary="Disable 2FA",
    description=(
        "Needs a fresh check first (`POST auth/confirm`). Forgets remembered devices and signs out "
        "every session except the current one."
    ),
    tags=["2FA"],
    request=None,
    responses={200: DisableTwoFAResponseSerializer, 403: ErrorCodeResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def disable_2fa(request):
    error_response = require_fresh_check(request)
    if error_response:
        return error_response
    disable_user_2fa(request.user, keep_session=get_current_session(request))
    return Response(DisableTwoFAResponseSerializer({"message": "2FA disabled successfully"}).data)
