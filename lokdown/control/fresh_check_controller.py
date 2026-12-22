from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from lokdown.helpers.fresh_check_helper import begin_passkey_check, complete_fresh_check
from lokdown.serializers import (
    ConfirmIdentityRequestSerializer,
    ConfirmPasskeyOptionsResponseSerializer,
    ErrorCodeResponseSerializer,
    ErrorResponseSerializer,
    MessageResponseSerializer,
)


@extend_schema(
    summary="Confirm your identity before a security change",
    description=(
        "Send a TOTP token, backup code, or passkey response. Users without two-factor send their "
        "password. The check lasts five minutes and covers one change."
    ),
    tags=["Sessions"],
    request=ConfirmIdentityRequestSerializer,
    responses={
        200: MessageResponseSerializer,
        400: ErrorResponseSerializer,
        401: ErrorResponseSerializer,
        403: ErrorCodeResponseSerializer,
        429: ErrorResponseSerializer,
    },
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def confirm_identity(request):
    serializer = ConfirmIdentityRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    error_response = complete_fresh_check(request, serializer.validated_data)
    if error_response:
        return error_response
    return Response(MessageResponseSerializer({"message": "Identity confirmed"}).data)


@extend_schema(
    summary="Get a passkey challenge for confirming your identity",
    tags=["Sessions"],
    request=None,
    responses={200: ConfirmPasskeyOptionsResponseSerializer, 400: ErrorResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def confirm_passkey_options(request):
    result = begin_passkey_check(request.user, request)
    if isinstance(result, Response):
        return result
    return Response(ConfirmPasskeyOptionsResponseSerializer(result).data)
