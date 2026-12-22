from typing import Any

from django.contrib.auth import authenticate
from rest_framework import status, serializers
from rest_framework.response import Response
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer, TokenRefreshSerializer
from rest_framework_simplejwt.tokens import RefreshToken
from drf_spectacular.utils import extend_schema, OpenApiResponse

from lokdown.helpers.auth_flow_helper import (
    complete_login_with_tokens,
    initiate_password_login,
    login_requires_2fa_step,
    verify_second_factor,
)
from lokdown.helpers.remember_device_helper import find_remembered_device, respond_with_remembered_device
from lokdown.helpers.user_session_helper import SESSION_CLAIM, bind_to_new_session, extend_session, session_for_refresh
from lokdown.serializers import (
    SimpleJwtTokenPairResponseSerializer,
    TokenVerify2FARequestSerializer,
)


class SessionTokenRefreshSerializer(TokenRefreshSerializer):
    """Refresh only while the token's session is active, and keep the session's expiry in step."""

    def validate(self, attrs: dict[str, Any]) -> dict[str, str]:
        refresh = RefreshToken(attrs["refresh"])
        adopting = SESSION_CLAIM not in refresh
        session = session_for_refresh(refresh, self.context.get("request"))
        refresh[SESSION_CLAIM] = str(session.pk)

        data = super().validate({**attrs, "refresh": str(refresh)})
        if adopting:
            # Without rotation the client would otherwise keep its old, untracked token.
            data.setdefault("refresh", str(refresh))
        latest: Any = data.get("refresh", str(refresh))
        extend_session(session, RefreshToken(latest, verify=False))
        return data


@extend_schema(
    tags=["Authentication"],
    summary="Refresh JWT token",
    description=(
        "Takes a valid refresh token and returns a new access token. Fails with 401 once the "
        "token's session has been revoked. When the response includes `refresh`, replace the stored one."
    ),
)
class TaggedTokenRefreshView(TokenRefreshView):
    serializer_class = SessionTokenRefreshSerializer


def _flatten_validation_detail(detail):
    """Normalize DRF ValidationError.detail for JSON responses."""
    if not isinstance(detail, dict):
        return detail
    bool_keys = {
        "requires_2fa",
        "requires_2fa_setup",
        "totp_enabled",
        "passkey_enabled",
        "backup_codes_available",
        "totp_available",
        "passkey_available",
        "remember_device_available",
    }
    flat = {}
    for key, value in detail.items():
        if isinstance(value, list) and value:
            item = value[0]
        else:
            item = value
        if hasattr(item, "code"):
            item = str(item)
        if key in bool_keys and isinstance(item, str):
            item = item == "True"
        flat[key] = item
    return flat


class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    def validate(self, attrs):
        user = authenticate(username=attrs.get("username"), password=attrs.get("password"))
        if not user:
            raise serializers.ValidationError("Invalid credentials")

        request = self.context["request"]
        remembered_device = None
        if login_requires_2fa_step(user):
            remembered_device = find_remembered_device(user, request)

        if login_requires_2fa_step(user) and not remembered_device:
            try:
                payload = initiate_password_login(user, request)
            except RuntimeError:
                raise serializers.ValidationError("Failed to create authentication session")
            message = "2FA setup required" if payload.get("requires_2fa_setup") else "2FA verification required"
            raise serializers.ValidationError({**payload, "message": message})

        data = super().validate(attrs)
        refresh = RefreshToken(data["refresh"])
        bind_to_new_session(refresh, user, request, remembered_device=remembered_device)
        return {**data, "refresh": str(refresh), "access": str(refresh.access_token)}


class CustomTokenObtainPairView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer

    @extend_schema(
        summary="Obtain JWT token pair",
        tags=["Authentication"],
        responses={
            200: SimpleJwtTokenPairResponseSerializer,
            401: OpenApiResponse(description="Invalid credentials or 2FA required"),
        },
    )
    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        try:
            serializer.is_valid(raise_exception=True)
        except serializers.ValidationError as e:
            flat = _flatten_validation_detail(e.detail)
            if isinstance(flat, dict) and flat.get("requires_2fa"):
                return Response(flat, status=status.HTTP_401_UNAUTHORIZED)
            return Response(flat, status=status.HTTP_401_UNAUTHORIZED)
        return Response(serializer.validated_data, status=status.HTTP_200_OK)


class TokenVerify2FAView(TokenObtainPairView):
    @extend_schema(
        summary="Complete token generation after 2FA",
        tags=["Authentication"],
        request=TokenVerify2FARequestSerializer,
        responses={
            200: SimpleJwtTokenPairResponseSerializer,
            401: OpenApiResponse(description="Invalid 2FA token"),
            400: OpenApiResponse(description="Invalid session"),
        },
    )
    def post(self, request, *args, **kwargs):
        serializer = TokenVerify2FARequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        data = serializer.validated_data
        result = verify_second_factor(
            data["session_id"],
            data.get("totp_token"),
            data.get("passkey_response"),
            data.get("backup_code"),
            request,
        )
        if isinstance(result, Response):
            return result

        payload = complete_login_with_tokens(result, request, key_style="simplejwt", remember=data["remember_device"])
        return respond_with_remembered_device(
            SimpleJwtTokenPairResponseSerializer, payload, transport=data["remember_device_transport"]
        )
