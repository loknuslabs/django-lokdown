"""DRF authentication for lokdown sessions (JWT) and user API keys."""

from __future__ import annotations

from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import InvalidToken
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.utils import get_md5_hash_password

from lokdown.helpers.api_key_helper import authenticate_api_key
from lokdown.helpers.api_key_settings_helper import (
    api_key_auth_header,
    api_key_auth_scheme,
    api_keys_enabled,
)
from lokdown.helpers.session_settings_helper import accept_untracked_tokens
from lokdown.helpers.user_session_helper import (
    SESSION_CLAIM,
    SESSION_REVOKED_MESSAGE,
    get_active_session,
    is_before_token_cutoff,
    touch_session,
)


class LokdownJWTAuthentication(JWTAuthentication):
    """
    SimpleJWT authentication that also refuses tokens whose session was revoked.

    Use in place of ``JWTAuthentication`` so that signing a device out takes effect at once.
    The session and its user load in one query, so this costs no more queries than SimpleJWT.
    """

    def get_user(self, validated_token):
        if SESSION_CLAIM not in validated_token:
            return self._get_untracked_user(validated_token)

        session = get_active_session(validated_token[SESSION_CLAIM])
        if session is None:
            raise InvalidToken(SESSION_REVOKED_MESSAGE)
        user = session.user
        if str(getattr(user, api_settings.USER_ID_FIELD)) != str(validated_token.get(api_settings.USER_ID_CLAIM)):
            raise InvalidToken(SESSION_REVOKED_MESSAGE)
        if api_settings.CHECK_USER_IS_ACTIVE and not user.is_active:
            raise AuthenticationFailed("User is inactive", code="user_inactive")
        if api_settings.CHECK_REVOKE_TOKEN and validated_token.get(
            api_settings.REVOKE_TOKEN_CLAIM
        ) != get_md5_hash_password(user.password):
            raise AuthenticationFailed("The user's password has been changed.", code="password_changed")

        touch_session(session)
        return user

    def _get_untracked_user(self, validated_token):
        """Tokens issued before session tracking, or outside lokdown."""
        if not accept_untracked_tokens():
            raise InvalidToken(SESSION_REVOKED_MESSAGE)
        user = super().get_user(validated_token)
        if is_before_token_cutoff(validated_token, user.pk):
            raise InvalidToken(SESSION_REVOKED_MESSAGE)
        return user


class LokdownApiKeyAuthentication(BaseAuthentication):
    """
    Authenticate requests with ``Authorization: Api-Key <key>`` (configurable).

    Add to ``REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]`` alongside JWT.
    API keys identify the owning user but do not replace password login flows.
    """

    def authenticate(self, request):
        if not api_keys_enabled():
            return None

        raw_key = self._extract_key(request)
        if not raw_key:
            return None

        user = authenticate_api_key(raw_key)
        if user is None:
            raise AuthenticationFailed("Invalid or expired API key")

        return user, None

    def _extract_key(self, request) -> str | None:
        header_name = api_key_auth_header()
        meta_key = f"HTTP_{header_name.upper().replace('-', '_')}"
        auth = request.META.get(meta_key, "")
        if not auth:
            return None

        keyword = api_key_auth_scheme()
        parts = auth.split()
        if len(parts) != 2 or parts[0] != keyword:
            return None
        return parts[1]
