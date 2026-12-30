"""
Lokdown URL configuration.

- ``urlpatterns`` — API routes (include under your project's ``api/`` prefix).
- ``override_admin_urls`` — call on the project root ``urlpatterns`` to wire admin + 2FA.
"""

from django.conf import settings
from django.contrib import admin
from django.shortcuts import redirect
from django.urls import include, path

from lokdown.admin_auth import (
    admin_2fa_backup_codes_view,
    admin_2fa_setup_passkey_view,
    admin_2fa_setup_view,
    admin_2fa_verify_totp_setup,
    admin_2fa_verify_view,
    admin_current_user_backup_codes,
    admin_current_user_confirm,
    admin_current_user_passkey_setup,
    admin_current_user_totp_setup,
    admin_login_view,
    guard_admin_site,
)
from lokdown.control import api_key_controller
from lokdown.control import auth_controller
from lokdown.control import socialauth_controller
from lokdown.control import backup_code_controller
from lokdown.control import device_approval_controller
from lokdown.control import device_key_controller
from lokdown.control import fresh_check_controller
from lokdown.control import passkey_controller
from lokdown.control import token_controller
from lokdown.control import session_controller
from lokdown.control import totp_controller
from lokdown.control import twofa_controller
from lokdown.control.token_controller import CustomTokenObtainPairView, TaggedTokenRefreshView

# ---------------------------------------------------------------------------
# Admin URL helpers (for project root urlpatterns)
# ---------------------------------------------------------------------------


def redirect_usertwofactorauth(request):
    """Redirect legacy usertwofactorauth/ admin path to the TOTP model changelist."""
    return redirect("admin:lokdown_usertimebasedonetimepasswords_changelist")


def _current_user_setup_urls():
    """URLs for authenticated staff configuring their own 2FA in admin."""
    return [
        path("current-user/confirm/", admin_current_user_confirm, name="admin_current_user_confirm"),
        path(
            "current-user/totp-setup/",
            admin_current_user_totp_setup,
            name="admin_current_user_totp_setup",
        ),
        path(
            "current-user/passkey-setup/",
            admin_current_user_passkey_setup,
            name="admin_current_user_passkey_setup",
        ),
        path(
            "current-user/backup-codes/",
            admin_current_user_backup_codes,
            name="admin_current_user_backup_codes",
        ),
    ]


def _admin_2fa_urls():
    """Admin login + 2FA setup/verify routes (when ADMIN_2FA_REQUIRED is True)."""
    return [
        path("login/", admin_login_view, name="admin_login"),
        path("2fa/setup/", admin_2fa_setup_view, name="admin_2fa_setup"),
        path("2fa/verify/", admin_2fa_verify_view, name="admin_2fa_verify"),
        path("2fa/setup/passkey/", admin_2fa_setup_passkey_view, name="admin_2fa_setup_passkey"),
        path("2fa/verify/totp/", admin_2fa_verify_totp_setup, name="admin_2fa_verify_totp"),
        path("2fa/backup-codes/", admin_2fa_backup_codes_view, name="admin_2fa_backup_codes"),
    ]


def _build_admin_include_urls():
    """URLs included at project ``admin/``."""
    guard_admin_site()
    urls = []
    if getattr(settings, "ADMIN_2FA_REQUIRED", False):
        urls.extend(_admin_2fa_urls())
    urls.extend(_current_user_setup_urls())
    urls.append(path("", admin.site.urls))
    return urls


def _admin_redirect_patterns():
    return [
        path(
            "admin/lokdown/usertwofactorauth/",
            redirect_usertwofactorauth,
            name="admin_usertwofactorauth_redirect",
        ),
        path(
            "admin/lokdown/usertwofactorauth",
            redirect_usertwofactorauth,
            name="admin_usertwofactorauth_redirect_no_slash",
        ),
    ]


def override_admin_urls(urlpatterns):
    """
    Patch project urlpatterns: legacy admin redirects + lokdown admin/2FA routes.

    Usage::

        from lokdown.urls import override_admin_urls

        urlpatterns = [
            path("admin/", admin.site.urls),
            path("api/", include("lokdown.urls")),
            ...
        ]
        urlpatterns = override_admin_urls(urlpatterns)
    """
    redirect_patterns = _admin_redirect_patterns()
    admin_include = path("admin/", include(_build_admin_include_urls()))

    admin_pattern_index = None
    for i, pattern in enumerate(urlpatterns):
        if hasattr(pattern, "pattern") and "admin/" in str(pattern.pattern):
            admin_pattern_index = i
            break

    if admin_pattern_index is not None:
        urlpatterns[admin_pattern_index:admin_pattern_index] = redirect_patterns
        adjusted_index = admin_pattern_index + len(redirect_patterns)
        urlpatterns[adjusted_index] = admin_include
    else:
        urlpatterns.extend(redirect_patterns)
        urlpatterns.append(admin_include)

    return urlpatterns


# ---------------------------------------------------------------------------
# API urlpatterns (include as path("api/", include("lokdown.urls")))
# ---------------------------------------------------------------------------

app_name = "lokdown"

urlpatterns = [
    path("auth/token", CustomTokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("auth/token/refresh", TaggedTokenRefreshView.as_view(), name="token_refresh"),
    path(
        "auth/token/verify",
        token_controller.TokenVerify2FAView.as_view(),
        name="token_verify_2fa",
    ),
    path("auth/login", auth_controller.login_init, name="login_init"),
    path("auth/verify", auth_controller.login_verify, name="login_verify"),
    path("auth/login/setup/totp", auth_controller.login_setup_totp, name="login_setup_totp"),
    path(
        "auth/login/verify/totp",
        auth_controller.login_verify_totp_setup,
        name="login_verify_totp_setup",
    ),
    path("auth/login/setup/passkey", auth_controller.login_setup_passkey, name="login_setup_passkey"),
    path(
        "auth/login/verify/passkey",
        auth_controller.login_verify_passkey_setup,
        name="login_verify_passkey_setup",
    ),
    path("auth/oauth/providers", socialauth_controller.oauth_providers, name="oauth_providers"),
    path(
        "auth/oauth/<str:provider>/login",
        socialauth_controller.oauth_provider_login,
        name="oauth_provider_login",
    ),
    path(
        "auth/oauth/callback",
        socialauth_controller.oauth_callback_bridge,
        name="oauth_callback_bridge",
    ),
    path("auth/2fa/setup/totp", totp_controller.setup_totp, name="setup_totp"),
    path("auth/2fa/verify/totp", totp_controller.verify_totp_setup, name="verify_totp_setup"),
    path(
        "auth/2fa/passkey/credentials",
        passkey_controller.get_passkey_credentials,
        name="get_passkey_credentials",
    ),
    path(
        "auth/2fa/passkey/remove",
        passkey_controller.remove_passkey_credential,
        name="remove_passkey_credential",
    ),
    path("auth/2fa/passkey/setup", passkey_controller.setup_passkey, name="setup_passkey"),
    path(
        "auth/2fa/passkey/verify",
        passkey_controller.verify_passkey_setup,
        name="verify_passkey_setup",
    ),
    path(
        "auth/2fa/passkey/options",
        passkey_controller.get_passkey_auth_options,
        name="get_passkey_auth_options",
    ),
    path(
        "auth/2fa/verify/backup",
        backup_code_controller.verify_backup_code_endpoint,
        name="verify_backup_code",
    ),
    path("auth/2fa/status", twofa_controller.get_2fa_status, name="get_2fa_status"),
    path("auth/2fa/disable", twofa_controller.disable_2fa, name="disable_2fa"),
    path(
        "auth/admin/2fa/passkey/options",
        passkey_controller.admin_2fa_auth_options,
        name="admin_2fa_auth_options",
    ),
    path("auth/confirm", fresh_check_controller.confirm_identity, name="confirm_identity"),
    path("auth/confirm/passkey", fresh_check_controller.confirm_passkey_options, name="confirm_passkey_options"),
    path("auth/sessions", session_controller.list_sessions, name="list_sessions"),
    path("auth/sessions/count", session_controller.session_count, name="session_count"),
    path("auth/sessions/revoke-others", session_controller.revoke_other_sessions, name="revoke_other_sessions"),
    path("auth/sessions/<uuid:session_id>", session_controller.revoke_one_session, name="revoke_session"),
    path(
        "auth/remembered-devices/<int:device_id>",
        session_controller.forget_remembered_device,
        name="forget_remembered_device",
    ),
    path("auth/device/start", device_approval_controller.start, name="device_approval_start"),
    path("auth/device/status", device_approval_controller.check_status, name="device_approval_status"),
    path("auth/device/lookup", device_approval_controller.lookup, name="device_approval_lookup"),
    path(
        "auth/device/<uuid:request_id>/approve",
        device_approval_controller.approve,
        name="device_approval_approve",
    ),
    path("auth/device/<uuid:request_id>/deny", device_approval_controller.deny, name="device_approval_deny"),
    path("auth/device/offer", device_approval_controller.offer, name="device_offer"),
    path("auth/device/offer/accept", device_approval_controller.accept, name="device_offer_accept"),
    path("auth/device/offer/<uuid:request_id>", device_approval_controller.offer_details, name="device_offer_details"),
    path("auth/device/offer/<uuid:request_id>/allow", device_approval_controller.allow, name="device_offer_allow"),
    path("auth/device-key", device_key_controller.save, name="device_key_save"),
    path("auth/device-key/sign-in", device_key_controller.sign_in, name="device_key_sign_in"),
    path("auth/api-keys", api_key_controller.manage_api_keys, name="manage_api_keys"),
    path("auth/api-keys/<int:key_id>", api_key_controller.revoke_api_key, name="revoke_api_key"),
]
