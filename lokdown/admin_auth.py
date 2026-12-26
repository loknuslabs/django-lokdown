import json
import time

from django.conf import settings
from django.contrib import messages
from django.contrib.admin import site as admin_site
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth import login
from django.shortcuts import redirect, render

from lokdown.helpers.request_auth_helper import (
    clear_admin_pending_session_id,
    get_admin_pending_session_key,
    store_admin_pending_session_id,
)
from lokdown.helpers.auth_flow_helper import (
    begin_passkey_registration,
    begin_totp_setup,
    complete_passkey_registration,
    complete_totp_setup,
    create_authentication_session,
    validate_session_data,
    verify_admin_second_factor,
)
from lokdown.helpers.backup_codes_helper import (
    user_backup_codes_exist,
)
from lokdown.helpers.passkey_helper import has_passkey_enabled
from lokdown.helpers.totp_helper import (
    get_or_create_totp,
    has_totp_enabled,
)
from lokdown.helpers.feature_settings_helper import admin_2fa_required, passkey_enabled, totp_enabled
from lokdown.helpers.fresh_check_helper import FRESH_CHECK_LIFETIME
from lokdown.helpers.session_settings_helper import security_change_requires_2fa
from lokdown.helpers.twofa_helper import get_available_2fa_methods, is_2fa_enabled
from lokdown.socialauth.session import signed_in_by_provider

_MODEL_BACKEND = "django.contrib.auth.backends.ModelBackend"
_CONFIRMED_AT = "lokdown_admin_confirmed_at"
_SECOND_FACTOR = "lokdown_admin_second_factor"


def guard_admin_site() -> None:
    """
    While ``ADMIN_2FA_REQUIRED`` is on, open the admin only to sessions that passed the second factor.

    Replacing the login page is not enough: any other way to get a staff session, such as allauth's password login,
    would open the admin with the password alone. A sign-in through a social provider counts as complete.
    """
    if getattr(admin_site, "_lokdown_guarded", False):
        return
    has_permission = admin_site.has_permission

    def has_permission_after_second_factor(request) -> bool:
        if not has_permission(request):
            return False
        return (
            not admin_2fa_required()
            or request.session.get(_SECOND_FACTOR) == str(request.user.pk)
            or signed_in_by_provider(request)
        )

    admin_site.has_permission = has_permission_after_second_factor  # type: ignore[method-assign]
    admin_site._lokdown_guarded = True  # type: ignore[attr-defined]


def _login_staff_user(request, user) -> None:
    """
    Log a staff user into the Django admin session.

    When multiple AUTHENTICATION_BACKENDS are configured (e.g. with django-allauth),
    ``login()`` requires an explicit backend. Admin password/2FA flows use the model backend.
    """
    backend = getattr(user, "backend", None)
    if backend is None:
        backends = getattr(settings, "AUTHENTICATION_BACKENDS", [_MODEL_BACKEND])
        if _MODEL_BACKEND in backends:
            backend = _MODEL_BACKEND
        else:
            backend = backends[0]
    login(request, user, backend=backend)


def _login_after_second_factor(request, user) -> None:
    _login_staff_user(request, user)
    request.session[_SECOND_FACTOR] = str(user.pk)


def admin_login_view(request):
    """Custom admin login with optional 2FA."""
    if request.method == "POST":
        # Django's own form, so that the username is read once and in one way. It checks for active staff.
        form = AdminAuthenticationForm(request, data=request.POST)
        user = form.get_user() if form.is_valid() else None

        if user is None:
            messages.error(request, "Invalid credentials or insufficient permissions.")
            # Only show the page again. Handing the POST to Django would sign in with the password alone whenever its
            # check succeeds.
            request.method = "GET"
        elif not admin_2fa_required():
            _login_staff_user(request, user)
            return redirect("admin:index")
        else:
            available_methods = get_available_2fa_methods(user)
            has_2fa = any(available_methods.values())
            session_id = create_authentication_session(user, request)
            if not session_id:
                messages.error(request, "Failed to create authentication session.")
                return redirect("admin_login")

            store_admin_pending_session_id(request, session_id)
            if not has_2fa:
                return redirect("admin_2fa_setup")
            return redirect("admin_2fa_verify")

    return admin_site.login(request)


def _get_admin_pending_session(request):
    session_id = request.session.get(get_admin_pending_session_key())
    session, _error = validate_session_data(session_id)
    return session


def admin_2fa_setup_view(request):
    session = _get_admin_pending_session(request)
    if not session:
        return redirect("admin_login")

    user = session.user
    # Only the password is proven here, so an account with 2FA must verify, never enroll again.
    if is_2fa_enabled(user):
        return redirect("admin_2fa_verify")

    if request.method == "POST":
        setup_type = request.POST.get("setup_type")
        if setup_type == "totp":
            if not totp_enabled():
                messages.error(request, "TOTP support is disabled.")
                return redirect("admin_2fa_setup")
            try:
                payload = begin_totp_setup(user)
            except ValueError as exc:
                messages.error(request, str(exc))
                return redirect("admin_2fa_setup")
            return render(
                request,
                "2fa_setup_totp.html",
                {"qr_code": payload["qr_code"], "secret": payload["secret"]},
            )
        if setup_type == "passkey":
            if not passkey_enabled():
                messages.error(request, "Passkey support is disabled.")
                return redirect("admin_2fa_setup")
            return redirect("admin_2fa_setup_passkey")

    return render(
        request,
        "2fa_setup.html",
        {"totp_available": totp_enabled(), "passkey_available": passkey_enabled()},
    )


def _verification_methods(user) -> list[str]:
    methods = []
    if has_totp_enabled(user):
        methods.append("totp")
    if has_passkey_enabled(user):
        methods.append("passkey")
    if user_backup_codes_exist(user):
        methods.append("backup")
    return methods


def admin_2fa_verify_view(request):
    session = _get_admin_pending_session(request)
    if not session:
        messages.error(request, "Invalid or expired session.")
        return redirect("admin_login")

    user = session.user
    if not is_2fa_enabled(user):
        return redirect("admin_2fa_setup")

    if request.method == "POST":
        ok, error = verify_admin_second_factor(
            session,
            request.POST.get("totp_token"),
            request.POST.get("passkey_response"),
            request.POST.get("backup_code"),
            request,
        )
        if ok:
            # Clear before login(): Django flushes the session when switching users
            # (e.g. OAuth user already signed in, then staff completes admin 2FA).
            clear_admin_pending_session_id(request)
            _login_after_second_factor(request, user)
            return redirect("admin:index")
        messages.error(request, error or "Invalid 2FA token.")

    return render(
        request,
        "2fa_verify.html",
        {"available_methods": _verification_methods(user), "user": user},
    )


def admin_2fa_verify_totp_setup(request):
    session = _get_admin_pending_session(request)
    if not session:
        return redirect("admin_login")

    if is_2fa_enabled(session.user):
        return redirect("admin_2fa_verify")

    if request.method == "POST":
        totp_token = request.POST.get("totp_token")
        ok, error, backup_codes = complete_totp_setup(session.user, totp_token)
        if ok:
            request.session["admin_pending_backup_codes"] = backup_codes
            messages.success(request, "TOTP setup completed successfully!")
            return redirect("admin_2fa_backup_codes")
        messages.error(request, error or "Invalid TOTP token.")

    return redirect("admin_2fa_setup")


def admin_2fa_setup_passkey_view(request):
    session = _get_admin_pending_session(request)
    if not session:
        return redirect("admin_login")

    if not passkey_enabled():
        messages.error(request, "Passkey support is disabled.")
        return redirect("admin_2fa_setup")

    user = session.user
    if is_2fa_enabled(user):
        return redirect("admin_2fa_verify")

    if request.method == "POST":
        passkey_response = request.POST.get("passkey_response")
        if passkey_response:
            ok, error = complete_passkey_registration(
                user,
                session.session_id,
                passkey_response,
                request=request,
            )
            if ok:
                clear_admin_pending_session_id(request)
                _login_after_second_factor(request, user)
                messages.success(request, "Passkey setup completed successfully!")
                return redirect("admin:index")
            messages.error(request, error or "Passkey setup failed.")

    result = begin_passkey_registration(user, request)
    if not isinstance(result, dict):
        messages.error(request, "Failed to generate passkey options.")
        return redirect("admin_2fa_setup")

    store_admin_pending_session_id(request, result["session_id"])
    return render(
        request,
        "2fa_setup_passkey.html",
        {
            "options": json.dumps(result["options"]),
            "session_id": result["session_id"],
        },
    )


def _confirm_first(request, setup_url_name: str):
    """Redirect to the confirm page unless the user has just proven a factor they already have."""
    if not security_change_requires_2fa() or not is_2fa_enabled(request.user):
        return None
    if time.time() - request.session.get(_CONFIRMED_AT, 0) < FRESH_CHECK_LIFETIME.total_seconds():
        return None
    request.session["admin_confirm_next"] = setup_url_name
    return redirect("admin_current_user_confirm")


def admin_current_user_confirm(request):
    """Ask signed-in staff for an existing factor before they add another one."""
    if not admin_site.has_permission(request):
        return redirect("admin_login" if admin_2fa_required() else "admin:login")

    user = request.user
    next_url_name = request.session.get("admin_confirm_next")
    if not next_url_name or not is_2fa_enabled(user):
        return redirect("admin:index")

    pending = _get_admin_pending_session(request)
    if pending is None or pending.user_id != user.pk or pending.is_authenticated:
        store_admin_pending_session_id(request, create_authentication_session(user, request))
        pending = _get_admin_pending_session(request)

    if request.method == "POST" and pending:
        ok, error = verify_admin_second_factor(
            pending,
            request.POST.get("totp_token"),
            request.POST.get("passkey_response"),
            request.POST.get("backup_code"),
            request,
        )
        if ok:
            clear_admin_pending_session_id(request)
            del request.session["admin_confirm_next"]
            request.session[_CONFIRMED_AT] = time.time()
            return redirect(next_url_name)
        messages.error(request, error or "Invalid 2FA token.")

    return render(request, "2fa_verify.html", {"available_methods": _verification_methods(user), "user": user})


def admin_current_user_totp_setup(request):
    if not admin_site.has_permission(request):
        return redirect("admin_login" if admin_2fa_required() else "admin:login")

    if not totp_enabled():
        messages.error(request, "TOTP support is disabled.")
        return redirect("admin:index")

    user = request.user
    if has_totp_enabled(user):
        messages.error(request, "TOTP is already enabled.")
        return redirect("admin:lokdown_usertimebasedonetimepasswords_changelist")
    confirm = _confirm_first(request, "admin_current_user_totp_setup")
    if confirm:
        return confirm
    get_or_create_totp(user)

    if request.method == "POST":
        ok, error, backup_codes = complete_totp_setup(user, request.POST.get("totp_code"))
        if ok:
            request.session.pop(_CONFIRMED_AT, None)
            request.session["admin_current_user_pending_backup_codes"] = backup_codes
            messages.success(request, "TOTP setup completed successfully!")
            return redirect("admin_current_user_backup_codes")
        messages.error(request, error or "Invalid TOTP code.")

    try:
        payload = begin_totp_setup(user)
    except ValueError as exc:
        messages.error(request, str(exc))
        return redirect("admin:index")
    return render(
        request,
        "2fa_setup_totp.html",
        {
            "qr_code": payload["qr_code"],
            "secret": payload["secret"],
            "user": user,
            "is_current_user": True,
        },
    )


def admin_current_user_passkey_setup(request):
    if not admin_site.has_permission(request):
        return redirect("admin_login" if admin_2fa_required() else "admin:login")

    if not passkey_enabled():
        messages.error(request, "Passkey support is disabled.")
        return redirect("admin:index")

    user = request.user
    confirm = _confirm_first(request, "admin_current_user_passkey_setup")
    if confirm:
        return confirm

    if request.method == "POST":
        passkey_response = request.POST.get("passkey_response")
        session_id = request.session.get("current_user_passkey_session_id")
        if not session_id:
            messages.error(request, "Session expired. Please try again.")
            return redirect("admin_current_user_passkey_setup")

        ok, error = complete_passkey_registration(
            user,
            session_id,
            passkey_response,
            request=request,
        )
        if ok:
            request.session.pop(_CONFIRMED_AT, None)
            del request.session["current_user_passkey_session_id"]
            messages.success(request, "Passkey setup completed successfully!")
            return redirect("admin:lokdown_passkeycredential_changelist")
        messages.error(request, error or "Passkey setup failed.")

    result = begin_passkey_registration(user, request)
    if not isinstance(result, dict):
        messages.error(request, "Failed to generate passkey options.")
        return redirect("admin:lokdown_passkeycredential_changelist")

    request.session["current_user_passkey_session_id"] = result["session_id"]
    return render(
        request,
        "2fa_setup_passkey.html",
        {
            "options": json.dumps(result["options"]),
            "user": user,
            "is_current_user": True,
        },
    )


def admin_current_user_backup_codes(request):
    if not admin_site.has_permission(request):
        return redirect("admin_login" if admin_2fa_required() else "admin:login")

    if request.method == "POST":
        messages.success(request, "2FA setup completed successfully!")
        return redirect("admin:lokdown_passkeycredential_changelist")

    if not user_backup_codes_exist(request.user):
        messages.error(request, "No backup codes found. Please complete 2FA setup first.")
        return redirect("admin:lokdown_usertimebasedonetimepasswords_changelist")

    backup_codes = request.session.pop("admin_current_user_pending_backup_codes", None)
    if backup_codes is None:
        messages.warning(request, "Backup codes cannot be retrieved after they were shown once.")
        backup_codes = []

    return render(
        request,
        "2fa_backup_codes.html",
        {
            "backup_codes": backup_codes,
            "user": request.user,
            "is_current_user": True,
        },
    )


def admin_2fa_backup_codes_view(request):
    session = _get_admin_pending_session(request)
    if not session:
        return redirect("admin_login")

    if not user_backup_codes_exist(session.user):
        return redirect("admin_2fa_setup")

    if request.method == "POST":
        return redirect("admin:index")

    backup_codes = request.session.pop("admin_pending_backup_codes", None)
    if backup_codes is None:
        messages.warning(request, "Backup codes cannot be retrieved after they were shown once.")
        backup_codes = []

    return render(
        request,
        "2fa_backup_codes.html",
        {"backup_codes": backup_codes, "user": session.user},
    )
