from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest
from django.contrib.auth.models import User
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework.test import APIClient

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload
from lokdown.helpers.totp_helper import has_totp_enabled
from lokdown.models import LoginSession, PasskeyCredential, UserSession
from lokdown.tests.conftest import sign_in_to_admin

pytestmark = pytest.mark.django_db


def confirm(client, **body):
    return client.post(reverse("lokdown:confirm_identity"), body, format="json")


def disable(client):
    return client.post(reverse("lokdown:disable_2fa"))


class TestFreshCheck:
    def test_wrong_code_does_not_count(self, auth_client_totp):
        assert confirm(auth_client_totp, totp_token="000000").status_code == 401
        assert disable(auth_client_totp).status_code == 403

    def test_password_is_not_enough_with_two_factor(self, auth_client_totp):
        assert confirm(auth_client_totp, password="testpass123").status_code == 400
        assert disable(auth_client_totp).status_code == 403

    def test_expires(self, auth_client_totp, valid_totp_token):
        confirm(auth_client_totp, totp_token=valid_totp_token)
        UserSession.objects.update(verified_at=timezone.now() - timedelta(minutes=6))
        assert disable(auth_client_totp).status_code == 403

    def test_covers_one_change_on_one_session(self, auth_client_totp, user_with_totp, valid_totp_token):
        confirm(auth_client_totp, totp_token=valid_totp_token)
        other = APIClient()
        other.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(user_with_totp)['access_token']}")
        assert disable(other).status_code == 403

        LoginSession.objects.create(
            user=user_with_totp, session_id="s", challenge="c", expires_at=timezone.now() + timedelta(minutes=5)
        )
        helper = "lokdown.helpers.auth_flow_helper"
        with patch(f"{helper}.verify_passkey_registration"), patch(f"{helper}.save_passkey_to_database"):
            body = {"session_id": "s", "passkey_response": {"id": "x"}}
            url = reverse("lokdown:verify_passkey_setup")
            assert auth_client_totp.post(url, body, format="json").status_code == 200
            assert auth_client_totp.post(url, body, format="json").status_code == 403

    def test_mistyped_setup_code_does_not_use_up_the_check(self, auth_client, user_with_passkey):
        UserSession.objects.update(verified_at=timezone.now())
        secret = auth_client.post(reverse("lokdown:setup_totp")).data["secret"]
        url = reverse("lokdown:verify_totp_setup")
        assert auth_client.post(url, {"totp_token": "000000"}, format="json").status_code == 401
        assert auth_client.post(url, {"totp_token": pyotp.TOTP(secret).now()}, format="json").status_code == 200

    def test_password_check_stops_counting_once_two_factor_is_added(self, auth_client, user):
        intruder = APIClient()
        intruder.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(user)['access_token']}")
        assert confirm(intruder, password="testpass123").status_code == 200
        secret = auth_client.post(reverse("lokdown:setup_totp")).data["secret"]
        body = {"totp_token": pyotp.TOTP(secret).now()}
        assert auth_client.post(reverse("lokdown:verify_totp_setup"), body, format="json").status_code == 200
        assert disable(intruder).status_code == 403

    def test_removing_the_last_passkey_signs_out_other_devices(self, auth_client, user_with_passkey):
        other = build_jwt_token_payload(user_with_passkey)
        UserSession.objects.update(verified_at=timezone.now())
        url = reverse("lokdown:remove_passkey_credential")
        assert auth_client.delete(url + "?credential_id=unknown").status_code == 400
        credential = user_with_passkey.passkey_credentials.get().credential_id
        assert auth_client.delete(url + f"?credential_id={credential}").status_code == 200
        assert auth_client.get(reverse("lokdown:session_count")).data == {"count": 1}
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {other['access_token']}")
        assert client.get(reverse("lokdown:session_count")).status_code == 401

    def test_untracked_token_is_told_to_refresh(self, user_with_totp):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {RefreshToken.for_user(user_with_totp).access_token}")
        assert disable(client).data["code"] == "session_required"

    def test_disabling_keeps_only_the_current_session(self, auth_client_totp, user_with_totp, valid_totp_token):
        other = build_jwt_token_payload(user_with_totp)
        confirm(auth_client_totp, totp_token=valid_totp_token)
        assert disable(auth_client_totp).status_code == 200
        assert auth_client_totp.get(reverse("lokdown:session_count")).data == {"count": 1}
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {other['access_token']}")
        assert client.get(reverse("lokdown:session_count")).status_code == 401

    def test_passkey_check_uses_own_challenge(self, auth_client, user_with_passkey, other_user):
        options = auth_client.post(reverse("lokdown:confirm_passkey_options"))
        assert options.status_code == 200, options.data
        body = {"session_id": options.data["session_id"], "passkey_response": {"id": "x"}}
        with patch("lokdown.helpers.auth_flow_helper.verify_passkey", return_value=True):
            foreign = LoginSession.objects.create(
                user=other_user, session_id="foreign", expires_at=timezone.now() + timedelta(minutes=5)
            )
            assert confirm(auth_client, **{**body, "session_id": foreign.session_id}).status_code == 400
            assert confirm(auth_client, **body).status_code == 200
            assert confirm(auth_client, **body).status_code == 400  # challenge is single use

    def test_adding_totp_to_passkey_account_needs_check(self, auth_client, user_with_passkey):
        assert auth_client.post(reverse("lokdown:setup_totp")).data["code"] == "verification_required"

    @override_settings(LOKDOWN_SECURITY_CHANGE_REQUIRES_2FA=False)
    def test_can_be_turned_off(self, auth_client_totp, user_with_totp):
        assert disable(auth_client_totp).status_code == 200
        assert has_totp_enabled(user_with_totp) is False

    def test_social_only_user_has_nothing_to_confirm_with(self, db):
        user = User.objects.create_user("social")
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(user)['access_token']}")
        assert confirm(client, password="x").data["code"] == "no_verification_method"


class TestAdminEnrollmentBypass:
    """A staff password alone must not add or replace a second factor."""

    @pytest.fixture
    def password_only_client(self, staff_user):
        client = Client()
        client.post(reverse("admin_login"), {"username": "staffuser", "password": "staffpass123"})
        assert "admin_2fa_session_id" in client.session
        return client

    @pytest.mark.parametrize("name", ["admin_2fa_setup", "admin_2fa_setup_passkey", "admin_2fa_verify_totp"])
    def test_protected_account_is_sent_to_verify(self, password_only_client, staff_user_with_totp, name):
        target = "lokdown.admin_auth.complete_passkey_registration"
        with patch(target, return_value=(True, None)) as register:
            response = password_only_client.post(reverse(name), {"passkey_response": "{}", "setup_type": "passkey"})
        assert response.url == reverse("admin_2fa_verify")
        register.assert_not_called()
        assert "_auth_user_id" not in password_only_client.session

    def test_passkeys_are_not_deleted(self, password_only_client, staff_user):
        PasskeyCredential.objects.create(
            user=staff_user, credential_id="abc", public_key="x", rp_id="localhost", user_handle="1"
        )
        response = password_only_client.get(reverse("admin_2fa_setup"))
        assert response.url == reverse("admin_2fa_verify")
        assert staff_user.passkey_credentials.count() == 1

    def test_first_enrollment_still_works(self, password_only_client, staff_user):
        page = password_only_client.post(reverse("admin_2fa_setup"), {"setup_type": "totp"})
        secret = page.context["secret"]
        response = password_only_client.post(reverse("admin_2fa_verify_totp"), {"totp_token": pyotp.TOTP(secret).now()})
        assert response.url == reverse("admin_2fa_backup_codes")
        assert has_totp_enabled(staff_user)


class TestAdminAddingAnotherMethod:
    """Signed-in staff must prove an existing factor before adding one from inside the admin."""

    @pytest.fixture
    def staff_client(self, staff_user_with_totp):
        client = Client()
        sign_in_to_admin(client, staff_user_with_totp)
        return client

    def test_passkey_page_asks_for_existing_factor_once(self, staff_client, totp_secret):
        setup, confirm_page = reverse("admin_current_user_passkey_setup"), reverse("admin_current_user_confirm")
        assert staff_client.get(setup).url == confirm_page
        assert staff_client.get(confirm_page).status_code == 200
        assert staff_client.post(confirm_page, {"totp_token": "000000"}).status_code == 200
        assert staff_client.get(setup).url == confirm_page
        assert staff_client.post(confirm_page, {"totp_token": pyotp.TOTP(totp_secret).now()}).url == setup
        assert staff_client.get(setup).status_code == 200
        with patch("lokdown.admin_auth.complete_passkey_registration", return_value=(True, None)):
            assert staff_client.post(setup, {"passkey_response": "{}"}).status_code == 302
        assert staff_client.get(setup).url == confirm_page

    @pytest.mark.parametrize("required", [True, False])
    def test_password_only_admin_cannot_add_totp(self, staff_user, settings, required):
        settings.ADMIN_2FA_REQUIRED = required
        PasskeyCredential.objects.create(
            user=staff_user, credential_id="abc", public_key="x", rp_id="localhost", user_handle="1"
        )
        client = Client()
        sign_in_to_admin(client, staff_user)
        setup = reverse("admin_current_user_totp_setup")
        assert client.get(setup).url == reverse("admin_current_user_confirm")
        assert client.post(setup, {"totp_code": "123456"}).url == reverse("admin_current_user_confirm")
        assert client.get(reverse("admin_current_user_confirm")).status_code == 200

    def test_first_method_needs_no_confirmation(self, staff_user):
        client = Client()
        sign_in_to_admin(client, staff_user)
        assert client.get(reverse("admin_current_user_totp_setup")).status_code == 200

    @override_settings(TOTP_VERIFY_RATE_LIMIT="2/m")
    def test_code_guesses_are_limited(self, staff_client, totp_secret):
        staff_client.get(reverse("admin_current_user_passkey_setup"))
        url = reverse("admin_current_user_confirm")
        for _ in range(2):
            staff_client.post(url, {"totp_token": "000000"})
        assert staff_client.post(url, {"totp_token": pyotp.TOTP(totp_secret).now()}).status_code == 200
