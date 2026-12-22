from datetime import timedelta

import pyotp
import pytest
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from lokdown.helpers.auth_flow_helper import disable_user_2fa
from lokdown.helpers.totp_helper import get_or_create_totp, write_stored_secret
from lokdown.models import RememberedDevice

pytestmark = pytest.mark.django_db
COOKIE = "lokdown_device"


def sign_in(client, username="testuser", password="testpass123", **extra):
    return client.post(
        reverse("lokdown:login_init"), {"username": username, "password": password}, format="json", **extra
    )


def verify(client, secret, username="testuser", password="testpass123", **body):
    pending = sign_in(client, username, password).data
    return client.post(
        reverse("lokdown:login_verify"),
        {"session_id": pending["session_id"], "totp_token": pyotp.TOTP(secret).now(), **body},
        format="json",
    )


@pytest.fixture
def remembered(user_with_totp, totp_secret):
    client = APIClient()
    response = verify(client, totp_secret, remember_device=True)
    assert response.status_code == 200, response.data
    return client


def skips_two_factor(client, **kwargs):
    response = sign_in(client, **kwargs)
    assert response.status_code == 200
    return response.data["requires_2fa"] is False


class TestRemembering:
    def test_cookie_skips_two_factor(self, remembered):
        cookie = remembered.cookies[COOKIE]
        assert cookie["httponly"]
        assert cookie["samesite"] == "Lax"
        assert cookie["max-age"] == 30 * 24 * 60 * 60
        assert skips_two_factor(remembered)
        assert not skips_two_factor(APIClient())

    @override_settings(DEBUG=False)
    def test_cookie_is_secure_outside_debug(self, user_with_totp, totp_secret):
        response = verify(APIClient(), totp_secret, remember_device=True)
        assert response.cookies[COOKIE]["secure"]
        assert "device_token" not in response.data

    def test_password_is_still_required(self, remembered):
        assert sign_in(remembered, password="wrong").status_code == 401

    def test_not_remembered_unless_asked(self, user_with_totp, totp_secret):
        assert COOKIE not in verify(APIClient(), totp_secret).cookies

    def test_native_client_gets_token_in_body_and_sends_header(self, user_with_totp, totp_secret):
        response = verify(APIClient(), totp_secret, remember_device=True, remember_device_transport="body")
        assert COOKIE not in response.cookies
        assert skips_two_factor(APIClient(), HTTP_X_LOKDOWN_DEVICE=response.data["device_token"])

    def test_simplejwt_endpoints(self, user_with_totp, totp_secret):
        client = APIClient()
        credentials = {"username": "testuser", "password": "testpass123"}
        pending = client.post(reverse("lokdown:token_obtain_pair"), credentials, format="json").data
        assert pending["remember_device_available"] is True
        client.post(
            reverse("lokdown:token_verify_2fa"),
            {
                "session_id": pending["session_id"],
                "totp_token": pyotp.TOTP(totp_secret).now(),
                "remember_device": True,
            },
            format="json",
        )
        response = client.post(reverse("lokdown:token_obtain_pair"), credentials, format="json")
        assert response.status_code == 200
        assert "access" in response.data

    def test_only_a_hash_is_stored(self, remembered):
        assert remembered.cookies[COOKIE].value not in str(RememberedDevice.objects.values().get())


class TestRefusing:
    def test_expiry(self, remembered):
        RememberedDevice.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        assert not skips_two_factor(remembered)

    def test_lowering_the_setting_applies_to_existing_devices(self, remembered):
        RememberedDevice.objects.update(created_at=timezone.now() - timedelta(days=10))
        assert skips_two_factor(remembered)
        with override_settings(LOKDOWN_REMEMBER_DEVICE_DAYS=7):
            assert not skips_two_factor(remembered)

    @override_settings(LOKDOWN_REMEMBER_DEVICE_DAYS=0)
    def test_zero_turns_it_off(self, user_with_totp, totp_secret):
        client = APIClient()
        assert sign_in(client).data["remember_device_available"] is False
        assert COOKIE not in verify(client, totp_secret, remember_device=True).cookies

    def test_another_users_token_is_refused(self, remembered, other_user, totp_secret):
        two_fa = get_or_create_totp(other_user)
        two_fa.totp_secret = write_stored_secret(totp_secret)
        two_fa.save()
        assert not skips_two_factor(remembered, username="otheruser", password="otherpass123")

    def test_password_change_forgets_it(self, remembered, user_with_totp):
        user_with_totp.set_password("new-pass-456")
        user_with_totp.save()
        assert not skips_two_factor(remembered, password="new-pass-456")

    @override_settings(LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE=False)
    def test_password_change_forgets_it_even_when_sessions_are_kept(self, remembered, user_with_totp):
        user_with_totp.set_password("new-pass-456")
        user_with_totp.save()
        assert not skips_two_factor(remembered, password="new-pass-456")

    def test_two_factor_reset_forgets_it(self, remembered, user_with_totp):
        disable_user_2fa(user_with_totp)
        assert RememberedDevice.objects.filter(revoked_at__isnull=True).count() == 0

    def test_staff_are_never_remembered_while_admin_2fa_is_required(self, staff_user_with_totp, totp_secret):
        client = APIClient()
        staff = {"username": "staffuser", "password": "staffpass123"}
        response = verify(client, totp_secret, remember_device=True, **staff)
        assert response.status_code == 200
        assert COOKIE not in response.cookies

        with override_settings(ADMIN_2FA_REQUIRED=False):
            verify(client, totp_secret, remember_device=True, **staff)
            assert skips_two_factor(client, **staff)
        assert not skips_two_factor(client, **staff)

    def test_does_not_satisfy_a_security_change(self, remembered):
        tokens = sign_in(remembered).data
        remembered.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access_token']}")
        response = remembered.post(reverse("lokdown:disable_2fa"))
        assert response.data["code"] == "verification_required"


class TestManaging:
    @pytest.fixture
    def signed_in(self, remembered):
        remembered.credentials(HTTP_AUTHORIZATION=f"Bearer {sign_in(remembered).data['access_token']}")
        return remembered

    def test_listed_and_removable(self, signed_in):
        [device] = signed_in.get(reverse("lokdown:list_sessions")).data["remembered_devices"]
        url = reverse("lokdown:forget_remembered_device", args=[device["id"]])
        assert signed_in.delete(url).status_code == 200
        assert signed_in.delete(url).status_code == 404
        signed_in.credentials()
        assert not skips_two_factor(signed_in)

    def test_cannot_remove_another_users_device(self, remembered, other_user):
        from lokdown.helpers.auth_flow_helper import build_jwt_token_payload

        other = APIClient()
        other.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(other_user)['access_token']}")
        url = reverse("lokdown:forget_remembered_device", args=[RememberedDevice.objects.get().pk])
        assert other.delete(url).status_code == 404

    def test_revoking_the_session_forgets_the_device(self, signed_in):
        sessions = signed_in.get(reverse("lokdown:list_sessions")).data["sessions"]
        current = next(s for s in sessions if s["is_current"])
        signed_in.delete(reverse("lokdown:revoke_session", args=[current["id"]]))
        signed_in.credentials()
        assert not skips_two_factor(signed_in)

    def test_revoking_others_keeps_this_device_remembered(self, signed_in):
        assert signed_in.post(reverse("lokdown:revoke_other_sessions")).data["revoked"] == 1
        signed_in.credentials()
        assert skips_two_factor(signed_in)
