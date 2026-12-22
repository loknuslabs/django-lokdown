from datetime import timedelta

import pyotp
import pytest
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload
from lokdown.helpers.user_session_helper import revoke_all_sessions
from lokdown.models import DeviceApprovalRequest, SecurityEvent, UserApiKey, UserSession

pytestmark = pytest.mark.django_db


def post(client, name, body=None, args=None):
    return client.post(reverse(f"lokdown:device_approval_{name}", args=args), body or {}, format="json")


def start(**body):
    response = post(APIClient(), "start", body)
    assert response.status_code == 201, response.data
    return response.data


def poll(started):
    return post(APIClient(), "status", {"device_secret": started["device_secret"]})


def open_request(client, started):
    response = post(client, "lookup", {"code": started["code"]})
    assert response.status_code == 200, response.data
    return response.data


def approve(client, started, number=None):
    details = open_request(client, started)
    number = number or poll(started).data["match_number"]
    return post(client, "approve", {"match_number": number}, args=[details["id"]])


def wrong_number(started):
    return "11" if poll(started).data["match_number"] != "11" else "12"


class TestHappyPath:
    def test_full_flow(self, auth_client, user):
        started = start(device_name="Work laptop")
        assert poll(started).data == {"status": "pending"}

        details = open_request(auth_client, started)
        assert details["device_name"] == "Work laptop"
        assert details["ip_address"] == "127.0.0.1"
        assert "match_number" not in details

        number = poll(started).data["match_number"]
        assert post(auth_client, "approve", {"match_number": number}, args=[details["id"]]).status_code == 200

        collected = poll(started).data
        assert collected["status"] == "approved"
        assert collected["username"] == "testuser"
        new_device = APIClient()
        new_device.credentials(HTTP_AUTHORIZATION=f"Bearer {collected['access_token']}")
        sessions = new_device.get(reverse("lokdown:list_sessions")).data["sessions"]
        assert [s["device_name"] for s in sessions if s["is_current"]] == ["Work laptop"]
        assert SecurityEvent.objects.get().event == "device_approved"

    def test_two_factor_user_needs_only_the_number(self, auth_client_totp):
        started = start()
        assert approve(auth_client_totp, started).status_code == 200
        assert poll(started).data["status"] == "approved"

    def test_code_is_forgiving_about_case_and_dashes(self, auth_client):
        started = start()
        started["code"] = started["code"].lower().replace("-", " ")
        open_request(auth_client, started)

    def test_only_hashes_are_stored(self):
        started = start()
        stored = str(DeviceApprovalRequest.objects.values().get())
        assert started["code"] not in stored
        assert started["code"].replace("-", "") not in stored
        assert started["device_secret"] not in stored

    @pytest.mark.parametrize(
        "setting, expected",
        [
            ("", ""),
            ("https://app.example.com/approve", "https://app.example.com/approve?code={}"),
            ("https://app.example.com/approve?x=1", "https://app.example.com/approve?x=1&code={}"),
            ("https://app.example.com/approve#{code}", "https://app.example.com/approve#{}"),
        ],
    )
    def test_approval_link(self, setting, expected):
        with override_settings(LOKDOWN_DEVICE_APPROVAL_URL=setting):
            started = start()
        assert started["approval_url"] == expected.format(started["code"])
        assert started["qr_code"]


class TestRefusals:
    def test_tokens_are_collected_once(self, auth_client):
        started = start()
        approve(auth_client, started)
        assert "access_token" in poll(started).data
        assert poll(started).data == {"status": "expired"}

    def test_code_cannot_be_reused(self, auth_client):
        started = start()
        approve(auth_client, started)
        assert post(auth_client, "lookup", {"code": started["code"]}).status_code == 404

    def test_expired_code(self, auth_client):
        started = start()
        DeviceApprovalRequest.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        assert post(auth_client, "lookup", {"code": started["code"]}).status_code == 404
        assert poll(started).data == {"status": "expired"}

    def test_expires_in_two_minutes(self):
        assert start()["expires_in"] == 120
        remaining = DeviceApprovalRequest.objects.get().expires_at - timezone.now()
        assert timedelta(seconds=110) < remaining <= timedelta(seconds=120)

    def test_wrong_number_ends_the_request(self, auth_client):
        started = start()
        details = open_request(auth_client, started)
        right = poll(started).data["match_number"]
        response = post(auth_client, "approve", {"match_number": wrong_number(started)}, args=[details["id"]])
        assert response.status_code == 400
        assert response.data["code"] == "number_mismatch"
        assert post(auth_client, "approve", {"match_number": right}, args=[details["id"]]).status_code == 404
        assert poll(started).data == {"status": "denied"}
        assert SecurityEvent.objects.get().event == "device_number_mismatch"

    def test_deny(self, auth_client):
        started = start()
        details = open_request(auth_client, started)
        assert post(auth_client, "deny", args=[details["id"]]).status_code == 200
        assert poll(started).data == {"status": "denied"}
        assert SecurityEvent.objects.get().event == "device_denied"

    def test_opened_request_belongs_to_one_user(self, auth_client, other_user):
        started = start()
        details = open_request(auth_client, started)
        number = poll(started).data["match_number"]
        intruder = APIClient()
        intruder.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(other_user)['access_token']}")
        assert post(intruder, "lookup", {"code": started["code"]}).status_code == 404
        assert post(intruder, "approve", {"match_number": number}, args=[details["id"]]).status_code == 404
        assert post(intruder, "deny", args=[details["id"]]).status_code == 404

    def test_code_does_not_work_as_the_device_secret(self, auth_client):
        started = start()
        approve(auth_client, started)
        assert post(APIClient(), "status", {"device_secret": started["code"]}).status_code == 404

    def test_revoking_the_approver_cancels_the_approval(self, auth_client, user):
        started = start()
        approve(auth_client, started)
        revoke_all_sessions(user)
        assert poll(started).data == {"status": "denied"}

    def test_disabled_user_cannot_be_signed_in(self, auth_client, user):
        started = start()
        approve(auth_client, started)
        User.objects.filter(pk=user.pk).update(is_active=False)
        assert poll(started).data == {"status": "denied"}

    def test_staff_without_required_two_factor_cannot_approve(self, staff_user):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(staff_user)['access_token']}")
        response = post(client, "lookup", {"code": start()["code"]})
        assert response.data["code"] == "two_factor_setup_required"

    def test_api_keys_cannot_approve(self, user):
        from lokdown.helpers.api_key_helper import create_user_api_key

        _key, raw = create_user_api_key(user)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Api-Key {raw}")
        assert UserApiKey.objects.count() == 1
        assert post(client, "lookup", {"code": start()["code"]}).data["code"] == "session_required"

    def test_anonymous_cannot_look_up(self):
        assert post(APIClient(), "lookup", {"code": start()["code"]}).status_code == 401


class TestSettings:
    @override_settings(LOKDOWN_DEVICE_APPROVAL_ENABLED=False)
    def test_switched_off(self, auth_client):
        some_id = ["00000000-0000-0000-0000-000000000000"]
        assert post(APIClient(), "start").status_code == 403
        assert post(APIClient(), "status", {"device_secret": "x"}).status_code == 403
        assert post(auth_client, "lookup", {"code": "x"}).status_code == 403
        assert post(auth_client, "approve", {"match_number": "10"}, args=some_id).status_code == 403
        assert post(auth_client, "deny", args=some_id).status_code == 403

    def test_off_unless_enabled(self, settings):
        del settings.LOKDOWN_DEVICE_APPROVAL_ENABLED
        assert post(APIClient(), "start").status_code == 403

    @override_settings(LOKDOWN_DEVICE_APPROVAL_RATE_LIMIT="2/m")
    def test_rate_limits(self, auth_client):
        assert [post(APIClient(), "start").status_code for _ in range(3)] == [201, 201, 429]
        cache.clear()
        codes = [post(auth_client, "lookup", {"code": "AAAA-AAAA"}).status_code for _ in range(3)]
        assert codes == [404, 404, 429]

    @override_settings(LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION=True)
    def test_optional_fresh_check_with_two_factor(self, auth_client_totp, totp_secret):
        started = start()
        details = open_request(auth_client_totp, started)
        assert details["requires_verification"] is True
        number = poll(started).data["match_number"]
        refused = post(auth_client_totp, "approve", {"match_number": number}, args=[details["id"]])
        assert refused.data["code"] == "verification_required"

        code = pyotp.TOTP(totp_secret).now()
        auth_client_totp.post(reverse("lokdown:confirm_identity"), {"totp_token": code}, format="json")
        assert post(auth_client_totp, "approve", {"match_number": number}, args=[details["id"]]).status_code == 200

    @override_settings(LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION=True)
    def test_optional_fresh_check_uses_password_without_two_factor(self, auth_client):
        confirm = reverse("lokdown:confirm_identity")
        assert auth_client.post(confirm, {"password": "wrong"}, format="json").status_code == 401
        assert UserSession.objects.get().verified_at is None
        assert auth_client.post(confirm, {"password": "testpass123"}, format="json").status_code == 200
        assert approve(auth_client, start()).status_code == 200
