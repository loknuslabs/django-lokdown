from datetime import timedelta

import pytest
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload, disable_user_2fa
from lokdown.models import RememberedDevice, SecurityEvent, UserApiKey, UserSession

pytestmark = pytest.mark.django_db


def client_for(user):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(user)['access_token']}")
    return client


def save(client, **body):
    return client.post(reverse("lokdown:device_key_save"), body, format="json")


def sign_in(key):
    cache.clear()  # the rate limit has its own test
    return APIClient().post(reverse("lokdown:device_key_sign_in"), {"device_key": key}, format="json")


def signed_in(response):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {response.data['access_token']}")
    return client


def works(client):
    return client.get(reverse("lokdown:list_sessions")).status_code == 200


def pass_retry_window():
    RememberedDevice.objects.update(key_changed_at=timezone.now() - timedelta(minutes=5))


@pytest.fixture
def phone(user):
    return client_for(user)


@pytest.fixture
def key(phone):
    response = save(phone, device_name="My phone")
    assert response.status_code == 201, response.data
    return response.data["device_key"]


class TestSignIn:
    def test_signs_in_without_password(self, key):
        response = sign_in(key)
        assert response.status_code == 200, response.data
        assert response.data["username"] == "testuser"
        sessions = signed_in(response).get(reverse("lokdown:list_sessions")).data["sessions"]
        assert [s["device_name"] for s in sessions if s["is_current"]] == ["My phone"]

    def test_skips_two_factor(self, user_with_totp):
        key = save(client_for(user_with_totp)).data["device_key"]
        assert sign_in(key).data["requires_2fa"] is False

    def test_key_changes_every_time(self, key):
        seen = {key}
        for _ in range(3):
            key = sign_in(key).data["device_key"]
            assert key not in seen
            seen.add(key)

    def test_replaces_the_session_before(self, phone, key):
        first = signed_in(sign_in(key))
        assert not works(phone)
        assert works(first)
        assert UserSession.objects.filter(revoked_at=None).count() == 1

    def test_only_hashes_are_stored(self, key):
        device = RememberedDevice.objects.get()
        stored = {device.token_hash, device.key_family_hash, device.previous_key_hash}
        assert key not in stored and key.split(".")[0] not in stored

    @pytest.mark.parametrize("made_up", ["nonsense", "a.b", "."])
    def test_made_up_key(self, key, made_up):
        response = sign_in(made_up)
        assert response.status_code == 401
        assert response.data["code"] == "device_key_invalid"
        assert sign_in(key).status_code == 200

    def test_inactive_user(self, user, key):
        user.is_active = False
        user.save()
        assert sign_in(key).status_code == 401

    def test_does_not_count_as_the_two_factor_token(self, user_with_totp):
        key = save(client_for(user_with_totp)).data["device_key"]
        response = APIClient().post(
            reverse("lokdown:login_init"),
            {"username": "testuser", "password": "testpass123"},
            format="json",
            HTTP_X_LOKDOWN_DEVICE=key,
        )
        assert response.data["requires_2fa"] is True

    @override_settings(LOKDOWN_DEVICE_KEY_RATE_LIMIT="2/m")
    def test_rate_limit(self):
        url = reverse("lokdown:device_key_sign_in")
        codes = [APIClient().post(url, {"device_key": "x"}, format="json").status_code for _ in range(3)]
        assert codes == [401, 401, 429]


class TestOldKeys:
    def test_old_key_cancels_the_device(self, key):
        current = sign_in(key)
        pass_retry_window()
        assert sign_in(key).status_code == 401
        assert not works(signed_in(current))
        assert sign_in(current.data["device_key"]).status_code == 401
        assert SecurityEvent.objects.filter(event="device_key_reused").count() == 1

    def test_much_older_key_cancels_it_too(self, key):
        current = key
        for _ in range(3):
            current = sign_in(current).data["device_key"]
        assert sign_in(key).status_code == 401
        assert sign_in(current).status_code == 401

    def test_retry_after_a_lost_answer(self, key):
        sign_in(key)
        retried = sign_in(key)
        assert retried.status_code == 200
        assert sign_in(retried.data["device_key"]).status_code == 200


class TestHowLong:
    def test_every_use_starts_the_days_again(self, key):
        for _ in range(3):
            RememberedDevice.objects.update(
                last_used_at=timezone.now() - timedelta(days=29), created_at=timezone.now() - timedelta(days=200)
            )
            key = sign_in(key).data["device_key"]

    def test_ends_when_unused(self, key):
        RememberedDevice.objects.update(created_at=timezone.now() - timedelta(days=31))
        assert sign_in(key).status_code == 401

    def test_shorter_setting_applies_to_saved_devices(self, key):
        RememberedDevice.objects.update(created_at=timezone.now() - timedelta(days=8))
        with override_settings(LOKDOWN_REMEMBER_DEVICE_DAYS=7):
            assert sign_in(key).status_code == 401
        with override_settings(LOKDOWN_REMEMBER_DEVICE_DAYS=0):
            assert sign_in(key).status_code == 401


class TestCancelling:
    def test_password_change(self, user, key):
        user.set_password("another-pass-1")
        user.save()
        assert sign_in(key).status_code == 401

    def test_two_factor_reset(self, user_with_totp):
        key = save(client_for(user_with_totp)).data["device_key"]
        disable_user_2fa(user_with_totp)
        assert sign_in(key).status_code == 401

    def test_signing_the_phone_out_elsewhere(self, user, key):
        phone = UserSession.objects.get(remembered_device__isnull=False)
        laptop = client_for(user)
        laptop.delete(reverse("lokdown:revoke_session", args=[phone.pk]))
        assert sign_in(key).status_code == 401

    def test_forgetting_it_elsewhere_signs_it_out(self, user, phone, key):
        laptop = client_for(user)
        listed = laptop.get(reverse("lokdown:list_sessions")).data["remembered_devices"]
        assert [(d["device_name"], d["signs_in"]) for d in listed] == [("My phone", True)]
        response = laptop.delete(reverse("lokdown:forget_remembered_device", args=[listed[0]["id"]]))
        assert response.status_code == 200
        assert not works(phone)
        assert sign_in(key).status_code == 401

    def test_forgetting_it_on_itself_stays_signed_in(self, phone, key):
        device = RememberedDevice.objects.get()
        phone.delete(reverse("lokdown:forget_remembered_device", args=[device.pk]))
        assert works(phone)
        assert sign_in(key).status_code == 401

    def test_someone_else_cannot_forget_it(self, other_user, key):
        device = RememberedDevice.objects.get()
        response = client_for(other_user).delete(reverse("lokdown:forget_remembered_device", args=[device.pk]))
        assert response.status_code == 404
        assert sign_in(key).status_code == 200

    def test_signing_out_the_others_keeps_this_one(self, phone, key):
        phone.post(reverse("lokdown:revoke_other_sessions"))
        assert sign_in(key).status_code == 200


class TestSaving:
    def test_saving_again_replaces_the_key(self, phone, key):
        again = save(phone).data["device_key"]
        assert sign_in(key).status_code == 401
        assert sign_in(again).status_code == 200

    def test_needs_a_check_long_after_sign_in(self, user, phone):
        UserSession.objects.update(created_at=timezone.now() - timedelta(hours=1))
        response = save(phone)
        assert (response.status_code, response.data["code"]) == (403, "verification_required")
        phone.post(reverse("lokdown:confirm_identity"), {"password": "testpass123"}, format="json")
        assert save(phone).status_code == 201

    def test_not_with_an_api_key(self, user):
        from lokdown.helpers.api_key_helper import create_user_api_key

        raw = create_user_api_key(user, name="script")
        raw = raw[1] if isinstance(raw, tuple) else raw
        assert UserApiKey.objects.count() == 1
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Api-Key {raw}")
        assert save(client).status_code in (401, 403)
        assert not RememberedDevice.objects.exists()

    def test_signed_out(self):
        assert save(APIClient()).status_code == 401

    @override_settings(LOKDOWN_DEVICE_KEY_ENABLED=False)
    def test_turned_off(self, phone):
        assert save(phone).data["code"] == "device_key_unavailable"
        assert sign_in("a.b").data["code"] == "device_key_unavailable"


class TestStaff:
    def test_not_by_default(self, staff_user_with_totp):
        assert save(client_for(staff_user_with_totp)).data["code"] == "device_key_unavailable"

    @override_settings(LOKDOWN_DEVICE_KEY_ALLOW_STAFF=True)
    def test_when_allowed(self, staff_user_with_totp):
        key = save(client_for(staff_user_with_totp)).data["device_key"]
        assert sign_in(key).status_code == 200
        with override_settings(LOKDOWN_DEVICE_KEY_ALLOW_STAFF=False):
            assert sign_in(key).status_code == 401

    @override_settings(LOKDOWN_DEVICE_KEY_ALLOW_STAFF=True)
    def test_not_before_two_factor_is_set_up(self, staff_user):
        assert save(client_for(staff_user)).data["code"] == "device_key_unavailable"
