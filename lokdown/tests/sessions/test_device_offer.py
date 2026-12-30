from datetime import timedelta

import pytest
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload
from lokdown.helpers.user_session_helper import revoke_all_sessions
from lokdown.models import DeviceApprovalRequest, SecurityEvent, UserSession

pytestmark = pytest.mark.django_db


def offer(client):
    response = client.post(reverse("lokdown:device_offer"))
    assert response.status_code == 201, response.data
    return response.data


def accept(code, **body):
    cache.clear()
    return APIClient().post(reverse("lokdown:device_offer_accept"), {"code": code, **body}, format="json")


def details(client, offered):
    return client.get(reverse("lokdown:device_offer_details", args=[offered["id"]]))


def allow(client, offered):
    return client.post(reverse("lokdown:device_offer_allow", args=[offered["id"]]))


def collect(accepted):
    url = reverse("lokdown:device_approval_status")
    return APIClient().post(url, {"device_secret": accepted.data["device_secret"]}, format="json").data


def expire():
    DeviceApprovalRequest.objects.update(expires_at=timezone.now() - timedelta(seconds=1))


def test_full_flow(auth_client):
    offered = offer(auth_client)
    assert details(auth_client, offered).data["status"] == "offered"

    accepted = accept(offered["code"], device_name="My phone")
    assert collect(accepted) == {"status": "claimed"}
    shown = details(auth_client, offered).data
    assert (shown["status"], shown["device_name"]) == ("claimed", "My phone")

    assert allow(auth_client, offered).status_code == 200
    collected = collect(accepted)
    assert (collected["status"], collected["username"]) == ("approved", "testuser")
    phone = APIClient()
    phone.credentials(HTTP_AUTHORIZATION=f"Bearer {collected['access_token']}")
    assert phone.get(reverse("lokdown:list_sessions")).status_code == 200
    assert details(auth_client, offered).data["status"] == "collected"
    assert collect(accepted) == {"status": "expired"}
    assert SecurityEvent.objects.get().event == "device_approved"


def test_code_works_once(auth_client):
    offered = offer(auth_client)
    assert accept(offered["code"]).status_code == 200
    assert accept(offered["code"]).status_code == 404


def test_scanning_alone_gives_nothing(auth_client):
    accepted = accept(offer(auth_client)["code"])
    assert "access_token" not in collect(accepted)
    assert "access_token" not in accepted.data


def test_cannot_be_allowed_before_a_device_used_it(auth_client):
    assert allow(auth_client, offer(auth_client)).status_code == 404


def test_expired_code(auth_client):
    offered = offer(auth_client)
    expire()
    assert accept(offered["code"]).status_code == 404
    assert details(auth_client, offered).data["status"] == "expired"


def test_expired_before_allowing(auth_client):
    offered = offer(auth_client)
    accepted = accept(offered["code"])
    expire()
    assert allow(auth_client, offered).status_code == 404
    assert collect(accepted) == {"status": "expired"}


def test_refusing(auth_client):
    offered = offer(auth_client)
    accepted = accept(offered["code"])
    assert auth_client.delete(reverse("lokdown:device_offer_details", args=[offered["id"]])).status_code == 200
    assert collect(accepted) == {"status": "denied"}
    assert allow(auth_client, offered).status_code == 404
    assert SecurityEvent.objects.get().event == "device_denied"


def test_taking_back_an_unused_code(auth_client):
    offered = offer(auth_client)
    auth_client.delete(reverse("lokdown:device_offer_details", args=[offered["id"]]))
    assert accept(offered["code"]).status_code == 404
    assert not SecurityEvent.objects.exists()


def test_new_offer_takes_back_the_one_before(auth_client):
    first = offer(auth_client)
    second = offer(auth_client)
    assert accept(first["code"]).status_code == 404
    assert accept(second["code"]).status_code == 200


def test_only_the_offering_session_can_allow(auth_client, user, other_user):
    offered = offer(auth_client)
    accept(offered["code"])
    for someone in (user, other_user):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(someone)['access_token']}")
        assert details(client, offered).status_code == 404
        assert allow(client, offered).status_code == 404


def test_the_two_directions_do_not_mix(auth_client):
    offered = offer(auth_client)
    lookup = auth_client.post(reverse("lokdown:device_approval_lookup"), {"code": offered["code"][:32]}, format="json")
    assert lookup.status_code == 404
    accept(offered["code"])
    for number in ("00", "12"):
        url = reverse("lokdown:device_approval_approve", args=[offered["id"]])
        assert auth_client.post(url, {"match_number": number}, format="json").status_code == 404
    started = APIClient().post(reverse("lokdown:device_approval_start"), {}, format="json").data
    assert accept(started["code"]).status_code == 404


def test_signing_out_everywhere_ends_it(auth_client, user):
    offered = offer(auth_client)
    revoke_all_sessions(user)
    assert accept(offered["code"]).status_code == 404


def test_session_ended_after_allowing(auth_client):
    offered = offer(auth_client)
    accepted = accept(offered["code"])
    allow(auth_client, offered)
    UserSession.objects.update(revoked_at=timezone.now())
    assert collect(accepted) == {"status": "denied"}


@override_settings(LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION=True)
def test_needs_a_fresh_check(auth_client):
    refused = auth_client.post(reverse("lokdown:device_offer"))
    assert (refused.status_code, refused.data["code"]) == (403, "verification_required")
    auth_client.post(reverse("lokdown:confirm_identity"), {"password": "testpass123"}, format="json")
    offer(auth_client)


@override_settings(LOKDOWN_DEVICE_APPROVAL_ENABLED=False)
def test_turned_off(auth_client):
    assert auth_client.post(reverse("lokdown:device_offer")).status_code == 403
    assert accept("x").status_code == 403


@override_settings(LOKDOWN_DEVICE_APPROVAL_RATE_LIMIT="2/m")
def test_rate_limit(auth_client):
    url = reverse("lokdown:device_offer_accept")
    codes = [APIClient().post(url, {"code": "x"}, format="json").status_code for _ in range(3)]
    assert codes == [404, 404, 429]
