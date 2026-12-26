"""Which sessions open what, and what staff who may only view can do."""

import pyotp
import pytest
from allauth.socialaccount.models import SocialAccount
from django.contrib.auth.models import Permission, User
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from lokdown.checks import check_unverified_provider_emails
from lokdown.helpers.totp_helper import has_totp_enabled
from lokdown.models import LoginSession, UserSession, UserTimeBasedOneTimePasswords
from lokdown.socialauth.adapters import CustomSocialAccountAdapter
from lokdown.tests.conftest import sign_in_by_provider, sign_in_to_admin

PASSWORD = "staffpass123"
pytestmark = pytest.mark.django_db


@pytest.fixture
def boss(totp_secret, staff_user_with_totp):
    staff_user_with_totp.is_superuser = True
    staff_user_with_totp.email = "boss@example.com"
    staff_user_with_totp.save()
    return staff_user_with_totp


@pytest.fixture
def helper(db):
    return User.objects.create_user("helper", password=PASSWORD, is_staff=True)


def client_of(user, *permissions):
    user.user_permissions.set(Permission.objects.filter(codename__in=permissions))
    client = Client()
    sign_in_to_admin(client, user)
    return client


class TestSecondFactorIsNeeded:
    @pytest.mark.parametrize("fixture", ["user_with_totp", "user_with_passkey", "staff_user"])
    def test_a_password_session_is_not_traded_for_tokens(self, request, fixture):
        user = request.getfixturevalue(fixture)
        client = Client()
        client.force_login(user)
        answer = client.post(reverse("lokdown:oauth_callback_bridge"))
        assert answer.status_code == 200
        assert answer.json()["requires_2fa"] is True
        assert "access_token" not in answer.json()
        assert LoginSession.objects.filter(session_id=answer.json()["session_id"], user=user).exists()

    def test_nor_one_that_was_social_before(self, user_with_totp):
        client = Client()
        sign_in_by_provider(client, user_with_totp)
        session = client.session
        session["account_authentication_methods"] += [{"method": "password"}]
        session.save()
        assert client.post(reverse("lokdown:oauth_callback_bridge")).json()["requires_2fa"] is True

    @pytest.mark.parametrize("name", [" staffuser", "staffuser ", "\uff53taffuser"])
    def test_a_name_written_differently_needs_it_too(self, boss, name):
        client = Client()
        answer = client.post(reverse("admin_login"), {"username": name, "password": PASSWORD})
        assert "_auth_user_id" not in client.session
        assert answer.url == reverse("admin_2fa_verify")

    @pytest.mark.parametrize("password", ["wrong", ""])
    def test_a_failed_sign_in_shows_the_page_again(self, boss, password):
        client = Client()
        answer = client.post(reverse("admin_login"), {"username": "staffuser", "password": password})
        assert answer.status_code == 200
        assert "_auth_user_id" not in client.session

    def test_a_password_session_does_not_open_the_admin(self, boss, settings):
        client = Client()
        client.force_login(boss)
        assert client.get(reverse("admin:index")).status_code == 302
        assert client.get(reverse("admin_current_user_totp_setup")).url == reverse("admin_login")
        settings.ADMIN_2FA_REQUIRED = False
        assert client.get(reverse("admin:index")).status_code == 200

    def test_a_social_session_still_does(self, boss):
        client = Client()
        sign_in_by_provider(client, boss)
        assert client.get(reverse("admin:index")).status_code == 200

    def test_a_real_social_sign_in_gets_tokens(self, user_with_totp, settings):
        """Through allauth itself: the record this relies on is really there."""
        SocialAccount.objects.create(user=user_with_totp, provider="dummy", uid="7")
        client = Client()
        body = {"provider": "dummy", "callback_url": "http://testserver/auth/callback", "process": "login"}
        start = client.post("/_allauth/browser/v1/auth/provider/redirect", body)
        assert start.status_code == 302, start.content
        done = client.post(start.url, {"id": "7", "email": "test@example.com", "email_verified": "on"})
        assert done.status_code == 302, done.content
        answer = client.post(reverse("lokdown:oauth_callback_bridge"))
        assert answer.json()["requires_2fa"] is False
        assert answer.json()["access_token"]

    def test_signing_in_with_the_code_does(self, boss, totp_secret):
        client = Client()
        client.post(reverse("admin_login"), {"username": "staffuser", "password": PASSWORD})
        client.post(reverse("admin_2fa_verify"), {"totp_token": pyotp.TOTP(totp_secret).now()})
        assert client.get(reverse("admin:index")).status_code == 200


class TestStaffWhoMayOnlyView:
    def test_cannot_turn_off_two_factor(self, boss, helper):
        row = UserTimeBasedOneTimePasswords.objects.get(user=boss)
        url = reverse("admin:lokdown_usertimebasedonetimepasswords_changelist")
        body = {"action": "disable_2fa_for_users", "_selected_action": [str(row.pk)]}
        client_of(helper, "view_usertimebasedonetimepasswords").post(url, body)
        assert has_totp_enabled(User.objects.get(pk=boss.pk))
        client_of(
            User.objects.get(pk=helper.pk),
            "view_usertimebasedonetimepasswords",
            "change_usertimebasedonetimepasswords",
        ).post(url, body)
        assert not has_totp_enabled(User.objects.get(pk=boss.pk))

    @pytest.mark.parametrize(
        "model",
        [
            "usertimebasedonetimepasswords",
            "backupcodes",
            "loginsession",
            "userapikey",
            "usersession",
            "remembereddevice",
        ],
    )
    def test_are_offered_no_action(self, helper, boss, model):
        LoginSession.objects.create(user=boss, session_id="s", expires_at=timezone.now())
        UserSession.objects.create(user=boss)
        page = client_of(helper, f"view_{model}").get(reverse(f"admin:lokdown_{model}_changelist"))
        assert page.status_code == 200
        form = page.context["action_form"]
        assert not form or [name for name, _ in form.fields["action"].choices if name] == []

    @pytest.mark.parametrize("lookup", ["django_session_key__startswith", "django_session_key", "adopted_jti__gt"])
    def test_cannot_filter_by_a_session_key(self, helper, boss, lookup):
        UserSession.objects.create(user=boss, django_session_key="abcdef")
        client = client_of(helper, "view_usersession")
        url = reverse("admin:lokdown_usersession_changelist")
        assert client.get(url).status_code == 200
        assert client.get(url, {lookup: "abc"}).status_code == 400

    def test_cannot_read_a_pending_sign_in(self, helper, boss):
        pending = LoginSession.objects.create(
            user=boss, session_id="12345678-secret-part", challenge="the-challenge", expires_at=timezone.now()
        )
        client = client_of(helper, "view_loginsession")
        url = reverse("admin:lokdown_loginsession_changelist")
        detail = client.get(reverse("admin:lokdown_loginsession_change", args=[pending.pk]))
        assert detail.status_code == 200
        for page in (client.get(url), detail):
            assert b"secret-part" not in page.content
            assert b"the-challenge" not in page.content
        assert client.get(url, {"session_id__startswith": "1"}).status_code == 400
        assert client.get(url, {"q": "secret-part"}).context["cl"].result_count == 0


class TestGitHubAddresses:
    class Provider:
        app = None

        def __init__(self, name):
            self.id = name

        def get_settings(self):
            return {"VERIFIED_EMAIL": True}

    def test_only_github_says_which_are_verified(self):
        adapter = CustomSocialAccountAdapter()
        assert adapter.is_email_verified(self.Provider("github"), "victim@example.com") is False
        assert adapter.is_email_verified(self.Provider("company"), "me@example.com") is True

    def test_the_old_advice_gives_a_warning(self, settings):
        settings.SOCIALACCOUNT_EMAIL_AUTHENTICATION = True
        settings.SOCIALACCOUNT_PROVIDERS = {"github": {"VERIFIED_EMAIL": True}, "google": {}}
        [warning] = check_unverified_provider_emails(None)
        assert warning.id == "lokdown.W010" and "github" in warning.msg
        settings.SOCIALACCOUNT_PROVIDERS = {"github": {}}
        assert check_unverified_provider_emails(None) == []
