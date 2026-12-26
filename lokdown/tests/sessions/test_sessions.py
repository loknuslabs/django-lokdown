from datetime import timedelta

import pyotp
import pytest
from django.contrib.auth.hashers import PBKDF2PasswordHasher
from django.contrib.auth.models import User
from django.contrib.auth.signals import user_logged_in
from django.core.management import call_command
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload, disable_user_2fa, initiate_social_login
from lokdown.helpers.user_session_helper import (
    BROWSER_SESSION_ID,
    count_active_sessions,
    get_active_session,
    keep_session,
    list_active_sessions,
    revoke_all_sessions,
    revoke_session,
)
from lokdown.models import UserSession, UserTimeBasedOneTimePasswords, UserTokenCutoff

pytestmark = pytest.mark.django_db

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"


def client_with(access):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
    return client


def login(username="testuser", password="testpass123", **extra):
    response = APIClient().post(
        reverse("lokdown:login_init"), {"username": username, "password": password}, format="json", **extra
    )
    assert response.status_code == 200, response.data
    return response.data


def refresh(token):
    return APIClient().post(reverse("lokdown:token_refresh"), {"refresh": token}, format="json")


def listing(client):
    response = client.get(reverse("lokdown:list_sessions"))
    assert response.status_code == 200, response.data
    return response.data


class TestListing:
    def test_login_records_device_and_marks_current(self, user):
        login()
        tokens = login(HTTP_USER_AGENT=CHROME, REMOTE_ADDR="203.0.113.9")
        data = listing(client_with(tokens["access_token"]))
        assert data["count"] == 2
        current = [s for s in data["sessions"] if s["is_current"]]
        assert len(current) == 1
        assert current[0]["device_name"] == "Chrome on Windows"
        assert current[0]["ip_address"] == "203.0.113.9"

    def test_only_own_sessions(self, user, other_user):
        login("otheruser", "otherpass123")
        data = listing(client_with(login()["access_token"]))
        assert data["count"] == 1

    def test_expired_sessions_are_not_counted(self, user):
        login()
        UserSession.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        assert count_active_sessions(user) == 0

    def test_count_endpoint(self, user):
        client = client_with(login()["access_token"])
        assert client.get(reverse("lokdown:session_count")).data == {"count": 1}

    def test_simplejwt_endpoint_is_tracked(self, user):
        response = APIClient().post(
            reverse("lokdown:token_obtain_pair"), {"username": "testuser", "password": "testpass123"}, format="json"
        )
        assert listing(client_with(response.data["access"]))["count"] == 1

    def test_client_can_name_its_device_and_bad_proxy_header_is_ignored(self, user):
        response = APIClient().post(
            reverse("lokdown:login_init"),
            {"username": "testuser", "password": "testpass123", "device_name": "Sam's <b>phone</b>"},
            format="json",
            HTTP_X_FORWARDED_FOR="not-an-ip",
        )
        assert response.status_code == 200
        session = UserSession.objects.get()
        assert session.device_name == "Sam's bphoneb"
        assert session.ip_address is None


class TestRevoking:
    def test_revoked_session_loses_access_and_refresh_at_once(self, user):
        kept, lost = login(), login()
        lost_id = RefreshToken(lost["refresh_token"])["sid"]
        client = client_with(kept["access_token"])
        assert client.delete(reverse("lokdown:revoke_session", args=[lost_id])).status_code == 200

        assert client_with(lost["access_token"]).get(reverse("lokdown:list_sessions")).status_code == 401
        assert refresh(lost["refresh_token"]).status_code == 401
        assert refresh(kept["refresh_token"]).status_code == 200

    def test_cannot_revoke_someone_elses_session(self, user, other_user):
        other = login("otheruser", "otherpass123")
        other_id = RefreshToken(other["refresh_token"])["sid"]
        client = client_with(login()["access_token"])
        assert client.delete(reverse("lokdown:revoke_session", args=[other_id])).status_code == 404
        assert refresh(other["refresh_token"]).status_code == 200

    def test_revoke_others_keeps_current_and_kills_untracked_tokens(self, user):
        untracked = RefreshToken.for_user(user)
        current, other = login(), login()
        client = client_with(current["access_token"])
        response = client.post(reverse("lokdown:revoke_other_sessions"))
        assert response.data["revoked"] == 1
        assert listing(client)["count"] == 1
        assert refresh(other["refresh_token"]).status_code == 401
        assert refresh(str(untracked)).status_code == 401
        assert client_with(untracked.access_token).get(reverse("lokdown:session_count")).status_code == 401

    def test_deleted_record_does_not_restore_access(self, user):
        tokens = login()
        UserSession.objects.all().delete()
        assert refresh(tokens["refresh_token"]).status_code == 401
        assert client_with(tokens["access_token"]).get(reverse("lokdown:session_count")).status_code == 401

    def test_token_cannot_point_at_another_users_session(self, user, other_user):
        login("otheruser", "otherpass123")
        forged = RefreshToken.for_user(user)
        forged["sid"] = str(UserSession.objects.get(user=other_user).pk)
        assert refresh(str(forged)).status_code == 401
        assert client_with(forged.access_token).get(reverse("lokdown:session_count")).status_code == 401


class TestRefresh:
    @pytest.mark.parametrize("rotate", [True, False])
    def test_untracked_token_is_adopted_once(self, user, rotate, settings):
        settings.SIMPLE_JWT = {**settings.SIMPLE_JWT, "ROTATE_REFRESH_TOKENS": rotate}
        old = str(RefreshToken.for_user(user))
        first, second = refresh(old), refresh(old)
        assert first.status_code == second.status_code == 200
        assert UserSession.objects.count() == 1
        assert RefreshToken(first.data["refresh"])["sid"] == str(UserSession.objects.get().pk)

        revoke_all_sessions(user)
        assert refresh(old).status_code == 401
        assert refresh(first.data["refresh"]).status_code == 401

    @override_settings(LOKDOWN_ACCEPT_UNTRACKED_TOKENS=False)
    def test_untracked_tokens_can_be_refused(self, user):
        token = RefreshToken.for_user(user)
        assert refresh(str(token)).status_code == 401
        assert client_with(token.access_token).get(reverse("lokdown:session_count")).status_code == 401

    def test_refresh_extends_session(self, user, settings):
        settings.SIMPLE_JWT = {**settings.SIMPLE_JWT, "ROTATE_REFRESH_TOKENS": True}
        tokens = login()
        soon = timezone.now() + timedelta(minutes=1)
        UserSession.objects.update(expires_at=soon)
        assert refresh(tokens["refresh_token"]).status_code == 200
        assert UserSession.objects.get().expires_at > soon

    def test_authentication_costs_one_query(self, user, django_assert_num_queries, rf):
        from lokdown.authentication import LokdownJWTAuthentication

        request = rf.get("/", HTTP_AUTHORIZATION=f"Bearer {login()['access_token']}")
        with django_assert_num_queries(1):
            assert LokdownJWTAuthentication().authenticate(request)[0] == user

    def test_last_seen_is_written_only_after_the_interval(self, user):
        client = client_with(login()["access_token"])
        before = UserSession.objects.get().last_seen_at
        listing(client)
        assert UserSession.objects.get().last_seen_at == before
        UserSession.objects.update(last_seen_at=before - timedelta(minutes=6))
        listing(client)
        assert UserSession.objects.get().last_seen_at >= before


class TestCredentialChange:
    def test_password_change_revokes_everything(self, user):
        tokens = login()
        user.set_password("new-pass-456")
        user.save()
        assert refresh(tokens["refresh_token"]).status_code == 401
        assert count_active_sessions(user) == 0

    def test_directly_assigned_hash_counts_as_a_change(self, user, other_user):
        login()
        user.password = other_user.password
        user.save()
        assert count_active_sessions(user) == 0

    def test_keep_session(self, user):
        kept, lost = login(), login()
        session = get_active_session(RefreshToken(kept["refresh_token"])["sid"])
        with keep_session(session):
            user.set_password("new-pass-456")
            user.save()
        assert refresh(kept["refresh_token"]).status_code == 200
        assert refresh(lost["refresh_token"]).status_code == 401

    @override_settings(LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE=False)
    def test_can_be_turned_off(self, user):
        tokens = login()
        user.set_password("new-pass-456")
        user.save()
        assert refresh(tokens["refresh_token"]).status_code == 200

    def test_other_profile_edits_do_not_revoke(self, user):
        login()
        user.first_name = "Sam"
        user.save()
        assert count_active_sessions(user) == 1

    def test_automatic_hash_upgrade_does_not_revoke(self, user):
        old_hash = PBKDF2PasswordHasher().encode("testpass123", "somesaltsomesaltsomesalt", iterations=1000)
        User.objects.filter(pk=user.pk).update(password=old_hash)
        tokens = build_jwt_token_payload(user)
        login()  # Django re-hashes the outdated password here
        user.refresh_from_db()
        assert user.password != old_hash
        assert refresh(tokens["refresh_token"]).status_code == 200

    def test_two_factor_reset_revokes(self, user_with_totp):
        tokens = build_jwt_token_payload(user_with_totp)
        disable_user_2fa(user_with_totp)
        assert refresh(tokens["refresh_token"]).status_code == 401


class TestAdminSessions:
    @pytest.fixture
    def admin_client(self, db):
        User.objects.create_superuser("root", "root@example.com", "rootpass123")
        client = Client(HTTP_USER_AGENT=CHROME)
        assert client.login(username="root", password="rootpass123")
        session = client.session
        session["lokdown_admin_second_factor"] = str(User.objects.get(username="root").pk)
        session.save()
        return client

    @pytest.fixture
    def root(self, admin_client):
        return User.objects.get(username="root")

    def test_listed_and_revocable(self, admin_client, root):
        [session] = list_active_sessions(root)
        assert session.kind == UserSession.Kind.ADMIN
        assert admin_client.get(reverse("admin:index")).status_code == 200

        client = client_with(build_jwt_token_payload(root)["access_token"])
        assert listing(client)["count"] == 2
        assert client.delete(reverse("lokdown:revoke_session", args=[session.pk])).status_code == 200
        assert admin_client.get(reverse("admin:index")).status_code == 302

    def test_logout_ends_it(self, admin_client, root):
        admin_client.logout()
        assert count_active_sessions(root) == 0

    def test_ends_when_django_session_disappears(self, admin_client, root):
        admin_client.session.delete()
        assert count_active_sessions(root) == 0

    def test_non_staff_browser_sign_in_is_listed(self, user):
        Client().force_login(user)
        assert [s.kind for s in list_active_sessions(user)] == ["browser"]

    def test_password_change_keeps_record_when_sessions_are_not_revoked(self, admin_client, root, settings):
        settings.LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE = False
        body = {"new_password1": "brand-new-789", "new_password2": "brand-new-789", "old_password": "rootpass123"}
        assert admin_client.post("/admin/password_change/", body).status_code == 302
        assert admin_client.get(reverse("admin:index")).status_code == 200
        [session] = list_active_sessions(root)
        assert session.django_session_key == admin_client.session.session_key
        revoke_all_sessions(root)
        assert admin_client.get(reverse("admin:index")).status_code == 302

    def test_sign_in_from_before_the_upgrade(self, admin_client, root):
        def forget_tracking():
            store = admin_client.session
            store.pop(BROWSER_SESSION_ID)
            store.save()
            UserSession.objects.all().delete()

        forget_tracking()
        assert admin_client.get(reverse("admin:index")).status_code == 200
        assert count_active_sessions(root) == 1

        forget_tracking()
        UserTokenCutoff.objects.create(user=root, valid_after=timezone.now())
        assert admin_client.get(reverse("admin:index")).status_code == 302

    def test_token_login_signal_is_ignored(self, user, rf):
        request = rf.post("/")
        request.session = Client().session
        user_logged_in.send(sender=User, request=request, user=user)
        assert not UserSession.objects.exists()

    def test_user_with_sessions_can_be_deleted(self, admin_client, user):
        login()
        response = admin_client.post(f"/admin/auth/user/{user.pk}/delete/", {"post": "yes"})
        assert response.status_code == 302
        assert not User.objects.filter(pk=user.pk).exists()

    def test_session_records_cannot_be_deleted_directly(self, admin_client, user):
        login()
        target = UserSession.objects.get(user=user)
        url = reverse("admin:lokdown_usersession_delete", args=[target.pk])
        assert admin_client.post(url, {"post": "yes"}).status_code == 302
        listing_url = reverse("admin:lokdown_usersession_changelist")
        admin_client.post(
            listing_url, {"action": "delete_selected", "_selected_action": [str(target.pk)], "post": "yes"}
        )
        assert UserSession.objects.filter(pk=target.pk).exists()

    def test_deleting_the_last_method_signs_the_user_out(self, admin_client, user_with_totp):
        tokens = build_jwt_token_payload(user_with_totp)
        row = UserTimeBasedOneTimePasswords.objects.get(user=user_with_totp)
        url = reverse("admin:lokdown_usertimebasedonetimepasswords_delete", args=[row.pk])
        assert admin_client.post(url, {"post": "yes"}).status_code == 302
        assert not UserTimeBasedOneTimePasswords.objects.filter(pk=row.pk).exists()
        assert refresh(tokens["refresh_token"]).status_code == 401

    @pytest.mark.parametrize("own_page", [True, False])
    def test_changing_own_password_in_admin_signs_out(self, admin_client, root, own_page):
        body = {"new_password1": "brand-new-789", "new_password2": "brand-new-789", "old_password": "rootpass123"}
        if own_page:
            url = "/admin/password_change/"
        else:
            url = f"/admin/auth/user/{root.pk}/password/"
            body = {"password1": "brand-new-789", "password2": "brand-new-789", "usable_password": "true"}
        assert admin_client.post(url, body).status_code == 302
        root.refresh_from_db()
        assert root.check_password("brand-new-789")
        assert admin_client.get(reverse("admin:index")).status_code == 302
        assert count_active_sessions(root) == 0

    def test_admin_action_signs_out(self, admin_client, root, user):
        tokens = login()
        target = UserSession.objects.get(user=user)
        response = admin_client.post(
            reverse("admin:lokdown_usersession_changelist"),
            {"action": "revoke_selected_sessions", "_selected_action": [str(target.pk)]},
        )
        assert response.status_code == 302
        assert refresh(tokens["refresh_token"]).status_code == 401


class TestSocialSessions:
    def _request(self, client, rf):
        request = rf.post("/")
        request.session = client.session
        return request

    def test_revoking_also_ends_the_oauth_cookie(self, user, rf):
        client = Client()
        client.force_login(user)
        first = initiate_social_login(user, self._request(client, rf))
        again = initiate_social_login(user, self._request(client, rf))
        assert RefreshToken(first["refresh_token"])["sid"] == RefreshToken(again["refresh_token"])["sid"]
        assert count_active_sessions(user) == 1

        assert "_auth_user_id" in client.session
        revoke_all_sessions(user)
        response = client.post(reverse("lokdown:oauth_callback_bridge"))
        assert response.status_code in (401, 403)

    def test_expired_tokens_leave_the_cookie_listed_and_revocable(self, user):
        client = Client()
        client.force_login(user)
        assert client.post(reverse("lokdown:oauth_callback_bridge")).status_code == 200
        UserSession.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
        [session] = list_active_sessions(user)
        assert revoke_session(user, session.pk)
        assert client.post(reverse("lokdown:oauth_callback_bridge")).status_code in (401, 403)

    def test_cookie_that_never_asked_for_tokens_is_revoked(self, user):
        client = Client()
        client.force_login(user)
        revoke_all_sessions(user)
        assert client.post(reverse("lokdown:oauth_callback_bridge")).status_code in (401, 403)

    def test_moved_session_cannot_get_tokens_after_password_change(self, user, settings):
        settings.MIDDLEWARE = [m for m in settings.MIDDLEWARE if "UserSessionMiddleware" not in m]
        client = Client()
        client.force_login(user)
        user.set_password("new-pass-456")
        user.save()
        store = client.session  # what update_session_auth_hash() leaves behind
        moved = {
            "_auth_user_id": str(user.pk),
            "_auth_user_backend": "django.contrib.auth.backends.ModelBackend",
            "_auth_user_hash": user.get_session_auth_hash(),
            BROWSER_SESSION_ID: str(UserSession.objects.get().pk),
        }
        store.update(moved)
        store.save()
        client.cookies[settings.SESSION_COOKIE_NAME] = store.session_key
        assert client.post(reverse("lokdown:oauth_callback_bridge")).status_code == 401

    def test_allauth_password_change_signs_the_browser_out(self, user):
        client = Client()
        client.force_login(user)
        response = client.post(
            "/_allauth/browser/v1/account/password/change",
            {"current_password": "testpass123", "new_password": "brand-new-789"},
            content_type="application/json",
        )
        user.refresh_from_db()
        assert user.check_password("brand-new-789"), response.content
        assert client.post(reverse("lokdown:oauth_callback_bridge")).status_code in (401, 403)
        assert count_active_sessions(user) == 0

    def test_browser_sign_out_leaves_issued_tokens_listed(self, user):
        client = Client()
        client.force_login(user)
        tokens = client.post(reverse("lokdown:oauth_callback_bridge")).json()
        client.logout()
        assert count_active_sessions(user) == 1
        assert refresh(tokens["refresh_token"]).status_code == 200


class TestCleanup:
    def test_revoked_untracked_token_stays_refused(self, user):
        old = RefreshToken.for_user(user)
        old.set_exp(lifetime=timedelta(days=90))
        assert refresh(str(old)).status_code == 200
        UserSession.objects.update(revoked_at=timezone.now() - timedelta(days=31))
        call_command("security_audit", "--cleanup", "--force")
        assert refresh(str(old)).status_code == 401

    def test_ended_sessions_are_removed(self, user):
        long_ago = timezone.now() - timedelta(days=31)
        login()
        UserSession.objects.update(expires_at=long_ago)
        browser = Client()
        browser.force_login(user)
        UserSession.objects.filter(kind="browser").update(last_seen_at=long_ago)
        browser.session.delete()
        call_command("security_audit", "--cleanup", "--force")
        remaining = UserSession.objects.get()
        assert remaining.kind == "browser" and remaining.revoked_at is not None


class TestPendingSignIns:
    def test_password_change_ends_a_sign_in_waiting_for_two_factor(self, user_with_totp, totp_secret):
        pending = login()
        user_with_totp.set_password("new-pass-456")
        user_with_totp.save()
        body = {"session_id": pending["session_id"], "totp_token": pyotp.TOTP(totp_secret).now()}
        assert APIClient().post(reverse("lokdown:login_verify"), body, format="json").status_code == 400

    @pytest.mark.parametrize("revoke", [True, False])
    def test_password_change_ends_staff_enrollment(self, staff_user, settings, revoke):
        settings.LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE = revoke
        pending = login("staffuser", "staffpass123")
        browser = Client()
        browser.post(reverse("admin_login"), {"username": "staffuser", "password": "staffpass123"})
        staff_user.set_password("new-pass-456")
        staff_user.save()
        body = {"session_id": pending["session_id"]}
        assert APIClient().post("/api/auth/login/setup/totp", body, format="json").status_code == 400
        assert browser.post(reverse("admin_2fa_setup"), {"setup_type": "totp"}).status_code == 302
