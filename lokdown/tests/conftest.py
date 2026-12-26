import pyotp
import pytest
from django.contrib.auth.models import User
from django.core.cache import cache
from django.utils import timezone
from datetime import timedelta
from rest_framework.test import APIClient

from lokdown.helpers.auth_flow_helper import build_jwt_token_payload
from lokdown.helpers.backup_codes_helper import store_backup_codes
from lokdown.helpers.totp_helper import get_or_create_totp, write_stored_secret
from lokdown.models import LoginSession, PasskeyCredential


def sign_in_by_provider(client, user):
    """A Django session as allauth leaves it after a social sign-in."""
    client.force_login(user)
    session = client.session
    session["account_authentication_methods"] = [{"method": "socialaccount", "provider": "google", "uid": "1"}]
    session.save()


def sign_in_to_admin(client, user):
    """A Django session of someone who passed the second factor on the admin's own page."""
    client.force_login(user)
    session = client.session
    session["lokdown_admin_second_factor"] = str(user.pk)
    session.save()


@pytest.fixture(autouse=True)
def clear_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture(autouse=True)
def clear_socialauth_password_stash():
    from lokdown.socialauth.password_preservation import clear_stashed_passwords

    yield
    clear_stashed_passwords()


@pytest.fixture
def user(db):
    return User.objects.create_user(username="testuser", password="testpass123", email="test@example.com")


@pytest.fixture
def other_user(db):
    return User.objects.create_user(username="otheruser", password="otherpass123")


@pytest.fixture
def staff_user(db):
    return User.objects.create_user(username="staffuser", password="staffpass123", is_staff=True)


@pytest.fixture
def totp_secret():
    return pyotp.random_base32()


@pytest.fixture
def user_with_totp(user, totp_secret):
    two_fa = get_or_create_totp(user)
    two_fa.totp_secret = write_stored_secret(totp_secret)
    two_fa.save(update_fields=["totp_secret"])
    store_backup_codes(user, ["BACKUP01", "BACKUP02"])
    return user


@pytest.fixture
def staff_user_with_totp(staff_user, totp_secret):
    two_fa = get_or_create_totp(staff_user)
    two_fa.totp_secret = write_stored_secret(totp_secret)
    two_fa.save(update_fields=["totp_secret"])
    store_backup_codes(staff_user, ["BACKUP01", "BACKUP02"])
    return staff_user


@pytest.fixture
def valid_totp_token(totp_secret):
    return pyotp.TOTP(totp_secret).now()


@pytest.fixture
def user_with_passkey(user, db):
    from webauthn.helpers import bytes_to_base64url

    PasskeyCredential.objects.create(
        user=user,
        credential_id=bytes_to_base64url(b"test-credential-id"),
        public_key="dGVzdC1wdWJsaWMta2V5",
        sign_count=0,
        rp_id="localhost",
        user_handle=str(user.id),
    )
    return user


@pytest.fixture
def login_session(user_with_totp):
    return LoginSession.objects.create(
        user=user_with_totp,
        session_id="test-session-uuid-0001",
        requires_2fa=True,
        expires_at=timezone.now() + timedelta(minutes=10),
        ip_address="127.0.0.1",
        user_agent="pytest",
    )


@pytest.fixture
def api_client():
    return APIClient()


@pytest.fixture
def auth_client(user):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(user)['access_token']}")
    return client


@pytest.fixture
def auth_client_totp(user_with_totp):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {build_jwt_token_payload(user_with_totp)['access_token']}")
    return client
