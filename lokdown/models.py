import uuid

from django.contrib.auth.models import User
from django.db import models
from django.utils import timezone


class UserTimeBasedOneTimePasswords(models.Model):
    """Model to store TOTP settings for users"""

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="two_factor_auth")
    totp_secret = models.TextField(null=True, blank=True)
    pending_totp_secret = models.TextField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_used = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"TOTP settings for {self.user.username}"

    class Meta:
        verbose_name = "User TOTP Authentication"
        verbose_name_plural = "User TOTP Authentications"


class PasskeyCredential(models.Model):
    """Model to store WebAuthn passkey credentials"""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="passkey_credentials")
    credential_id = models.CharField(max_length=255, unique=True)
    public_key = models.TextField()
    sign_count = models.BigIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    rp_id = models.CharField(max_length=255)
    user_handle = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"Passkey for {self.user.username} - {self.credential_id[:20]}..."

    class Meta:
        verbose_name = "User Passkey Credential"
        verbose_name_plural = "User Passkey Credentials"


class BackupCodes(models.Model):
    """Model to store backup codes for 2FA users (TOTP or Passkey)"""

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="backup_codes")
    codes = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Backup codes for {self.user.username}"

    class Meta:
        verbose_name = "User Backup Codes"
        verbose_name_plural = "User Backup Codes"


class LoginSession(models.Model):
    """Model to track login sessions for 2FA flow"""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="login_sessions")
    session_id = models.CharField(max_length=64, unique=True)
    is_authenticated = models.BooleanField(default=False)
    requires_2fa = models.BooleanField(default=False)
    totp_verified = models.BooleanField(default=False)
    passkey_verified = models.BooleanField(default=False)
    challenge = models.TextField(null=True, blank=True)  # Store WebAuthn challenge
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)

    def __str__(self):
        return f"Login session for {self.user.username} - {self.session_id[:8]}…"

    class Meta:
        verbose_name = "Login Session"
        verbose_name_plural = "Login Sessions"


class UserApiKey(models.Model):
    """User-tied API key metadata. The raw key is hashed and never stored in plaintext."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="api_keys")
    name = models.CharField(max_length=255, blank=True)
    prefix = models.CharField(max_length=64, unique=True, db_index=True)
    key_hash = models.CharField(max_length=128)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        label = self.name or self.prefix
        return f"API key {label} for {self.user.username}"

    class Meta:
        verbose_name = "User API Key"
        verbose_name_plural = "User API Keys"
        ordering = ["-created_at"]


class FailedBackupCodeAttempt(models.Model):
    """Model to track failed backup code attempts for lokdown monitoring"""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="failed_backup_attempts")
    ip_address = models.GenericIPAddressField()
    user_agent = models.TextField(blank=True)
    attempted_code = models.CharField(max_length=10, blank=True)  # Store partial for monitoring
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Failed backup attempt for {self.user.username} from {self.ip_address} at {self.created_at}"

    class Meta:
        verbose_name = "Failed Backup Code Attempt"
        verbose_name_plural = "Failed Backup Code Attempts"
        ordering = ["-created_at"]


class RememberedDevice(models.Model):
    """
    A device that may skip the two-factor step at password sign-in, or, with ``signs_in``, sign in with
    its own key and nothing else. Only hashes are stored.
    """

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="remembered_devices")
    token_hash = models.CharField(max_length=64, unique=True)
    signs_in = models.BooleanField(default=False)
    # The part of a device key that stays the same. Whoever knows it holds, or once held, the key.
    key_family_hash = models.CharField(max_length=64, null=True, blank=True, unique=True)  # noqa: DJ001
    # The key before this one, accepted briefly in case the answer with the new one never arrived.
    previous_key_hash = models.CharField(max_length=64, blank=True, default="")
    key_changed_at = models.DateTimeField(null=True, blank=True)
    device_name = models.CharField(max_length=100, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"{self.device_name or 'Device'} remembered for {self.user.username}"

    class Meta:
        verbose_name = "Remembered Device"
        verbose_name_plural = "Remembered Devices"
        ordering = ["-created_at"]


class UserSession(models.Model):
    """
    One signed-in session on one device.

    ``LoginSession`` only covers the pending sign-in step; this record lives as long as the sign-in does.
    """

    class Kind(models.TextChoices):
        API = "api", "API"
        ADMIN = "admin", "Django admin"
        BROWSER = "browser", "Browser"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="user_sessions")
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.API)
    device_name = models.CharField(max_length=100, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(default=timezone.now)
    # When the latest tokens expire. Null without tokens: the Django session store decides.
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    # Last fresh identity check; consumed by the security change it allows.
    verified_at = models.DateTimeField(null=True, blank=True)
    # Django session deleted when this session is revoked.
    django_session_key = models.CharField(max_length=40, blank=True, db_index=True)
    # Refresh token issued before session tracking that this session was created from.
    adopted_jti = models.CharField(max_length=255, null=True, blank=True, unique=True)
    remembered_device = models.ForeignKey(
        RememberedDevice, on_delete=models.SET_NULL, null=True, blank=True, related_name="sessions"
    )

    def __str__(self):
        return f"{self.device_name or 'Session'} ({self.kind}) for {self.user.username}"

    class Meta:
        verbose_name = "User Session"
        verbose_name_plural = "User Sessions"
        ordering = ["-last_seen_at"]


class UserTokenCutoff(models.Model):
    """Tokens without a session record are refused when issued at or before this time."""

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="token_cutoff")
    valid_after = models.DateTimeField()

    def __str__(self):
        return f"Token cutoff for {self.user.username}"

    class Meta:
        verbose_name = "User Token Cutoff"
        verbose_name_plural = "User Token Cutoffs"


class DeviceApprovalRequest(models.Model):
    """A new device waiting to be approved from a signed-in one. Code and secret are stored only as hashes."""

    class Status(models.TextChoices):
        OFFERED = "offered", "Waiting for the new device"
        PENDING = "pending", "Waiting for a signed-in device"
        CLAIMED = "claimed", "Waiting for approval"
        APPROVED = "approved", "Approved"
        DENIED = "denied", "Denied"
        COLLECTED = "collected", "Signed in"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code_hash = models.CharField(max_length=64, unique=True)
    secret_hash = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    # Set when a signed-in user opens the request; nobody else can act on it afterwards.
    user = models.ForeignKey(
        User, on_delete=models.CASCADE, null=True, blank=True, related_name="device_approval_requests"
    )
    approved_by = models.ForeignKey(UserSession, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    # Set when a signed-in session started it by showing a code. Only that session can allow it.
    offered_by = models.ForeignKey(UserSession, on_delete=models.CASCADE, null=True, blank=True, related_name="+")
    match_number = models.CharField(max_length=2, blank=True)
    device_name = models.CharField(max_length=100, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)

    def __str__(self):
        return f"Device approval request {self.id} ({self.status})"

    class Meta:
        verbose_name = "Device Approval Request"
        verbose_name_plural = "Device Approval Requests"
        ordering = ["-created_at"]


class SecurityEvent(models.Model):
    """Audit log of device approval decisions and saved devices."""

    class Event(models.TextChoices):
        DEVICE_APPROVED = "device_approved", "Device approved"
        DEVICE_DENIED = "device_denied", "Device denied"
        DEVICE_NUMBER_MISMATCH = "device_number_mismatch", "Device denied: wrong number"
        DEVICE_KEY_SAVED = "device_key_saved", "Device saved: it can sign in with its own key"
        DEVICE_KEY_REUSED = "device_key_reused", "Saved device cancelled: an old key was used"

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="security_events")
    event = models.CharField(max_length=40, choices=Event.choices)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.event} for {self.user.username} at {self.created_at}"

    class Meta:
        verbose_name = "Security Event"
        verbose_name_plural = "Security Events"
        ordering = ["-created_at"]
