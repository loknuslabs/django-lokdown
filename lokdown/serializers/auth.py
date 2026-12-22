from rest_framework import serializers

DEVICE_TOKEN_HELP = "Present once, only when `remember_device_transport` is `body`."


class DeviceNameField(serializers.CharField):
    """Optional name a client gives its device in the session list."""

    def __init__(self, **kwargs):
        kwargs.setdefault("required", False)
        kwargs.setdefault("allow_blank", True)
        kwargs.setdefault("help_text", "Name shown in the session list. Defaults to browser and platform.")
        super().__init__(**kwargs)


class RememberDeviceRequestMixin(serializers.Serializer):
    """Options for skipping two-factor on this device at later sign-ins."""

    device_name = DeviceNameField()
    remember_device = serializers.BooleanField(
        required=False, default=False, help_text="Skip the two-factor step on this device next time."
    )
    remember_device_transport = serializers.ChoiceField(
        choices=["cookie", "body"],
        required=False,
        default="cookie",
        help_text=(
            "`cookie` sets an HTTP-only cookie. `body` returns `device_token` once, for native apps "
            "that keep it in secure storage and send it in the `X-Lokdown-Device` header."
        ),
    )


class LoginInitRequestSerializer(serializers.Serializer):
    device_name = DeviceNameField()
    username = serializers.CharField()
    password = serializers.CharField(style={"input_type": "password"}, write_only=True)


class LoginVerifyRequestSerializer(RememberDeviceRequestMixin):
    session_id = serializers.CharField()
    totp_token = serializers.CharField(required=False, allow_blank=True)
    passkey_response = serializers.JSONField(required=False)
    backup_code = serializers.CharField(required=False, allow_blank=True)


class Pre2FALoginResponseSerializer(serializers.Serializer):
    session_id = serializers.CharField()
    requires_2fa = serializers.BooleanField()
    requires_2fa_setup = serializers.BooleanField(required=False, default=False)
    totp_enabled = serializers.BooleanField()
    passkey_enabled = serializers.BooleanField()
    backup_codes_available = serializers.BooleanField()
    totp_available = serializers.BooleanField(required=False)
    passkey_available = serializers.BooleanField(required=False)
    remember_device_available = serializers.BooleanField(required=False)


class LoginSessionRequestSerializer(serializers.Serializer):
    session_id = serializers.CharField()


class LoginTotpVerifySetupRequestSerializer(serializers.Serializer):
    session_id = serializers.CharField()
    totp_token = serializers.CharField()


class TokenPairResponseSerializer(serializers.Serializer):
    access_token = serializers.CharField()
    refresh_token = serializers.CharField()
    requires_2fa = serializers.BooleanField()
    device_token = serializers.CharField(required=False, help_text=DEVICE_TOKEN_HELP)


class StaffLoginSetupCompleteResponseSerializer(TokenPairResponseSerializer):
    message = serializers.CharField(required=False)
    backup_codes = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="Present only after TOTP setup. Passkey enrollment does not generate backup codes.",
    )


class SimpleJwtTokenPairResponseSerializer(serializers.Serializer):
    access = serializers.CharField()
    refresh = serializers.CharField()
    requires_2fa = serializers.BooleanField()
    device_token = serializers.CharField(required=False, help_text=DEVICE_TOKEN_HELP)


class TokenVerify2FARequestSerializer(RememberDeviceRequestMixin):
    session_id = serializers.CharField()
    totp_token = serializers.CharField(required=False, allow_blank=True)
    passkey_response = serializers.JSONField(required=False)
    backup_code = serializers.CharField(required=False, allow_blank=True)


class DisableTwoFAResponseSerializer(serializers.Serializer):
    message = serializers.CharField()


class AdminPasskeyAuthOptionsResponseSerializer(serializers.Serializer):
    challenge = serializers.CharField()
    rp_id = serializers.CharField()
    timeout = serializers.IntegerField()
    allow_credentials = serializers.JSONField(required=False)
