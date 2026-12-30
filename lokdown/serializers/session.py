from rest_framework import serializers

from lokdown.models import DeviceApprovalRequest, RememberedDevice, UserSession
from lokdown.serializers.auth import DeviceNameField


class UserSessionSerializer(serializers.ModelSerializer):
    is_current = serializers.SerializerMethodField()

    class Meta:
        model = UserSession
        fields = [
            "id",
            "kind",
            "device_name",
            "ip_address",
            "user_agent",
            "created_at",
            "last_seen_at",
            "expires_at",
            "is_current",
        ]

    def get_is_current(self, obj) -> bool:
        current = self.context.get("current_session")
        return current is not None and obj.pk == current.pk


class RememberedDeviceSerializer(serializers.ModelSerializer):
    class Meta:
        model = RememberedDevice
        fields = [
            "id",
            "device_name",
            "signs_in",
            "ip_address",
            "user_agent",
            "created_at",
            "last_used_at",
            "expires_at",
        ]
        extra_kwargs = {
            "signs_in": {
                "help_text": "True: signs in with its own key. False: only skips two-factor at password sign-in."
            }
        }


class SessionListResponseSerializer(serializers.Serializer):
    count = serializers.IntegerField()
    sessions = UserSessionSerializer(many=True)
    remembered_devices = RememberedDeviceSerializer(many=True)


class SessionCountResponseSerializer(serializers.Serializer):
    count = serializers.IntegerField()


class RevokeOtherSessionsResponseSerializer(serializers.Serializer):
    message = serializers.CharField()
    revoked = serializers.IntegerField()


class ConfirmIdentityRequestSerializer(serializers.Serializer):
    totp_token = serializers.CharField(required=False, allow_blank=True)
    session_id = serializers.CharField(required=False, help_text="From `auth/confirm/passkey`. Passkey only.")
    passkey_response = serializers.JSONField(required=False)
    backup_code = serializers.CharField(required=False, allow_blank=True)
    password = serializers.CharField(
        required=False,
        write_only=True,
        trim_whitespace=False,
        help_text="Accepted only when the user has no two-factor method.",
    )


class ConfirmPasskeyOptionsResponseSerializer(serializers.Serializer):
    session_id = serializers.CharField()
    challenge = serializers.CharField()
    rp_id = serializers.CharField()
    timeout = serializers.IntegerField()
    options = serializers.JSONField()


class DeviceApprovalStartRequestSerializer(serializers.Serializer):
    device_name = DeviceNameField()


class DeviceApprovalStartResponseSerializer(serializers.Serializer):
    code = serializers.CharField(help_text="Short code to show on the new device.")
    device_secret = serializers.CharField(help_text="Keep on the new device and never display it.")
    qr_code = serializers.CharField(help_text="Base64 PNG.")
    approval_url = serializers.CharField(allow_blank=True)
    expires_in = serializers.IntegerField(help_text="Seconds.")
    interval = serializers.IntegerField(help_text="Seconds to wait between status checks.")


class DeviceApprovalStatusRequestSerializer(serializers.Serializer):
    device_secret = serializers.CharField()


class DeviceApprovalStatusResponseSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=["pending", "claimed", "approved", "denied", "expired"])
    match_number = serializers.CharField(
        required=False, help_text="Show this on the new device once the status is `claimed`."
    )
    username = serializers.CharField(required=False, help_text="Account the device is now signed in to.")
    access_token = serializers.CharField(required=False)
    refresh_token = serializers.CharField(required=False)


class DeviceApprovalLookupRequestSerializer(serializers.Serializer):
    code = serializers.CharField(max_length=32)


class DeviceApprovalDetailsResponseSerializer(serializers.ModelSerializer):
    requires_verification = serializers.BooleanField(help_text="Call `auth/confirm` before approving.")

    class Meta:
        model = DeviceApprovalRequest
        fields = [
            "id",
            "device_name",
            "ip_address",
            "user_agent",
            "created_at",
            "expires_at",
            "requires_verification",
        ]


class DeviceApprovalApproveRequestSerializer(serializers.Serializer):
    match_number = serializers.CharField(max_length=2, help_text="The number shown on the new device.")


class DeviceOfferResponseSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    code = serializers.CharField(help_text="Works once. Show it as a QR code, with your server's address.")
    expires_in = serializers.IntegerField(help_text="Seconds.")
    interval = serializers.IntegerField(help_text="Seconds to wait between checks.")


class DeviceOfferAcceptRequestSerializer(serializers.Serializer):
    code = serializers.CharField(max_length=128)
    device_name = DeviceNameField()


class DeviceOfferAcceptResponseSerializer(serializers.Serializer):
    device_secret = serializers.CharField(help_text="Keep on the new device, and send it to `auth/device/status`.")
    expires_in = serializers.IntegerField(help_text="Seconds.")
    interval = serializers.IntegerField(help_text="Seconds to wait between status checks.")


class DeviceOfferDetailsResponseSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=["offered", "claimed", "approved", "collected", "denied", "expired"])
    device_name = serializers.CharField(allow_blank=True, help_text="Empty until a device used the code.")
    ip_address = serializers.IPAddressField(allow_null=True)


class DeviceKeyResponseSerializer(serializers.Serializer):
    id = serializers.IntegerField(help_text="For `auth/remembered-devices/{id}`.")
    device_key = serializers.CharField(help_text="Keep behind the device's own lock. Not shown again.")
    expires_at = serializers.DateTimeField()


class DeviceKeySaveRequestSerializer(serializers.Serializer):
    device_name = DeviceNameField()


class DeviceKeySignInRequestSerializer(serializers.Serializer):
    device_key = serializers.CharField(max_length=128)


class DeviceKeySignInResponseSerializer(serializers.Serializer):
    access_token = serializers.CharField()
    refresh_token = serializers.CharField()
    requires_2fa = serializers.BooleanField()
    device_key = serializers.CharField(help_text="Replaces the key that was sent. Save it before anything else.")
    username = serializers.CharField()
