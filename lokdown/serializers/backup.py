from rest_framework import serializers

from lokdown.serializers.auth import RememberDeviceRequestMixin, TokenPairResponseSerializer


class BackupCodeVerifyRequestSerializer(RememberDeviceRequestMixin):
    session_id = serializers.CharField()
    backup_code = serializers.CharField()


class BackupCodeVerifyResponseSerializer(TokenPairResponseSerializer):
    message = serializers.CharField()
