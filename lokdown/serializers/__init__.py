"""
Stable request/response serializers for lokdown API endpoints.
"""

from lokdown.serializers.api_key import (
    ApiKeyCreateRequestSerializer,
    ApiKeyCreatedResponseSerializer,
    ApiKeyListResponseSerializer,
    ApiKeyMetadataSerializer,
    ApiKeyRevokeResponseSerializer,
)
from lokdown.serializers.auth import (
    AdminPasskeyAuthOptionsResponseSerializer,
    DisableTwoFAResponseSerializer,
    LoginInitRequestSerializer,
    LoginSessionRequestSerializer,
    LoginTotpVerifySetupRequestSerializer,
    LoginVerifyRequestSerializer,
    Pre2FALoginResponseSerializer,
    SimpleJwtTokenPairResponseSerializer,
    StaffLoginSetupCompleteResponseSerializer,
    TokenPairResponseSerializer,
    TokenVerify2FARequestSerializer,
)
from lokdown.serializers.backup import (
    BackupCodeVerifyRequestSerializer,
    BackupCodeVerifyResponseSerializer,
)
from lokdown.serializers.models import (
    BackupCodesSerializer,
    LoginSessionSerializer,
    TwoFactorStatusResponseSerializer,
)
from lokdown.serializers.passkey import (
    PasskeyAuthOptionsRequestSerializer,
    PasskeyAuthOptionsResponseSerializer,
    PasskeyCredentialSerializer,
    PasskeyRemoveQuerySerializer,
    PasskeySetupRequestSerializer,
    PasskeySetupResponseSerializer,
    PasskeyVerifySetupRequestSerializer,
)
from lokdown.serializers.session import (
    ConfirmIdentityRequestSerializer,
    ConfirmPasskeyOptionsResponseSerializer,
    DeviceApprovalDetailsResponseSerializer,
    DeviceApprovalApproveRequestSerializer,
    DeviceApprovalLookupRequestSerializer,
    DeviceApprovalStartRequestSerializer,
    DeviceApprovalStartResponseSerializer,
    DeviceApprovalStatusRequestSerializer,
    DeviceApprovalStatusResponseSerializer,
    DeviceKeyResponseSerializer,
    DeviceKeySaveRequestSerializer,
    DeviceKeySignInRequestSerializer,
    DeviceKeySignInResponseSerializer,
    DeviceOfferAcceptRequestSerializer,
    DeviceOfferAcceptResponseSerializer,
    DeviceOfferDetailsResponseSerializer,
    DeviceOfferResponseSerializer,
    RevokeOtherSessionsResponseSerializer,
    SessionCountResponseSerializer,
    SessionListResponseSerializer,
)
from lokdown.serializers.socialauth import (
    OAuthLoginUrlResponseSerializer,
    OAuthProviderEntrySerializer,
    OAuthProviderRedirectSerializer,
    OAuthProvidersResponseSerializer,
    OAuthSessionBridgeRequestSerializer,
    OAuthSessionBridgeResponseSerializer,
)
from lokdown.serializers.totp import (
    ErrorCodeResponseSerializer,
    ErrorResponseSerializer,
    MessageResponseSerializer,
    TOTPSetupRequestSerializer,
    TOTPSetupResponseSerializer,
    TOTPVerifySetupRequestSerializer,
    TwoFactorSetupCompleteResponseSerializer,
)

# Backwards-compatible aliases
LoginInitSerializer = LoginInitRequestSerializer
LoginVerifySerializer = LoginVerifyRequestSerializer
TOTPSetupSerializer = TOTPSetupRequestSerializer
TOTPVerifySerializer = TOTPVerifySetupRequestSerializer
PasskeySetupSerializer = PasskeySetupRequestSerializer
PasskeyVerifySerializer = PasskeyVerifySetupRequestSerializer
BackupCodeSerializer = BackupCodeVerifyRequestSerializer
TwoFactorAuthSerializer = TwoFactorStatusResponseSerializer
AdminAuthOptionsResponseSerializer = AdminPasskeyAuthOptionsResponseSerializer

__all__ = [
    "AdminAuthOptionsResponseSerializer",
    "AdminPasskeyAuthOptionsResponseSerializer",
    "ApiKeyCreateRequestSerializer",
    "ApiKeyCreatedResponseSerializer",
    "ApiKeyListResponseSerializer",
    "ApiKeyMetadataSerializer",
    "ApiKeyRevokeResponseSerializer",
    "BackupCodeSerializer",
    "BackupCodeVerifyRequestSerializer",
    "BackupCodeVerifyResponseSerializer",
    "BackupCodesSerializer",
    "DisableTwoFAResponseSerializer",
    "ErrorCodeResponseSerializer",
    "ErrorResponseSerializer",
    "ConfirmIdentityRequestSerializer",
    "ConfirmPasskeyOptionsResponseSerializer",
    "DeviceApprovalDetailsResponseSerializer",
    "DeviceApprovalApproveRequestSerializer",
    "DeviceApprovalLookupRequestSerializer",
    "DeviceApprovalStartRequestSerializer",
    "DeviceApprovalStartResponseSerializer",
    "DeviceApprovalStatusRequestSerializer",
    "DeviceApprovalStatusResponseSerializer",
    "DeviceKeyResponseSerializer",
    "DeviceKeySaveRequestSerializer",
    "DeviceKeySignInRequestSerializer",
    "DeviceKeySignInResponseSerializer",
    "DeviceOfferAcceptRequestSerializer",
    "DeviceOfferAcceptResponseSerializer",
    "DeviceOfferDetailsResponseSerializer",
    "DeviceOfferResponseSerializer",
    "RevokeOtherSessionsResponseSerializer",
    "SessionCountResponseSerializer",
    "SessionListResponseSerializer",
    "LoginInitRequestSerializer",
    "LoginInitSerializer",
    "LoginSessionRequestSerializer",
    "LoginSessionSerializer",
    "LoginTotpVerifySetupRequestSerializer",
    "LoginVerifyRequestSerializer",
    "LoginVerifySerializer",
    "MessageResponseSerializer",
    "OAuthLoginUrlResponseSerializer",
    "OAuthProviderEntrySerializer",
    "OAuthProviderRedirectSerializer",
    "OAuthProvidersResponseSerializer",
    "OAuthSessionBridgeRequestSerializer",
    "OAuthSessionBridgeResponseSerializer",
    "PasskeyAuthOptionsRequestSerializer",
    "PasskeyAuthOptionsResponseSerializer",
    "PasskeyCredentialSerializer",
    "PasskeyRemoveQuerySerializer",
    "PasskeySetupRequestSerializer",
    "PasskeySetupResponseSerializer",
    "PasskeySetupSerializer",
    "PasskeyVerifySetupRequestSerializer",
    "PasskeyVerifySerializer",
    "Pre2FALoginResponseSerializer",
    "SimpleJwtTokenPairResponseSerializer",
    "StaffLoginSetupCompleteResponseSerializer",
    "TokenPairResponseSerializer",
    "TokenVerify2FARequestSerializer",
    "TOTPSetupRequestSerializer",
    "TOTPSetupResponseSerializer",
    "TOTPSetupSerializer",
    "TOTPVerifySetupRequestSerializer",
    "TOTPVerifySerializer",
    "TwoFactorAuthSerializer",
    "TwoFactorSetupCompleteResponseSerializer",
    "TwoFactorStatusResponseSerializer",
]
