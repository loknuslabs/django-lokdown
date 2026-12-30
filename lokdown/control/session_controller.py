from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from lokdown.helpers.device_key_helper import list_saved_devices
from lokdown.helpers.fresh_check_helper import session_required_response
from lokdown.helpers.remember_device_helper import forget_device, list_remembered_devices
from lokdown.helpers.user_session_helper import (
    count_active_sessions,
    get_current_session,
    list_active_sessions,
    revoke_all_sessions,
    revoke_session,
)
from lokdown.serializers import (
    ErrorCodeResponseSerializer,
    ErrorResponseSerializer,
    MessageResponseSerializer,
    RevokeOtherSessionsResponseSerializer,
    SessionCountResponseSerializer,
    SessionListResponseSerializer,
)


def _not_found(what: str) -> Response:
    return Response(ErrorResponseSerializer({"error": f"{what} not found"}).data, status=status.HTTP_404_NOT_FOUND)


@extend_schema(
    summary="List your signed-in sessions and remembered devices",
    tags=["Sessions"],
    responses={200: SessionListResponseSerializer},
)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_sessions(request):
    sessions = list_active_sessions(request.user)
    payload = {
        "count": len(sessions),
        "sessions": sessions,
        "remembered_devices": list_saved_devices(request.user) + list_remembered_devices(request.user),
    }
    context = {"current_session": get_current_session(request)}
    return Response(SessionListResponseSerializer(payload, context=context).data)


@extend_schema(
    summary="Count your signed-in sessions", tags=["Sessions"], responses={200: SessionCountResponseSerializer}
)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def session_count(request):
    return Response(SessionCountResponseSerializer({"count": count_active_sessions(request.user)}).data)


@extend_schema(
    summary="Sign out one session",
    description="Also forgets that session's remembered device. Revoking the current session signs you out.",
    tags=["Sessions"],
    responses={200: MessageResponseSerializer, 403: ErrorCodeResponseSerializer, 404: ErrorResponseSerializer},
)
@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
def revoke_one_session(request, session_id):
    if get_current_session(request) is None:
        return session_required_response()
    if not revoke_session(request.user, session_id):
        return _not_found("Session")
    return Response(MessageResponseSerializer({"message": "Session revoked"}).data)


@extend_schema(
    summary="Sign out every other session",
    tags=["Sessions"],
    request=None,
    responses={200: RevokeOtherSessionsResponseSerializer, 403: ErrorCodeResponseSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def revoke_other_sessions(request):
    current = get_current_session(request)
    if current is None:
        return session_required_response()
    revoked = revoke_all_sessions(request.user, keep=current)
    return Response(
        RevokeOtherSessionsResponseSerializer({"message": "Other sessions revoked", "revoked": revoked}).data
    )


@extend_schema(
    summary="Forget a remembered device",
    description=(
        "The device stays signed in but needs two-factor at its next sign-in. One that `signs_in` with a key "
        "is signed out as well, unless it is the device making this request."
    ),
    tags=["Sessions"],
    responses={200: MessageResponseSerializer, 403: ErrorCodeResponseSerializer, 404: ErrorResponseSerializer},
)
@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
def forget_remembered_device(request, device_id: int):
    current = get_current_session(request)
    if current is None:
        return session_required_response()
    if not forget_device(request.user, device_id, keep_session=current):
        return _not_found("Remembered device")
    return Response(MessageResponseSerializer({"message": "Device forgotten"}).data)
