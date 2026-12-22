"""Django middleware that keeps browser sign-ins in step with their session records."""

from __future__ import annotations

from django.conf import settings
from django.contrib.auth import SESSION_KEY, logout
from rest_framework_simplejwt.exceptions import TokenError

from lokdown.helpers.user_session_helper import resolve_browser_session, touch_session


class UserSessionMiddleware:
    """
    Sign out browsers whose session was revoked. Place it after ``AuthenticationMiddleware``.

    Revoking already deletes the Django session, but Django moves a session to a new key when a
    user changes their own password, and the moved one would otherwise keep working unseen.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Without the cookie there is nothing to check, and reading the session would add "Vary: Cookie".
        if settings.SESSION_COOKIE_NAME not in request.COOKIES or not request.user.is_authenticated:
            return self.get_response(request)

        user = request.user
        session = self._resolve_or_sign_out(request, user)
        if session is None:
            return self.get_response(request)
        touch_session(session)
        key = request.session.session_key

        response = self.get_response(request)
        if request.session.session_key != key and request.session.get(SESSION_KEY) == str(user.pk):
            self._resolve_or_sign_out(request, user)
        return response

    @staticmethod
    def _resolve_or_sign_out(request, user):
        try:
            return resolve_browser_session(request, user)
        except TokenError:
            logout(request)
            return None
