"""How the current Django session was signed in."""

from typing import Any

# allauth appends one record per sign-in here. It has no name for "the last one", and the key is part of its public
# ``allauth.account.authentication`` module, which cannot be imported when allauth is not installed.
_RECORDS = "account_authentication_methods"


def signed_in_by_provider(request: Any) -> bool:
    """Whether the last sign-in of this session came from a social provider, not from a password."""
    session = getattr(request, "session", None)
    records = (session.get(_RECORDS) if session is not None else None) or []
    last = records[-1] if records else None
    return isinstance(last, dict) and last.get("method") == "socialaccount"
