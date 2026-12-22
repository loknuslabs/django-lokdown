"""Keep session records in step with Django sign-ins, sign-outs, and password changes."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import get_hasher, identify_hasher
from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.db.models.signals import post_save, pre_save

from lokdown.helpers.user_session_helper import end_browser_session, handle_credential_change, track_browser_sign_in


def _is_hash_upgrade(user, old_hash: str, update_fields) -> bool:
    """
    True when Django re-hashed the same password with newer settings during sign-in.

    Django does this by saving only ``password`` with no pending raw password, for a stored hash
    its preferred hasher considers outdated. Users must not be signed out everywhere for that.
    """
    if getattr(user, "_password", None) is not None or set(update_fields or ()) != {"password"}:
        return False
    try:
        old_hasher = identify_hasher(old_hash)
    except ValueError:
        return False
    preferred = get_hasher("default")
    return old_hasher.algorithm != preferred.algorithm or preferred.must_update(old_hash)


def remember_old_password(sender, instance, raw=False, update_fields=None, **kwargs) -> None:
    instance._lokdown_old_password = None
    if raw or not instance.pk or (update_fields is not None and "password" not in update_fields):
        return
    instance._lokdown_old_password = sender.objects.filter(pk=instance.pk).values_list("password", flat=True).first()


def revoke_on_password_change(sender, instance, created=False, update_fields=None, **kwargs) -> None:
    old_hash = getattr(instance, "_lokdown_old_password", None)
    instance._lokdown_old_password = None
    if created or old_hash is None or old_hash == instance.password:
        return
    if not _is_hash_upgrade(instance, old_hash, update_fields):
        handle_credential_change(instance)


def connect_signals() -> None:
    user_model = get_user_model()
    pre_save.connect(remember_old_password, sender=user_model, dispatch_uid="lokdown.remember_old_password")
    post_save.connect(revoke_on_password_change, sender=user_model, dispatch_uid="lokdown.revoke_on_password_change")
    user_logged_in.connect(track_browser_sign_in, dispatch_uid="lokdown.track_browser_sign_in")
    user_logged_out.connect(end_browser_session, dispatch_uid="lokdown.end_browser_session")
