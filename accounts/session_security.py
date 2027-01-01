
import hashlib

from django.contrib.auth.views import (
    PasswordChangeView,
    PasswordResetConfirmView,
)
from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from .models import UserSession


def _hash_session_key(session_key):
    """
    Generate the SHA-256 hash used by UserSession.
    """

    return hashlib.sha256(
        session_key.encode("utf-8")
    ).hexdigest()


def revoke_user_sessions(user, except_session_key=None):
    """
    Revoke all tracked sessions belonging to a user.

    When except_session_key is supplied, that session is preserved.
    This is used during an authenticated password change so the
    current browser can remain logged in.

    Both the UserSession tracking records and the actual Django
    database sessions are updated.
    """

    preserved_hash = None

    if except_session_key:
        preserved_hash = _hash_session_key(
            except_session_key
        )

    now = timezone.now()

    with transaction.atomic():

        active_records = list(
            UserSession.objects.select_for_update().filter(
                user=user,
                revoked_at__isnull=True,
            )
        )

        records_to_revoke = [
            record
            for record in active_records
            if record.session_key_hash != preserved_hash
        ]

        if not records_to_revoke:
            return 0

        record_ids = [
            record.pk
            for record in records_to_revoke
        ]

        session_hashes = {
            record.session_key_hash
            for record in records_to_revoke
        }

        # Identify the actual Django sessions, including expired
        # session rows that may still be in the database.
        session_keys_to_delete = []

        for session_key in Session.objects.values_list(
            "session_key",
            flat=True,
        ).iterator():

            if _hash_session_key(session_key) in session_hashes:
                session_keys_to_delete.append(session_key)

        # Mark the tracking records as revoked.
        UserSession.objects.filter(
            pk__in=record_ids,
            user=user,
            revoked_at__isnull=True,
        ).update(
            revoked_at=now
        )

        # Delete the corresponding Django sessions.
        if session_keys_to_delete:

            Session.objects.filter(
                session_key__in=session_keys_to_delete
            ).delete()

    return len(records_to_revoke)


class SessionAwarePasswordChangeView(PasswordChangeView):
    """
    Preserve the current browser while revoking all other sessions.
    """

    def form_valid(self, form):

        response = super().form_valid(form)

        # Django has already changed the password and rotated
        # the current session key using update_session_auth_hash().
        current_session_key = self.request.session.session_key

        revoke_user_sessions(
            form.user,
            except_session_key=current_session_key,
        )

        return response


class SessionAwarePasswordResetConfirmView(PasswordResetConfirmView):
    """
    Revoke every existing session after a successful password reset.
    """

    def form_valid(self, form):

        user = self.user

        response = super().form_valid(form)

        revoke_user_sessions(user)

        return response
