
import hashlib

from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import UserSession


def _hash_session_key(session_key):
    """
    Generate the SHA-256 hash used by UserSessionMiddleware.
    """

    return hashlib.sha256(
        session_key.encode("utf-8")
    ).hexdigest()


def _get_live_session_keys_by_hash():
    """
    Return a mapping of session-key hashes to their original keys.

    Only sessions that have not expired are included.
    Raw keys are used internally and never exposed to templates.
    """

    live_session_keys = Session.objects.filter(
        expire_date__gt=timezone.now()
    ).values_list(
        "session_key",
        flat=True,
    )

    return {
        _hash_session_key(session_key): session_key
        for session_key in live_session_keys
    }


@login_required(login_url="login")
def active_sessions(request):

    current_session_key = request.session.session_key

    current_session_hash = None

    if current_session_key:
        current_session_hash = _hash_session_key(
            current_session_key
        )

    live_session_hashes = set(
        _get_live_session_keys_by_hash()
    )

    sessions = list(
        UserSession.objects.filter(
            user=request.user,
            revoked_at__isnull=True,
            session_key_hash__in=live_session_hashes,
        ).order_by(
            "-last_activity_at"
        )
    )

    for session_record in sessions:

        session_record.is_current = (
            session_record.session_key_hash
            == current_session_hash
        )

    return render(
        request,
        "accounts/active_sessions.html",
        {
            "sessions": sessions,
            "active_session_count": len(sessions),
        },
    )


@require_POST
@login_required(login_url="login")
def revoke_session(request, session_id):

    session_record = get_object_or_404(
        UserSession,
        pk=session_id,
        user=request.user,
        revoked_at__isnull=True,
    )

    current_session_key = request.session.session_key

    current_session_hash = None

    if current_session_key:
        current_session_hash = _hash_session_key(
            current_session_key
        )

    if session_record.session_key_hash == current_session_hash:

        messages.warning(
            request,
            "You cannot revoke your current session here. "
            "Use the Logout button to sign out of this device.",
        )

        return redirect("active_sessions")

    live_sessions = _get_live_session_keys_by_hash()

    django_session_key = live_sessions.get(
        session_record.session_key_hash
    )

    now = timezone.now()

    with transaction.atomic():

        updated_count = UserSession.objects.filter(
            pk=session_record.pk,
            user=request.user,
            revoked_at__isnull=True,
        ).update(
            revoked_at=now
        )

        if updated_count and django_session_key:

            Session.objects.filter(
                session_key=django_session_key
            ).delete()

    if updated_count:

        if django_session_key:

            messages.success(
                request,
                "The selected device has been signed out.",
            )

        else:

            messages.info(
                request,
                "That session had already expired or was no longer "
                "available. Its tracking record has been closed.",
            )

    else:

        messages.info(
            request,
            "That session was already revoked.",
        )

    return redirect("active_sessions")


@require_POST
@login_required(login_url="login")
def revoke_all_sessions(request):

    now = timezone.now()

    with transaction.atomic():

        # Lock this user's active session records so concurrent
        # revocation requests cannot independently process them.
        active_records = list(
            UserSession.objects.select_for_update().filter(
                user=request.user,
                revoked_at__isnull=True,
            )
        )

        record_ids = [
            record.pk
            for record in active_records
        ]

        session_hashes = {
            record.session_key_hash
            for record in active_records
        }

        # Find the actual Django sessions corresponding to these
        # tracking records.
        live_sessions = _get_live_session_keys_by_hash()

        django_session_keys = [
            live_sessions[session_hash]
            for session_hash in session_hashes
            if session_hash in live_sessions
        ]

        # Mark all of this user's tracked sessions as revoked,
        # including records whose Django sessions already expired.
        UserSession.objects.filter(
            pk__in=record_ids,
            user=request.user,
            revoked_at__isnull=True,
        ).update(
            revoked_at=now
        )

        # Delete the corresponding real Django sessions.
        if django_session_keys:

            Session.objects.filter(
                session_key__in=django_session_keys
            ).delete()

    # This also logs out the browser making the current request.
    logout(request)

    messages.success(
        request,
        "You have been logged out of all devices.",
    )

    return redirect("login")
