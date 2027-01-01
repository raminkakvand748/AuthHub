
import hashlib
import ipaddress

from django.contrib.auth import logout
from django.utils import timezone

from .models import UserSession


def _hash_session_key(session_key):
    """
    Hash the Django session key before storing or querying it.
    """

    return hashlib.sha256(
        session_key.encode("utf-8")
    ).hexdigest()


def _get_client_ip(request):
    """
    Get the client's IP address from REMOTE_ADDR.

    We deliberately do not trust X-Forwarded-For because it
    can be spoofed unless a trusted proxy is configured.
    """

    raw_ip = request.META.get("REMOTE_ADDR", "").strip()

    if not raw_ip:
        return None

    try:
        return str(ipaddress.ip_address(raw_ip))

    except ValueError:
        return None


class UserSessionMiddleware:
    """
    Automatically tracks authenticated Django sessions.

    Responsibilities:
    - Detect previously revoked sessions.
    - Register new authenticated sessions.
    - Update session activity and device information.
    - Mark sessions revoked after logout or session-key rotation.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):

        # Remember the authenticated session before the view runs.
        previous_user_id = None
        previous_session_key = request.session.session_key

        if request.user.is_authenticated:
            previous_user_id = request.user.pk

        previous_session_hash = None

        if previous_user_id and previous_session_key:
            previous_session_hash = _hash_session_key(
                previous_session_key
            )

        # Reject an already-revoked session before executing the view.
        self._reject_revoked_session(request)

        response = self.get_response(request)

        # A logout or session-key rotation invalidates the old record.
        self._revoke_previous_session_if_needed(
            request,
            previous_user_id,
            previous_session_key,
            previous_session_hash,
        )

        # Register or update the current authenticated session.
        self._track_authenticated_session(request)

        return response

    def _reject_revoked_session(self, request):

        if not request.user.is_authenticated:
            return

        session_key = request.session.session_key

        if not session_key:
            return

        session_key_hash = _hash_session_key(session_key)

        session_record = UserSession.objects.filter(
            session_key_hash=session_key_hash
        ).only(
            "user_id",
            "revoked_at",
        ).first()

        if session_record is None:
            return

        # A revoked session or a session belonging to another
        # account must not remain authenticated.
        if (
            session_record.user_id != request.user.pk
            or session_record.revoked_at is not None
        ):
            logout(request)

    def _revoke_previous_session_if_needed(
        self,
        request,
        previous_user_id,
        previous_session_key,
        previous_session_hash,
    ):

        if not previous_user_id or not previous_session_hash:
            return

        current_user = request.user
        current_session_key = request.session.session_key

        # The original session is no longer the current authenticated
        # session if the user logged out, changed accounts, or Django
        # rotated the session key.
        session_changed = (
            not current_user.is_authenticated
            or current_user.pk != previous_user_id
            or current_session_key != previous_session_key
        )

        if not session_changed:
            return

        UserSession.objects.filter(
            user_id=previous_user_id,
            session_key_hash=previous_session_hash,
            revoked_at__isnull=True,
        ).update(
            revoked_at=timezone.now()
        )

    def _track_authenticated_session(self, request):

        if not request.user.is_authenticated:
            return

        session_key = request.session.session_key

        # Save the session if an authenticated request has no key yet.
        if not session_key:
            request.session.save()
            session_key = request.session.session_key

        if not session_key:
            return

        session_key_hash = _hash_session_key(session_key)

        ip_address = _get_client_ip(request)

        user_agent = request.META.get(
            "HTTP_USER_AGENT",
            "",
        )[:512]

        session_record, created = UserSession.objects.get_or_create(
            session_key_hash=session_key_hash,
            defaults={
                "user": request.user,
                "ip_address": ip_address,
                "user_agent": user_agent,
            },
        )

        # Update only if this session still belongs to the same user
        # and has not been revoked.
        updated = UserSession.objects.filter(
            pk=session_record.pk,
            user=request.user,
            revoked_at__isnull=True,
        ).update(
            ip_address=ip_address,
            user_agent=user_agent,
            last_activity_at=timezone.now(),
        )

        # A zero update count means the record is revoked or belongs
        # to another account. Do not allow this request to stay logged in.
        if updated == 0:
            logout(request)
