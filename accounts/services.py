from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import Q
from django.utils import timezone


def expired_unverified_users(
    *,
    days=None,
    username=None,
    email=None
):

    User = get_user_model()

    if days is None:
        days = settings.UNVERIFIED_ACCOUNT_MAX_AGE_DAYS

    if days < 1:
        raise ValueError("Expiration period must be at least one day.")

    cutoff = timezone.now() - timedelta(days=days)

    users = User.objects.filter(
        is_active=False,
        email_verification_started_at__isnull=False,
        email_verification_started_at__lt=cutoff,
    )

    # When identifiers are supplied, only find accounts
    # that conflict with the registration attempt.
    if username is not None or email is not None:

        identifier_filter = Q()
        has_identifier = False

        if username:
            identifier_filter |= Q(username=username.strip())
            has_identifier = True

        if email:
            identifier_filter |= Q(email__iexact=email.strip())
            has_identifier = True

        if not has_identifier:
            return users.none()

        users = users.filter(identifier_filter)

    return users.order_by("email_verification_started_at")


def delete_expired_unverified_users(
    *,
    days=None,
    username=None,
    email=None
):

    User = get_user_model()

    with transaction.atomic():

        expired_ids = list(
            expired_unverified_users(
                days=days,
                username=username,
                email=email
            )
            .select_for_update()
            .values_list("pk", flat=True)
        )

        if not expired_ids:
            return 0, {}

        return User.objects.filter(
            pk__in=expired_ids
        ).delete()