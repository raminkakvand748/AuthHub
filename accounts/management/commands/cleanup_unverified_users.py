from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from accounts.services import (
    expired_unverified_users,
    delete_expired_unverified_users,
)


class Command(BaseCommand):

    help = "Remove expired unverified user accounts."

    def add_arguments(self, parser):

        parser.add_argument(
            "--days",
            type=int,
            default=settings.UNVERIFIED_ACCOUNT_MAX_AGE_DAYS
        )

        parser.add_argument(
            "--delete",
            action="store_true",
            help="Actually delete accounts instead of previewing."
        )

    def handle(self, *args, **options):

        days = options["days"]

        if days < 1:
            raise CommandError("--days must be at least 1.")

        User = get_user_model()

        candidates = expired_unverified_users(days=days)

        count = candidates.count()

        if count == 0:

            self.stdout.write(
                self.style.SUCCESS(
                    "No expired unverified accounts found."
                )
            )

            return

        self.stdout.write(
            f"Found {count} expired account(s):"
        )

        for user in candidates.iterator():

            self.stdout.write(
                f"{user.pk} | {user.username} | "
                f"{user.email} | "
                f"{user.email_verification_started_at}"
            )

        if not options["delete"]:

            self.stdout.write(
                self.style.WARNING(
                    "DRY RUN: No accounts were deleted."
                )
            )

            self.stdout.write(
                "Use --delete to perform cleanup."
            )

            return

        deleted_total, deleted_details = (
            delete_expired_unverified_users(days=days)
        )

        deleted_users = deleted_details.get(
            User._meta.label,
            0
        )

        self.stdout.write(
            self.style.SUCCESS(
                f"Deleted {deleted_users} users and "
                f"{deleted_total - deleted_users} related objects."
            )
        )