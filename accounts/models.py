
from django.db import models
from django.contrib.auth.models import AbstractUser
from django.conf import settings
from django.db.models import Q
from django.db.models.functions import Lower
from django.utils import timezone


class User(AbstractUser):

    email_verification_started_at = models.DateTimeField(
        null=True,
        blank=True
    )

    pending_email = models.EmailField(
        max_length=254,
        blank=True,
        default="",
    )

    email_change_requested_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    class Meta(AbstractUser.Meta):

        constraints = [
            models.UniqueConstraint(
                Lower("email"),
                condition=~Q(email=""),
                name="acct_user_email_ci_uniq"
            ),
            models.UniqueConstraint(
                Lower("pending_email"),
                condition=~Q(pending_email=""),
                name="acct_user_pending_email_ci_uniq"
            ),
        ]


class Profile(models.Model):

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="profile",
    )

    display_name = models.CharField(
        max_length=80,
        blank=True,
    )

    bio = models.TextField(
        blank=True
    )

    def __str__(self):
        return f"Profile for {self.user.get_username()}"


class Notification(models.Model):

    recipient = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="notifications",
    )

    message = models.CharField(max_length=50)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Notification for {self.recipient.get_username()}"


class Team(models.Model):

    name = models.CharField(max_length=100)

    members = models.ManyToManyField(
        to=settings.AUTH_USER_MODEL,
        related_name="teams",
        blank=True,
    )

    def __str__(self):
        return self.name


class LoginAttempt(models.Model):

    class Result(models.TextChoices):
        SUCCESS = "SUCCESS", "Successful"
        FAILED = "FAILED", "Failed"
        BLOCKED = "BLOCKED", "Rate limited"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="login_attempts",
    )

    attempted_username = models.CharField(
        max_length=150,
        blank=True,
        db_index=True,
    )

    ip_address = models.GenericIPAddressField(
        null=True,
        blank=True,
        db_index=True,
    )

    user_agent = models.CharField(
        max_length=512,
        blank=True,
    )

    result = models.CharField(
        max_length=10,
        choices=Result.choices,
        db_index=True,
    )

    created_at = models.DateTimeField(
        auto_now_add=True,
        db_index=True,
    )

    class Meta:
        ordering = ["-created_at"]

        verbose_name = "Login attempt"
        verbose_name_plural = "Login attempts"

    def __str__(self):
        return (
            f"{self.attempted_username} - "
            f"{self.get_result_display()} - "
            f"{self.created_at}"
        )


class UserSession(models.Model):
    """
    Tracks an authenticated Django session.

    We store a SHA-256 hash of the Django session key rather
    than storing the raw session key itself.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="sessions",
    )

    session_key_hash = models.CharField(
        max_length=64,
        unique=True,
        editable=False,
        help_text="SHA-256 hash of the Django session key.",
    )

    ip_address = models.GenericIPAddressField(
        null=True,
        blank=True,
    )

    user_agent = models.CharField(
        max_length=512,
        blank=True,
    )

    created_at = models.DateTimeField(
        auto_now_add=True,
    )

    last_activity_at = models.DateTimeField(
        default=timezone.now,
    )

    revoked_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    class Meta:
        ordering = ["-last_activity_at"]

        indexes = [
            models.Index(
                fields=["user", "revoked_at"],
                name="acct_sess_user_rev_idx",
            ),
        ]

        verbose_name = "User session"
        verbose_name_plural = "User sessions"

    def __str__(self):
        status = "Active" if self.revoked_at is None else "Revoked"

        return (
            f"{self.user.get_username()} - "
            f"{status} - "
            f"{self.last_activity_at}"
        )

    @property
    def is_active(self):
        return self.revoked_at is None
