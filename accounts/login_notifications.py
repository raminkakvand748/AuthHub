import ipaddress
import logging

from django.conf import settings
from django.core.mail import send_mail
from django.urls import reverse
from django.utils import timezone

from .models import LoginAttempt


logger = logging.getLogger(__name__)


def send_new_ip_login_notification(request, user):

    # Validate the connection IP address.
    raw_ip = request.META.get("REMOTE_ADDR")

    try:
        ip_address = str(
            ipaddress.ip_address(raw_ip)
        )

    except (ValueError, TypeError):
        return False

    # We cannot send a notification without an email address.
    email = (user.email or "").strip()

    if not email:
        return False

    # Check whether this account has successfully logged in
    # from this IP address before.
    previously_seen = LoginAttempt.objects.filter(
        user=user,
        ip_address=ip_address,
        result=LoginAttempt.Result.SUCCESS,
    ).exists()

    if previously_seen:
        return False

    login_time = timezone.localtime()

    user_agent = (
        request.META.get("HTTP_USER_AGENT", "")
        or "Not provided"
    )[:512]

    password_reset_url = request.build_absolute_uri(
        reverse("password_reset")
    )

    subject = "New sign-in detected on your AuthHub account"

    message = f"""
Hello {user.username},

A successful sign-in to your AuthHub account was detected
from an IP address that has not previously been used
successfully with your account.

Login details:

Account: {user.username}
IP address: {ip_address}
Date and time: {login_time.strftime("%Y-%m-%d %H:%M:%S %Z")}
Browser / device: {user_agent}

If this was you, no action is necessary.

If you do not recognize this activity, we recommend
resetting your password immediately:

{password_reset_url}

Please remember that an unfamiliar IP address does not
necessarily mean your account has been compromised.
Your IP address may change when using a different network.

Regards,
AuthHub Security
"""

    try:

        sent_count = send_mail(
            subject,
            message,
            settings.DEFAULT_FROM_EMAIL,
            [email],
            fail_silently=False,
        )

        if sent_count == 0:

            logger.error(
                "New-IP login notification was not sent "
                "for user ID %s.",
                user.pk,
            )

            return False

        return True

    except Exception:

        # Email delivery failure must never prevent login.
        logger.exception(
            "Failed to send new-IP login notification "
            "for user ID %s.",
            user.pk,
        )

        return False