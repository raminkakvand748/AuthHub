import hashlib

from django.conf import settings
from django.contrib.auth.views import PasswordResetView
from django.core.cache import cache
from django.shortcuts import redirect


def _password_reset_cache_key(kind, value):
    """
    Generate cache keys without storing raw email addresses
    or IP addresses.
    """
    digest = hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()

    return f"authhub:password-reset:{kind}:{digest}"


def _increment_password_reset_counter(key, timeout):
    """
    Increment a fixed-window counter.

    The first request creates the counter with an expiry.
    Subsequent requests increment it without resetting expiry.
    """
    if cache.add(key, 1, timeout=timeout):
        return 1

    try:
        return cache.incr(key)

    except ValueError:
        # The key may have expired between add and increment.
        if cache.add(key, 1, timeout=timeout):
            return 1

        return cache.incr(key)


def _allow_password_reset_request(email, ip_address):
    """
    Enforce independent hourly limits for email and IP,
    plus a cooldown for repeated requests to the same email.
    """

    email = email.strip().lower()
    ip_address = ip_address.strip() or "unknown"

    email_limit = settings.PASSWORD_RESET_EMAIL_MAX_REQUESTS
    ip_limit = settings.PASSWORD_RESET_IP_MAX_REQUESTS
    window = settings.PASSWORD_RESET_REQUEST_WINDOW
    cooldown = settings.PASSWORD_RESET_EMAIL_COOLDOWN

    # Hourly counters.
    email_hourly_key = _password_reset_cache_key(
        "email-hourly",
        email,
    )

    ip_hourly_key = _password_reset_cache_key(
        "ip-hourly",
        ip_address,
    )

    email_count = _increment_password_reset_counter(
        email_hourly_key,
        window,
    )

    ip_count = _increment_password_reset_counter(
        ip_hourly_key,
        window,
    )

    if email_count > email_limit or ip_count > ip_limit:
        return False

    # Per-email cooldown.
    email_cooldown_key = _password_reset_cache_key(
        "email-cooldown",
        email,
    )

    if not cache.add(
        email_cooldown_key,
        True,
        timeout=cooldown,
    ):
        return False

    return True


class RateLimitedPasswordResetView(PasswordResetView):

    def form_valid(self, form):

        email = form.cleaned_data["email"]

        ip_address = (
            self.request.META.get("REMOTE_ADDR") or "unknown"
        )

        allowed = _allow_password_reset_request(
            email,
            ip_address,
        )

        if not allowed:
            # Return the same confirmation page as a normal request.
            # Do not reveal that the request was rate-limited.
            return redirect(self.get_success_url())

        return super().form_valid(form)