import hashlib
import ipaddress
import logging
import unicodedata

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login
from django.contrib.auth.forms import AuthenticationForm
from django.core.cache import cache
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from .login_notifications import send_new_ip_login_notification
from .models import LoginAttempt


logger = logging.getLogger(__name__)


GENERIC_LOGIN_ERROR = (
    "Unable to log in with the credentials provided."
)


class SecureAuthenticationForm(AuthenticationForm):

    error_messages = {
        **AuthenticationForm.error_messages,
        "invalid_login": GENERIC_LOGIN_ERROR,
        "inactive": GENERIC_LOGIN_ERROR,
    }


def _login_cache_key(kind, value):

    digest = hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()

    return f"authhub:login-security:{kind}:{digest}"


def _get_login_keys(username, ip_address):

    normalized_username = unicodedata.normalize(
        "NFKC",
        username.strip(),
    ).casefold()

    pair_value = f"{normalized_username}\x00{ip_address}"

    identifier_ip_key = _login_cache_key(
        "identifier-ip",
        pair_value,
    )

    ip_key = _login_cache_key(
        "ip",
        ip_address,
    )

    return identifier_ip_key, ip_key


def _increment_login_counter(key):

    window = settings.LOGIN_FAILURE_WINDOW

    if cache.add(key, 1, timeout=window):
        return 1

    try:
        return cache.incr(key)

    except ValueError:

        if cache.add(key, 1, timeout=window):
            return 1

        return cache.incr(key)


def _is_login_throttled(identifier_ip_key, ip_key):

    identifier_limit = (
        settings.LOGIN_FAILURES_PER_IDENTIFIER_IP
    )

    ip_limit = settings.LOGIN_FAILURES_PER_IP

    identifier_count = cache.get(
        identifier_ip_key,
        0,
    )

    ip_count = cache.get(
        ip_key,
        0,
    )

    return (
        identifier_count >= identifier_limit
        or ip_count >= ip_limit
    )


def _record_failed_login(identifier_ip_key, ip_key):

    _increment_login_counter(identifier_ip_key)
    _increment_login_counter(ip_key)


def _get_attempt_ip(request):

    raw_ip = request.META.get("REMOTE_ADDR")

    if not raw_ip:
        return None

    try:
        return str(ipaddress.ip_address(raw_ip))

    except ValueError:
        return None


def _find_user_for_audit(username):

    if not username:
        return None

    User = get_user_model()

    try:
        return User._default_manager.get_by_natural_key(
            username
        )

    except User.DoesNotExist:
        return None


def _record_login_attempt(request, username, result, user=None):

    try:

        LoginAttempt.objects.create(
            user=user,
            attempted_username=(username or "")[:150],
            ip_address=_get_attempt_ip(request),
            user_agent=request.META.get(
                "HTTP_USER_AGENT",
                "",
            )[:512],
            result=result,
        )

    except Exception:

        logger.exception(
            "Failed to record a login attempt."
        )


@require_http_methods(["GET", "POST"])
def secure_login_view(request):

    if request.user.is_authenticated:
        return redirect("home")

    if request.method == "POST":

        username = request.POST.get(
            "username",
            "",
        ).strip()

        password = request.POST.get(
            "password",
            "",
        )

        form = SecureAuthenticationForm(
            request,
            data=request.POST,
        )

        if username and password:

            ip_address = (
                request.META.get("REMOTE_ADDR")
                or "unknown"
            )

            identifier_ip_key, ip_key = _get_login_keys(
                username,
                ip_address,
            )

            if _is_login_throttled(
                identifier_ip_key,
                ip_key,
            ):

                form.add_error(
                    None,
                    GENERIC_LOGIN_ERROR,
                )

                _record_login_attempt(
                    request,
                    username,
                    LoginAttempt.Result.BLOCKED,
                    user=_find_user_for_audit(username),
                )

            elif form.is_valid():

                user = form.get_user()

                # Clear the failure counter for this
                # username/IP combination.
                cache.delete(identifier_ip_key)

                login(request, user)

                # Notify the user if this IP has never
                # previously been used successfully.
                send_new_ip_login_notification(
                    request,
                    user,
                )

                _record_login_attempt(
                    request,
                    username,
                    LoginAttempt.Result.SUCCESS,
                    user=user,
                )

                messages.success(
                    request,
                    f"Welcome back, {user.username}!",
                )

                return redirect("home")

            else:

                _record_failed_login(
                    identifier_ip_key,
                    ip_key,
                )

                _record_login_attempt(
                    request,
                    username,
                    LoginAttempt.Result.FAILED,
                    user=_find_user_for_audit(username),
                )

        else:

            form.is_valid()

    else:

        form = SecureAuthenticationForm(request)

    return render(
        request,
        "accounts/login.html",
        {
            "form": form,
        },
    )