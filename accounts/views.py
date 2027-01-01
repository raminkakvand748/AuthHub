import hashlib
import logging
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import (
    get_user_model,
    login,
    logout,
)
from django.contrib.auth.decorators import (
    login_required,
    permission_required,
)
from django.contrib.auth.forms import AuthenticationForm
from django.core import signing
from django.core.cache import cache
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.shortcuts import (
    get_object_or_404,
    redirect,
    render,
)
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST

from .forms import (
    MessageForm,
    ProfileForm,
    RegisterForm,
    ResendVerificationForm,
)
from .models import Notification, Profile
from .services import delete_expired_unverified_users


logger = logging.getLogger(__name__)

def _resend_cache_key(kind, value):
    """
    Generate a cache key without storing raw email addresses
    or IP addresses in the cache key.
    """
    digest = hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()

    return f"authhub:verification-resend:{kind}:{digest}"


def _increment_rate_limit_counter(key, timeout):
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
        # The key may have expired between the add and increment.
        if cache.add(key, 1, timeout=timeout):
            return 1

        return cache.incr(key)


def _allow_verification_resend(email, ip_address):
    """
    Enforce hourly limits and cooldowns independently
    for the email address and IP address.
    """

    cooldown = settings.EMAIL_VERIFICATION_RESEND_COOLDOWN
    max_resends = settings.EMAIL_VERIFICATION_MAX_RESENDS
    window = settings.EMAIL_VERIFICATION_RESEND_WINDOW

    # Hourly counters.
    email_hourly_key = _resend_cache_key(
        "email-hourly",
        email
    )

    ip_hourly_key = _resend_cache_key(
        "ip-hourly",
        ip_address
    )

    email_count = _increment_rate_limit_counter(
        email_hourly_key,
        window
    )

    ip_count = _increment_rate_limit_counter(
        ip_hourly_key,
        window
    )

    if email_count > max_resends or ip_count > max_resends:
        return False

    # Cooldown checks.
    email_cooldown_key = _resend_cache_key(
        "email-cooldown",
        email
    )

    ip_cooldown_key = _resend_cache_key(
        "ip-cooldown",
        ip_address
    )

    # Reserve the email cooldown first.
    if not cache.add(
        email_cooldown_key,
        True,
        timeout=cooldown
    ):
        return False

    # Then reserve the IP cooldown.
    if not cache.add(
        ip_cooldown_key,
        True,
        timeout=cooldown
    ):
        cache.delete(email_cooldown_key)
        return False

    return True

def home(request):
    context = {
        "page_title": "AuthHub Homepage",

        "features": [
            "User registration",
            "Login",
            "Email verification",
            "Password recovery",
        ],
    }

    return render(request, "accounts/home.html", context)


def hello(request):
    return render(request, "accounts/hello.html")


def message(request):

    submitted = False
    username = ""
    user_message = ""
    user_rate = ""

    if request.method == "POST":

        form = MessageForm(request.POST)

        if form.is_valid():

            username = form.cleaned_data["username"]
            user_message = form.cleaned_data["message"]
            user_rate = form.cleaned_data["rate"]

            submitted = True

            form = MessageForm()

    else:
        form = MessageForm()

    context = {
        "form": form,
        "username": username,
        "message": user_message,
        "submitted": submitted,
        "rate": user_rate
    }

    return render(request, "accounts/message.html", context)

def register(request):

    if request.method == "POST":

        username = request.POST.get(
            "username", ""
        ).strip()

        email = request.POST.get(
            "email", ""
        ).strip().lower()

        # Remove expired unverified accounts that block
        # the submitted username or email.
        delete_expired_unverified_users(
            username=username,
            email=email
        )

        form = RegisterForm(request.POST)

        if form.is_valid():

            try:

                with transaction.atomic():

                    user = form.save(commit=False)

                    user.is_active = False

                    user.email_verification_started_at = timezone.now()

                    user.save()

                    Profile.objects.get_or_create(
                        user=user
                    )

            except IntegrityError:

                form.add_error(
                    None,
                    "This username or email address was just registered. Please try again."
                )

            else:

                token = signing.dumps(
                    {
                        "user_id": user.pk,
                        "email": user.email
                    },
                    salt="accounts.email-verification"
                )

                verification_path = reverse(
                    "verify_email",
                    kwargs={"token": token}
                )

                verification_url = request.build_absolute_uri(
                    verification_path
                )

                subject = "Verify your AuthHub email address"

                message = f"""
Hello {user.username},

Thank you for registering with AuthHub!

Please verify your email address using this link:

{verification_url}

This link expires in 24 hours.

If you did not create this account, you can ignore this email.
"""

                email_sent = False

                try:

                    sent_count = send_mail(
                        subject,
                        message,
                        settings.DEFAULT_FROM_EMAIL,
                        [user.email],
                        fail_silently=False
                    )

                    email_sent = sent_count > 0

                    if not email_sent:
                        logger.error(
                            "Initial verification email was not sent "
                            "for user ID %s. send_mail returned %s.",
                            user.pk,
                            sent_count,
                        )

                except Exception:

                    logger.exception(
                        "Failed to send initial verification email "
                        "for user ID %s.",
                        user.pk,
                    )

                return render(
                    request,
                    "accounts/verification_sent.html",
                    {
                        "email": user.email,
                        "email_sent": email_sent,
                    }
                )

    else:

        form = RegisterForm()

    return render(
        request,
        "accounts/register.html",
        {"form": form}
    )

def verify_email(request, token):

    User = get_user_model()

    # First validate the signature without checking its age.
    # This lets us determine whether the account reservation
    # has expired before deciding which action to display.
    try:

        data = signing.loads(
            token,
            salt="accounts.email-verification"
        )

        user = User.objects.get(
            pk=data["user_id"],
            email=data["email"]
        )

    except (
        signing.BadSignature,
        User.DoesNotExist,
        KeyError,
        TypeError,
        ValueError
    ):

        return render(
            request,
            "accounts/email_verification_result.html",
            {
                "verified": False,
                "message": "This verification link is invalid."
            },
            status=400
        )

    if user.is_active:

        return render(
            request,
            "accounts/email_verification_result.html",
            {
                "verified": True,
                "message": "This email address has already been verified."
            }
        )

    if user.email_verification_started_at is None:

        return render(
            request,
            "accounts/email_verification_result.html",
            {
                "verified": False,
                "message": "This account is not awaiting email verification."
            },
            status=400
        )

    # Check the seven-day account reservation first.
    cutoff = timezone.now() - timedelta(
        days=settings.UNVERIFIED_ACCOUNT_MAX_AGE_DAYS
    )

    if user.email_verification_started_at < cutoff:

        return render(
            request,
            "accounts/email_verification_result.html",
            {
                "verified": False,
                "message": (
                    "This account's verification period has expired. "
                    "Please register again."
                ),
                "show_register_link": True,
            },
            status=400
        )

    # The account is still eligible.
    # Now check the 24-hour token expiration.
    try:

        signing.loads(
            token,
            salt="accounts.email-verification",
            max_age=settings.EMAIL_VERIFICATION_TOKEN_MAX_AGE
        )

    except signing.SignatureExpired:

        return render(
            request,
            "accounts/email_verification_result.html",
            {
                "verified": False,
                "message": (
                    "This verification link has expired. "
                    "You can request a new verification link."
                ),
                "show_resend_link": True,
            },
            status=400
        )

    except signing.BadSignature:

        return render(
            request,
            "accounts/email_verification_result.html",
            {
                "verified": False,
                "message": "This verification link is invalid."
            },
            status=400
        )

    # All checks passed. Activate the account.
    user.is_active = True
    user.email_verification_started_at = None

    user.save(
        update_fields=[
            "is_active",
            "email_verification_started_at"
        ]
    )

    return render(
        request,
        "accounts/email_verification_result.html",
        {
            "verified": True,
            "message": "Your email address has been verified! You can now log in."
        }
    )


@require_http_methods(["GET", "POST"])
def resend_verification(request):

    if request.method == "POST":

        form = ResendVerificationForm(request.POST)

        if form.is_valid():

            email = form.cleaned_data["email"]

            ip_address = (
                request.META.get("REMOTE_ADDR") or "unknown"
            )

            # Apply rate limits before looking up the account.
            allowed = _allow_verification_resend(
                email,
                ip_address
            )

            if allowed:

                User = get_user_model()

                cutoff = timezone.now() - timedelta(
                    days=settings.UNVERIFIED_ACCOUNT_MAX_AGE_DAYS
                )

                # Only accounts genuinely awaiting verification
                # and still within their seven-day reservation qualify.
                user = User.objects.filter(
                    email__iexact=email,
                    is_active=False,
                    email_verification_started_at__isnull=False,
                    email_verification_started_at__gte=cutoff,
                ).first()

                if user:

                    token = signing.dumps(
                        {
                            "user_id": user.pk,
                            "email": user.email,
                        },
                        salt="accounts.email-verification"
                    )

                    verification_path = reverse(
                        "verify_email",
                        kwargs={"token": token}
                    )

                    verification_url = request.build_absolute_uri(
                        verification_path
                    )

                    subject = "Verify your AuthHub email address"

                    message = f"""
Hello {user.username},

Here is your new AuthHub email verification link:

{verification_url}

This link expires in 24 hours.

If you did not request this email, you can ignore it.
"""

                    try:

                        sent_count = send_mail(
                            subject,
                            message,
                            settings.DEFAULT_FROM_EMAIL,
                            [user.email],
                            fail_silently=False
                        )

                        if sent_count == 0:
                            logger.error(
                                "Resend verification email was not sent "
                                "for user ID %s. send_mail returned 0.",
                                user.pk,
                            )

                    except Exception:

                        logger.exception(
                            "Failed to resend verification email "
                            "for user ID %s.",
                            user.pk,
                        )

            # Keep the response identical for eligible, ineligible,
            # unknown, and rate-limited email addresses.
            messages.success(
                request,
                "If an eligible account exists for that email address, "
                "a new verification link will be sent. "
                "Please check your inbox."
            )

            return redirect("resend_verification")

    else:

        form = ResendVerificationForm()

    return render(
        request,
        "accounts/resend_verification.html",
        {"form": form}
    )

def login_view(request):

    if request.user.is_authenticated:
        return redirect("home")

    if request.method == "POST":
        form = AuthenticationForm(
            request,
            data=request.POST
        )

        if form.is_valid():
            user = form.get_user()

            login(request, user)

            messages.success(
                request,
                f"Welcome back, {user.username}!"
            )

            return redirect("home")

    else:

        form = AuthenticationForm(request)

    return render(
        request,
        "accounts/login.html",
        {"form": form}
    )

@require_POST
def logout_view(request):

    logout(request)

    messages.info(
        request,
        "You have been logged out successfully."
    )

    return redirect("home")

@login_required(login_url="/login/")
def dashboard(request):

    return render(
        request,
        "accounts/dashboard.html"
    )

@login_required(login_url="login")
@permission_required(
    "accounts.view_notification",
    raise_exception=True
)
def notification_moderation(request):

    notifications = Notification.objects.select_related(
        "recipient"
    ).order_by("-created_at")

    return render(
        request,
        "accounts/moderation.html",
        {"notifications": notifications}
    )

@login_required(login_url="login")
def profile_detail(request, profile_id):

    profile = get_object_or_404(
        Profile,
        pk=profile_id,
        user=request.user
    )

    return render(
        request,
        "accounts/profile_detail.html",
        {"profile": profile}
    )

@login_required(login_url="login")
def my_profile(request):

    profile, created = Profile.objects.get_or_create(
        user=request.user
    )

    return render(
        request,
        "accounts/profile_detail.html",
        {"profile": profile}
    )

@login_required(login_url="login")
def profile_edit(request):

    profile = get_object_or_404(
        Profile,
        user=request.user
    )

    if request.method == "POST":

        form = ProfileForm(
            request.POST,
            instance=profile
        )

        if form.is_valid():

            form.save()

            messages.success(
                request,
                "Your profile was updated successfully!"
            )

            return redirect("my_profile")

    else:

        form = ProfileForm(instance=profile)

    return render(
        request,
        "accounts/profile_edit.html",
        {
            "form": form,
            "profile": profile
        }
    )