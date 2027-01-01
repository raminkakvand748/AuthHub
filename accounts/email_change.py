import hashlib
import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core import signing
from django.core.cache import cache
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST

from .forms import EmailChangeForm


logger = logging.getLogger(__name__)

EMAIL_CHANGE_SALT = "accounts.email-change"


def _email_change_cache_key(kind, value):
    digest = hashlib.sha256(
        str(value).encode("utf-8")
    ).hexdigest()

    return f"authhub:email-change:{kind}:{digest}"


def _increment_email_change_counter(key, timeout):
    if cache.add(key, 1, timeout=timeout):
        return 1

    try:
        return cache.incr(key)

    except ValueError:
        if cache.add(key, 1, timeout=timeout):
            return 1

        return cache.incr(key)


def _allow_email_change_request(user_id, ip_address):
    account_limit = settings.EMAIL_CHANGE_ACCOUNT_MAX_REQUESTS
    ip_limit = settings.EMAIL_CHANGE_IP_MAX_REQUESTS
    window = settings.EMAIL_CHANGE_REQUEST_WINDOW
    cooldown = settings.EMAIL_CHANGE_ACCOUNT_COOLDOWN

    account_hourly_key = _email_change_cache_key(
        "account-hourly",
        user_id,
    )

    ip_hourly_key = _email_change_cache_key(
        "ip-hourly",
        ip_address,
    )

    account_count = _increment_email_change_counter(
        account_hourly_key,
        window,
    )

    ip_count = _increment_email_change_counter(
        ip_hourly_key,
        window,
    )

    if account_count > account_limit or ip_count > ip_limit:
        return False

    account_cooldown_key = _email_change_cache_key(
        "account-cooldown",
        user_id,
    )

    if not cache.add(
        account_cooldown_key,
        True,
        timeout=cooldown,
    ):
        return False

    return True


def _email_change_token(user):
    return signing.dumps(
        {
            "user_id": user.pk,
            "email": user.pending_email,
            "requested_at": user.email_change_requested_at.isoformat(),
        },
        salt=EMAIL_CHANGE_SALT,
    )


def _decode_email_change_token(token):
    try:
        payload = signing.loads(
            token,
            salt=EMAIL_CHANGE_SALT,
            max_age=settings.EMAIL_CHANGE_TOKEN_MAX_AGE,
        )

    except signing.SignatureExpired:
        return None, (
            "This email-change link has expired. "
            "Please request a new one."
        )

    except signing.BadSignature:
        return None, "This email-change link is invalid."

    if not isinstance(payload, dict):
        return None, "This email-change link is invalid."

    return payload, None


def _email_change_payload_matches_user(user, payload):
    if not user.is_active:
        return False

    if not user.pending_email:
        return False

    if user.email_change_requested_at is None:
        return False

    if payload.get("user_id") != user.pk:
        return False

    if payload.get("email") != user.pending_email:
        return False

    if payload.get("requested_at") != (
        user.email_change_requested_at.isoformat()
    ):
        return False

    return True


def email_change_request(request):
    if request.method == "POST":

        form = EmailChangeForm(
            request.POST,
            user=request.user,
        )

        if form.is_valid():

            ip_address = (
                request.META.get("REMOTE_ADDR") or "unknown"
            )

            allowed = _allow_email_change_request(
                request.user.pk,
                ip_address,
            )

            if not allowed:

                form.add_error(
                    None,
                    (
                        "Too many email-change requests. "
                        "Please wait before trying again."
                    ),
                )

            else:

                User = get_user_model()
                new_email = form.cleaned_data["new_email"]
                current_password = form.cleaned_data["current_password"]

                requested_at = None

                try:

                    with transaction.atomic():

                        user = User.objects.select_for_update().get(
                            pk=request.user.pk
                        )

                        # Recheck account state and password inside
                        # the transaction.
                        if not user.is_active:

                            form.add_error(
                                None,
                                "Your account is not active.",
                            )

                        elif not user.check_password(current_password):

                            form.add_error(
                                "current_password",
                                "Your current password is incorrect.",
                            )

                        else:

                            conflicting_user = User.objects.filter(
                                Q(email__iexact=new_email)
                                | Q(pending_email__iexact=new_email)
                            ).exclude(
                                pk=user.pk
                            ).exists()

                            if conflicting_user:

                                form.add_error(
                                    "new_email",
                                    (
                                        "This email address is already "
                                        "registered or reserved."
                                    ),
                                )

                            else:

                                requested_at = timezone.now()

                                user.pending_email = new_email
                                user.email_change_requested_at = requested_at

                                user.save(
                                    update_fields=[
                                        "pending_email",
                                        "email_change_requested_at",
                                    ]
                                )

                except IntegrityError:

                    form.add_error(
                        "new_email",
                        (
                            "This email address is already registered "
                            "or reserved."
                        ),
                    )

                if requested_at is not None:

                    user.refresh_from_db(
                        fields=[
                            "pending_email",
                            "email_change_requested_at",
                        ]
                    )

                    token = _email_change_token(user)

                    confirmation_path = reverse(
                        "email_change_confirm",
                        kwargs={"token": token},
                    )

                    confirmation_url = request.build_absolute_uri(
                        confirmation_path
                    )

                    subject = "Confirm your AuthHub email change"

                    message = f"""
Hello {user.username},

You requested to change your AuthHub email address to:

{new_email}

To confirm this change, open the following link:

{confirmation_url}

This link expires in 24 hours.

Your current email address will remain unchanged until
you explicitly confirm this request.

If you did not request this change, you can ignore
this email or cancel the pending request from your
AuthHub account settings.
"""

                    email_sent = False

                    try:

                        sent_count = send_mail(
                            subject,
                            message,
                            settings.DEFAULT_FROM_EMAIL,
                            [new_email],
                            fail_silently=False,
                        )

                        email_sent = sent_count > 0

                        if not email_sent:

                            logger.error(
                                "Email-change confirmation was not sent "
                                "for user ID %s. send_mail returned %s.",
                                user.pk,
                                sent_count,
                            )

                    except Exception:

                        logger.exception(
                            "Failed to send email-change confirmation "
                            "for user ID %s.",
                            user.pk,
                        )

                    return render(
                        request,
                        "accounts/email_change_sent.html",
                        {
                            "email": new_email,
                            "email_sent": email_sent,
                        },
                    )

    else:

        form = EmailChangeForm(
            user=request.user,
            initial={
                "new_email": request.user.pending_email,
            },
        )

    return render(
        request,
        "accounts/email_change_form.html",
        {
            "form": form,
            "pending_email": request.user.pending_email,
        },
    )


@require_http_methods(["GET", "POST"])
def email_change_confirm(request, token):
    payload, token_error = _decode_email_change_token(token)

    if token_error:

        return render(
            request,
            "accounts/email_change_confirm.html",
            {
                "valid_link": False,
                "error_message": token_error,
            },
            status=400,
        )

    User = get_user_model()

    try:

        if request.method == "GET":

            user = User.objects.get(
                pk=payload.get("user_id")
            )

            if not _email_change_payload_matches_user(user, payload):

                raise User.DoesNotExist

        else:

            with transaction.atomic():

                user = User.objects.select_for_update().get(
                    pk=payload.get("user_id")
                )

                if not _email_change_payload_matches_user(user, payload):

                    raise User.DoesNotExist

                new_email = user.pending_email

                conflicting_user = User.objects.filter(
                    Q(email__iexact=new_email)
                    | Q(pending_email__iexact=new_email)
                ).exclude(
                    pk=user.pk
                ).exists()

                if conflicting_user:

                    return render(
                        request,
                        "accounts/email_change_confirm.html",
                        {
                            "valid_link": False,
                            "error_message": (
                                "This email address is no longer available. "
                                "Please start a new email-change request."
                            ),
                        },
                        status=400,
                    )

                user.email = new_email
                user.pending_email = ""
                user.email_change_requested_at = None

                user.save(
                    update_fields=[
                        "email",
                        "pending_email",
                        "email_change_requested_at",
                    ]
                )

            return redirect("email_change_complete")

    except (User.DoesNotExist, TypeError, ValueError):

        return render(
            request,
            "accounts/email_change_confirm.html",
            {
                "valid_link": False,
                "error_message": (
                    "This link is no longer valid. "
                    "A newer request may have replaced it, "
                    "or the pending request may have been cancelled."
                ),
            },
            status=400,
        )

    return render(
        request,
        "accounts/email_change_confirm.html",
        {
            "valid_link": True,
            "email": user.pending_email,
            "token": token,
        },
    )


@require_POST
def cancel_email_change(request):
    User = get_user_model()

    with transaction.atomic():

        user = User.objects.select_for_update().get(
            pk=request.user.pk
        )

        had_pending_change = bool(user.pending_email)

        user.pending_email = ""
        user.email_change_requested_at = None

        user.save(
            update_fields=[
                "pending_email",
                "email_change_requested_at",
            ]
        )

    if had_pending_change:

        messages.success(
            request,
            "Your pending email-change request was cancelled.",
        )

    else:

        messages.info(
            request,
            "There was no pending email-change request to cancel.",
        )

    return redirect("email_change")


def email_change_complete(request):
    return render(
        request,
        "accounts/email_change_complete.html",
    )