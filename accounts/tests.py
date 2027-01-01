from django.core import mail
from datetime import timedelta
from unittest.mock import patch

from django.conf import settings
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.contrib.messages.storage.fallback import FallbackStorage
from django.contrib.sessions.middleware import SessionMiddleware
from django.core import mail, signing
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase
from django.urls import reverse
from django.utils import timezone

from .admin import AuthHubUserAdmin
from .models import Profile
from .services import delete_expired_unverified_users


User = get_user_model()


class EmailVerificationTests(TestCase):

    def setUp(self):
        cache.clear()
        mail.outbox = []

        self.user = User.objects.create_user(
            username="verification_test",
            email="verification-test@example.com",
            password="TestPassword123!",
            is_active=False,
            email_verification_started_at=timezone.now(),
        )

    def create_verification_token(self):
        return signing.dumps(
            {
                "user_id": self.user.pk,
                "email": self.user.email,
            },
            salt="accounts.email-verification",
        )

    def assert_ineligible_resend_is_generic(
        self,
        email,
        ip_address,
        unknown_ip_address,
    ):
        response = self.client.post(
            reverse("resend_verification"),
            {"email": email},
            REMOTE_ADDR=ip_address,
        )

        response_messages = [
            str(message)
            for message in get_messages(response.wsgi_request)
        ]

        unknown_client = Client()

        unknown_response = unknown_client.post(
            reverse("resend_verification"),
            {"email": "unknown-account@example.com"},
            REMOTE_ADDR=unknown_ip_address,
        )

        unknown_messages = [
            str(message)
            for message in get_messages(unknown_response.wsgi_request)
        ]

        self.assertEqual(response.status_code, 302)
        self.assertEqual(unknown_response.status_code, 302)
        self.assertTrue(response_messages)
        self.assertEqual(response_messages, unknown_messages)
        self.assertEqual(len(mail.outbox), 0)

    # --------------------------------------------------
    # EMAIL VERIFICATION TESTS
    # --------------------------------------------------

    def test_valid_token_activates_account(self):
        token = self.create_verification_token()

        response = self.client.get(
            reverse("verify_email", kwargs={"token": token})
        )

        self.user.refresh_from_db()

        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.user.is_active)
        self.assertIsNone(
            self.user.email_verification_started_at
        )
        self.assertContains(response, "Email Verified!")

    def test_expired_token_shows_resend_link(self):
        old_timestamp = (
            timezone.now() - timedelta(hours=25)
        ).timestamp()

        with patch(
            "django.core.signing.time.time",
            return_value=old_timestamp,
        ):
            token = self.create_verification_token()

        response = self.client.get(
            reverse("verify_email", kwargs={"token": token})
        )

        self.user.refresh_from_db()

        self.assertEqual(response.status_code, 400)
        self.assertFalse(self.user.is_active)
        self.assertTrue(
            self.user.email_verification_started_at
        )
        self.assertTrue(
            response.context["show_resend_link"]
        )
        self.assertContains(
            response,
            "Request a New Verification Link",
            status_code=400,
        )

    def test_expired_account_reservation_cannot_activate(self):
        self.user.email_verification_started_at = (
            timezone.now() - timedelta(days=8)
        )
        self.user.save(
            update_fields=["email_verification_started_at"]
        )

        token = self.create_verification_token()

        response = self.client.get(
            reverse("verify_email", kwargs={"token": token})
        )

        self.user.refresh_from_db()

        self.assertEqual(response.status_code, 400)
        self.assertFalse(self.user.is_active)
        self.assertTrue(
            response.context["show_register_link"]
        )
        self.assertContains(
            response,
            "Register Again",
            status_code=400,
        )

    def test_account_without_verification_timestamp_is_not_activated(self):
        self.user.email_verification_started_at = None
        self.user.save(
            update_fields=["email_verification_started_at"]
        )

        token = self.create_verification_token()

        response = self.client.get(
            reverse("verify_email", kwargs={"token": token})
        )

        self.user.refresh_from_db()

        self.assertEqual(response.status_code, 400)
        self.assertFalse(self.user.is_active)
        self.assertIsNone(
            self.user.email_verification_started_at
        )

    def test_already_active_account_is_not_modified(self):
        self.user.is_active = True
        self.user.email_verification_started_at = None
        self.user.save(
            update_fields=[
                "is_active",
                "email_verification_started_at",
            ]
        )

        token = self.create_verification_token()

        response = self.client.get(
            reverse("verify_email", kwargs={"token": token})
        )

        self.user.refresh_from_db()

        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.user.is_active)
        self.assertContains(
            response,
            "already been verified",
        )

    # --------------------------------------------------
    # RESEND VERIFICATION TESTS
    # --------------------------------------------------

    def test_resend_sends_email_without_resetting_reservation_timestamp(self):
        original_timestamp = self.user.email_verification_started_at

        response = self.client.post(
            reverse("resend_verification"),
            {"email": self.user.email},
            REMOTE_ADDR="198.51.100.10",
        )

        self.user.refresh_from_db()

        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(
            mail.outbox[0].to,
            [self.user.email],
        )
        self.assertEqual(
            self.user.email_verification_started_at,
            original_timestamp,
        )

    def test_verified_account_cannot_resend_verification(self):
        self.user.is_active = True
        self.user.email_verification_started_at = None
        self.user.save(
            update_fields=[
                "is_active",
                "email_verification_started_at",
            ]
        )

        self.assert_ineligible_resend_is_generic(
            self.user.email,
            "198.51.100.20",
            "198.51.100.21",
        )

        self.user.refresh_from_db()

        self.assertTrue(self.user.is_active)
        self.assertIsNone(
            self.user.email_verification_started_at
        )

    def test_account_without_timestamp_cannot_resend_verification(self):
        self.user.email_verification_started_at = None
        self.user.save(
            update_fields=["email_verification_started_at"]
        )

        self.assert_ineligible_resend_is_generic(
            self.user.email,
            "198.51.100.30",
            "198.51.100.31",
        )

        self.user.refresh_from_db()

        self.assertFalse(self.user.is_active)
        self.assertIsNone(
            self.user.email_verification_started_at
        )

    def test_expired_account_reservation_cannot_resend_verification(self):
        old_timestamp = timezone.now() - timedelta(days=8)

        self.user.email_verification_started_at = old_timestamp
        self.user.save(
            update_fields=["email_verification_started_at"]
        )

        self.assert_ineligible_resend_is_generic(
            self.user.email,
            "198.51.100.40",
            "198.51.100.41",
        )

        self.user.refresh_from_db()

        self.assertFalse(self.user.is_active)
        self.assertEqual(
            self.user.email_verification_started_at,
            old_timestamp,
        )

    def test_resend_cooldown_prevents_second_email(self):
        original_timestamp = self.user.email_verification_started_at

        first_response = self.client.post(
            reverse("resend_verification"),
            {"email": self.user.email},
            REMOTE_ADDR="198.51.100.50",
        )

        second_response = self.client.post(
            reverse("resend_verification"),
            {"email": self.user.email},
            REMOTE_ADDR="198.51.100.50",
        )

        self.user.refresh_from_db()

        self.assertEqual(first_response.status_code, 302)
        self.assertEqual(second_response.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)

        self.assertEqual(
            self.user.email_verification_started_at,
            original_timestamp,
        )

    def test_email_hourly_limit_blocks_sixth_resend(self):
        original_timestamp = self.user.email_verification_started_at

        responses = []

        with self.settings(EMAIL_VERIFICATION_RESEND_COOLDOWN=0):
            for attempt in range(
                settings.EMAIL_VERIFICATION_MAX_RESENDS + 1
            ):
                response = self.client.post(
                    reverse("resend_verification"),
                    {"email": self.user.email},
                    REMOTE_ADDR=f"198.51.100.{60 + attempt}",
                )
                responses.append(response)

        self.user.refresh_from_db()

        self.assertTrue(
            all(response.status_code == 302 for response in responses)
        )

        self.assertEqual(
            len(mail.outbox),
            settings.EMAIL_VERIFICATION_MAX_RESENDS,
        )

        self.assertEqual(
            self.user.email_verification_started_at,
            original_timestamp,
        )

    def test_ip_hourly_limit_blocks_sixth_resend(self):
        users = [self.user]

        for index in range(
            1,
            settings.EMAIL_VERIFICATION_MAX_RESENDS + 1,
        ):
            user = User.objects.create_user(
                username=f"verification_ip_test_{index}",
                email=f"verification-ip-{index}@example.com",
                password="TestPassword123!",
                is_active=False,
                email_verification_started_at=timezone.now(),
            )
            users.append(user)

        responses = []

        with self.settings(EMAIL_VERIFICATION_RESEND_COOLDOWN=0):
            for user in users:
                response = self.client.post(
                    reverse("resend_verification"),
                    {"email": user.email},
                    REMOTE_ADDR="198.51.100.70",
                )
                responses.append(response)

        self.assertTrue(
            all(response.status_code == 302 for response in responses)
        )

        self.assertEqual(
            len(mail.outbox),
            settings.EMAIL_VERIFICATION_MAX_RESENDS,
        )


# ======================================================
# EXPIRED UNVERIFIED ACCOUNT CLEANUP TESTS
# ======================================================

class ExpiredUnverifiedAccountCleanupTests(TestCase):

    def create_user(
        self,
        username,
        *,
        is_active=False,
        verification_timestamp=None,
    ):
        return User.objects.create_user(
            username=username,
            email=f"{username}@example.com",
            password="TestPassword123!",
            is_active=is_active,
            email_verification_started_at=verification_timestamp,
        )

    def test_expired_inactive_account_is_deleted(self):
        expired_user = self.create_user(
            "cleanup_expired",
            verification_timestamp=timezone.now() - timedelta(days=8),
        )

        deleted_count, deleted_details = (
            delete_expired_unverified_users(
                username=expired_user.username,
            )
        )

        self.assertEqual(deleted_count, 1)
        self.assertFalse(
            User.objects.filter(pk=expired_user.pk).exists()
        )

    def test_active_account_is_not_deleted(self):
        active_user = self.create_user(
            "cleanup_active",
            is_active=True,
            verification_timestamp=timezone.now() - timedelta(days=8),
        )

        delete_expired_unverified_users()

        self.assertTrue(
            User.objects.filter(pk=active_user.pk).exists()
        )

    def test_account_without_verification_timestamp_is_not_deleted(self):
        user = self.create_user(
            "cleanup_no_timestamp",
            verification_timestamp=None,
        )

        delete_expired_unverified_users()

        self.assertTrue(
            User.objects.filter(pk=user.pk).exists()
        )

    def test_recent_inactive_account_is_not_deleted(self):
        recent_user = self.create_user(
            "cleanup_recent",
            verification_timestamp=timezone.now() - timedelta(days=6),
        )

        delete_expired_unverified_users()

        self.assertTrue(
            User.objects.filter(pk=recent_user.pk).exists()
        )

    def test_cleanup_only_deletes_matching_username_or_email(self):
        username_target = self.create_user(
            "cleanup_username_target",
            verification_timestamp=timezone.now() - timedelta(days=8),
        )

        email_target = self.create_user(
            "cleanup_email_target",
            verification_timestamp=timezone.now() - timedelta(days=9),
        )

        unrelated_user = self.create_user(
            "cleanup_unrelated",
            verification_timestamp=timezone.now() - timedelta(days=10),
        )

        deleted_count, deleted_details = (
            delete_expired_unverified_users(
                username=username_target.username,
                email=email_target.email,
            )
        )

        self.assertEqual(deleted_count, 2)

        self.assertFalse(
            User.objects.filter(pk=username_target.pk).exists()
        )

        self.assertFalse(
            User.objects.filter(pk=email_target.pk).exists()
        )

        self.assertTrue(
            User.objects.filter(pk=unrelated_user.pk).exists()
        )

    def test_registration_replaces_expired_unverified_account(self):
        username = "cleanup_registration"
        email = "cleanup-registration@example.com"

        old_user = self.create_user(
            username,
            verification_timestamp=timezone.now() - timedelta(days=8),
        )
        old_user_pk = old_user.pk

        response = self.client.post(
            reverse("register"),
            {
                "username": username,
                "email": email,
                "password1": "Different-Strong-Pass-482!",
                "password2": "Different-Strong-Pass-482!",
            },
        )

        self.assertIn(response.status_code, (200, 302))

        self.assertFalse(
            User.objects.filter(pk=old_user_pk).exists()
        )

        new_user = User.objects.get(username=username)

        self.assertNotEqual(new_user.pk, old_user_pk)
        self.assertEqual(new_user.email, email)
        self.assertFalse(new_user.is_active)
        self.assertIsNotNone(
            new_user.email_verification_started_at
        )

        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [email])


# ======================================================
# REGISTRATION EMAIL DELIVERY FAILURE TESTS
# ======================================================

class RegistrationEmailDeliveryTests(TestCase):

    def setUp(self):
        cache.clear()
        mail.outbox = []

    def registration_data(self, username, email):
        password = "Strong-Register-Pass-482!"

        return {
            "username": username,
            "email": email,
            "password1": password,
            "password2": password,
        }

    def test_registration_email_exception_keeps_account_and_shows_resend_link(self):

        username = "registration_mail_exception"
        email = "registration-exception@example.com"

        with self.assertLogs("accounts.views", level="ERROR"):
            with patch(
                "accounts.views.send_mail",
                side_effect=OSError("SMTP server unavailable"),
            ):
                response = self.client.post(
                    reverse("register"),
                    self.registration_data(username, email),
                )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.context["email_sent"])

        self.assertContains(
            response,
            "Your Account Was Created",
        )
        self.assertContains(
            response,
            "Request a New Verification Email",
        )

        user = User.objects.get(username=username)

        self.assertEqual(user.email, email)
        self.assertFalse(user.is_active)
        self.assertIsNotNone(
            user.email_verification_started_at
        )
        self.assertTrue(
            Profile.objects.filter(user=user).exists()
        )

    def test_registration_zero_email_count_is_treated_as_failure(self):

        username = "registration_mail_zero"
        email = "registration-zero@example.com"

        with self.assertLogs("accounts.views", level="ERROR"):
            with patch(
                "accounts.views.send_mail",
                return_value=0,
            ):
                response = self.client.post(
                    reverse("register"),
                    self.registration_data(username, email),
                )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.context["email_sent"])

        user = User.objects.get(username=username)

        self.assertFalse(user.is_active)
        self.assertIsNotNone(
            user.email_verification_started_at
        )

    def test_registration_success_reports_email_sent(self):

        username = "registration_mail_success"
        email = "registration-success@example.com"

        with patch(
            "accounts.views.send_mail",
            return_value=1,
        ):
            response = self.client.post(
                reverse("register"),
                self.registration_data(username, email),
            )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["email_sent"])

        user = User.objects.get(username=username)

        self.assertFalse(user.is_active)
        self.assertIsNotNone(
            user.email_verification_started_at
        )


# ======================================================
# RESEND EMAIL DELIVERY FAILURE TESTS
# ======================================================

class ResendEmailDeliveryTests(TestCase):

    def setUp(self):
        cache.clear()
        mail.outbox = []

        self.user = User.objects.create_user(
            username="resend_delivery_test",
            email="resend-delivery@example.com",
            password="TestPassword123!",
            is_active=False,
            email_verification_started_at=timezone.now(),
        )

    def post_resend(self):
        return self.client.post(
            reverse("resend_verification"),
            {"email": self.user.email},
            REMOTE_ADDR="198.51.100.90",
        )

    def test_resend_email_exception_is_logged_and_generic_response_is_kept(self):

        with self.assertLogs("accounts.views", level="ERROR"):
            with patch(
                "accounts.views.send_mail",
                side_effect=OSError("SMTP server unavailable"),
            ):
                response = self.post_resend()

        self.assertEqual(response.status_code, 302)
        self.assertRedirects(
            response,
            reverse("resend_verification"),
        )
        self.assertEqual(len(mail.outbox), 0)

        response_messages = [
            str(message)
            for message in get_messages(response.wsgi_request)
        ]

        self.assertEqual(
            response_messages,
            [
                "If an eligible account exists for that email address, "
                "a new verification link will be sent. "
                "Please check your inbox."
            ],
        )

        self.user.refresh_from_db()

        self.assertFalse(self.user.is_active)
        self.assertIsNotNone(
            self.user.email_verification_started_at
        )

    def test_resend_zero_email_count_is_logged_and_generic_response_is_kept(self):

        with self.assertLogs("accounts.views", level="ERROR"):
            with patch(
                "accounts.views.send_mail",
                return_value=0,
            ):
                response = self.post_resend()

        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

        response_messages = [
            str(message)
            for message in get_messages(response.wsgi_request)
        ]

        self.assertEqual(
            response_messages,
            [
                "If an eligible account exists for that email address, "
                "a new verification link will be sent. "
                "Please check your inbox."
            ],
        )

    def test_resend_confirmation_message_is_displayed_only_once(self):

        response = self.post_resend()

        self.assertEqual(response.status_code, 302)

        page = self.client.get(response.url)

        self.assertEqual(page.status_code, 200)

        message = (
            "If an eligible account exists for that email address, "
            "a new verification link will be sent. "
            "Please check your inbox."
        )

        page_content = page.content.decode()

        self.assertEqual(page_content.count(message), 1)


# ======================================================
# ADMIN ACCOUNT LIFECYCLE TESTS
# ======================================================

class AdminAccountLifecycleTests(TestCase):

    def setUp(self):
        self.admin = AuthHubUserAdmin(User, admin.site)
        self.request_factory = RequestFactory()

    def create_admin_request(self):
        request = self.request_factory.post(
            "/admin/accounts/user/"
        )

        middleware = SessionMiddleware(
            lambda current_request: None
        )
        middleware.process_request(request)
        request.session.save()

        request._messages = FallbackStorage(request)

        return request

    def test_admin_disabling_active_account_clears_verification_timestamp(self):

        user = User.objects.create_user(
            username="admin_disable_test",
            email="admin-disable@example.com",
            password="TestPassword123!",
            is_active=True,
            email_verification_started_at=timezone.now(),
        )

        user.is_active = False

        request = self.create_admin_request()

        self.admin.save_model(
            request,
            user,
            form=None,
            change=True,
        )

        user.refresh_from_db()

        self.assertFalse(user.is_active)
        self.assertIsNone(
            user.email_verification_started_at
        )

    def test_admin_activation_clears_pending_verification_timestamp(self):

        user = User.objects.create_user(
            username="admin_activate_test",
            email="admin-activate@example.com",
            password="TestPassword123!",
            is_active=False,
            email_verification_started_at=timezone.now(),
        )

        user.is_active = True

        request = self.create_admin_request()

        self.admin.save_model(
            request,
            user,
            form=None,
            change=True,
        )

        user.refresh_from_db()

        self.assertTrue(user.is_active)
        self.assertIsNone(
            user.email_verification_started_at
        )

    def test_admin_bulk_disable_cancels_pending_verification(self):

        user = User.objects.create_user(
            username="admin_bulk_disable_test",
            email="admin-bulk-disable@example.com",
            password="TestPassword123!",
            is_active=False,
            email_verification_started_at=timezone.now(),
        )

        token = signing.dumps(
            {
                "user_id": user.pk,
                "email": user.email,
            },
            salt="accounts.email-verification",
        )

        request = self.create_admin_request()

        self.admin.disable_users_and_cancel_verification(
            request,
            User.objects.filter(pk=user.pk),
        )

        user.refresh_from_db()

        self.assertFalse(user.is_active)
        self.assertIsNone(
            user.email_verification_started_at
        )

        # Cleanup must not delete an account that is no longer
        # awaiting email verification.
        delete_expired_unverified_users(
            username=user.username,
        )

        self.assertTrue(
            User.objects.filter(pk=user.pk).exists()
        )

        # An old verification link must not reactivate it.
        response = self.client.get(
            reverse("verify_email", kwargs={"token": token})
        )

        user.refresh_from_db()

        self.assertEqual(response.status_code, 400)
        self.assertFalse(user.is_active)
        self.assertIsNone(
            user.email_verification_started_at
        )

        self.assertContains(
            response,
            "not awaiting email verification",
            status_code=400,
        )