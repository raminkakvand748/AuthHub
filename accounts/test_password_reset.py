from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode


User = get_user_model()


class PasswordResetTests(TestCase):

    def setUp(self):
        cache.clear()
        mail.outbox = []

        self.user = User.objects.create_user(
            username="password_reset_test",
            email="password-reset@example.com",
            password="Original-Password-482!",
            is_active=True,
            email_verification_started_at=None,
        )

    def request_reset(
        self,
        email=None,
        ip_address="198.51.100.100",
        follow=False,
    ):
        if email is None:
            email = self.user.email

        return self.client.post(
            reverse("password_reset"),
            {"email": email},
            REMOTE_ADDR=ip_address,
            follow=follow,
        )

    def get_reset_path_from_email(self):
        self.assertEqual(len(mail.outbox), 1)

        reset_link = next(
            (
                line.strip()
                for line in mail.outbox[0].body.splitlines()
                if "/password-reset/confirm/" in line
            ),
            None,
        )

        self.assertIsNotNone(reset_link)

        return urlsplit(reset_link).path

    def open_reset_form(self):
        reset_path = self.get_reset_path_from_email()

        response = self.client.get(
            reset_path,
            follow=True,
        )

        self.assertEqual(response.status_code, 200)

        self.assertTemplateUsed(
            response,
            "accounts/password_reset_confirm.html",
        )

        self.assertTrue(response.context["validlink"])

        # Django redirects the original token to its
        # session-protected set-password URL.
        confirm_path = response.request["PATH_INFO"]

        return reset_path, confirm_path, response

    # --------------------------------------------------
    # PASSWORD RESET REQUEST TESTS
    # --------------------------------------------------

    def test_password_reset_request_sends_email(self):
        response = self.request_reset()

        self.assertRedirects(
            response,
            reverse("password_reset_done"),
        )

        self.assertEqual(len(mail.outbox), 1)

        email = mail.outbox[0]

        self.assertEqual(
            email.to,
            [self.user.email],
        )

        self.assertEqual(
            email.subject,
            "Reset your AuthHub password",
        )

        self.assertIn(
            "password-reset/confirm/",
            email.body,
        )

        self.assertIn(
            "24 hours",
            email.body,
        )

    def test_password_reset_form_is_accessible(self):
        response = self.client.get(
            reverse("password_reset")
        )

        self.assertEqual(response.status_code, 200)

        self.assertTemplateUsed(
            response,
            "accounts/password_reset_form.html",
        )

        self.assertContains(
            response,
            "Reset Your Password",
        )

    def test_unknown_email_gets_same_confirmation_as_known_email(self):
        unknown_response = self.request_reset(
            email="unknown-account@example.com",
            ip_address="198.51.100.101",
            follow=True,
        )

        self.assertEqual(unknown_response.status_code, 200)
        self.assertEqual(len(mail.outbox), 0)

        known_response = self.request_reset(
            ip_address="198.51.100.102",
            follow=True,
        )

        self.assertEqual(known_response.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)

        # The public-facing confirmation page should be identical.
        self.assertEqual(
            unknown_response.content,
            known_response.content,
        )

        self.assertContains(
            unknown_response,
            "If an eligible account exists",
        )

    def test_inactive_unverified_account_does_not_receive_reset_email(self):
        pending_user = User.objects.create_user(
            username="pending_reset_test",
            email="pending-reset@example.com",
            password="Original-Password-482!",
            is_active=False,
            email_verification_started_at=timezone.now(),
        )

        response = self.request_reset(
            email=pending_user.email,
            ip_address="198.51.100.103",
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 0)

        self.assertContains(
            response,
            "If an eligible account exists",
        )

    def test_user_without_usable_password_does_not_receive_reset_email(self):
        unusable_user = User.objects.create_user(
            username="unusable_password_test",
            email="unusable-password@example.com",
            is_active=True,
        )

        unusable_user.set_unusable_password()
        unusable_user.save(
            update_fields=["password"]
        )

        response = self.request_reset(
            email=unusable_user.email,
            ip_address="198.51.100.104",
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 0)

        self.assertContains(
            response,
            "If an eligible account exists",
        )

    # --------------------------------------------------
    # PASSWORD RESET CONFIRMATION TESTS
    # --------------------------------------------------

    def test_invalid_reset_token_is_rejected(self):
        uidb64 = urlsafe_base64_encode(
            force_bytes(self.user.pk)
        )

        response = self.client.get(
            reverse(
                "password_reset_confirm",
                kwargs={
                    "uidb64": uidb64,
                    "token": "invalid-token",
                },
            )
        )

        self.assertEqual(response.status_code, 200)

        self.assertFalse(
            response.context["validlink"]
        )

        self.assertContains(
            response,
            "Invalid or Expired Reset Link",
        )

    def test_valid_reset_changes_password_and_invalidates_old_token(self):
        original_password = "Original-Password-482!"
        new_password = "Completely-New-Password-957!"

        self.assertTrue(
            self.user.check_password(original_password)
        )

        self.request_reset()

        reset_path, confirm_path, response = (
            self.open_reset_form()
        )

        self.assertEqual(response.status_code, 200)

        change_response = self.client.post(
            confirm_path,
            {
                "new_password1": new_password,
                "new_password2": new_password,
            },
        )

        self.assertRedirects(
            change_response,
            reverse("password_reset_complete"),
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(new_password)
        )

        self.assertFalse(
            self.user.check_password(original_password)
        )

        # Email verification state must not be modified.
        self.assertTrue(self.user.is_active)

        self.assertIsNone(
            self.user.email_verification_started_at
        )

        # The new password should allow normal login.
        self.assertTrue(
            self.client.login(
                username=self.user.username,
                password=new_password,
            )
        )

        # The original reset token must no longer work.
        reused_response = self.client.get(
            reset_path
        )

        self.assertEqual(reused_response.status_code, 200)

        self.assertFalse(
            reused_response.context["validlink"]
        )

        self.assertContains(
            reused_response,
            "Invalid or Expired Reset Link",
        )

    def test_password_mismatch_does_not_change_password(self):
        original_password = "Original-Password-482!"

        self.request_reset()

        reset_path, confirm_path, response = (
            self.open_reset_form()
        )

        self.assertTrue(response.context["validlink"])

        response = self.client.post(
            confirm_path,
            {
                "new_password1": "New-Password-482!",
                "new_password2": "Different-Password-482!",
            },
        )

        self.assertEqual(response.status_code, 200)

        self.assertTrue(response.context["validlink"])
        self.assertFalse(response.context["form"].is_valid())

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(original_password)
        )

    def test_password_validation_rejects_common_password(self):
        original_password = "Original-Password-482!"

        self.request_reset()

        reset_path, confirm_path, response = (
            self.open_reset_form()
        )

        response = self.client.post(
            confirm_path,
            {
                "new_password1": "password",
                "new_password2": "password",
            },
        )

        self.assertEqual(response.status_code, 200)

        self.assertFalse(
            response.context["form"].is_valid()
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(original_password)
        )

    # --------------------------------------------------
    # PASSWORD RESET RATE-LIMIT TESTS
    # --------------------------------------------------

    def test_email_cooldown_blocks_second_reset_request(self):
        first_response = self.request_reset(
            ip_address="198.51.100.110",
            follow=True,
        )

        second_response = self.request_reset(
            ip_address="198.51.100.111",
            follow=True,
        )

        self.assertEqual(first_response.status_code, 200)
        self.assertEqual(second_response.status_code, 200)

        # Both requests display the same confirmation page.
        self.assertEqual(
            first_response.content,
            second_response.content,
        )

        # Only the first request sends an email.
        self.assertEqual(len(mail.outbox), 1)

    def test_email_hourly_limit_blocks_sixth_reset_request(self):
        responses = []

        # Different IP addresses isolate the email limit.
        # A zero-second cooldown isolates hourly counting.
        with self.settings(PASSWORD_RESET_EMAIL_COOLDOWN=0):

            for attempt in range(
                settings.PASSWORD_RESET_EMAIL_MAX_REQUESTS + 1
            ):
                response = self.request_reset(
                    ip_address=f"198.51.100.{120 + attempt}",
                )

                responses.append(response)

        self.assertTrue(
            all(response.status_code == 302 for response in responses)
        )

        self.assertEqual(
            len(mail.outbox),
            settings.PASSWORD_RESET_EMAIL_MAX_REQUESTS,
        )

    def test_ip_hourly_limit_blocks_twenty_first_reset_request(self):
        users = [self.user]

        # Create enough active users with distinct email addresses
        # to isolate the IP-based request limit.
        for index in range(
            1,
            settings.PASSWORD_RESET_IP_MAX_REQUESTS,
        ):
            user = User.objects.create_user(
                username=f"password_reset_ip_test_{index}",
                email=f"password-reset-ip-{index}@example.com",
                password="Original-Password-482!",
                is_active=True,
                email_verification_started_at=None,
            )

            users.append(user)

        responses = []

        for user in users:
            response = self.request_reset(
                email=user.email,
                ip_address="198.51.100.150",
            )

            responses.append(response)

        self.assertTrue(
            all(response.status_code == 302 for response in responses)
        )

        self.assertEqual(
            len(mail.outbox),
            settings.PASSWORD_RESET_IP_MAX_REQUESTS,
        )


# ======================================================
# PASSWORD RESET COMPLETION PAGE TESTS
# ======================================================

class PasswordResetCompletionTests(TestCase):

    def test_password_reset_done_page_loads(self):
        response = self.client.get(
            reverse("password_reset_done")
        )

        self.assertEqual(response.status_code, 200)

        self.assertTemplateUsed(
            response,
            "accounts/password_reset_done.html",
        )

    def test_password_reset_complete_page_loads(self):
        response = self.client.get(
            reverse("password_reset_complete")
        )

        self.assertEqual(response.status_code, 200)

        self.assertTemplateUsed(
            response,
            "accounts/password_reset_complete.html",
        )