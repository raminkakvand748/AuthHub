from urllib.parse import urlsplit
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.forms import EmailChangeForm, RegisterForm


User = get_user_model()


def extract_confirmation_token(email_message):
    for line in email_message.body.splitlines():
        line = line.strip()

        if "/email-change/confirm/" in line:
            path = urlsplit(line).path
            return path.rstrip("/").rsplit("/", 1)[-1]

    raise AssertionError(
        "No email-change confirmation URL was found."
    )


class EmailChangeFormTests(TestCase):

    CURRENT_PASSWORD = "Current-Strong-Password-82!vQ"

    def setUp(self):
        self.user = User.objects.create_user(
            username="email-change-user",
            email="original@example.com",
            password=self.CURRENT_PASSWORD,
        )

    def make_form(self, new_email, password=None):

        if password is None:
            password = self.CURRENT_PASSWORD

        return EmailChangeForm(
            data={
                "new_email": new_email,
                "current_password": password,
            },
            user=self.user,
        )

    def test_valid_email_is_normalized(self):

        form = self.make_form(
            "  NewAddress@Example.COM  "
        )

        self.assertTrue(
            form.is_valid(),
            form.errors,
        )

        self.assertEqual(
            form.cleaned_data["new_email"],
            "newaddress@example.com",
        )

    def test_current_email_address_is_rejected(self):

        form = self.make_form(
            "ORIGINAL@example.com"
        )

        self.assertFalse(form.is_valid())

        self.assertIn(
            "new_email",
            form.errors,
        )

    def test_email_used_by_another_account_is_rejected(self):

        User.objects.create_user(
            username="existing-email-user",
            email="taken@example.com",
            password="Another-Strong-Password-91!xY",
        )

        form = self.make_form(
            "TAKEN@example.com"
        )

        self.assertFalse(form.is_valid())

        self.assertIn(
            "new_email",
            form.errors,
        )

    def test_email_reserved_by_another_user_is_rejected(self):

        other_user = User.objects.create_user(
            username="pending-email-user",
            email="other@example.com",
            password="Another-Strong-Password-91!xY",
        )

        other_user.pending_email = "reserved@example.com"
        other_user.save(
            update_fields=["pending_email"]
        )

        form = self.make_form(
            "RESERVED@example.com"
        )

        self.assertFalse(form.is_valid())

        self.assertIn(
            "new_email",
            form.errors,
        )

    def test_incorrect_current_password_is_rejected(self):

        form = self.make_form(
            "new@example.com",
            password="Wrong-Current-Password-123!",
        )

        self.assertFalse(form.is_valid())

        self.assertIn(
            "current_password",
            form.errors,
        )

    def test_user_without_usable_password_is_rejected(self):

        self.user.set_unusable_password()
        self.user.save(
            update_fields=["password"]
        )

        form = self.make_form(
            "new@example.com"
        )

        self.assertFalse(form.is_valid())

        self.assertIn(
            "current_password",
            form.errors,
        )


class RegistrationEmailReservationTests(TestCase):

    def test_registration_rejects_pending_email_address(self):

        other_user = User.objects.create_user(
            username="pending-email-owner",
            email="original@example.com",
            password="Another-Strong-Password-91!xY",
        )

        other_user.pending_email = "reserved@example.com"
        other_user.save(
            update_fields=["pending_email"]
        )

        form = RegisterForm(
            data={
                "username": "new-registration-user",
                "email": "RESERVED@example.com",
                "password1": (
                    "New-Registration-Strong-Password-73!aB"
                ),
                "password2": (
                    "New-Registration-Strong-Password-73!aB"
                ),
            }
        )

        self.assertFalse(form.is_valid())

        self.assertIn(
            "email",
            form.errors,
        )


class EmailChangeRequestViewTests(TestCase):

    CURRENT_PASSWORD = "Current-Strong-Password-82!vQ"

    def setUp(self):

        self.user = User.objects.create_user(
            username="email-request-user",
            email="original@example.com",
            password=self.CURRENT_PASSWORD,
        )

        self.url = reverse("email_change")

        self.client.force_login(self.user)

        cache.clear()
        mail.outbox.clear()

    def submit_request(
        self,
        new_email="new@example.com",
        password=None,
        ip_address="127.0.0.1",
    ):

        if password is None:
            password = self.CURRENT_PASSWORD

        return self.client.post(
            self.url,
            {
                "new_email": new_email,
                "current_password": password,
            },
            REMOTE_ADDR=ip_address,
        )

    def test_email_change_page_requires_login(self):

        self.client.logout()

        response = self.client.get(self.url)

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={self.url}",
            fetch_redirect_response=False,
        )

    def test_valid_request_sends_email_and_reserves_address(self):

        response = self.submit_request()

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertTemplateUsed(
            response,
            "accounts/email_change_sent.html",
        )

        self.assertTrue(
            response.context["email_sent"]
        )

        self.assertEqual(
            len(mail.outbox),
            1,
        )

        self.assertEqual(
            mail.outbox[0].to,
            ["new@example.com"],
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "new@example.com",
        )

        self.assertIsNotNone(
            self.user.email_change_requested_at
        )

    def test_incorrect_current_password_does_not_create_request(self):

        response = self.submit_request(
            password="Wrong-Current-Password-123!"
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertTemplateUsed(
            response,
            "accounts/email_change_form.html",
        )

        self.assertIn(
            "current_password",
            response.context["form"].errors,
        )

        self.assertEqual(
            len(mail.outbox),
            0,
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.pending_email,
            "",
        )

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

    def test_account_cooldown_blocks_second_request(self):

        first_response = self.submit_request(
            "first@example.com"
        )

        self.assertTrue(
            first_response.context["email_sent"]
        )

        second_response = self.submit_request(
            "second@example.com"
        )

        self.assertTemplateUsed(
            second_response,
            "accounts/email_change_form.html",
        )

        self.assertTrue(
            second_response.context["form"].non_field_errors()
        )

        self.assertEqual(
            len(mail.outbox),
            1,
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.pending_email,
            "first@example.com",
        )

    def test_account_hourly_limit_blocks_excess_requests(self):

        with override_settings(
            EMAIL_CHANGE_ACCOUNT_MAX_REQUESTS=1,
            EMAIL_CHANGE_ACCOUNT_COOLDOWN=0,
            EMAIL_CHANGE_IP_MAX_REQUESTS=10,
        ):

            first_response = self.submit_request(
                "first@example.com"
            )

            self.assertTrue(
                first_response.context["email_sent"]
            )

            second_response = self.submit_request(
                "second@example.com"
            )

            self.assertTemplateUsed(
                second_response,
                "accounts/email_change_form.html",
            )

            self.assertTrue(
                second_response.context["form"].non_field_errors()
            )

            self.assertEqual(
                len(mail.outbox),
                1,
            )

    def test_ip_hourly_limit_blocks_excess_requests(self):

        other_user = User.objects.create_user(
            username="second-email-request-user",
            email="second-user@example.com",
            password="Another-Strong-Password-91!xY",
        )

        with override_settings(
            EMAIL_CHANGE_ACCOUNT_MAX_REQUESTS=10,
            EMAIL_CHANGE_ACCOUNT_COOLDOWN=0,
            EMAIL_CHANGE_IP_MAX_REQUESTS=1,
        ):

            first_response = self.submit_request(
                "first@example.com",
                ip_address="127.0.0.1",
            )

            self.assertTrue(
                first_response.context["email_sent"]
            )

            self.client.force_login(other_user)

            second_response = self.submit_request(
                "second@example.com",
                password="Another-Strong-Password-91!xY",
                ip_address="127.0.0.1",
            )

            self.assertTemplateUsed(
                second_response,
                "accounts/email_change_form.html",
            )

            self.assertTrue(
                second_response.context["form"].non_field_errors()
            )

            self.assertEqual(
                len(mail.outbox),
                1,
            )

    def test_email_delivery_exception_keeps_pending_request(self):

        with patch(
            "accounts.email_change.send_mail",
            side_effect=OSError("Email server unavailable"),
        ):

            response = self.submit_request()

        self.assertTemplateUsed(
            response,
            "accounts/email_change_sent.html",
        )

        self.assertFalse(
            response.context["email_sent"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "new@example.com",
        )

        self.assertIsNotNone(
            self.user.email_change_requested_at
        )

    def test_zero_email_count_is_treated_as_failure(self):

        with patch(
            "accounts.email_change.send_mail",
            return_value=0,
        ):

            response = self.submit_request()

        self.assertTemplateUsed(
            response,
            "accounts/email_change_sent.html",
        )

        self.assertFalse(
            response.context["email_sent"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.pending_email,
            "new@example.com",
        )


class EmailChangeConfirmationTests(TestCase):

    CURRENT_PASSWORD = "Current-Strong-Password-82!vQ"

    def setUp(self):

        self.user = User.objects.create_user(
            username="email-confirm-user",
            email="original@example.com",
            password=self.CURRENT_PASSWORD,
        )

        self.client.force_login(self.user)

        cache.clear()
        mail.outbox.clear()

    def start_request(self, new_email="new@example.com"):

        response = self.client.post(
            reverse("email_change"),
            {
                "new_email": new_email,
                "current_password": self.CURRENT_PASSWORD,
            },
        )

        self.assertTemplateUsed(
            response,
            "accounts/email_change_sent.html",
        )

        self.assertTrue(
            response.context["email_sent"]
        )

        return extract_confirmation_token(
            mail.outbox[-1]
        )

    def confirmation_url(self, token):

        return reverse(
            "email_change_confirm",
            kwargs={"token": token},
        )

    def test_confirmation_get_does_not_change_email(self):

        token = self.start_request()

        response = self.client.get(
            self.confirmation_url(token)
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertTemplateUsed(
            response,
            "accounts/email_change_confirm.html",
        )

        self.assertTrue(
            response.context["valid_link"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "new@example.com",
        )

    def test_confirmation_post_changes_email_and_clears_pending(self):

        token = self.start_request()

        response = self.client.post(
            self.confirmation_url(token)
        )

        self.assertRedirects(
            response,
            reverse("email_change_complete"),
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "new@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "",
        )

        self.assertIsNone(
            self.user.email_change_requested_at
        )

        dashboard_response = self.client.get(
            reverse("dashboard")
        )

        self.assertEqual(
            dashboard_response.status_code,
            200,
        )

        self.assertTrue(
            dashboard_response.wsgi_request.user.is_authenticated
        )

    def test_confirmation_can_be_completed_without_login(self):

        token = self.start_request()

        self.client.logout()

        response = self.client.post(
            self.confirmation_url(token)
        )

        self.assertRedirects(
            response,
            reverse("email_change_complete"),
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "new@example.com",
        )

    def test_invalid_confirmation_token_is_rejected(self):

        token = self.start_request()

        response = self.client.get(
            self.confirmation_url(token + "invalid")
        )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertFalse(
            response.context["valid_link"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

    def test_expired_confirmation_token_is_rejected(self):

        token = self.start_request()

        with override_settings(
            EMAIL_CHANGE_TOKEN_MAX_AGE=-1
        ):

            response = self.client.get(
                self.confirmation_url(token)
            )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertFalse(
            response.context["valid_link"]
        )

        self.assertIn(
            "expired",
            response.context["error_message"].lower(),
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

    def test_new_request_invalidates_older_confirmation_link(self):

        with override_settings(
            EMAIL_CHANGE_ACCOUNT_COOLDOWN=0
        ):

            first_token = self.start_request(
                "first@example.com"
            )

            second_token = self.start_request(
                "second@example.com"
            )

        first_response = self.client.get(
            self.confirmation_url(first_token)
        )

        self.assertEqual(
            first_response.status_code,
            400,
        )

        self.assertFalse(
            first_response.context["valid_link"]
        )

        second_response = self.client.get(
            self.confirmation_url(second_token)
        )

        self.assertEqual(
            second_response.status_code,
            200,
        )

        self.assertTrue(
            second_response.context["valid_link"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "second@example.com",
        )

    def test_email_taken_before_confirmation_is_rejected(self):

        token = self.start_request()

        User.objects.create_user(
            username="new-email-occupant",
            email="new@example.com",
            password="Another-Strong-Password-91!xY",
        )

        response = self.client.post(
            self.confirmation_url(token)
        )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertFalse(
            response.context["valid_link"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "new@example.com",
        )

    def test_inactive_user_cannot_confirm_email_change(self):

        token = self.start_request()

        self.user.is_active = False
        self.user.save(
            update_fields=["is_active"]
        )

        response = self.client.get(
            self.confirmation_url(token)
        )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertFalse(
            response.context["valid_link"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

    def test_confirmation_token_cannot_be_reused(self):

        token = self.start_request()

        first_response = self.client.post(
            self.confirmation_url(token)
        )

        self.assertRedirects(
            first_response,
            reverse("email_change_complete"),
        )

        second_response = self.client.get(
            self.confirmation_url(token)
        )

        self.assertEqual(
            second_response.status_code,
            400,
        )

        self.assertFalse(
            second_response.context["valid_link"]
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "new@example.com",
        )


class EmailChangeCancellationTests(TestCase):

    CURRENT_PASSWORD = "Current-Strong-Password-82!vQ"

    def setUp(self):

        self.user = User.objects.create_user(
            username="email-cancel-user",
            email="original@example.com",
            password=self.CURRENT_PASSWORD,
        )

        self.client.force_login(self.user)

        cache.clear()
        mail.outbox.clear()

    def start_request(self):

        response = self.client.post(
            reverse("email_change"),
            {
                "new_email": "pending@example.com",
                "current_password": self.CURRENT_PASSWORD,
            },
        )

        self.assertTrue(
            response.context["email_sent"]
        )

        return extract_confirmation_token(
            mail.outbox[-1]
        )

    def test_cancellation_clears_pending_request_and_invalidates_link(self):

        token = self.start_request()

        response = self.client.post(
            reverse("email_change_cancel")
        )

        self.assertRedirects(
            response,
            reverse("email_change"),
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.email,
            "original@example.com",
        )

        self.assertEqual(
            self.user.pending_email,
            "",
        )

        self.assertIsNone(
            self.user.email_change_requested_at
        )

        confirmation_response = self.client.get(
            reverse(
                "email_change_confirm",
                kwargs={"token": token},
            )
        )

        self.assertEqual(
            confirmation_response.status_code,
            400,
        )

        self.assertFalse(
            confirmation_response.context["valid_link"]
        )

    def test_cancellation_requires_post(self):

        self.start_request()

        response = self.client.get(
            reverse("email_change_cancel")
        )

        self.assertEqual(
            response.status_code,
            405,
        )

        self.user.refresh_from_db()

        self.assertEqual(
            self.user.pending_email,
            "pending@example.com",
        )

    def test_cancellation_requires_login(self):

        self.client.logout()

        response = self.client.post(
            reverse("email_change_cancel")
        )

        self.assertRedirects(
            response,
            (
                f"{reverse('login')}?"
                f"next={reverse('email_change_cancel')}"
            ),
            fetch_redirect_response=False,
        )