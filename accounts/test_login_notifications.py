from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import LoginAttempt


User = get_user_model()


class LoginNotificationTests(TestCase):

    PASSWORD = "Login-Strong-Password-82!vQ"

    def setUp(self):

        cache.clear()
        mail.outbox.clear()

        self.user = User.objects.create_user(
            username="notification-user",
            email="notification@example.com",
            password=self.PASSWORD,
        )

        self.login_url = reverse("login")

    def attempt_login(
        self,
        password=None,
        ip_address="192.0.2.10",
        user_agent="AuthHub Notification Test Browser",
    ):

        if password is None:
            password = self.PASSWORD

        return self.client.post(
            self.login_url,
            {
                "username": self.user.username,
                "password": password,
            },
            REMOTE_ADDR=ip_address,
            HTTP_USER_AGENT=user_agent,
        )

    def test_first_successful_login_from_ip_sends_notification(self):

        response = self.attempt_login()

        self.assertRedirects(
            response,
            reverse("home"),
        )

        self.assertEqual(
            len(mail.outbox),
            1,
        )

        email = mail.outbox[0]

        self.assertEqual(
            email.to,
            ["notification@example.com"],
        )

        self.assertEqual(
            email.subject,
            "New sign-in detected on your AuthHub account",
        )

        self.assertIn(
            "192.0.2.10",
            email.body,
        )

        self.assertIn(
            "AuthHub Notification Test Browser",
            email.body,
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.SUCCESS,
            ).count(),
            1,
        )

    def test_repeated_login_from_same_ip_does_not_send_another_email(self):

        first_response = self.attempt_login()

        self.assertRedirects(
            first_response,
            reverse("home"),
        )

        self.client.logout()

        second_response = self.attempt_login()

        self.assertRedirects(
            second_response,
            reverse("home"),
        )

        self.assertEqual(
            len(mail.outbox),
            1,
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.SUCCESS,
            ).count(),
            2,
        )

    def test_login_from_new_ip_sends_another_notification(self):

        first_response = self.attempt_login(
            ip_address="192.0.2.10",
        )

        self.assertRedirects(
            first_response,
            reverse("home"),
        )

        self.client.logout()

        second_response = self.attempt_login(
            ip_address="192.0.2.20",
        )

        self.assertRedirects(
            second_response,
            reverse("home"),
        )

        self.assertEqual(
            len(mail.outbox),
            2,
        )

        self.assertIn(
            "192.0.2.10",
            mail.outbox[0].body,
        )

        self.assertIn(
            "192.0.2.20",
            mail.outbox[1].body,
        )

    def test_failed_login_does_not_send_notification(self):

        response = self.attempt_login(
            password="Wrong-Password-123!",
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertEqual(
            len(mail.outbox),
            0,
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.FAILED,
            ).count(),
            1,
        )

    def test_blocked_login_does_not_send_notification(self):

        with override_settings(
            LOGIN_FAILURES_PER_IDENTIFIER_IP=1,
            LOGIN_FAILURES_PER_IP=10,
        ):

            first_response = self.attempt_login(
                password="Wrong-Password-123!",
            )

            self.assertEqual(
                first_response.status_code,
                200,
            )

            second_response = self.attempt_login()

            self.assertEqual(
                second_response.status_code,
                200,
            )

        self.assertEqual(
            len(mail.outbox),
            0,
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.BLOCKED,
            ).count(),
            1,
        )

    def test_email_delivery_exception_does_not_prevent_login(self):

        with patch(
            "accounts.login_notifications.send_mail",
            side_effect=OSError("Email server unavailable"),
        ):

            response = self.attempt_login()

        self.assertRedirects(
            response,
            reverse("home"),
        )

        self.assertEqual(
            str(self.client.session["_auth_user_id"]),
            str(self.user.pk),
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.SUCCESS,
            ).count(),
            1,
        )

    def test_zero_email_count_does_not_prevent_login(self):

        with patch(
            "accounts.login_notifications.send_mail",
            return_value=0,
        ):

            response = self.attempt_login()

        self.assertRedirects(
            response,
            reverse("home"),
        )

        self.assertEqual(
            str(self.client.session["_auth_user_id"]),
            str(self.user.pk),
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.SUCCESS,
            ).count(),
            1,
        )

    def test_user_without_email_can_still_log_in(self):

        self.user.email = ""
        self.user.save(update_fields=["email"])

        response = self.attempt_login()

        self.assertRedirects(
            response,
            reverse("home"),
        )

        self.assertEqual(
            len(mail.outbox),
            0,
        )

        self.assertEqual(
            LoginAttempt.objects.filter(
                user=self.user,
                result=LoginAttempt.Result.SUCCESS,
            ).count(),
            1,
        )

    def test_invalid_ip_does_not_prevent_login_or_send_notification(self):

        response = self.attempt_login(
            ip_address="not-a-valid-ip",
        )

        self.assertRedirects(
            response,
            reverse("home"),
        )

        self.assertEqual(
            len(mail.outbox),
            0,
        )

        attempt = LoginAttempt.objects.get(
            user=self.user,
            result=LoginAttempt.Result.SUCCESS,
        )

        self.assertIsNone(
            attempt.ip_address
        )