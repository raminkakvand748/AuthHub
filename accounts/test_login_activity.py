from django.contrib import admin
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse

from accounts.models import LoginAttempt


User = get_user_model()


class LoginActivityTests(TestCase):

    PASSWORD = "Login-Strong-Password-82!vQ"

    def setUp(self):
        cache.clear()

        self.user = User.objects.create_user(
            username="activity-test-user",
            email="activity-test@example.com",
            password=self.PASSWORD,
        )

        self.login_url = reverse("login")

    def attempt_login(
        self,
        username="activity-test-user",
        password="Wrong-Password-123!",
        ip_address="127.0.0.1",
        user_agent="AuthHub Test Browser",
    ):
        return self.client.post(
            self.login_url,
            {
                "username": username,
                "password": password,
            },
            REMOTE_ADDR=ip_address,
            HTTP_USER_AGENT=user_agent,
        )

    def test_failed_login_creates_activity_record(self):

        response = self.attempt_login()

        self.assertEqual(
            response.status_code,
            200,
        )

        attempt = LoginAttempt.objects.get()

        self.assertEqual(
            attempt.user,
            self.user,
        )

        self.assertEqual(
            attempt.attempted_username,
            "activity-test-user",
        )

        self.assertEqual(
            attempt.ip_address,
            "127.0.0.1",
        )

        self.assertEqual(
            attempt.user_agent,
            "AuthHub Test Browser",
        )

        self.assertEqual(
            attempt.result,
            LoginAttempt.Result.FAILED,
        )

        self.assertIsNotNone(
            attempt.created_at
        )

    def test_successful_login_creates_activity_record(self):

        response = self.attempt_login(
            password=self.PASSWORD,
        )

        self.assertRedirects(
            response,
            reverse("home"),
        )

        attempt = LoginAttempt.objects.get()

        self.assertEqual(
            attempt.user,
            self.user,
        )

        self.assertEqual(
            attempt.result,
            LoginAttempt.Result.SUCCESS,
        )

        self.assertEqual(
            attempt.attempted_username,
            "activity-test-user",
        )

    def test_unknown_username_creates_record_without_user(self):

        response = self.attempt_login(
            username="unknown-activity-user",
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        attempt = LoginAttempt.objects.get()

        self.assertIsNone(
            attempt.user
        )

        self.assertEqual(
            attempt.attempted_username,
            "unknown-activity-user",
        )

        self.assertEqual(
            attempt.result,
            LoginAttempt.Result.FAILED,
        )

    def test_rate_limited_login_creates_blocked_record(self):

        with override_settings(
            LOGIN_FAILURES_PER_IDENTIFIER_IP=1,
            LOGIN_FAILURES_PER_IP=10,
        ):

            first_response = self.attempt_login()

            self.assertEqual(
                first_response.status_code,
                200,
            )

            second_response = self.attempt_login(
                password=self.PASSWORD,
            )

            self.assertEqual(
                second_response.status_code,
                200,
            )

        attempts = list(
            LoginAttempt.objects.order_by("created_at")
        )

        self.assertEqual(
            len(attempts),
            2,
        )

        self.assertEqual(
            attempts[0].result,
            LoginAttempt.Result.FAILED,
        )

        self.assertEqual(
            attempts[1].result,
            LoginAttempt.Result.BLOCKED,
        )

    def test_inactive_account_attempt_is_recorded(self):

        self.user.is_active = False
        self.user.save(
            update_fields=["is_active"]
        )

        response = self.attempt_login(
            password=self.PASSWORD,
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        attempt = LoginAttempt.objects.get()

        self.assertEqual(
            attempt.user,
            self.user,
        )

        self.assertEqual(
            attempt.result,
            LoginAttempt.Result.FAILED,
        )

    def test_invalid_ip_address_is_not_stored(self):

        response = self.attempt_login(
            ip_address="not-a-valid-ip",
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        attempt = LoginAttempt.objects.get()

        self.assertIsNone(
            attempt.ip_address
        )

    def test_long_user_agent_is_truncated(self):

        long_user_agent = "A" * 700

        response = self.attempt_login(
            user_agent=long_user_agent,
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        attempt = LoginAttempt.objects.get()

        self.assertEqual(
            len(attempt.user_agent),
            512,
        )

    def test_deleting_user_preserves_activity_record(self):

        self.attempt_login()

        attempt = LoginAttempt.objects.get()

        self.assertEqual(
            attempt.user,
            self.user,
        )

        self.user.delete()

        attempt.refresh_from_db()

        self.assertIsNone(
            attempt.user
        )

        self.assertEqual(
            attempt.attempted_username,
            "activity-test-user",
        )

        self.assertEqual(
            attempt.result,
            LoginAttempt.Result.FAILED,
        )

    def test_password_is_never_stored_in_activity_model(self):

        self.attempt_login(
            password=self.PASSWORD,
        )

        attempt = LoginAttempt.objects.get()

        field_names = {
            field.name
            for field in LoginAttempt._meta.get_fields()
            if hasattr(field, "name")
        }

        self.assertNotIn(
            "password",
            field_names,
        )

        self.assertNotIn(
            self.PASSWORD,
            str(attempt.__dict__),
        )

    def test_login_attempt_admin_is_read_only(self):

        admin_user = User.objects.create_superuser(
            username="activity-admin",
            email="activity-admin@example.com",
            password="Admin-Strong-Password-82!vQ",
        )

        request = RequestFactory().get("/admin/")
        request.user = admin_user

        model_admin = admin.site._registry[LoginAttempt]

        self.assertFalse(
            model_admin.has_add_permission(request)
        )

        self.assertFalse(
            model_admin.has_change_permission(request)
        )

        self.assertFalse(
            model_admin.has_delete_permission(request)
        )