from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.login_security import (
    GENERIC_LOGIN_ERROR,
    _get_login_keys,
)


User = get_user_model()


class LoginSecurityTests(TestCase):

    PASSWORD = "Login-Strong-Password-82!vQ"

    def setUp(self):
        cache.clear()

        self.user = User.objects.create_user(
            username="login-security-user",
            email="login-security@example.com",
            password=self.PASSWORD,
        )

        self.login_url = reverse("login")

    def attempt_login(
        self,
        username,
        password,
        ip_address="127.0.0.1",
    ):
        return self.client.post(
            self.login_url,
            {
                "username": username,
                "password": password,
            },
            REMOTE_ADDR=ip_address,
        )

    def test_login_page_loads(self):

        response = self.client.get(self.login_url)

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertTemplateUsed(
            response,
            "accounts/login.html",
        )

    def test_incorrect_password_is_rejected_and_recorded(self):

        response = self.attempt_login(
            "login-security-user",
            "Wrong-Password-123!",
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertFalse(
            response.wsgi_request.user.is_authenticated
        )

        self.assertIn(
            GENERIC_LOGIN_ERROR,
            response.context["form"].non_field_errors(),
        )

        identifier_key, ip_key = _get_login_keys(
            "login-security-user",
            "127.0.0.1",
        )

        self.assertEqual(
            cache.get(identifier_key),
            1,
        )

        self.assertEqual(
            cache.get(ip_key),
            1,
        )

    def test_unknown_and_existing_user_errors_are_identical(self):

        existing_response = self.attempt_login(
            "login-security-user",
            "Wrong-Password-123!",
            ip_address="127.0.0.1",
        )

        unknown_response = self.attempt_login(
            "unknown-user",
            "Wrong-Password-123!",
            ip_address="127.0.0.2",
        )

        existing_errors = list(
            existing_response.context["form"].non_field_errors()
        )

        unknown_errors = list(
            unknown_response.context["form"].non_field_errors()
        )

        self.assertEqual(
            existing_errors,
            unknown_errors,
        )

        self.assertEqual(
            existing_errors,
            [GENERIC_LOGIN_ERROR],
        )

    def test_inactive_user_gets_generic_login_error(self):

        self.user.is_active = False
        self.user.save(update_fields=["is_active"])

        response = self.attempt_login(
            "login-security-user",
            self.PASSWORD,
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertEqual(
            list(response.context["form"].non_field_errors()),
            [GENERIC_LOGIN_ERROR],
        )

        self.assertFalse(
            response.wsgi_request.user.is_authenticated
        )

    def test_identifier_ip_limit_blocks_additional_attempts(self):

        with override_settings(
            LOGIN_FAILURES_PER_IDENTIFIER_IP=2,
            LOGIN_FAILURES_PER_IP=10,
        ):

            for _ in range(2):

                response = self.attempt_login(
                    "login-security-user",
                    "Wrong-Password-123!",
                )

                self.assertEqual(
                    response.status_code,
                    200,
                )

            # Even the correct password is rejected because
            # this username/IP combination reached its limit.
            response = self.attempt_login(
                "login-security-user",
                self.PASSWORD,
            )

            self.assertEqual(
                response.status_code,
                200,
            )

            self.assertEqual(
                list(response.context["form"].non_field_errors()),
                [GENERIC_LOGIN_ERROR],
            )

            self.assertNotIn(
                "_auth_user_id",
                self.client.session,
            )

    def test_ip_limit_is_shared_across_different_usernames(self):

        with override_settings(
            LOGIN_FAILURES_PER_IDENTIFIER_IP=10,
            LOGIN_FAILURES_PER_IP=2,
        ):

            self.attempt_login(
                "unknown-user-one",
                "Wrong-Password-123!",
            )

            self.attempt_login(
                "unknown-user-two",
                "Wrong-Password-123!",
            )

            # This account has not failed authentication,
            # but the IP address has reached its limit.
            response = self.attempt_login(
                "login-security-user",
                self.PASSWORD,
            )

            self.assertEqual(
                response.status_code,
                200,
            )

            self.assertEqual(
                list(response.context["form"].non_field_errors()),
                [GENERIC_LOGIN_ERROR],
            )

            self.assertNotIn(
                "_auth_user_id",
                self.client.session,
            )

    def test_attempts_from_different_ips_are_counted_separately(self):

        with override_settings(
            LOGIN_FAILURES_PER_IDENTIFIER_IP=1,
            LOGIN_FAILURES_PER_IP=10,
        ):

            self.attempt_login(
                "login-security-user",
                "Wrong-Password-123!",
                ip_address="127.0.0.1",
            )

            # A different IP has a separate identifier/IP counter.
            response = self.attempt_login(
                "login-security-user",
                self.PASSWORD,
                ip_address="127.0.0.2",
            )

            self.assertRedirects(
                response,
                reverse("home"),
            )

            self.assertEqual(
                str(self.client.session["_auth_user_id"]),
                str(self.user.pk),
            )

    def test_successful_login_clears_identifier_counter(self):

        self.attempt_login(
            "login-security-user",
            "Wrong-Password-123!",
        )

        identifier_key, ip_key = _get_login_keys(
            "login-security-user",
            "127.0.0.1",
        )

        self.assertEqual(
            cache.get(identifier_key),
            1,
        )

        response = self.attempt_login(
            "login-security-user",
            self.PASSWORD,
        )

        self.assertRedirects(
            response,
            reverse("home"),
        )

        self.assertIsNone(
            cache.get(identifier_key)
        )

        # Successful authentication does not erase
        # the IP-wide failure history.
        self.assertEqual(
            cache.get(ip_key),
            1,
        )

    def test_empty_password_is_not_counted_as_login_attempt(self):

        response = self.attempt_login(
            "login-security-user",
            "",
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        identifier_key, ip_key = _get_login_keys(
            "login-security-user",
            "127.0.0.1",
        )

        self.assertIsNone(
            cache.get(identifier_key)
        )

        self.assertIsNone(
            cache.get(ip_key)
        )

    def test_login_cache_keys_do_not_expose_usernames_or_ips(self):

        identifier_key, ip_key = _get_login_keys(
            "private-username",
            "192.0.2.123",
        )

        self.assertNotIn(
            "private-username",
            identifier_key,
        )

        self.assertNotIn(
            "192.0.2.123",
            identifier_key,
        )

        self.assertNotIn(
            "192.0.2.123",
            ip_key,
        )