
import hashlib
from urllib.parse import urlsplit

from django.core import mail
from django.core.cache import cache
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.test import Client, TestCase
from django.urls import reverse

from .models import UserSession


User = get_user_model()


class SessionSecurityTests(TestCase):

    OLD_PASSWORD = "Original-Password-482!"
    NEW_PASSWORD = "New-Strong-Password-957!"

    def setUp(self):

        cache.clear()
        mail.outbox = []

        self.user = User.objects.create_user(
            username="session_security_user",
            email="session-security@example.com",
            password=self.OLD_PASSWORD,
            is_active=True,
        )

    def _create_authenticated_client(self):

        client = Client()

        self.assertTrue(
            client.login(
                username=self.user.username,
                password=self.OLD_PASSWORD,
            )
        )

        response = client.get(
            reverse("dashboard"),
            REMOTE_ADDR="203.0.113.25",
            HTTP_USER_AGENT="AuthHub Session Security Test",
        )

        self.assertEqual(response.status_code, 200)

        session_key = client.session.session_key

        session_key_hash = hashlib.sha256(
            session_key.encode("utf-8")
        ).hexdigest()

        session_record = UserSession.objects.get(
            user=self.user,
            session_key_hash=session_key_hash,
        )

        return client, session_key, session_record

    def _request_password_reset(self):

        client = Client()

        response = client.post(
            reverse("password_reset"),
            {
                "email": self.user.email,
            },
            REMOTE_ADDR="198.51.100.100",
        )

        self.assertRedirects(
            response,
            reverse("password_reset_done"),
        )

        self.assertEqual(
            len(mail.outbox),
            1,
        )

        reset_link = next(
            (
                line.strip()
                for line in mail.outbox[0].body.splitlines()
                if "/password-reset/confirm/" in line
            ),
            None,
        )

        self.assertIsNotNone(reset_link)

        reset_path = urlsplit(reset_link).path

        response = client.get(
            reset_path,
            follow=True,
        )

        self.assertEqual(response.status_code, 200)

        self.assertTrue(
            response.context["validlink"]
        )

        confirm_path = response.request["PATH_INFO"]

        return client, confirm_path

    def test_password_change_preserves_current_device(self):

        current_client, current_key, current_record = (
            self._create_authenticated_client()
        )

        other_client, other_key, other_record = (
            self._create_authenticated_client()
        )

        response = current_client.post(
            reverse("password_change"),
            {
                "old_password": self.OLD_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )

        self.assertRedirects(
            response,
            reverse("password_change_done"),
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(self.NEW_PASSWORD)
        )

        # The previous current session record is revoked
        # because Django rotates its session key.
        current_record.refresh_from_db()

        self.assertIsNotNone(
            current_record.revoked_at
        )

        # The other device must also be revoked.
        other_record.refresh_from_db()

        self.assertIsNotNone(
            other_record.revoked_at
        )

        # The other device's actual Django session is deleted.
        self.assertFalse(
            Session.objects.filter(
                session_key=other_key
            ).exists()
        )

        # The current browser receives a new session key.
        new_current_key = current_client.session.session_key

        self.assertNotEqual(
            current_key,
            new_current_key,
        )

        new_current_hash = hashlib.sha256(
            new_current_key.encode("utf-8")
        ).hexdigest()

        new_current_record = UserSession.objects.get(
            user=self.user,
            session_key_hash=new_current_hash,
        )

        self.assertIsNone(
            new_current_record.revoked_at
        )

        # The current browser remains authenticated.
        dashboard_response = current_client.get(
            reverse("dashboard")
        )

        self.assertEqual(
            dashboard_response.status_code,
            200,
        )

        # The other browser is no longer authenticated.
        dashboard_response = other_client.get(
            reverse("dashboard")
        )

        self.assertEqual(
            dashboard_response.status_code,
            302,
        )

        self.assertIn(
            "/login/",
            dashboard_response.url,
        )

        # The new password works for future logins.
        new_client = Client()

        self.assertTrue(
            new_client.login(
                username=self.user.username,
                password=self.NEW_PASSWORD,
            )
        )

    def test_password_reset_revokes_every_device(self):

        client_one, key_one, record_one = (
            self._create_authenticated_client()
        )

        client_two, key_two, record_two = (
            self._create_authenticated_client()
        )

        reset_client, confirm_path = (
            self._request_password_reset()
        )

        response = reset_client.post(
            confirm_path,
            {
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )

        self.assertRedirects(
            response,
            reverse("password_reset_complete"),
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(self.NEW_PASSWORD)
        )

        # Every previously authenticated device must be revoked.
        record_one.refresh_from_db()
        record_two.refresh_from_db()

        self.assertIsNotNone(record_one.revoked_at)
        self.assertIsNotNone(record_two.revoked_at)

        # Their actual Django sessions must also be deleted.
        self.assertFalse(
            Session.objects.filter(
                session_key__in=[key_one, key_two]
            ).exists()
        )

        # Neither previous browser can access protected pages.
        response_one = client_one.get(
            reverse("dashboard")
        )

        response_two = client_two.get(
            reverse("dashboard")
        )

        self.assertEqual(response_one.status_code, 302)
        self.assertEqual(response_two.status_code, 302)

        self.assertIn("/login/", response_one.url)
        self.assertIn("/login/", response_two.url)

        # The new password works normally.
        new_client = Client()

        self.assertTrue(
            new_client.login(
                username=self.user.username,
                password=self.NEW_PASSWORD,
            )
        )
