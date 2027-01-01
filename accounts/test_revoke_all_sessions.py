
import hashlib
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from .models import UserSession


User = get_user_model()


class RevokeAllSessionsTests(TestCase):

    def setUp(self):

        self.password = "Revoke-All-Sessions-Test-82!"

        self.user = User.objects.create_user(
            username="revoke_all_owner",
            email="",
            password=self.password,
        )

        self.other_user = User.objects.create_user(
            username="unrelated_account",
            email="",
            password=self.password,
        )

    def _create_logged_in_client(self, user):

        client = Client()

        self.assertTrue(
            client.login(
                username=user.username,
                password=self.password,
            )
        )

        response = client.get(
            reverse("dashboard"),
            REMOTE_ADDR="203.0.113.25",
            HTTP_USER_AGENT="AuthHub Test Browser",
        )

        self.assertEqual(response.status_code, 200)

        session_key = client.session.session_key

        # Identify this specific browser's session record.
        session_key_hash = hashlib.sha256(
            session_key.encode("utf-8")
        ).hexdigest()

        session_record = UserSession.objects.get(
            user=user,
            session_key_hash=session_key_hash,
        )

        return client, session_key, session_record

    def test_revoke_all_requires_login(self):

        client = Client()

        response = client.post(
            reverse("revoke_all_sessions")
        )

        self.assertEqual(response.status_code, 302)

        self.assertIn(
            "/login/",
            response.url,
        )

    def test_revoke_all_rejects_get_requests(self):

        client, session_key, session_record = (
            self._create_logged_in_client(self.user)
        )

        response = client.get(
            reverse("revoke_all_sessions")
        )

        self.assertEqual(response.status_code, 405)

        session_record.refresh_from_db()

        self.assertIsNone(session_record.revoked_at)

    def test_revoke_all_logs_out_every_device(self):

        client_one, key_one, record_one = (
            self._create_logged_in_client(self.user)
        )

        client_two, key_two, record_two = (
            self._create_logged_in_client(self.user)
        )

        other_client, other_key, other_record = (
            self._create_logged_in_client(self.other_user)
        )

        response = client_one.post(
            reverse("revoke_all_sessions")
        )

        self.assertRedirects(
            response,
            reverse("login"),
        )

        # The current browser must also be logged out.
        self.assertNotIn(
            "_auth_user_id",
            client_one.session,
        )

        # Both sessions belonging to the target user must be revoked.
        record_one.refresh_from_db()
        record_two.refresh_from_db()

        self.assertIsNotNone(record_one.revoked_at)
        self.assertIsNotNone(record_two.revoked_at)

        # Their actual Django sessions must be deleted.
        self.assertFalse(
            Session.objects.filter(
                session_key__in=[key_one, key_two]
            ).exists()
        )

        # The second browser must also be logged out.
        response = client_two.get(
            reverse("dashboard")
        )

        self.assertEqual(response.status_code, 302)

        self.assertIn(
            "/login/",
            response.url,
        )

        # Another user's session must remain untouched.
        other_record.refresh_from_db()

        self.assertIsNone(other_record.revoked_at)

        self.assertTrue(
            Session.objects.filter(
                session_key=other_key
            ).exists()
        )

        response = other_client.get(
            reverse("dashboard")
        )

        self.assertEqual(response.status_code, 200)

    def test_revoke_all_closes_expired_tracking_records_too(self):

        # Keep the current browser logged in.
        client, current_key, current_record = (
            self._create_logged_in_client(self.user)
        )

        # Create another session belonging to the same user.
        other_client, other_key, other_record = (
            self._create_logged_in_client(self.user)
        )

        # Expire the other browser's Django session.
        Session.objects.filter(
            session_key=other_key
        ).update(
            expire_date=timezone.now() - timedelta(seconds=1)
        )

        # The current browser can still authenticate and execute
        # the revoke-all operation.
        response = client.post(
            reverse("revoke_all_sessions")
        )

        self.assertRedirects(
            response,
            reverse("login"),
        )

        current_record.refresh_from_db()
        other_record.refresh_from_db()

        # Both tracking records must be revoked, including the one
        # whose Django session had already expired.
        self.assertIsNotNone(current_record.revoked_at)
        self.assertIsNotNone(other_record.revoked_at)

        # The current browser's Django session must be deleted.
        self.assertFalse(
            Session.objects.filter(
                session_key=current_key
            ).exists()
        )
