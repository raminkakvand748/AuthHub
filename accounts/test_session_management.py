
import hashlib
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from .models import UserSession


User = get_user_model()


class SessionManagementViewTests(TestCase):

    def setUp(self):

        self.password = "Session-Management-Test-82!"

        self.user = User.objects.create_user(
            username="session_owner",
            email="",
            password=self.password,
        )

        self.other_user = User.objects.create_user(
            username="another_session_owner",
            email="",
            password=self.password,
        )

    def _create_logged_in_client(self, user=None):

        if user is None:
            user = self.user

        client = Client()

        logged_in = client.login(
            username=user.username,
            password=self.password,
        )

        self.assertTrue(logged_in)

        response = client.get(
            reverse("dashboard"),
            REMOTE_ADDR="203.0.113.25",
            HTTP_USER_AGENT="AuthHub Session Test Browser",
        )

        self.assertEqual(response.status_code, 200)

        session_key = client.session.session_key

        session_key_hash = hashlib.sha256(
            session_key.encode("utf-8")
        ).hexdigest()

        session_record = UserSession.objects.get(
            session_key_hash=session_key_hash
        )

        return client, session_record

    def test_active_sessions_page_requires_login(self):

        client = Client()

        response = client.get(
            reverse("active_sessions")
        )

        self.assertEqual(response.status_code, 302)

        self.assertIn(
            "/login/",
            response.url,
        )

    def test_page_lists_only_current_users_live_sessions(self):

        client_one, record_one = self._create_logged_in_client()

        client_two, record_two = self._create_logged_in_client()

        other_client, other_record = self._create_logged_in_client(
            self.other_user
        )

        response = client_one.get(
            reverse("active_sessions")
        )

        self.assertEqual(response.status_code, 200)

        displayed_ids = {
            session.pk
            for session in response.context["sessions"]
        }

        self.assertEqual(
            displayed_ids,
            {
                record_one.pk,
                record_two.pk,
            },
        )

        self.assertNotIn(
            other_record.pk,
            displayed_ids,
        )

        self.assertEqual(
            response.context["active_session_count"],
            2,
        )

    def test_current_session_is_identified_correctly(self):

        client_one, record_one = self._create_logged_in_client()

        client_two, record_two = self._create_logged_in_client()

        response = client_one.get(
            reverse("active_sessions")
        )

        sessions = response.context["sessions"]

        current_sessions = [
            session
            for session in sessions
            if session.is_current
        ]

        other_sessions = [
            session
            for session in sessions
            if not session.is_current
        ]

        self.assertEqual(
            len(current_sessions),
            1,
        )

        self.assertEqual(
            current_sessions[0].pk,
            record_one.pk,
        )

        self.assertEqual(
            len(other_sessions),
            1,
        )

        self.assertEqual(
            other_sessions[0].pk,
            record_two.pk,
        )

    def test_expired_django_session_is_not_displayed(self):

        client_one, record_one = self._create_logged_in_client()

        client_two, record_two = self._create_logged_in_client()

        expired_session_key = client_two.session.session_key

        Session.objects.filter(
            session_key=expired_session_key
        ).update(
            expire_date=timezone.now() - timedelta(seconds=1)
        )

        response = client_one.get(
            reverse("active_sessions")
        )

        displayed_ids = {
            session.pk
            for session in response.context["sessions"]
        }

        self.assertIn(
            record_one.pk,
            displayed_ids,
        )

        self.assertNotIn(
            record_two.pk,
            displayed_ids,
        )

    def test_page_does_not_expose_raw_session_key_hash(self):

        client, session_record = self._create_logged_in_client()

        response = client.get(
            reverse("active_sessions")
        )

        self.assertEqual(response.status_code, 200)

        self.assertNotContains(
            response,
            session_record.session_key_hash,
        )

    def test_revoke_other_session_deletes_django_session(self):

        current_client, current_record = self._create_logged_in_client()

        other_client, other_record = self._create_logged_in_client()

        other_session_key = other_client.session.session_key

        response = current_client.post(
            reverse(
                "revoke_session",
                kwargs={"session_id": other_record.pk},
            )
        )

        self.assertRedirects(
            response,
            reverse("active_sessions"),
        )

        other_record.refresh_from_db()

        self.assertIsNotNone(
            other_record.revoked_at
        )

        self.assertFalse(
            Session.objects.filter(
                session_key=other_session_key
            ).exists()
        )

        # The other browser should no longer be authenticated.
        response = other_client.get(
            reverse("dashboard")
        )

        self.assertEqual(response.status_code, 302)

        self.assertIn(
            "/login/",
            response.url,
        )

    def test_user_cannot_revoke_another_users_session(self):

        current_client, current_record = self._create_logged_in_client()

        other_client, other_record = self._create_logged_in_client(
            self.other_user
        )

        other_session_key = other_client.session.session_key

        response = current_client.post(
            reverse(
                "revoke_session",
                kwargs={"session_id": other_record.pk},
            )
        )

        self.assertEqual(
            response.status_code,
            404,
        )

        other_record.refresh_from_db()

        self.assertIsNone(
            other_record.revoked_at
        )

        self.assertTrue(
            Session.objects.filter(
                session_key=other_session_key
            ).exists()
        )

    def test_user_cannot_revoke_current_session_from_sessions_page(self):

        client, session_record = self._create_logged_in_client()

        session_key = client.session.session_key

        response = client.post(
            reverse(
                "revoke_session",
                kwargs={"session_id": session_record.pk},
            )
        )

        self.assertRedirects(
            response,
            reverse("active_sessions"),
        )

        session_record.refresh_from_db()

        self.assertIsNone(
            session_record.revoked_at
        )

        self.assertTrue(
            Session.objects.filter(
                session_key=session_key
            ).exists()
        )

    def test_revoke_endpoint_rejects_get_requests(self):

        client, session_record = self._create_logged_in_client()

        response = client.get(
            reverse(
                "revoke_session",
                kwargs={"session_id": session_record.pk},
            )
        )

        self.assertEqual(
            response.status_code,
            405,
        )
