
import hashlib
from datetime import timedelta

from django.test import Client, TestCase
from django.utils import timezone

from django.contrib.auth import get_user_model

from .models import UserSession


User = get_user_model()


class UserSessionMiddlewareTests(TestCase):

    def setUp(self):

        self.user = User.objects.create_user(
            username="session_test_user",
            email="",
            password="Session-Test-Password-82!",
        )

    def test_successful_login_creates_session_record(self):

        client = Client()

        response = client.post(
            "/login/",
            {
                "username": "session_test_user",
                "password": "Session-Test-Password-82!",
            },
            REMOTE_ADDR="203.0.113.25",
            HTTP_USER_AGENT="AuthHub Test Browser",
        )

        self.assertEqual(response.status_code, 302)

        session_key = client.session.session_key

        self.assertIsNotNone(session_key)

        expected_hash = hashlib.sha256(
            session_key.encode("utf-8")
        ).hexdigest()

        session_record = UserSession.objects.get(
            user=self.user
        )

        self.assertEqual(
            session_record.session_key_hash,
            expected_hash,
        )

        # The database must not contain the original session key.
        self.assertNotEqual(
            session_record.session_key_hash,
            session_key,
        )

        self.assertEqual(
            session_record.ip_address,
            "203.0.113.25",
        )

        self.assertEqual(
            session_record.user_agent,
            "AuthHub Test Browser",
        )

        self.assertIsNone(session_record.revoked_at)

    def test_authenticated_request_updates_last_activity(self):

        client = Client()

        self.assertTrue(
            client.login(
                username="session_test_user",
                password="Session-Test-Password-82!",
            )
        )

        response = client.get("/dashboard/")

        self.assertEqual(response.status_code, 200)

        session_record = UserSession.objects.get(
            user=self.user
        )

        old_activity = timezone.now() - timedelta(hours=1)

        UserSession.objects.filter(
            pk=session_record.pk
        ).update(
            last_activity_at=old_activity,
        )

        response = client.get(
            "/dashboard/",
            REMOTE_ADDR="203.0.113.30",
            HTTP_USER_AGENT="Updated Test Browser",
        )

        self.assertEqual(response.status_code, 200)

        session_record.refresh_from_db()

        self.assertGreater(
            session_record.last_activity_at,
            old_activity,
        )

        self.assertEqual(
            session_record.ip_address,
            "203.0.113.30",
        )

        self.assertEqual(
            session_record.user_agent,
            "Updated Test Browser",
        )

    def test_normal_logout_marks_session_as_revoked(self):

        client = Client()

        self.assertTrue(
            client.login(
                username="session_test_user",
                password="Session-Test-Password-82!",
            )
        )

        client.get("/dashboard/")

        session_record = UserSession.objects.get(
            user=self.user
        )

        self.assertIsNone(session_record.revoked_at)

        response = client.post("/logout/")

        self.assertEqual(response.status_code, 302)

        session_record.refresh_from_db()

        self.assertIsNotNone(session_record.revoked_at)

    def test_revoked_session_is_logged_out_on_next_request(self):

        client = Client()

        self.assertTrue(
            client.login(
                username="session_test_user",
                password="Session-Test-Password-82!",
            )
        )

        client.get("/dashboard/")

        session_record = UserSession.objects.get(
            user=self.user
        )

        session_record.revoked_at = timezone.now()

        session_record.save(
            update_fields=["revoked_at"]
        )

        response = client.get("/dashboard/")

        self.assertEqual(response.status_code, 302)

        self.assertTrue(
            response.url.startswith("/login/")
        )

        self.assertNotIn(
            "_auth_user_id",
            client.session,
        )

    def test_anonymous_requests_do_not_create_session_records(self):

        client = Client()

        response = client.get("/")

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            UserSession.objects.count(),
            0,
        )
