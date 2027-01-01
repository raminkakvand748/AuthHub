from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse


User = get_user_model()


class PasswordChangeTests(TestCase):
    OLD_PASSWORD = "Old-Strong-Password-82!vQ"
    NEW_PASSWORD = "New-Strong-Password-94!xR"

    def setUp(self):
        self.user = User.objects.create_user(
            username="password-change-user",
            email="password-change@example.com",
            password=self.OLD_PASSWORD,
        )

        self.password_change_url = reverse("password_change")
        self.password_change_done_url = reverse(
            "password_change_done"
        )

        self.client.force_login(self.user)

    def test_password_change_page_requires_login(self):
        self.client.logout()

        response = self.client.get(
            self.password_change_url
        )

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={self.password_change_url}",
            fetch_redirect_response=False,
        )

    def test_password_change_done_page_requires_login(self):
        self.client.logout()

        response = self.client.get(
            self.password_change_done_url
        )

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={self.password_change_done_url}",
            fetch_redirect_response=False,
        )

    def test_incorrect_current_password_is_rejected(self):
        response = self.client.post(
            self.password_change_url,
            {
                "old_password": "Wrong-Current-Password-123!",
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "old_password",
            response.context["form"].errors,
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(self.OLD_PASSWORD)
        )

    def test_mismatched_new_passwords_are_rejected(self):
        response = self.client.post(
            self.password_change_url,
            {
                "old_password": self.OLD_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": "Different-Password-123!xR",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "new_password2",
            response.context["form"].errors,
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(self.OLD_PASSWORD)
        )

    def test_common_password_is_rejected(self):
        response = self.client.post(
            self.password_change_url,
            {
                "old_password": self.OLD_PASSWORD,
                "new_password1": "password",
                "new_password2": "password",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            response.context["form"].errors
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(self.OLD_PASSWORD)
        )

    def test_successful_password_change(self):
        response = self.client.post(
            self.password_change_url,
            {
                "old_password": self.OLD_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )

        self.assertRedirects(
            response,
            self.password_change_done_url,
        )

        self.user.refresh_from_db()

        self.assertTrue(
            self.user.check_password(self.NEW_PASSWORD)
        )

        self.assertFalse(
            self.user.check_password(self.OLD_PASSWORD)
        )

    def test_user_remains_logged_in_after_password_change(self):
        response = self.client.post(
            self.password_change_url,
            {
                "old_password": self.OLD_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
            follow=True,
        )

        self.assertEqual(
            response.redirect_chain,
            [(self.password_change_done_url, 302)],
        )

        self.assertContains(
            response,
            "Password Changed Successfully",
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