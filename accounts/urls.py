
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.urls import path

from . import views
from .email_change import (
    cancel_email_change,
    email_change_complete,
    email_change_confirm,
    email_change_request,
)
from .login_security import secure_login_view
from .password_reset import RateLimitedPasswordResetView
from .session_management import (
    active_sessions,
    revoke_all_sessions,
    revoke_session,
)
from .session_security import (
    SessionAwarePasswordChangeView,
    SessionAwarePasswordResetConfirmView,
)


urlpatterns = [
    path(
        "",
        views.home,
        name="home",
    ),

    path(
        "hello/",
        views.hello,
        name="hello",
    ),

    path(
        "message/",
        views.message,
        name="message",
    ),

    path(
        "register/",
        views.register,
        name="register",
    ),

    # Secure login
    path(
        "login/",
        secure_login_view,
        name="login",
    ),

    path(
        "logout/",
        views.logout_view,
        name="logout",
    ),

    path(
        "dashboard/",
        views.dashboard,
        name="dashboard",
    ),

    # Session management
    path(
        "sessions/",
        active_sessions,
        name="active_sessions",
    ),

    path(
        "sessions/<int:session_id>/revoke/",
        revoke_session,
        name="revoke_session",
    ),

    path(
        "sessions/revoke-all/",
        revoke_all_sessions,
        name="revoke_all_sessions",
    ),

    # Notification moderation
    path(
        "moderation/notifications/",
        views.notification_moderation,
        name="notification_moderation",
    ),

    path(
        "profiles/<int:profile_id>/",
        views.profile_detail,
        name="profile_detail",
    ),

    path(
        "profile/edit/",
        views.profile_edit,
        name="profile_edit",
    ),

    path(
        "profile/",
        views.my_profile,
        name="my_profile",
    ),

    # Email verification
    path(
        "verify-email/<str:token>/",
        views.verify_email,
        name="verify_email",
    ),

    path(
        "resend-verification/",
        views.resend_verification,
        name="resend_verification",
    ),

    # Email address changes
    path(
        "email-change/",
        login_required(
            email_change_request,
            login_url="login",
        ),
        name="email_change",
    ),

    path(
        "email-change/cancel/",
        login_required(
            cancel_email_change,
            login_url="login",
        ),
        name="email_change_cancel",
    ),

    path(
        "email-change/confirm/<str:token>/",
        email_change_confirm,
        name="email_change_confirm",
    ),

    path(
        "email-change/complete/",
        email_change_complete,
        name="email_change_complete",
    ),

    # Password change
    path(
        "password-change/",
        login_required(
            SessionAwarePasswordChangeView.as_view(
                template_name="accounts/password_change_form.html",
            ),
            login_url="login",
        ),
        name="password_change",
    ),

    path(
        "password-change/done/",
        login_required(
            auth_views.PasswordChangeDoneView.as_view(
                template_name="accounts/password_change_done.html",
            ),
            login_url="login",
        ),
        name="password_change_done",
    ),

    # Password recovery
    path(
        "password-reset/",
        RateLimitedPasswordResetView.as_view(
            template_name="accounts/password_reset_form.html",
            email_template_name="accounts/password_reset_email.txt",
            subject_template_name="accounts/password_reset_subject.txt",
        ),
        name="password_reset",
    ),

    path(
        "password-reset/done/",
        auth_views.PasswordResetDoneView.as_view(
            template_name="accounts/password_reset_done.html",
        ),
        name="password_reset_done",
    ),

    path(
        "password-reset/confirm/<uidb64>/<token>/",
        SessionAwarePasswordResetConfirmView.as_view(
            template_name="accounts/password_reset_confirm.html",
        ),
        name="password_reset_confirm",
    ),

    path(
        "password-reset/complete/",
        auth_views.PasswordResetCompleteView.as_view(
            template_name="accounts/password_reset_complete.html",
        ),
        name="password_reset_complete",
    ),
]
