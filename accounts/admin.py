from django.contrib import admin, messages
from django.contrib.auth.admin import UserAdmin

from .models import (
    User,
    Profile,
    Notification,
    Team,
    LoginAttempt,
)


@admin.register(User)
class AuthHubUserAdmin(UserAdmin):

    fieldsets = UserAdmin.fieldsets + (
        (
            "Email verification",
            {
                "fields": ("email_verification_started_at",),
            },
        ),
        (
            "Email change",
            {
                "fields": (
                    "pending_email",
                    "email_change_requested_at",
                ),
            },
        ),
    )

    readonly_fields = UserAdmin.readonly_fields + (
        "email_verification_started_at",
        "pending_email",
        "email_change_requested_at",
    )

    actions = (
        "delete_selected",
        "disable_users_and_cancel_verification",
    )

    def save_model(self, request, obj, form, change):

        if obj.is_active:
            obj.email_verification_started_at = None

        elif change:
            previous_is_active = User.objects.only(
                "is_active"
            ).get(pk=obj.pk).is_active

            if previous_is_active:
                obj.email_verification_started_at = None

        super().save_model(request, obj, form, change)

    @admin.action(
        description=(
            "Disable selected users and cancel pending email verification"
        )
    )
    def disable_users_and_cancel_verification(self, request, queryset):

        updated_count = queryset.update(
            is_active=False,
            email_verification_started_at=None,
        )

        self.message_user(
            request,
            (
                f"{updated_count} user(s) were disabled "
                "and pending email verification was cancelled."
            ),
            level=messages.SUCCESS,
        )


@admin.register(LoginAttempt)
class LoginAttemptAdmin(admin.ModelAdmin):

    list_display = (
        "created_at",
        "attempted_username",
        "user",
        "ip_address",
        "result",
    )

    list_filter = (
        "result",
        "created_at",
    )

    search_fields = (
        "attempted_username",
        "ip_address",
        "user__username",
    )

    readonly_fields = (
        "user",
        "attempted_username",
        "ip_address",
        "user_agent",
        "result",
        "created_at",
    )

    date_hierarchy = "created_at"

    list_per_page = 50

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


admin.site.register(Profile)
admin.site.register(Notification)
admin.site.register(Team)