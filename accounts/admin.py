from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as DjangoUserAdmin

from . import services
from .models import AuditEvent, User


@admin.register(User)
class UserAdmin(DjangoUserAdmin):
    list_display = ("username", "email", "tenant", "email_verified", "is_staff", "is_active", "deleted")
    list_filter = ("tenant", "is_staff", "is_active", "email_verified", "gender")
    search_fields = ("username", "email", "first_name", "last_name", "phone_number")
    ordering = ("-last_updated",)
    readonly_fields = ("id", "last_login", "date_joined", "last_updated", "password_changed_at", "deleted")
    fieldsets = DjangoUserAdmin.fieldsets + (
        (
            "Profile",
            {
                "fields": (
                    "id", "email_verified", "gender", "phone_number", "password_changed_at", "last_updated", "deleted",
                ),
            },
        ),
    )
    add_fieldsets = (
        (None, {"classes": ("wide",), "fields": ("tenant", "username", "email", "password1", "password2")}),
    )
    actions = ["restore_users"]

    def get_queryset(self, request):
        # The Django admin is for the platform team only (config.admin): every tenant,
        # soft-deleted users included, so they can be inspected and restored.
        return User.platform_objects.select_related("tenant")

    @admin.action(description="Restore selected soft-deleted users")
    def restore_users(self, request, queryset):
        restored = 0
        for user in queryset.filter(deleted__isnull=False):
            services.staff_restore_user(request, user)
            restored += 1
        self.message_user(request, f"Restored {restored} user(s).")


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    """Read-only: audit events can be viewed and filtered, never edited or deleted here."""

    list_display = ("created_at", "tenant", "action", "actor", "target", "ip_address", "request_id")
    list_filter = ("tenant", "action")
    search_fields = ("actor__username", "target__username", "target__email", "ip_address", "request_id")
    date_hierarchy = "created_at"
    list_select_related = ("actor", "target")
    readonly_fields = [field.name for field in AuditEvent._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
