from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as DjangoUserAdmin

from .models import User


@admin.register(User)
class UserAdmin(DjangoUserAdmin):
    list_display = ("username", "email", "email_verified", "gender", "phone_number", "is_staff", "is_active", "deleted")
    list_filter = ("is_staff", "is_active", "email_verified", "gender")
    search_fields = ("username", "email", "first_name", "last_name", "phone_number")
    ordering = ("-last_updated",)
    readonly_fields = ("id", "last_login", "date_joined", "last_updated", "deleted")
    fieldsets = DjangoUserAdmin.fieldsets + (
        ("Profile", {"fields": ("id", "email_verified", "gender", "phone_number", "last_updated", "deleted")}),
    )
    add_fieldsets = (
        (None, {"classes": ("wide",), "fields": ("username", "email", "password1", "password2")}),
    )
    actions = ["restore_users"]

    def get_queryset(self, request):
        # Show soft-deleted users too, so they can be inspected and restored.
        return User.all_objects.all()

    @admin.action(description="Restore selected soft-deleted users")
    def restore_users(self, request, queryset):
        restored = 0
        for user in queryset.filter(deleted__isnull=False):
            user.undelete()
            restored += 1
        self.message_user(request, f"Restored {restored} user(s).")
