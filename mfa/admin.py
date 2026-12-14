from django.contrib import admin

from .models import TOTPDevice


@admin.register(TOTPDevice)
class TOTPDeviceAdmin(admin.ModelAdmin):
    """Admins can see who uses 2FA and remove a lost device (the user then sets it up again)."""

    list_display = ("user", "confirmed_at", "last_used_at")
    search_fields = ("user__username", "user__email")
    exclude = ("secret_encrypted",)
    readonly_fields = ("user", "confirmed_at", "last_used_at", "last_used_step")

    def has_add_permission(self, request):
        return False
