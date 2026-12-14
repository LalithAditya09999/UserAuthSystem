from django.contrib import admin

from .models import Passkey


@admin.register(Passkey)
class PasskeyAdmin(admin.ModelAdmin):
    list_display = ("name", "user", "backed_up", "created_at", "last_used_at")
    search_fields = ("user__username", "user__email", "name")
    readonly_fields = ("user", "credential_id", "sign_count", "transports", "backed_up", "created_at", "last_used_at")
    exclude = ("public_key",)
