from django.contrib import admin

from .forms import SiteFeaturesForm
from .models import SiteFeatures
from .registry import clear_cache


@admin.register(SiteFeatures)
class SiteFeaturesAdmin(admin.ModelAdmin):
    form = SiteFeaturesForm
    list_display = ("tenant", "password_login", "magic_login", "passkeys", "google", "totp", "updated_at")
    readonly_fields = ("updated_at", "updated_by")

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        obj.updated_by = request.user
        super().save_model(request, obj, form, change)
        clear_cache(obj.tenant)
