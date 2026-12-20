from django.contrib import admin

from .models import Tenant


@admin.register(Tenant)
class TenantAdmin(admin.ModelAdmin):
    list_display = ("name", "slug", "user_pool", "is_platform", "is_active", "created_at")
    list_filter = ("is_active",)
    search_fields = ("name", "slug")
    readonly_fields = ("id", "is_platform", "created_at")

    def has_delete_permission(self, request, obj=None):
        # Deleting a tenant would delete its whole user pool; deactivate it instead.
        return False
