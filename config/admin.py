from django.contrib import admin


class PlatformAdminSite(admin.AdminSite):
    """The Django admin sees every tenant's users, so only the platform team may use it.

    Staff and superusers of an app (tenant) manage their own users at /manage/ instead.
    """

    site_header = "User Auth System — platform admin"

    def has_permission(self, request):
        tenant = getattr(request, "tenant", None)
        return super().has_permission(request) and tenant is not None and tenant.is_platform
