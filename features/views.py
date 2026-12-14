from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import user_passes_test
from django.shortcuts import redirect, render
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import permissions, serializers
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from accounts.audit import Action, record

from .forms import SiteFeaturesForm
from .models import SiteFeatures
from .registry import FEATURE_NAMES, clear_cache, current


@user_passes_test(lambda user: user.is_active and user.is_superuser, login_url="login")
def manage_features(request):
    """The app owner's switchboard. Superusers only."""
    instance, _ = SiteFeatures.objects.get_or_create(pk=1)
    form = SiteFeaturesForm(request.POST or None, instance=instance)
    if request.method == "POST" and form.is_valid():
        changed = {name: form.cleaned_data[name] for name in form.changed_data}
        features = form.save(commit=False)
        features.updated_by = request.user
        features.save()
        clear_cache()
        if changed:
            record(Action.FEATURES_CHANGED, request=request, changes=changed)
        messages.success(request, "Login features updated.")
        return redirect("manage_features")
    context = {"form": form, "google_configured": bool(settings.GOOGLE_CLIENT_ID)}
    return render(request, "features/manage.html", context)


@extend_schema(
    tags=["features"],
    responses=inline_serializer("Features", {name: serializers.BooleanField() for name in FEATURE_NAMES}),
)
@api_view(["GET"])
@permission_classes([permissions.AllowAny])
def feature_list(request):
    """Which login features this deployment offers, so a frontend can show the right buttons."""
    flags = dict(current())
    flags["google"] = flags["google"] and bool(settings.GOOGLE_CLIENT_ID)
    return Response(flags)
