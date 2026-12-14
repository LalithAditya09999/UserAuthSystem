from django.conf import settings

from .registry import current


def features(request):
    """`{{ features.magic_login }}` etc. in every template, so switched-off options aren't shown."""
    flags = dict(current())
    flags["google"] = flags["google"] and bool(settings.GOOGLE_CLIENT_ID)
    return {"features": flags}
