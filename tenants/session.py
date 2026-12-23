from django.contrib.auth import logout

from .middleware import SESSION_KEY


def logout_within_app(request):
    """Log out but stay on the same app: Django's logout wipes the session, app choice included."""
    slug = request.session.get(SESSION_KEY)
    logout(request)
    if slug:
        request.session[SESSION_KEY] = slug
