from .services import pending


class SignInRedirectMiddleware:
    """Let the login pages lead back to the app the user is signing in to.

    Our CSP says forms may only go to this site, and browsers apply that to the redirects
    after a form too. Without this, "log in → back to the app" is blocked. Only the one
    origin already validated for the pending sign-in is allowed.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        waiting = pending(request)
        response = self.get_response(request)
        waiting = pending(request) or waiting
        if waiting:
            allow_form_redirect(response, waiting["origin"])
        return response


def allow_form_redirect(response, origin):
    update = dict(getattr(response, "_csp_update", None) or {})
    update["form-action"] = [*update.get("form-action", []), origin]
    response._csp_update = update
