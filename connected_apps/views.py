import time
from urllib.parse import parse_qsl, urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST
from oauth2_provider.exceptions import InvalidOIDCClientError, OAuthToolkitError
from oauth2_provider.generators import generate_client_secret
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views import AuthorizationView, RPInitiatedLogoutView

from accounts.audit import Action, record
from accounts.login_flow import AUTH_TIME_KEY
from tenants.links import app_link, identified_by_host
from tenants.session import logout_within_app

from . import services
from .forms import ConnectedAppForm
from .keys import public_jwks
from .middleware import allow_form_redirect
from .models import AppConsent, ConnectedApp
from .validators import TenantOAuth2Validator


def _error_page(request, title, detail, status=400):
    return render(request, "connected_apps/error.html", {"title": title, "detail": detail}, status=status)


# ---------------------------------------------------------------------------
# Sign in with this service
# ---------------------------------------------------------------------------

class AuthorizeView(AuthorizationView):
    """Where a connected app sends its users to sign in.

    On top of the library's OAuth2 checks: the app decides which user pool to sign in to,
    consent is remembered, and a request for a fresh login really logs in again.
    """

    def dispatch(self, request, *args, **kwargs):
        client_id = request.GET.get("client_id") or request.POST.get("client_id", "")
        self.app = ConnectedApp.objects.select_related("tenant").filter(client_id=client_id).first()
        if self.app is None or not self.app.is_usable(request):
            detail = "The app that sent you here isn't registered, or is switched off."
            return _error_page(request, "Unknown app", detail)
        if self.app.tenant_id != request.tenant.pk:
            if request.method != "GET" or identified_by_host(request):
                return _error_page(request, "Wrong address", f"{self.app.name} doesn't use this sign-in page.")
            # Switch to the app's own user pool, then come straight back here.
            return redirect(app_link(self.app.tenant, request.get_full_path()))
        return super().dispatch(request, *args, **kwargs)

    # --- needs to log in first ---

    def handle_no_permission(self):
        if "none" not in self._prompt():
            try:
                self._remember(self.request.get_full_path())
            except OAuthToolkitError as error:
                return self.error_response(error, self.app)
        return super().handle_no_permission()

    def handle_prompt_login(self):
        """The app wants the password (or passkey…) entered now, even if a session exists."""
        query = [(k, v) for k, v in parse_qsl(self.request.GET.urlencode()) if k not in ("prompt", "max_age")]
        next_url = f"{self.request.path}?{urlencode(query)}"
        redirect_uri = self.validate_authorization_request(self.request)[1]["redirect_uri"]
        logout_within_app(self.request)
        services.remember_pending(self.request, self.app, next_url, redirect_uri)
        return redirect(f"{reverse('login')}?{urlencode({'next': next_url})}")

    def _prompt(self):
        return set(self.request.GET.get("prompt", "").split())

    def _login_too_old(self):
        max_age = self.request.GET.get("max_age", "")
        return max_age.isdigit() and time.time() - self.request.session.get(AUTH_TIME_KEY, 0) > int(max_age)

    def _remember(self, next_url):
        _, credentials = self.validate_authorization_request(self.request)
        services.remember_pending(self.request, self.app, next_url, credentials["redirect_uri"])

    # --- logged in ---

    def get(self, request, *args, **kwargs):
        try:
            scopes, credentials = self.validate_authorization_request(request)
        except OAuthToolkitError as error:
            return self.error_response(error, self.app)
        prompt = self._prompt()
        if "login" in prompt or self._login_too_old():
            if "none" in prompt:
                return self._app_error(credentials, "login_required")
            return self.handle_prompt_login()

        trusted = self.app.skip_authorization
        if "consent" not in prompt and (trusted or services.has_consented(request.user, self.app, scopes)):
            return self._issue_code(scopes, credentials)
        if "none" in prompt:
            return self._app_error(credentials, "consent_required")
        services.remember_pending(request, self.app, request.get_full_path(), credentials["redirect_uri"])
        self.app.skip_authorization = False  # prompt=consent asks even for trusted apps
        return super().get(request, *args, **kwargs)

    def _issue_code(self, scopes, credentials):
        if isinstance(credentials.get("ui_locales"), list):
            credentials["ui_locales"] = " ".join(credentials["ui_locales"])
        try:
            uri, *_ = self.create_authorization_response(
                request=self.request, scopes=" ".join(scopes), credentials=credentials, allow=True
            )
        except OAuthToolkitError as error:
            return self.error_response(error, self.app)
        services.record_sign_in(self.request, self.app)
        return self.redirect(uri, self.app)

    def _app_error(self, credentials, error):
        params = {"error": error, "iss": TenantOAuth2Validator().get_oidc_issuer_endpoint(self.request)}
        if credentials.get("state"):
            params["state"] = credentials["state"]
        uri = credentials["redirect_uri"]
        return self.redirect(f"{uri}{'&' if '?' in uri else '?'}{urlencode(params)}", self.app)

    def form_valid(self, form):
        response = super().form_valid(form)
        if form.cleaned_data.get("allow") and response.status_code == 302 and "code=" in response["Location"]:
            services.record_sign_in(self.request, self.app, form.cleaned_data["scope"].split())
        return response

    def redirect(self, redirect_to, application):
        """Every way back to the app ends here: the pending sign-in is over."""
        services.clear_pending(self.request)
        return super().redirect(redirect_to, application or self.app)


class LogoutView(RPInitiatedLogoutView):
    """A connected app signs the user out here too (OpenID Connect RP-initiated logout)."""

    def render_to_response(self, context, **kwargs):
        response = super().render_to_response(context, **kwargs)
        target = self.oidc_data.get("post_logout_redirect_uri")
        if target:  # validated by the library before the page is shown
            allow_form_redirect(response, services._origin(target))
        return response

    def get_request_application(self, id_token, client_id):
        try:
            return super().get_request_application(id_token, client_id)
        except ConnectedApp.DoesNotExist as exc:  # the library would crash
            raise InvalidOIDCClientError() from exc

    def do_logout(self, *args, **kwargs):
        from tenants.middleware import SESSION_KEY

        slug = self.request.session.get(SESSION_KEY)
        response = super().do_logout(*args, **kwargs)
        if slug:
            self.request.session[SESSION_KEY] = slug
        return response


@require_GET
def discovery(request):
    """/.well-known/openid-configuration: lets client libraries configure themselves from one URL."""
    issuer = TenantOAuth2Validator().get_oidc_issuer_endpoint(request)

    def url(name):
        return issuer + reverse(f"oauth2_provider:{name}").removeprefix(reverse("oauth2_provider:root").rstrip("/"))

    response = JsonResponse({
        "issuer": issuer,
        "authorization_endpoint": url("authorize"),
        "token_endpoint": url("token"),
        "userinfo_endpoint": url("user-info"),
        "revocation_endpoint": url("revoke-token"),
        "end_session_endpoint": url("rp-initiated-logout"),
        "jwks_uri": url("jwks-info"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": list(oauth2_settings.SCOPES),
        "claims_supported": list(TenantOAuth2Validator.oidc_claim_scope),
        "prompt_values_supported": ["none", "login", "consent"],
        "authorization_response_iss_parameter_supported": True,
    })
    response["Access-Control-Allow-Origin"] = "*"
    return response


@require_GET
def jwks(request):
    response = JsonResponse(public_jwks())
    response["Access-Control-Allow-Origin"] = "*"
    response["Cache-Control"] = "public, max-age=3600"
    return response


# ---------------------------------------------------------------------------
# The owner registers apps
# ---------------------------------------------------------------------------

owner_required = user_passes_test(lambda user: user.is_active and user.is_superuser, login_url="login")


def _own_app(request, pk):
    return get_object_or_404(ConnectedApp, pk=pk, tenant=request.tenant)


def _show_credentials(request, app, secret):
    context = {"app": app, "secret": secret, "issuer": TenantOAuth2Validator().get_oidc_issuer_endpoint(request)}
    return render(request, "connected_apps/credentials.html", context)


@owner_required
def manage_apps(request):
    return render(request, "connected_apps/manage.html", {"apps": request.tenant.connected_apps.all()})


@owner_required
@never_cache
def add_app(request):
    form = ConnectedAppForm(request.POST or None, instance=ConnectedApp(tenant=request.tenant, user=request.user))
    if request.method == "POST" and form.is_valid():
        app = form.save(commit=False)
        secret = app.client_secret = generate_client_secret()
        app.save()
        record(Action.APP_REGISTERED, request=request, app=app.name)
        return _show_credentials(request, app, secret if app.client_type == app.CLIENT_CONFIDENTIAL else None)
    return render(request, "connected_apps/form.html", {"form": form})


@owner_required
def edit_app(request, pk):
    app = _own_app(request, pk)
    form = ConnectedAppForm(request.POST or None, instance=app)
    if request.method == "POST" and form.is_valid():
        form.save()
        record(Action.APP_UPDATED, request=request, app=app.name, fields=sorted(form.changed_data))
        messages.success(request, f"{app.name} updated.")
        return redirect("connected_apps:manage")
    return render(request, "connected_apps/form.html", {"form": form, "app": app})


@owner_required
@require_POST
@never_cache
def new_secret(request, pk):
    app = _own_app(request, pk)
    secret = app.client_secret = generate_client_secret()
    app.save()
    record(Action.APP_UPDATED, request=request, app=app.name, fields=["client_secret"])
    return _show_credentials(request, app, secret)


@owner_required
@require_POST
@transaction.atomic
def delete_app(request, pk):
    app = _own_app(request, pk)
    record(Action.APP_REMOVED, request=request, app=app.name)
    app.delete()
    messages.success(request, f"{app.name} removed. Nobody can sign in to it with this service any more.")
    return redirect("connected_apps:manage")


# ---------------------------------------------------------------------------
# Users see and disconnect the apps they've used
# ---------------------------------------------------------------------------

@login_required
def my_apps(request):
    consents = AppConsent.objects.filter(user=request.user).select_related("app")
    for consent in consents:
        consent.shared = [oauth2_settings.SCOPES[s] for s in consent.scopes if s in oauth2_settings.SCOPES]
    return render(request, "connected_apps/my_apps.html", {"consents": consents})


@login_required
@require_POST
def disconnect(request, pk):
    consent = get_object_or_404(AppConsent.objects.select_related("app"), pk=pk, user=request.user)
    services.disconnect(request, request.user, consent.app)
    messages.success(request, f"{consent.app.name} no longer has access to your account.")
    return redirect("my_apps")
