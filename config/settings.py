"""
Settings for the UserAuthSystem project.

Every environment-specific or secret value is read from environment variables
(optionally loaded from a local `.env` file). See `.env.example`.
"""

import os
import sys
from datetime import timedelta
from pathlib import Path

import dj_database_url
from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

from config import signing_keys

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def env_list(name, default=""):
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------

DEBUG = env_bool("DJANGO_DEBUG", False)

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-insecure-key-do-not-use-in-production"
    else:
        raise ImproperlyConfigured("DJANGO_SECRET_KEY must be set when DJANGO_DEBUG is off.")

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")

# Render sets this automatically to the service's public hostname.
RENDER_EXTERNAL_HOSTNAME = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
if RENDER_EXTERNAL_HOSTNAME:
    ALLOWED_HOSTS.append(RENDER_EXTERNAL_HOSTNAME)
    CSRF_TRUSTED_ORIGINS.append(f"https://{RENDER_EXTERNAL_HOSTNAME}")

# Multi-tenancy: each app (tenant) has its own user pool. With TENANT_BASE_DOMAIN set,
# clinician.<base> serves the "clinician" app. Otherwise use the X-Tenant header (API)
# or the hosted-login link /t/<slug>/ (web).
TENANT_BASE_DOMAIN = os.environ.get("TENANT_BASE_DOMAIN", "").lower()
if TENANT_BASE_DOMAIN:
    ALLOWED_HOSTS.append(f".{TENANT_BASE_DOMAIN}")

# The address users see, e.g. https://auth.example.com (no trailing slash).
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
if not PUBLIC_BASE_URL and RENDER_EXTERNAL_HOSTNAME:
    PUBLIC_BASE_URL = f"https://{RENDER_EXTERNAL_HOSTNAME}"

# How many reverse proxies (load balancers) sit in front of the app and append to
# X-Forwarded-For. 0 = trust only REMOTE_ADDR (local dev). Render: 1.
# Used for rate limiting, lockouts and audit logs; see accounts.security.client_ip.
TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))


# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------

INSTALLED_APPS = [
    "config.apps.PlatformAdminConfig",  # django.contrib.admin, limited to the platform tenant
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "whitenoise.runserver_nostatic",
    "django.contrib.staticfiles",
    # Third party
    "rest_framework",
    "rest_framework_simplejwt",
    "rest_framework_simplejwt.token_blacklist",
    "drf_spectacular",
    "drf_spectacular_sidecar",
    "safedelete",
    "axes",
    "csp",
    # Local
    "tenants",
    "accounts",
    "users",
    # Login feature modules (each can be switched on/off by the app owner at /manage/features/)
    "features",
    "magic_login",
    "mfa",
    "social",
    "passkeys",
    # "Sign in with…" provider for connected apps. Our app first: its templates and model win.
    "connected_apps",
    "oauth2_provider",
]

MIDDLEWARE = [
    "config.request_id.RequestIDMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "config.request_id.PermissionsPolicyMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "csp.middleware.CSPMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    # After sessions, before authentication: the logged-in user is looked up inside the right app.
    "tenants.middleware.TenantMiddleware",
    "connected_apps.middleware.SignInRedirectMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Last, so it can turn an axes lockout into a 429 page.
    "axes.middleware.AxesMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "features.context_processors.features",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"


# ---------------------------------------------------------------------------
# Database: DATABASE_URL (Render/Heroku style) wins; otherwise DB_* variables.
# DB_ENGINE=sqlite gives a quick local SQLite run.
# ---------------------------------------------------------------------------

if os.environ.get("DATABASE_URL"):
    DATABASES = {
        "default": dj_database_url.config(conn_max_age=60, conn_health_checks=True),
    }
elif os.environ.get("DB_ENGINE", "postgresql") == "sqlite":
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ.get("DB_NAME", "userauth"),
            "USER": os.environ.get("DB_USER", "postgres"),
            "PASSWORD": os.environ.get("DB_PASSWORD", ""),
            "HOST": os.environ.get("DB_HOST", "localhost"),
            "PORT": os.environ.get("DB_PORT", "5432"),
            "CONN_MAX_AGE": int(os.environ.get("DB_CONN_MAX_AGE", "60")),
            "OPTIONS": {"sslmode": os.environ.get("DB_SSLMODE", "prefer")},
        }
    }


# ---------------------------------------------------------------------------
# Cache: shared by every worker so rate limits / throttles hold across processes and restarts.
# Redis when REDIS_URL is set (needs the `redis` package), otherwise a database table
# (created by `manage.py createcachetable`).
# ---------------------------------------------------------------------------

if os.environ.get("REDIS_URL"):
    CACHES = {
        "default": {"BACKEND": "django.core.cache.backends.redis.RedisCache", "LOCATION": os.environ["REDIS_URL"]},
    }
else:
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.db.DatabaseCache", "LOCATION": "django_cache"}}


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

AUTH_USER_MODEL = "accounts.User"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "home"
LOGOUT_REDIRECT_URL = "login"

# Usernames are unique per tenant (a database constraint), not globally.
SILENCED_SYSTEM_CHECKS = [
    "auth.W004",
    # http:// redirect addresses: connected_apps.models.validate_redirect_uri accepts them only for
    # localhost (RFC 8252), which this blanket check can't see.
    "oauth2_provider.W008",
]

AUTHENTICATION_BACKENDS = [
    # Must be first: refuses locked-out username+IP pairs before the password is even checked.
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
]

# Brute-force lockout (web login, admin login and the JWT login API).
# Locks a username+IP pair (not the username alone, so an attacker can't lock a victim out
# from elsewhere); per-IP rate limits cover password spraying across many usernames.
AXES_FAILURE_LIMIT = int(os.environ.get("LOGIN_FAILURE_LIMIT", "5"))
AXES_COOLOFF_TIME = timedelta(minutes=int(os.environ.get("LOGIN_LOCKOUT_MINUTES", "15")))
AXES_LOCKOUT_PARAMETERS = [["username", "ip_address"]]
AXES_RESET_ON_SUCCESS = True
AXES_CLIENT_IP_CALLABLE = "accounts.security.client_ip"
AXES_HTTP_RESPONSE_CODE = 429
AXES_LOCKOUT_TEMPLATE = "accounts/locked_out.html"
AXES_DISABLE_ACCESS_LOG = True
# Lockouts are per tenant too: "alice" failing in one app doesn't lock "alice" of another.
AXES_USERNAME_CALLABLE = "accounts.security.axes_username"  # our AuditEvent table is the access log
AXES_VERBOSE = False


# ---------------------------------------------------------------------------
# Django REST Framework + JWT
# ---------------------------------------------------------------------------

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "accounts.jwt_keys.TenantJWTAuthentication",
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 20,
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.ScopedRateThrottle",
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "auth": os.environ.get("AUTH_THROTTLE_RATE", "10/min"),
        "anon": os.environ.get("ANON_THROTTLE_RATE", "60/min"),
        "user": os.environ.get("USER_THROTTLE_RATE", "300/min"),
    },
    # Same proxy trust as accounts.security.client_ip, so X-Forwarded-For can't be spoofed.
    "NUM_PROXIES": TRUSTED_PROXY_COUNT,
}

# Tokens are signed with an Ed25519 private key that only this service holds; connected apps
# verify them with the public key at /.well-known/jwks.json. JWT_SIGNING_SEED should be its
# own random value (without it the key is derived from DJANGO_SECRET_KEY).
JWT_SIGNING_SEED = os.environ.get("JWT_SIGNING_SEED", "")
_JWT_PRIVATE_PEM, _JWT_PUBLIC_PEM, JWT_KEY_ID = signing_keys.derive(JWT_SIGNING_SEED or f"jwt-signing:{SECRET_KEY}")

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=int(os.environ.get("JWT_ACCESS_MINUTES", "15"))),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=int(os.environ.get("JWT_REFRESH_DAYS", "7"))),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    # last_login is updated by Django's user_logged_in signal, which LoginSerializer sends.
    "UPDATE_LAST_LOGIN": False,
    "AUTH_HEADER_TYPES": ("Bearer",),
    "ALGORITHM": "EdDSA",
    "SIGNING_KEY": _JWT_PRIVATE_PEM,
    "VERIFYING_KEY": _JWT_PUBLIC_PEM,
    "ISSUER": os.environ.get("JWT_ISSUER", "user-auth-system"),
}

# ---------------------------------------------------------------------------
# "Sign in with…" provider for connected apps (OAuth2 / OpenID Connect).
# Authorization code + PKCE only; apps are registered by the owner at /manage/apps/.
# ---------------------------------------------------------------------------

OAUTH2_PROVIDER_APPLICATION_MODEL = "connected_apps.ConnectedApp"
OAUTH2_PROVIDER = {
    "OAUTH2_VALIDATOR_CLASS": "connected_apps.validators.TenantOAuth2Validator",
    "OIDC_ENABLED": True,
    # The issuer apps check in every ID token. Fix it with PUBLIC_BASE_URL (recommended in
    # production); otherwise it follows the address the request came in on.
    "OIDC_ISS_ENDPOINT": f"{PUBLIC_BASE_URL}/oauth" if PUBLIC_BASE_URL else "",
    "OIDC_RP_INITIATED_LOGOUT_ENABLED": True,
    "OIDC_RP_INITIATED_LOGOUT_ALWAYS_PROMPT": True,
    "SCOPES": {
        "openid": "Know who you are",
        "profile": "See your name and username",
        "email": "See your email address",
        "phone": "See your phone number",
    },
    "DEFAULT_SCOPES": ["openid"],
    "AUTHORIZATION_CODE_EXPIRE_SECONDS": 60,
    "ACCESS_TOKEN_EXPIRE_SECONDS": 15 * 60,
    "ID_TOKEN_EXPIRE_SECONDS": 15 * 60,
    "REFRESH_TOKEN_EXPIRE_SECONDS": 30 * 24 * 60 * 60,
    "ROTATE_REFRESH_TOKEN": True,
    "REFRESH_TOKEN_REUSE_PROTECTION": True,  # a replayed refresh token kills the whole chain
    "PKCE_REQUIRED": True,
    # Current OAuth security best practice (RFC 9700), enforced instead of warned about.
    "COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT": True,
    "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT": True,
    "COMPLIANT_BCP_RFC9700_PKCE_METHOD": True,
    "COMPLIANT_BCP_RFC9700_PKCE_REQUIRED": True,
    "COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT": True,
    "COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS": True,
    "COMPLIANT_BCP_RFC9700_TOKEN_STORAGE": True,  # tokens are stored hashed
    "COMPLIANT_BCP_RFC9700_REFRESH_TOKEN": True,
    "COMPLIANT_BCP_RFC9700_REDIRECT_URI_MATCHING": True,
}

SPECTACULAR_SETTINGS = {
    "TITLE": "User Registration & Authentication API",
    "DESCRIPTION": (
        "JWT authentication, email verification, password reset and staff user management.\n\n"
        "Log in with `POST /api/auth/login/`, then click **Authorize** and paste the `access` token."
    ),
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
    # Self-hosted Swagger/ReDoc assets (no CDN), which keeps the Content Security Policy tight.
    "SWAGGER_UI_DIST": "SIDECAR",
    "SWAGGER_UI_FAVICON_HREF": "SIDECAR",
    "REDOC_DIST": "SIDECAR",
}


# ---------------------------------------------------------------------------
# Content Security Policy: only our own scripts; styles from us + the Bootstrap CDN.
# No inline scripts or event handlers anywhere (see static/js/app.js).
# ---------------------------------------------------------------------------

CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": ["'self'"],
        "script-src": ["'self'"],
        "style-src": ["'self'", "https://cdn.jsdelivr.net"],
        "img-src": ["'self'", "data:"],
        "font-src": ["'self'", "data:"],
        "connect-src": ["'self'"],
        "object-src": ["'none'"],
        "base-uri": ["'self'"],
        "form-action": ["'self'"],
        "frame-ancestors": ["'none'"],
    },
}

SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
# The health check must answer plain HTTP from the load balancer.
SECURE_REDIRECT_EXEMPT = [r"^healthz/$"]


# ---------------------------------------------------------------------------
# Email: SMTP when EMAIL_HOST is set, otherwise printed to the console / server logs.
# ---------------------------------------------------------------------------

EMAIL_HOST = os.environ.get("EMAIL_HOST", "")
EMAIL_BACKEND = os.environ.get(
    "EMAIL_BACKEND",
    "django.core.mail.backends.smtp.EmailBackend" if EMAIL_HOST else "django.core.mail.backends.console.EmailBackend",
)
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "587"))
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", True)
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "User Auth System <no-reply@localhost>")

# ---------------------------------------------------------------------------
# Login feature modules
# ---------------------------------------------------------------------------

# Google sign-in (Google Cloud console -> APIs & Services -> Credentials -> OAuth client ID, "Web application").
# Authorised redirect URI: https://<your-domain>/login/google/callback/
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")

# Passkeys (WebAuthn): the domain users see, and the exact origin of the site.
WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID", RENDER_EXTERNAL_HOSTNAME or "localhost")
WEBAUTHN_RP_NAME = os.environ.get("WEBAUTHN_RP_NAME", "User Auth System")
WEBAUTHN_ORIGIN = os.environ.get(
    "WEBAUTHN_ORIGIN",
    f"https://{RENDER_EXTERNAL_HOSTNAME}" if RENDER_EXTERNAL_HOSTNAME else "http://localhost:8000",
)

# Encrypts 2FA secrets at rest. Set its own value in production so rotating DJANGO_SECRET_KEY
# doesn't make every user's authenticator app stop working.
FIELD_ENCRYPTION_KEY = os.environ.get("FIELD_ENCRYPTION_KEY", "") or SECRET_KEY

# Lifetime of email-verification and password-reset links.
PASSWORD_RESET_TIMEOUT = int(os.environ.get("PASSWORD_RESET_TIMEOUT", str(60 * 60 * 24)))


# ---------------------------------------------------------------------------
# Internationalization
# ---------------------------------------------------------------------------

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True


# ---------------------------------------------------------------------------
# Static files (served by WhiteNoise in production)
# ---------------------------------------------------------------------------

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
TESTING = len(sys.argv) > 1 and sys.argv[1] == "test"
if TESTING:
    PASSWORD_HASHERS = ["config.test_hashers.QuickPBKDF2"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    # Hashed, compressed files in production; plain storage for tests (no collectstatic manifest there).
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"
        if TESTING
        else "whitenoise.storage.CompressedManifestStaticFilesStorage"
    },
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"


# ---------------------------------------------------------------------------
# Production security (only enforced when DEBUG is off)
# ---------------------------------------------------------------------------

if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT", True)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_HSTS_SECONDS = int(os.environ.get("DJANGO_SECURE_HSTS_SECONDS", "0"))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = env_bool("DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS", False)
    SECURE_HSTS_PRELOAD = env_bool("DJANGO_SECURE_HSTS_PRELOAD", False)


# ---------------------------------------------------------------------------
# Logging: JSON lines in production (readable text locally), each tagged with the request id.
# Never log passwords, tokens or full request bodies.
# ---------------------------------------------------------------------------

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"request_id": {"()": "config.request_id.RequestIDLogFilter"}},
    "formatters": {
        "json": {"()": "config.logging.JSONFormatter"},
        "text": {"format": "%(asctime)s %(levelname)s [%(request_id)s] %(name)s: %(message)s"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "filters": ["request_id"],
            "formatter": os.environ.get("LOG_FORMAT", "text" if DEBUG else "json"),
        },
    },
    "root": {"handlers": ["console"], "level": os.environ.get("DJANGO_LOG_LEVEL", "INFO")},
}


# ---------------------------------------------------------------------------
# Error tracking (Sentry) — enabled only when SENTRY_DSN is set.
# ---------------------------------------------------------------------------

SENTRY_DSN = os.environ.get("SENTRY_DSN", "")
if SENTRY_DSN:
    import sentry_sdk

    sentry_sdk.init(
        dsn=SENTRY_DSN,
        environment=os.environ.get("SENTRY_ENVIRONMENT", "production"),
        release=os.environ.get("RENDER_GIT_COMMIT") or None,
        send_default_pii=False,  # no emails, IPs or cookies sent to Sentry
        traces_sample_rate=float(os.environ.get("SENTRY_TRACES_SAMPLE_RATE", "0.0")),
    )
