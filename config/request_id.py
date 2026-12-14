"""Correlation IDs: every request gets an X-Request-ID that appears in logs and audit events."""

import contextvars
import re
import uuid

_request_id = contextvars.ContextVar("request_id", default="")
_VALID_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


def get_request_id():
    return _request_id.get()


class RequestIDMiddleware:
    """Reuse a well-formed incoming X-Request-ID (e.g. from Render's proxy) or generate one."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get("HTTP_X_REQUEST_ID", "")
        request_id = incoming if _VALID_ID.match(incoming) else uuid.uuid4().hex
        request.request_id = request_id
        token = _request_id.set(request_id)
        try:
            response = self.get_response(request)
        finally:
            _request_id.reset(token)
        response["X-Request-ID"] = request_id
        return response


class PermissionsPolicyMiddleware:
    """Disable browser features this app never uses (Django has no built-in setting for this header)."""

    POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Permissions-Policy", self.POLICY)
        return response


class RequestIDLogFilter:
    """logging.Filter that stamps each record with the current request id."""

    def filter(self, record):
        record.request_id = get_request_id() or "-"
        return True
