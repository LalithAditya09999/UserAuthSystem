"""Writing AuditEvent rows. Never pass passwords, tokens or other secrets as metadata."""

from config.request_id import get_request_id
from tenants.context import current_tenant

from .models import AuditEvent
from .security import client_ip

Action = AuditEvent.Action


def record(action, *, request=None, actor=None, target=None, **metadata):
    ip_address = user_agent = ""
    if request is not None:
        ip_address = client_ip(request)
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]
        if actor is None:
            user = getattr(request, "user", None)
            if user is not None and user.is_authenticated:
                actor = user
    tenant = current_tenant() or getattr(target, "tenant", None) or getattr(actor, "tenant", None)
    return AuditEvent.objects.create(
        tenant=tenant,
        action=action,
        actor=actor,
        target=target,
        ip_address=ip_address or None,
        user_agent=user_agent,
        request_id=get_request_id(),
        metadata=metadata,
    )
