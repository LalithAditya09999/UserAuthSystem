from django.contrib.auth import get_user_model
from django.db.models import Q
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import permissions, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response

from accounts import services
from mfa.services import staff_needs_mfa

from .serializers import AdminUserSerializer

User = get_user_model()


class StaffWithRequiredMfa(permissions.IsAdminUser):
    message = "Two-factor authentication is required for staff. Set it up first."

    def has_permission(self, request, view):
        return super().has_permission(request, view) and not staff_needs_mfa(request.user)


@extend_schema(tags=["user management (staff)"])
@extend_schema_view(
    list=extend_schema(
        parameters=[OpenApiParameter("search", str, description="Match username, email, name or phone.")],
    ),
    restore=extend_schema(request=None),
)
class UserViewSet(viewsets.ModelViewSet):
    """Staff-only user management.

    GET    /api/users/                 list active users (?search=...)
    POST   /api/users/                 create
    GET    /api/users/{id}/            retrieve
    PUT    /api/users/{id}/            update
    PATCH  /api/users/{id}/            partial update
    DELETE /api/users/{id}/            soft delete
    GET    /api/users/deleted/         list soft-deleted users
    POST   /api/users/{id}/restore/    restore a soft-deleted user
    """

    serializer_class = AdminUserSerializer
    permission_classes = [StaffWithRequiredMfa]

    def get_queryset(self):
        if self.action in ("deleted", "restore"):
            return User.deleted_objects.all()
        queryset = User.objects.all()
        search = self.request.query_params.get("search")
        if search:
            queryset = queryset.filter(
                Q(username__icontains=search)
                | Q(email__icontains=search)
                | Q(first_name__icontains=search)
                | Q(last_name__icontains=search)
                | Q(phone_number__icontains=search)
            )
        return queryset

    def get_object(self):
        user = super().get_object()
        if self.request.method not in permissions.SAFE_METHODS and not services.can_manage(self.request.user, user):
            raise PermissionDenied("Only a superuser can change a superuser account.")
        return user

    def perform_create(self, serializer):
        services.staff_created_user(self.request, serializer.save())

    def perform_update(self, serializer):
        user = serializer.instance
        changed = {name for name, value in serializer.validated_data.items() if getattr(user, name, None) != value}
        serializer.save()
        services.staff_updated_user(
            self.request, user, changed_fields=changed, password_changed="password" in serializer.validated_data
        )

    def perform_destroy(self, instance):
        try:
            services.staff_delete_user(self.request, instance)
        except services.CannotDeleteSelf as exc:
            raise ValidationError(str(exc)) from exc

    @action(detail=False, methods=["get"])
    def deleted(self, request):
        page = self.paginate_queryset(self.get_queryset())
        return self.get_paginated_response(self.get_serializer(page, many=True).data)

    @action(detail=True, methods=["post"])
    def restore(self, request, pk=None):
        user = self.get_object()
        services.staff_restore_user(request, user)
        return Response(self.get_serializer(user).data)
