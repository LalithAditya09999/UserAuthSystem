from django.contrib.auth import get_user_model
from django.db.models import Q
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import permissions, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from .serializers import AdminUserSerializer

User = get_user_model()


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
    permission_classes = [permissions.IsAdminUser]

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

    def perform_destroy(self, instance):
        if instance.pk == self.request.user.pk:
            raise ValidationError("You cannot delete your own account from the management API.")
        instance.delete()  # soft delete

    @action(detail=False, methods=["get"])
    def deleted(self, request):
        page = self.paginate_queryset(self.get_queryset())
        return self.get_paginated_response(self.get_serializer(page, many=True).data)

    @action(detail=True, methods=["post"])
    def restore(self, request, pk=None):
        user = self.get_object()
        user.undelete()
        return Response(self.get_serializer(user).data)
