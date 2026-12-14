import functools

from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required as django_staff_member_required
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from accounts import services
from mfa.services import staff_needs_mfa

from .forms import ManageUserForm

User = get_user_model()


def staff_member_required(login_url):
    """Staff only — and, if the owner requires it, staff who have set up 2FA."""

    def decorator(view):
        @django_staff_member_required(login_url=login_url)
        @functools.wraps(view)
        def wrapper(request, *args, **kwargs):
            if staff_needs_mfa(request.user):
                messages.warning(request, "Set up two-factor authentication to use the management pages.")
                return redirect("mfa:manage")
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def _managed_user(request, id, manager=None):
    user = get_object_or_404(manager or User.objects, id=id)
    if not services.can_manage(request.user, user):
        raise PermissionDenied("Only a superuser can change a superuser account.")
    return user


@staff_member_required(login_url="login")
def manage(request):
    """List users and add a new one (was crud_app.insert_user)."""
    form = ManageUserForm(request.POST or None, actor=request.user)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        services.staff_created_user(request, user)
        messages.success(request, f"User {user.username} created.")
        return redirect("users:manage")
    context = {
        "form": form,
        "users": User.objects.all(),
        "deleted_users": User.deleted_objects.all(),
    }
    return render(request, "users/manage.html", context)


@staff_member_required(login_url="login")
def edit_user(request, id):
    user = _managed_user(request, id)
    form = ManageUserForm(request.POST or None, instance=user, actor=request.user)
    if request.method == "POST" and form.is_valid():
        changed = set(form.changed_data)
        form.save()
        services.staff_updated_user(
            request, user, changed_fields=changed, password_changed=bool(form.cleaned_data.get("password"))
        )
        messages.success(request, f"User {user.username} updated.")
        return redirect("users:manage")
    return render(request, "users/edit.html", {"form": form, "managed_user": user})


@staff_member_required(login_url="login")
@require_POST
def delete_user(request, id):
    user = _managed_user(request, id)
    try:
        services.staff_delete_user(request, user)
    except services.CannotDeleteSelf as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"User {user.username} deleted. You can restore them below.")
    return redirect("users:manage")


@staff_member_required(login_url="login")
@require_POST
def restore_user(request, id):
    user = _managed_user(request, id, manager=User.deleted_objects)
    services.staff_restore_user(request, user)
    messages.success(request, f"User {user.username} restored.")
    return redirect("users:manage")
