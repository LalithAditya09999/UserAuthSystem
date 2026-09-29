from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth import get_user_model
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .forms import ManageUserForm

User = get_user_model()


@staff_member_required(login_url="login")
def manage(request):
    """List users and add a new one (was crud_app.insert_user)."""
    form = ManageUserForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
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
    user = get_object_or_404(User, id=id)
    form = ManageUserForm(request.POST or None, instance=user)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, f"User {user.username} updated.")
        return redirect("users:manage")
    return render(request, "users/edit.html", {"form": form, "managed_user": user})


@staff_member_required(login_url="login")
@require_POST
def delete_user(request, id):
    user = get_object_or_404(User, id=id)
    if user.pk == request.user.pk:
        messages.error(request, "You cannot delete your own account here.")
    else:
        user.delete()  # soft delete
        messages.success(request, f"User {user.username} deleted. You can restore them below.")
    return redirect("users:manage")


@staff_member_required(login_url="login")
@require_POST
def restore_user(request, id):
    user = get_object_or_404(User.deleted_objects, id=id)
    user.undelete()
    messages.success(request, f"User {user.username} restored.")
    return redirect("users:manage")
