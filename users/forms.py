from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password

from accounts.forms import UniqueIncludingDeletedFormMixin

User = get_user_model()


class ManageUserForm(UniqueIncludingDeletedFormMixin, forms.ModelForm):
    """Staff form to add/edit a user (replaces the old crud_app basefile/edit forms)."""

    password = forms.CharField(
        required=False,
        widget=forms.PasswordInput(render_value=False),
        help_text="Leave blank to keep the current password (new users get no usable password).",
    )

    class Meta:
        model = User
        fields = [
            "username", "email", "email_verified", "first_name", "last_name",
            "gender", "phone_number", "is_active", "is_staff",
        ]

    def clean_password(self):
        password = self.cleaned_data.get("password")
        if password:
            validate_password(password, user=self.instance)
        return password

    def save(self, commit=True):
        user = super().save(commit=False)
        password = self.cleaned_data.get("password")
        if password:
            user.set_password(password)
        elif not user.pk or not user.password:
            user.set_unusable_password()
        if commit:
            user.save()
        return user
