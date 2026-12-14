from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm

from .emails import is_unverified_with_valid_password

User = get_user_model()


class LoginForm(AuthenticationForm):
    """Django's login form, with a clear message for accounts whose email isn't verified yet."""

    def clean(self):
        try:
            return super().clean()
        except forms.ValidationError as exc:
            if getattr(self.request, "axes_locked_out", False):
                raise  # locked out: never check the password (the middleware shows the lockout page)
            username = self.cleaned_data.get("username")
            password = self.cleaned_data.get("password")
            if is_unverified_with_valid_password(username, password):
                raise forms.ValidationError(
                    "Please verify your email address first. Check your inbox, or request a new link below.",
                    code="email_not_verified",
                ) from exc
            raise


class EmailForm(forms.Form):
    email = forms.EmailField()


class UniqueIncludingDeletedFormMixin:
    """Form equivalent of accounts.serializers.UniqueIncludingDeletedMixin."""

    def _check_unique(self, field):
        value = self.cleaned_data.get(field)
        if not value:
            return value
        qs = User.all_objects.filter(**{f"{field}__iexact": value})
        if self.instance.pk:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise forms.ValidationError(f"A user with this {field} already exists.")
        return value

    def clean_username(self):
        return self._check_unique("username")

    def clean_email(self):
        email = self.cleaned_data.get("email")
        if email:
            self.cleaned_data["email"] = email.lower()
        return self._check_unique("email")


class RegisterForm(UniqueIncludingDeletedFormMixin, UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = User
        fields = ["username", "email", "first_name", "last_name", "gender", "phone_number"]


class ProfileForm(UniqueIncludingDeletedFormMixin, forms.ModelForm):
    class Meta:
        model = User
        fields = ["username", "email", "first_name", "last_name", "gender", "phone_number"]
