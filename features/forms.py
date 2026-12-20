from django import forms

from .models import SiteFeatures


class SiteFeaturesForm(forms.ModelForm):
    class Meta:
        model = SiteFeatures
        fields = [  # the tenant is fixed: the page edits the current app's row
            "password_login", "magic_login", "passkeys", "google",
            "registration", "email_verification", "totp", "totp_required_for_staff",
        ]
        labels = {
            "password_login": "Password login",
            "magic_login": "Email sign-in (code or link)",
            "passkeys": "Passkeys",
            "google": "Continue with Google",
            "registration": "Open registration",
            "email_verification": "Require email verification",
            "totp": "Two-factor authentication (authenticator app)",
            "totp_required_for_staff": "Require 2FA for staff",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs["class"] = "custom-control-input"  # Bootstrap toggle switch
