from django import forms

from .models import ConnectedApp

ONE_PER_LINE = forms.Textarea(
    attrs={"rows": 3, "class": "form-control", "placeholder": "https://example.com/callback"}
)


class ConnectedAppForm(forms.ModelForm):
    class Meta:
        model = ConnectedApp
        fields = [
            "name", "client_type", "redirect_uris", "post_logout_redirect_uris", "skip_authorization", "is_active",
        ]
        labels = {
            "name": "App name",
            "client_type": "Where does the app run?",
            "redirect_uris": "Redirect addresses",
            "post_logout_redirect_uris": "Addresses after logout (optional)",
            "skip_authorization": "Trusted app",
            "is_active": "Sign-in switched on",
        }
        help_texts = {
            "name": "Shown to people when they sign in.",
            "redirect_uris": "Where people return after signing in. One per line, matched exactly.",
            "post_logout_redirect_uris": "One per line.",
            "skip_authorization": "Your own app: don't ask people before sharing their details with it.",
        }
        widgets = {
            "redirect_uris": ONE_PER_LINE,
            "post_logout_redirect_uris": forms.Textarea(attrs={"rows": 2, "class": "form-control"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["client_type"].choices = [
            (ConnectedApp.CLIENT_CONFIDENTIAL, "On a server (gets a client secret)"),
            (ConnectedApp.CLIENT_PUBLIC, "On the user's device: mobile, desktop or browser only (no secret)"),
        ]
