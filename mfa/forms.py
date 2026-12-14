from django import forms


class CodeForm(forms.Form):
    code = forms.CharField(
        label="Code from your authenticator app (or a backup code)", max_length=12,
        widget=forms.TextInput(attrs={"inputmode": "numeric", "autocomplete": "one-time-code", "autofocus": True}),
    )


class DisableForm(CodeForm):
    password = forms.CharField(widget=forms.PasswordInput, label="Your password")

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        if not user.has_usable_password():
            # Accounts created with Google / email sign-in have no password: the code is enough.
            del self.fields["password"]

    def clean_password(self):
        password = self.cleaned_data["password"]
        if not self.user.check_password(password):
            raise forms.ValidationError("Wrong password.")
        return password
