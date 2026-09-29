from django.contrib.auth.tokens import PasswordResetTokenGenerator


class EmailVerificationTokenGenerator(PasswordResetTokenGenerator):
    """Signed, expiring token for email-verification links.

    `email_verified` is part of the hash, so a link stops working once it has
    been used (and can't be replayed to re-activate a user an admin deactivated).
    Lifetime is settings.PASSWORD_RESET_TIMEOUT.
    """

    key_salt = "accounts.tokens.EmailVerificationTokenGenerator"

    def _make_hash_value(self, user, timestamp):
        return f"{user.pk}{user.email}{user.email_verified}{timestamp}"


email_verification_token = EmailVerificationTokenGenerator()
