from django.contrib.auth.hashers import PBKDF2PasswordHasher


class QuickPBKDF2(PBKDF2PasswordHasher):
    """The production algorithm with few rounds. Tests only: hashing was most of the suite's runtime."""

    iterations = 1000
