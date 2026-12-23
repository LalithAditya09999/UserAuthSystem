from django.core.management.base import BaseCommand

from connected_apps.keys import rotate


class Command(BaseCommand):
    help = (
        "Sign ID tokens with a new key from now on (run yearly, or after changing FIELD_ENCRYPTION_KEY). "
        "The old public key stays published so tokens already issued still verify."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--compromised", action="store_true",
            help="The key may have leaked: also withdraw every old public key, so forged tokens stop verifying.",
        )

    def handle(self, *args, compromised, **options):
        self.stdout.write(self.style.SUCCESS(f"New signing key: {rotate(withdraw_old=compromised).kid}"))
