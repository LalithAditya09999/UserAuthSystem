from django.contrib.auth import get_user_model
from django.contrib.auth.forms import PasswordResetForm
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.test import RequestFactory

from features.registry import for_tenant
from tenants.context import tenant_context
from tenants.links import entry_prefix
from tenants.models import Tenant

User = get_user_model()


class Command(BaseCommand):
    help = (
        "Create an app (tenant). By default it gets its own user pool plus a first owner account "
        "(superuser of that app only), who is emailed a password-setup link. With "
        "--share-users-with it uses another app's accounts instead (single sign-on)."
    )

    def add_arguments(self, parser):
        parser.add_argument("slug", help="URL name, e.g. clinician")
        parser.add_argument("name", help="Display name, e.g. 'Clinician'")
        parser.add_argument("--owner-email", help="Required unless --share-users-with is given.")
        parser.add_argument("--share-users-with", metavar="SLUG", help="Use this app's accounts (single sign-on).")
        parser.add_argument("--owner-username", default="owner")
        parser.add_argument("--site-url", default="http://localhost:8000", help="Base URL used in the email link.")

    def handle(self, *args, slug, name, owner_email, owner_username, site_url, share_users_with, **options):
        pool = None
        if share_users_with:
            pool = Tenant.objects.filter(slug=share_users_with).first()
            if pool is None:
                raise CommandError(f"No app called '{share_users_with}'.")
        elif not owner_email:
            raise CommandError("--owner-email is required for an app with its own user pool.")
        tenant = Tenant(slug=slug, name=name, user_pool=pool)
        try:
            tenant.full_clean()
        except ValidationError as exc:
            raise CommandError(exc.message_dict) from exc
        with transaction.atomic():
            tenant.save()
            for_tenant(tenant)  # default feature switches
        if pool is not None:
            self.stdout.write(self.style.SUCCESS(
                f"Created app '{name}' ({slug}), sharing accounts with '{pool.name}' (single sign-on).\n"
                f"Sign-in page: {site_url.rstrip('/')}/t/{slug}/   API: send header 'X-Tenant: {slug}'."
            ))
            return
        with transaction.atomic():
            with tenant_context(tenant):
                owner = User(
                    tenant=tenant, username=owner_username, email=owner_email,
                    is_staff=True, is_superuser=True, email_verified=True,
                )
                owner.set_unusable_password()
                owner.save()

        # Email the owner a "set your password" link (Django's password-reset flow).
        host = site_url.split("://", 1)[-1].rstrip("/")
        request = RequestFactory().get("/", HTTP_HOST=host, HTTP_X_TENANT=slug)
        request.tenant = tenant
        with tenant_context(tenant):
            form = PasswordResetForm({"email": owner_email})
            form.is_valid()
            # get_users() skips accounts without a usable password, so send directly.
            form.get_users = lambda email: [owner]
            form.save(
                request=request, use_https=site_url.startswith("https"),
                subject_template_name="emails/password_reset_subject.txt",
                email_template_name="emails/password_reset.txt",
                extra_email_context={"tenant_entry": entry_prefix(request)},
            )
        self.stdout.write(self.style.SUCCESS(
            f"Created app '{name}' ({slug}). Owner {owner_username} <{owner_email}> was emailed a password link.\n"
            f"Sign-in page: {site_url.rstrip('/')}/t/{slug}/   API: send header 'X-Tenant: {slug}'."
        ))
