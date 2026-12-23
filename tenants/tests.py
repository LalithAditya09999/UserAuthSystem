"""Multi-tenancy: separate user pools per app, and apps that share a pool (single sign-on)."""

import re
from importlib import import_module
from io import StringIO
from types import SimpleNamespace

import jwt
from django.apps import apps
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from django.test import Client, TestCase
from django.urls import reverse
from rest_framework.test import APITestCase

from features.models import SiteFeatures
from features.registry import for_tenant, is_enabled
from features.tests import set_features
from tenants.context import platform_tenant, tenant_context

from .models import Tenant

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"
NEW_PASSWORD = "An0ther-Str0ng!"


class TenantSetup:
    """clinician and crm have separate pools; portal shares clinician's accounts (SSO)."""

    def setUp(self):
        cache.clear()
        self.clinician = Tenant.objects.create(slug="clinician", name="Clinician")
        self.crm = Tenant.objects.create(slug="crm", name="CRM")
        self.portal = Tenant.objects.create(slug="portal", name="Portal", user_pool=self.clinician)

    def make_user(self, tenant, username="alice", email="alice@example.com", **extra):
        extra.setdefault("email_verified", True)
        user = User(tenant=tenant, username=username, email=email, **extra)
        user.set_password(PASSWORD)
        user.save()
        return user


class SeparatePoolTests(TenantSetup, APITestCase):
    def api(self, method, name, slug, data=None, token=None, **kwargs):
        headers = {"HTTP_X_TENANT": slug}
        if token:
            headers["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        return getattr(self.client, method)(reverse(name, **kwargs), data, format="json", **headers)

    def login(self, slug, username="alice", password=PASSWORD):
        return self.api("post", "api-login", slug, {"username": username, "password": password})

    def test_same_email_can_exist_independently_in_two_apps(self):
        a = self.make_user(self.clinician)
        b = self.make_user(self.crm)
        self.assertNotEqual(a.pk, b.pk)
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_user(self.clinician, username="ALICE", email="other@example.com")
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_user(self.clinician, username="alice2", email="Alice@Example.com")

    def test_account_of_one_app_does_not_exist_in_another(self):
        self.make_user(self.clinician)
        self.assertEqual(self.login("clinician").status_code, 200)
        self.assertEqual(self.login("crm").status_code, 401)
        self.assertEqual(self.login("platform").status_code, 401)

    def test_registration_lands_in_the_right_pool(self):
        response = self.api("post", "api-register", "crm", {
            "username": "bob", "email": "bob@example.com", "password": PASSWORD,
        })
        self.assertEqual(response.status_code, 201)
        self.assertEqual(User.platform_objects.get(username="bob").tenant, self.crm)
        # The same address is still free in another app.
        again = self.api("post", "api-register", "clinician", {
            "username": "bob", "email": "bob@example.com", "password": PASSWORD,
        })
        self.assertEqual(again.status_code, 201)

    def test_token_from_one_app_is_rejected_by_another(self):
        self.make_user(self.clinician)
        self.make_user(self.crm)  # same username in crm: must still not be reachable
        access = self.login("clinician").data["access"]
        self.assertEqual(self.api("get", "api-me", "clinician", token=access).status_code, 200)
        self.assertEqual(self.api("get", "api-me", "crm", token=access).status_code, 401)

    def test_unknown_or_inactive_app_is_404(self):
        self.assertEqual(self.api("post", "api-login", "nope", {}).status_code, 404)
        self.crm.is_active = False
        self.crm.save()
        self.assertEqual(self.login("crm").status_code, 404)

    def test_staff_only_see_their_own_apps_users(self):
        staff = self.make_user(self.clinician, username="staff", email="staff@example.com", is_staff=True)
        self.make_user(self.clinician, username="patient", email="p@example.com")
        self.make_user(self.crm, username="customer", email="c@example.com")
        access = self.login("clinician", username="staff").data["access"]
        usernames = {u["username"] for u in self.api("get", "user-list", "clinician", token=access).data["results"]}
        self.assertEqual(usernames, {"staff", "patient"})
        crm_user = User.platform_objects.get(username="customer")
        response = self.api("get", "user-detail", "clinician", token=access, args=[crm_user.pk])
        self.assertEqual(response.status_code, 404)
        self.assertEqual(staff.tenant, self.clinician)

    def test_lockouts_are_per_pool(self):
        self.make_user(self.clinician)
        self.make_user(self.crm)
        for _ in range(settings.AXES_FAILURE_LIMIT):
            self.login("clinician", password="wrong")
        self.assertEqual(self.login("clinician").status_code, 429)
        self.assertEqual(self.login("crm").status_code, 200)

    def test_feature_switches_are_per_app(self):
        set_features(tenant=self.clinician, magic_login=True)
        with tenant_context(self.clinician):
            self.assertTrue(is_enabled("magic_login"))
        with tenant_context(self.crm):
            self.assertFalse(is_enabled("magic_login"))
        self.assertEqual(self.api("post", "api-email-login", "crm", {"email": "a@example.com"}).status_code, 404)
        self.assertEqual(self.api("post", "api-email-login", "clinician", {"email": "a@example.com"}).status_code, 200)


class SharedPoolTests(TenantSetup, APITestCase):
    def test_one_account_works_in_every_app_sharing_the_pool(self):
        self.make_user(self.clinician)
        login = self.client.post(
            reverse("api-login"), {"username": "alice", "password": PASSWORD}, format="json", HTTP_X_TENANT="portal"
        )
        self.assertEqual(login.status_code, 200)
        access = login.data["access"]
        for slug in ("portal", "clinician"):
            me = self.client.get(reverse("api-me"), HTTP_X_TENANT=slug, HTTP_AUTHORIZATION=f"Bearer {access}")
            self.assertEqual(me.status_code, 200, slug)
        crm = self.client.get(reverse("api-me"), HTTP_X_TENANT="crm", HTTP_AUTHORIZATION=f"Bearer {access}")
        self.assertEqual(crm.status_code, 401)

    def test_sign_up_in_a_sharing_app_creates_the_account_in_the_pool(self):
        response = self.client.post(reverse("api-register"), {
            "username": "carol", "email": "carol@example.com", "password": PASSWORD,
        }, format="json", HTTP_X_TENANT="portal")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(User.platform_objects.get(username="carol").tenant, self.clinician)

    def test_pool_rules(self):
        cases = {
            "itself": Tenant(slug="x1", name="X1", user_pool=None),
            "platform": Tenant(slug="x2", name="X2", user_pool=platform_tenant()),
            "a chain": Tenant(slug="x3", name="X3", user_pool=self.portal),
        }
        cases["itself"].user_pool_id = cases["itself"].pk
        for reason, tenant in cases.items():
            with self.subTest(reason), self.assertRaises(ValidationError):
                tenant.full_clean()
        self.make_user(self.crm)
        self.crm.user_pool = self.clinician
        with self.assertRaises(ValidationError):
            self.crm.full_clean()  # already has its own users


class WebTenancyTests(TenantSetup, TestCase):
    def test_hosted_login_link_selects_the_app(self):
        self.make_user(self.clinician)
        self.client.get(reverse("enter_tenant", args=["clinician"]))
        response = self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)

        # Shared pool: still signed in (single sign-on).
        self.client.get(reverse("enter_tenant", args=["portal"]))
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)

        # Different pool: the session ends.
        self.client.get(reverse("enter_tenant", args=["crm"]))
        self.assertEqual(self.client.get(reverse("profile")).status_code, 302)

    def test_emailed_reset_link_opens_in_the_right_app_from_a_fresh_browser(self):
        user = self.make_user(self.clinician)
        self.make_user(self.crm)  # same email in another app must stay untouched
        self.client.get(reverse("enter_tenant", args=["clinician"]))
        self.client.post(reverse("password_reset"), {"email": "alice@example.com"})
        body = mail.outbox[-1].body
        link = re.search(r"https?://[^/\s]+(/t/clinician/\?next=/reset/\S+)", body).group(1)

        fresh = Client()
        form_page = fresh.get(link, follow=True)
        self.assertContains(form_page, "Choose a new password")
        fresh.post(form_page.redirect_chain[-1][0], {"new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD})
        user.refresh_from_db()
        self.assertTrue(user.check_password(NEW_PASSWORD))
        self.assertTrue(User.platform_objects.get(tenant=self.crm).check_password(PASSWORD))

    def test_django_admin_is_platform_only(self):
        self.make_user(self.clinician, username="owner", email="o@example.com", is_staff=True, is_superuser=True)
        self.client.get(reverse("enter_tenant", args=["clinician"]))
        self.client.post(reverse("login"), {"username": "owner", "password": PASSWORD})
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)
        self.assertEqual(self.client.get(reverse("admin:index")).status_code, 302)  # sent to admin login

        root = User.objects.create_superuser("root", "root@example.com", PASSWORD)
        platform = Client()
        platform.force_login(root)
        self.assertEqual(platform.get(reverse("admin:index")).status_code, 200)


class SigningKeyTests(TenantSetup, APITestCase):
    def test_tokens_are_eddsa_with_kid_and_verifiable_from_jwks(self):
        self.make_user(self.clinician)
        access = self.client.post(
            reverse("api-login"), {"username": "alice", "password": PASSWORD}, format="json", HTTP_X_TENANT="portal"
        ).data["access"]
        header = jwt.get_unverified_header(access)
        self.assertEqual(header["alg"], "EdDSA")

        # What a connected app does: fetch the JWKS, pick the key by kid, verify.
        keys = self.client.get(reverse("jwks")).json()["keys"]
        jwk = next(key for key in keys if key["kid"] == header["kid"])
        self.assertEqual((jwk["kty"], jwk["crv"]), ("OKP", "Ed25519"))
        public_key = jwt.PyJWK(jwk).key
        claims = jwt.decode(access, public_key, algorithms=["EdDSA"], issuer=settings.SIMPLE_JWT["ISSUER"])
        self.assertEqual(claims["tid"], str(self.clinician.pk))  # the pool
        self.assertEqual(claims["app"], "portal")  # where it was issued

    def test_jwks_contains_no_private_material(self):
        for key in self.client.get(reverse("jwks")).json()["keys"]:
            self.assertNotIn("d", key)


class UpgradedDatabaseTests(TestCase):
    def test_first_new_app_after_upgrading_from_the_single_settings_row(self):
        """Pre-tenancy databases have a hand-set id=1 row; migration 0004 moves the counter past it."""
        if connection.vendor != "postgresql":
            self.skipTest("PostgreSQL id counters")
        SiteFeatures.objects.all().delete()
        SiteFeatures.objects.create(pk=1, tenant=platform_tenant())
        with connection.cursor() as cursor:
            cursor.execute("SELECT setval(pg_get_serial_sequence('features_sitefeatures', 'id'), 1, false)")
        migration = import_module("features.migrations.0004_reset_id_sequence")
        migration.move_sequence_past_existing_rows(apps, SimpleNamespace(connection=connection))
        self.assertEqual(for_tenant(Tenant.objects.create(slug="new", name="New")).pk, 2)


class CreateTenantCommandTests(TestCase):
    def test_own_pool_creates_owner_and_emails_a_password_link(self):
        out = StringIO()
        call_command("create_tenant", "clinic2", "Clinic 2", "--owner-email", "boss@example.com", stdout=out)
        tenant = Tenant.objects.get(slug="clinic2")
        owner = User.platform_objects.get(tenant=tenant)
        self.assertTrue(owner.is_superuser and not owner.has_usable_password())
        self.assertIn("/t/clinic2/?next=/reset/", mail.outbox[-1].body)

    def test_shared_pool_creates_no_owner(self):
        call_command("create_tenant", "clinic3", "Clinic 3", "--owner-email", "boss@example.com", stdout=StringIO())
        call_command("create_tenant", "booking", "Booking", "--share-users-with", "clinic3", stdout=StringIO())
        booking = Tenant.objects.get(slug="booking")
        self.assertEqual(booking.pool_id, Tenant.objects.get(slug="clinic3").pk)
        self.assertFalse(User.platform_objects.filter(tenant=booking).exists())
