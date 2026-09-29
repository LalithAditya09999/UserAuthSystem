from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APITestCase

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"


class UserManagementApiTests(APITestCase):
    def setUp(self):
        self.admin = User.objects.create_user("admin", "admin@example.com", PASSWORD, is_staff=True)
        self.member = User.objects.create_user("member", "member@example.com", PASSWORD)
        self.client.force_authenticate(self.admin)

    def test_non_staff_forbidden(self):
        self.client.force_authenticate(self.member)
        self.assertEqual(self.client.get(reverse("user-list")).status_code, 403)

    def test_crud_and_restore(self):
        created = self.client.post(reverse("user-list"), {
            "username": "newbie", "email": "newbie@example.com", "gender": "M", "phone_number": "9876543210",
        }, format="json")
        self.assertEqual(created.status_code, 201, created.data)
        user_id = created.data["id"]
        self.assertFalse(User.objects.get(pk=user_id).has_usable_password())

        detail = reverse("user-detail", args=[user_id])
        self.assertEqual(self.client.get(detail).data["phone_number"], "9876543210")

        updated = self.client.patch(detail, {"first_name": "New", "password": "An0ther-Str0ng!"}, format="json")
        self.assertEqual(updated.status_code, 200)
        self.assertTrue(User.objects.get(pk=user_id).check_password("An0ther-Str0ng!"))

        search = self.client.get(reverse("user-list"), {"search": "newb"})
        self.assertEqual(search.data["count"], 1)

        self.assertEqual(self.client.delete(detail).status_code, 204)
        self.assertEqual(self.client.get(detail).status_code, 404)
        deleted = self.client.get(reverse("user-deleted"))
        self.assertEqual([u["id"] for u in deleted.data["results"]], [user_id])

        restored = self.client.post(reverse("user-restore", args=[user_id]))
        self.assertEqual(restored.status_code, 200)
        self.assertIsNone(restored.data["deleted"])
        self.assertEqual(self.client.get(detail).status_code, 200)

    def test_cannot_delete_self(self):
        response = self.client.delete(reverse("user-detail", args=[self.admin.pk]))
        self.assertEqual(response.status_code, 400)

    def test_blank_phone_accepted(self):
        response = self.client.post(reverse("user-list"), {
            "username": "nophone", "email": "nophone@example.com", "phone_number": "",
        }, format="json")
        self.assertEqual(response.status_code, 201, response.data)


class UserManagementWebTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user("admin", "admin@example.com", PASSWORD, is_staff=True)
        self.client.force_login(self.admin)

    def test_non_staff_redirected_to_login(self):
        User.objects.create_user("member", "member@example.com", PASSWORD)
        self.client.force_login(User.objects.get(username="member"))
        self.assertEqual(self.client.get(reverse("users:manage")).status_code, 302)

    def test_add_edit_delete_restore(self):
        response = self.client.post(reverse("users:manage"), {
            "username": "webuser", "email": "web@example.com", "gender": "F",
            "phone_number": "", "is_active": "on", "password": "",
        })
        self.assertRedirects(response, reverse("users:manage"))
        user = User.objects.get(username="webuser")

        response = self.client.post(reverse("users:edit", args=[user.pk]), {
            "username": "webuser", "email": "web@example.com", "gender": "F",
            "phone_number": "+919876543210", "is_active": "on", "password": "",
        })
        self.assertRedirects(response, reverse("users:manage"))
        user.refresh_from_db()
        self.assertEqual(user.phone_number, "+919876543210")

        # Delete must be POST (GET is not allowed -> no CSRF-less deletes).
        self.assertEqual(self.client.get(reverse("users:delete", args=[user.pk])).status_code, 405)
        self.client.post(reverse("users:delete", args=[user.pk]))
        self.assertFalse(User.objects.filter(pk=user.pk).exists())
        self.assertContains(self.client.get(reverse("users:manage")), "Restore")

        self.client.post(reverse("users:restore", args=[user.pk]))
        self.assertTrue(User.objects.filter(pk=user.pk).exists())

    def test_invalid_phone_shows_error(self):
        response = self.client.post(reverse("users:manage"), {
            "username": "bad", "email": "bad@example.com", "gender": "U", "phone_number": "abc",
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "valid phone number")
