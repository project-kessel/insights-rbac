#
# Copyright 2026 Red Hat, Inc.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
"""Tests for PermissionService."""

from unittest.mock import patch

from django.test import override_settings
from management.permission.exceptions import InvalidPermissionDataError
from management.permission.model import Permission
from management.permission.service import PermissionService
from tests.identity_request import IdentityRequest
from tests.v2_util import get_or_create_test_permission

from api.models import Tenant


@override_settings(ATOMIC_RETRY_DISABLED=True)
class PermissionServiceTests(IdentityRequest):
    """Tests for PermissionService."""

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.service = PermissionService()

        self.permission1 = get_or_create_test_permission("inventory:hosts:read")
        self.permission2 = get_or_create_test_permission("inventory:hosts:write")

    def test_resolve_single_permission(self):
        """Test resolving a single permission."""
        permission_data = [
            {"application": "inventory", "resource_type": "hosts", "operation": "read"},
        ]

        result = self.service.resolve(permission_data)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0], self.permission1)

    def test_resolve_multiple_permissions(self):
        """Test resolving multiple permissions."""
        permission_data = [
            {"application": "inventory", "resource_type": "hosts", "operation": "read"},
            {"application": "inventory", "resource_type": "hosts", "operation": "write"},
        ]

        result = self.service.resolve(permission_data)

        self.assertEqual(len(result), 2)
        self.assertIn(self.permission1, result)
        self.assertIn(self.permission2, result)

    def test_resolve_with_verb_key(self):
        """Test that 'verb' key works as alternative to 'operation'."""
        permission_data = [
            {"application": "inventory", "resource_type": "hosts", "verb": "read"},
        ]

        result = self.service.resolve(permission_data)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0], self.permission1)

    def test_resolve_both_operation_and_verb_raises_error(self):
        permission_data = [
            {"application": "inventory", "resource_type": "hosts", "operation": "read", "verb": "write"},
        ]

        with self.assertRaises(InvalidPermissionDataError) as context:
            self.service.resolve(permission_data)

        self.assertIn("Cannot specify both", str(context.exception))

    def test_resolve_empty_list_returns_empty(self):
        """Test that empty permission list returns empty list."""
        result = self.service.resolve([])

        self.assertEqual(result, [])

    def test_resolve_not_found_returns_empty(self):
        """Test that non-existent permissions return empty list."""
        permission_data = [
            {"application": "nonexistent", "resource_type": "foo", "operation": "bar"},
        ]

        result = self.service.resolve(permission_data)

        self.assertEqual(result, [])

    def test_resolve_partial_returns_only_found(self):
        """Test that only found permissions are returned."""
        permission_data = [
            {"application": "inventory", "resource_type": "hosts", "operation": "read"},
            {"application": "nonexistent", "resource_type": "foo", "operation": "bar"},
        ]

        result = self.service.resolve(permission_data)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0], self.permission1)

    def test_resolve_returns_all_found(self):
        """Test that all found permissions are returned."""
        permission_data = [
            {"application": "inventory", "resource_type": "hosts", "operation": "write"},
            {"application": "inventory", "resource_type": "hosts", "operation": "read"},
        ]

        result = self.service.resolve(permission_data)

        self.assertEqual(len(result), 2)
        self.assertCountEqual(result, [self.permission1, self.permission2])

    def test_get_visible_permissions_returns_all_tenants(self):
        """Test that get_visible_permissions includes permissions from all tenants."""
        other_tenant = Tenant.objects.create(tenant_name="other_org", org_id="99999", ready=True)
        other_perm = get_or_create_test_permission("other:resource:read", tenant=other_tenant)

        result = list(self.service.get_visible_permissions())

        perm_strings = [p.permission for p in result]
        self.assertIn("other:resource:read", perm_strings)
        self.assertIn("inventory:hosts:read", perm_strings)

        other_perm.delete()
        other_tenant.delete()

    def test_get_visible_permissions_excludes_v2_role_scoped_apps(self):
        """Test that get_visible_permissions excludes applications scoped for v2 role management."""
        excluded_perm = get_or_create_test_permission("excluded_app:res:read")

        with patch(
            "management.permission.service.v2_role_excluded_applications",
            return_value={"excluded_app"},
        ):
            result = list(self.service.get_visible_permissions())

        perm_strings = [p.permission for p in result]
        self.assertNotIn("excluded_app:res:read", perm_strings)
        self.assertIn("inventory:hosts:read", perm_strings)

        excluded_perm.delete()

    def test_get_visible_permissions_ordered_by_c_locale(self):
        """Test that permissions are ordered deterministically by C-locale collation."""
        get_or_create_test_permission("zzz:last:read")
        get_or_create_test_permission("aaa:first:read")

        result = list(self.service.get_visible_permissions())
        perm_strings = [p.permission for p in result]

        self.assertEqual(perm_strings, sorted(perm_strings))
