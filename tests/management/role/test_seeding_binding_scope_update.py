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
"""Tests for system role binding scope updates during seeding."""

from unittest.mock import patch

from django.test import override_settings
from management.group.definer import add_roles, seed_group
from management.group.model import Group
from management.models import Permission
from management.permission.scope_model import GlobalScopeState
from management.permission.scope_service import Scope
from management.role.definer import (
    seed_permissions,
    seed_roles,
)
from management.role.model import Role
from migration_tool.in_memory_tuples import (
    InMemoryRelationReplicator,
    all_of,
    relation,
    resource,
    subject,
)
from tests.management.role.test_dual_write import DualWriteTestCase
from tests.v2_util import override_scopes

from api.models import Tenant


@override_settings(ATOMIC_RETRY_DISABLED=True, REPLICATION_TO_RELATION_ENABLED=True)
class SystemRoleBindingScopeUpdateTests(DualWriteTestCase):
    """Test that system role scope states are updated during seeding."""

    def setUp(self):
        """Set up test data."""
        super().setUp()
        self.public_tenant = Tenant.objects.get(tenant_name="public")
        seed_permissions()

        # We are testing scope migration, which only considers groups when they are in a V1 tenant, so ensure that we
        # are testing with a V1 tenant.
        self.assertIsNone(self.tenant.tenant_mapping.v2_write_activated_at)

    def _load_test_role(self) -> Role:
        # Find the specific Inventory Hosts Viewer Local Test role from test data
        # This role has inventory permissions, is platform_default, but NOT admin_default
        # (avoiding the admin_default ROOT scope override)
        test_role = Role.objects.filter(
            system=True,
            tenant=self.public_tenant,
            name="Inventory Hosts Viewer Local Test",
        ).first()

        self.assertIsNotNone(test_role, "Expected 'Inventory Hosts Viewer Local Test' role to exist in seeded roles")

        # Verify the role has inventory permissions
        role_permissions = list(test_role.access.all().values_list("permission__permission", flat=True))
        self.assertTrue(
            any("inventory" in perm for perm in role_permissions),
            f"Expected role to have inventory permissions, got {role_permissions}",
        )

        return test_role

    def test_scope_state(self):
        self.enterContext(override_scopes.all_default())
        seed_roles()

        test_role = self._load_test_role()
        initial_scope_version = GlobalScopeState.get_latest_version()

        self.assertEqual(test_role.scope_state.scope_version_lower_bound, initial_scope_version)
        self.assertEqual(test_role.scope_state.migrated_role_version, test_role.version)

        self.enterContext(override_scopes(tenant="inventory:*:*"))
        seed_roles()

        test_role.refresh_from_db()
        test_role.scope_state.refresh_from_db()

        # Seeding should not have changed the state, since no migration was performed.
        self.assertEqual(test_role.scope_state.scope_version_lower_bound, initial_scope_version)
        self.assertEqual(test_role.scope_state.migrated_role_version, test_role.version)
