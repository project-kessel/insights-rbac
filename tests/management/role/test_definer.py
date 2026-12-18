#
# Copyright 2019 Red Hat, Inc.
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
"""Test the role definer."""

import json
from unittest.mock import mock_open, patch
from uuid import UUID

from django.conf import settings
from django.db import connection, transaction
from django.test.utils import CaptureQueriesContext, override_settings
from management.group.definer import seed_group
from management.group.platform import GlobalPolicyIdService
from management.inventory_replicator.inventory_replicator import ReplicationEvent, ReplicationEventType
from management.models import (
    Access,
    BindingMapping,
    CustomRoleV2,
    ExtRoleRelation,
    Group,
    Permission,
    PlatformRoleV2,
    ResourceDefinition,
    Role,
    RoleBinding,
    SeededRoleV2,
)
from management.permission.scope_model import GlobalScopeState, PermissionScopeState
from management.permission.scope_service import CONCRETE_SCOPES, ConfiguredImplicitResourceService, Scope
from management.role.definer import (
    _lock_role_for_deletion,
    _role_binding_relations_to_remove,
    _seed_platform_roles,
    replicate_system_role_deletion,
    seed_permissions,
    seed_roles,
)
from management.role.inventory_api_dual_write_handler import (
    InventoryApiDualWriteHandler,
    SeedingInventoryApiDualWriteHandler,
)
from management.role.platform import (
    ADMIN_DEFAULT_SEEDED_ROLES_FORCE_ROOT_SCOPE,
    admin_platform_parent_scopes_for_seeded_system_role,
    platform_v2_role_uuid_for,
)
from management.role_binding.model import RoleBindingPrincipal
from management.tenant_mapping.model import DefaultAccessType
from management.tenant_service.v2 import V2TenantBootstrapService
from migration_tool.in_memory_tuples import (
    InMemoryRelationReplicator,
    InMemoryTuples,
    all_of,
    relation,
    resource,
    subject,
)
from tests.identity_request import IdentityRequest
from tests.logging_util import enable_logging
from tests.management.notifications.utils import collected_rh_events
from tests.management.role.test_dual_write import RbacFixture
from tests.v2_util import get_or_create_test_permission, override_scopes

from api.models import Tenant
from rbac.settings import TENANT_SCOPE_PERMISSIONS


def _role_resource(role_uuid: str | UUID):
    return resource("rbac", "role", str(role_uuid))


def _role_subject(role_uuid: str | UUID):
    return subject("rbac", "role", str(role_uuid))


def _child_predicate(parent_uuid: str | UUID, child_uuid: str | UUID):
    return all_of(
        _role_resource(parent_uuid),
        relation("child"),
        _role_subject(child_uuid),
    )


@override_settings(ATOMIC_RETRY_DISABLED=True)
class RoleDefinerTests(IdentityRequest):
    """Test the role definer functions."""

    def _assert_child(self, tuples: InMemoryTuples, parent_uuid: str | UUID, child_uuid: str | UUID):
        self.assertEqual(
            1,
            len(tuples.find_tuples(_child_predicate(parent_uuid=parent_uuid, child_uuid=child_uuid))),
            f"Expected child relation to be present: parent={str(parent_uuid)}, child={str(child_uuid)}",
        )

        platform_role = PlatformRoleV2.objects.get(uuid=parent_uuid)
        child_role = SeededRoleV2.objects.get(uuid=child_uuid)

        self.assertTrue(platform_role.children.contains(child_role))

    def _assert_not_child(self, tuples: InMemoryTuples, parent_uuid: str | UUID, child_uuid: str | UUID):
        self.assertEqual(
            0,
            len(tuples.find_tuples(_child_predicate(parent_uuid=parent_uuid, child_uuid=child_uuid))),
            f"Expected child relation to be absent: parent={str(parent_uuid)}, child={str(child_uuid)}",
        )

        platform_role = PlatformRoleV2.objects.get(uuid=parent_uuid)
        child_role = SeededRoleV2.objects.get(uuid=child_uuid)

        self.assertFalse(platform_role.children.contains(child_role))

    def setUp(self):
        """Set up the role definer tests."""
        super().setUp()
        self.public_tenant = Tenant.objects.get(tenant_name="public")

    def _seed_roles_and_permissions(self):
        seed_permissions()
        seed_roles()

    def test_role_create(self):
        """Test that we can run a role seeding update."""
        seed_permissions()

        with self.settings(NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_ENABLED=True):
            with collected_rh_events(self) as events:
                self.try_seed_roles()

            roles = Role.objects.filter(platform_default=True)

            self.assertTrue(len(roles))
            self.assertFalse(Role.objects.get(name="User Access administrator").platform_default)

            for role in roles:
                self.assertIn(
                    {
                        "event_type": "rh-new-role-available",
                        "payload": {"name": role.name, "username": "Red Hat", "uuid": str(role.uuid)},
                    },
                    events,
                )
            json.dumps(events)

    def test_role_update(self):
        """Test that role seeding update will re-create the roles."""
        seed_permissions()
        self.try_seed_roles()

        # delete all the roles and re-create roles again when seed_roles is called
        Role.objects.all().delete()
        roles = Role.objects.filter(platform_default=True)
        self.assertFalse(len(roles))

        seed_roles()
        roles = Role.objects.filter(platform_default=True)
        self.assertTrue(len(roles))

        for access in Access.objects.all():
            self.assertEqual(access.tenant, self.public_tenant)
            for rd in ResourceDefinition.objects.filter(access=access):
                self.assertEqual(rd.tenant, self.public_tenant)

    def test_role_update_version_diff(self):
        """Test that role seeding updates attribute when version is changed."""
        seed_permissions()
        self.try_seed_roles()

        # set the version to zero, so it would update attribute when seed_roles is called
        roles = Role.objects.filter(platform_default=True).update(version=0, platform_default=False)
        self.assertFalse(len(Role.objects.filter(platform_default=True)))

        seed_roles()
        roles = Role.objects.filter(platform_default=True)
        self.assertTrue(len(roles))

    def test_role_update_platform_default_role(self):
        """Test that role seeding updates collect the RH notification events."""
        seed_permissions()
        self.try_seed_roles()

        # Update non platform default role
        non_platform_role_to_update = Role.objects.get(name="User Access administrator")
        non_platform_role_to_update.version = 0
        access = non_platform_role_to_update.access.first()
        access.permission = get_or_create_test_permission("rbac:principal:read")
        non_platform_role_to_update.save()
        access.save()

        # Update platform default role
        platform_role_to_update = Role.objects.get(name="Notifications viewer")
        platform_role_to_update.version = 0
        access = platform_role_to_update.access.first()
        # Create the permission if it doesn't exist, then use it
        write_permission = get_or_create_test_permission("notifications:notifications:write")
        access.permission = write_permission
        platform_role_to_update.save()
        access.save()

        with self.settings(NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_ENABLED=True):
            with collected_rh_events(self) as events:
                seed_roles()

            platform_role_to_update.refresh_from_db()
            non_platform_role_to_update.refresh_from_db()
            self.assertEqual(
                non_platform_role_to_update.access.first().permission.permission,
                "rbac:*:*",
            )
            self.assertEqual(
                platform_role_to_update.access.first().permission.permission,
                "notifications:notifications:read",
            )

            self.assertIn(
                {
                    "event_type": "rh-non-platform-default-role-updated",
                    "payload": {
                        "name": non_platform_role_to_update.name,
                        "username": "Red Hat",
                        "uuid": str(non_platform_role_to_update.uuid),
                    },
                },
                events,
            )
            self.assertIn(
                {
                    "event_type": "rh-platform-default-role-updated",
                    "payload": {
                        "name": platform_role_to_update.name,
                        "username": "Red Hat",
                        "uuid": str(platform_role_to_update.uuid),
                    },
                },
                events,
            )
            json.dumps(events)

    @patch("core.kafka.RBACProducer.send_kafka_message")
    def test_role_create_skip_notifications(self, send_kafka_message):
        """Test that skip_notifications suppresses RH notifications during role seeding."""
        # Needed for role_seeding.
        seed_permissions()

        with self.settings(NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_ENABLED=True):
            from management.seeds import role_seeding

            with collected_rh_events(self) as events:
                role_seeding(skip_notifications=True)

        self.assertEqual(events, [], "No notifications should be collected when skip_notifications=True")
        self.assertFalse(
            any(call_args.args[0] == settings.NOTIFICATIONS_TOPIC for call_args in send_kafka_message.call_args_list)
        )

    def test_role_create_collects_notifications_when_not_skipped(self):
        """Test that the same seeding run collects events when skip_notifications is False."""
        # Needed for role_seeding.
        seed_permissions()

        with self.settings(NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_ENABLED=True):
            from management.seeds import role_seeding

            with collected_rh_events(self) as events:
                role_seeding(skip_notifications=False)

        roles = Role.objects.filter(platform_default=True)
        self.assertTrue(roles)
        for role in roles:
            self.assertIn(
                {
                    "event_type": "rh-new-role-available",
                    "payload": {"name": role.name, "username": "Red Hat", "uuid": str(role.uuid)},
                },
                events,
            )

    def test_role_create_rh_notifications_disabled(self):
        """Test that nothing is collected when NOTIFICATIONS_RH_ENABLED is False."""
        seed_permissions()

        with self.settings(NOTIFICATIONS_RH_ENABLED=False, NOTIFICATIONS_ENABLED=True):
            with collected_rh_events(self) as events:
                self.try_seed_roles()

        self.assertEqual(events, [])

    @patch("core.kafka.RBACProducer.send_kafka_message")
    def test_role_update_skip_notifications(self, send_kafka_message):
        """Test that skip_notifications suppresses RH notifications during role update seeding."""
        seed_permissions()
        self.try_seed_roles()

        # Force an update by zeroing the version
        Role.objects.filter(platform_default=True).update(version=0)

        with self.settings(NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_ENABLED=True):
            from management.seeds import role_seeding

            with collected_rh_events(self) as events:
                role_seeding(skip_notifications=True)

        self.assertEqual(events, [], "No notifications should be collected when skip_notifications=True")
        self.assertFalse(
            any(call_args.args[0] == settings.NOTIFICATIONS_TOPIC for call_args in send_kafka_message.call_args_list)
        )

    def try_seed_roles(self):
        """Try to seed roles"""
        try:
            seed_roles()
        except Exception:
            self.fail(msg="seed_roles encountered an exception")

        # External role relations are seeded
        ext_relations = ExtRoleRelation.objects.all()
        self.assertNotEqual(len(ext_relations), 0)
        for relation in ext_relations:
            self.assertIsNotNone(relation.role)

        # Update relation to point to a new role. Seed again would update relation back.
        ext_relation = ExtRoleRelation.objects.first()
        origin_role = ext_relation.role
        ext_relation.role = Role.objects.get(name="User Access administrator")
        ext_relation.save()
        origin_role.version = 1
        origin_role.save()
        seed_roles()

        ext_relation.refresh_from_db()
        self.assertEqual(origin_role, ext_relation.role)

    def test_try_seed_permissions(self):
        """Test permission seeding."""
        self.assertFalse(len(Permission.objects.all()))

        try:
            seed_permissions()
        except Exception:
            self.fail(msg="seed_permissions encountered an exception")

        self.assertTrue(len(Permission.objects.all()))

        permission = Permission.objects.first()
        self.assertTrue(permission.application)
        self.assertTrue(permission.resource_type)
        self.assertTrue(permission.verb)
        self.assertTrue(permission.permission)
        self.assertEqual(permission.tenant, self.public_tenant)

    @override_settings(
        TENANT_SCOPE_PERMISSIONS="", ROOT_SCOPE_PERMISSIONS="", DEFAULT_SCOPE_PERMISSIONS="", ALL_SCOPE_PERMISSIONS=""
    )
    def test_seed_permissions_scope(self):
        PermissionScopeState.objects.all().delete()

        global_versions = []
        permission_versions = []

        def capture_state():
            global_versions.append(GlobalScopeState.get_latest_version())

            permission_versions.append(
                {state.permission.permission: state.version for state in PermissionScopeState.objects.all()}
            )

        def assert_global_state_updated():
            self.assertEqual(GlobalScopeState.get_latest_version(), global_versions[-1])
            self.assertGreater(global_versions[-1], global_versions[-2])
            self.assertFalse(PermissionScopeState.objects.filter(version__gt=global_versions[-1]).exists())

        def assert_scope_state(permission: str, scopes: set[Scope], *, updated: bool, explicitly_scoped: bool = True):
            current_version = permission_versions[-1][permission]
            previous_version = permission_versions[-2].get(permission, -1)

            self.assertGreaterEqual(current_version, previous_version)
            self.assertEqual(updated, current_version > previous_version)

            scope_state = PermissionScopeState.objects.get(permission__permission=permission)
            self.assertEqual(scope_state.version, current_version)
            self.assertEqual(set(Scope(s) for s in scope_state.scopes), scopes)
            self.assertEqual(scope_state.is_explicitly_scoped, explicitly_scoped)

        capture_state()

        with self.settings(TENANT_SCOPE_PERMISSIONS="inventory:*:*", ROOT_SCOPE_PERMISSIONS="inventory:hosts:*"):
            seed_permissions()

        capture_state()
        assert_global_state_updated()
        assert_scope_state("inventory:*:*", {Scope.ROOT, Scope.TENANT}, updated=True)
        assert_scope_state("inventory:groups:*", {Scope.TENANT}, updated=True)
        assert_scope_state("inventory:hosts:*", {Scope.ROOT}, updated=True)
        assert_scope_state("approval:actions:create", {Scope.DEFAULT}, updated=True, explicitly_scoped=False)

        with self.settings(ROOT_SCOPE_PERMISSIONS="inventory:*:*"):
            seed_permissions()

        capture_state()
        assert_global_state_updated()
        assert_scope_state("inventory:*:*", {Scope.ROOT}, updated=True)
        assert_scope_state("inventory:groups:*", {Scope.ROOT}, updated=True)
        assert_scope_state("inventory:hosts:*", {Scope.ROOT}, updated=False)
        assert_scope_state("approval:actions:create", {Scope.DEFAULT}, updated=False, explicitly_scoped=False)

        with self.settings(DEFAULT_SCOPE_PERMISSIONS="approval:*:*"):
            seed_permissions()

        capture_state()
        assert_global_state_updated()
        assert_scope_state("inventory:*:*", {Scope.DEFAULT}, updated=True, explicitly_scoped=False)
        assert_scope_state("inventory:groups:*", {Scope.DEFAULT}, updated=True, explicitly_scoped=False)
        assert_scope_state("inventory:hosts:*", {Scope.DEFAULT}, updated=True, explicitly_scoped=False)
        assert_scope_state("approval:actions:create", {Scope.DEFAULT}, updated=True, explicitly_scoped=True)

        with self.settings():
            seed_permissions()

        capture_state()
        assert_global_state_updated()
        assert_scope_state("inventory:*:*", {Scope.DEFAULT}, updated=False, explicitly_scoped=False)
        assert_scope_state("inventory:groups:*", {Scope.DEFAULT}, updated=False, explicitly_scoped=False)
        assert_scope_state("inventory:hosts:*", {Scope.DEFAULT}, updated=False, explicitly_scoped=False)
        assert_scope_state("approval:actions:create", {Scope.DEFAULT}, updated=True, explicitly_scoped=False)

    def test_seed_permissions_scope_fallback(self):
        """Test that fallback scope states are created with an incorrect scope configuration."""
        permission = get_or_create_test_permission("rbac:*:*")
        PermissionScopeState.objects.all().delete()

        prior_version = GlobalScopeState.get_latest_version()

        with self.settings(TENANT_SCOPE_PERMISSIONS="rbac:*:*", ROOT_SCOPE_PERMISSIONS="rbac:*:*"):
            seed_permissions()

        scope_state = PermissionScopeState.objects.get(permission=permission)
        self.assertGreater(scope_state.version, prior_version)
        self.assertCountEqual([int(Scope.DEFAULT)], scope_state.scopes)

    def test_try_seed_permissions_update_description(self):
        """Test permission seeding update description, skip string configs."""
        permission_string = "approval:templates:read"
        self.assertFalse(len(Permission.objects.all()))
        get_or_create_test_permission(permission_string)

        try:
            seed_permissions()
        except Exception:
            self.fail(msg="seed_permissions encountered an exception")

        self.assertEqual(
            Permission.objects.exclude(permission=permission_string).values_list("description").distinct().first(),
            ("",),
        )

        permission = Permission.objects.filter(permission=permission_string)
        self.assertEqual(len(permission), 1)
        self.assertEqual(permission.first().description, "Approval local test templates read.")
        # Previous string verb still works
        self.assertEqual(Permission.objects.filter(permission="inventory:*:*").count(), 1)

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch("management.role.definer.destructive_ok")
    def test_seed_permissions_delete_permission(self, _, replicate):
        """Test permission seeding delete permission."""
        self.assertFalse(len(Permission.objects.all()))

        # Create a permission in the database that's not in config
        permission_to_delete = get_or_create_test_permission("dummy:permission:delete")
        relation_tuples = InMemoryTuples()
        replicator = InMemoryRelationReplicator(relation_tuples)
        replicate.side_effect = replicator.replicate
        fixture = RbacFixture(V2TenantBootstrapService(replicator))
        fixture.bootstrap_tenant(self.tenant)
        role_system = fixture.new_system_role(name="system_role", permissions=["dummy:permission:delete"])
        dual_write_handler = SeedingInventoryApiDualWriteHandler(role_system, replicator=replicator)
        dual_write_handler.replicate_new_system_role()

        role_custom = fixture.new_custom_role(
            name="custom_role",
            tenant=self.tenant,
            resource_access=fixture.workspace_access(["dummy:permission:delete"]),
        )
        dual_write = InventoryApiDualWriteHandler(
            role_custom, ReplicationEventType.CREATE_CUSTOM_ROLE, replicator=replicator
        )
        dual_write.replicate_new_or_updated_role(role_custom)

        # Before removing the permission
        self.assertEqual(
            1,
            relation_tuples.count_tuples(
                all_of(
                    resource("rbac", "role", str(role_system.uuid)),
                    relation("dummy_permission_delete"),
                    subject("rbac", "principal", "*"),
                )
            ),
        )
        for binding in role_custom.binding_mappings.all():
            v2_role_id = binding.mappings["role"]["id"]
            self.assertEqual(
                1,
                relation_tuples.count_tuples(
                    all_of(
                        resource("rbac", "role", v2_role_id),
                        relation("dummy_permission_delete"),
                        subject("rbac", "principal", "*"),
                    )
                ),
            )

        try:
            seed_permissions()
        except Exception:
            self.fail(msg="seed_permissions encountered an exception")

        # Verify permission was deleted from the database
        self.assertFalse(Permission.objects.filter(id=permission_to_delete.id).exists())
        # After removing the permission
        self.assertEqual(
            0,
            relation_tuples.count_tuples(
                all_of(
                    resource("rbac", "role", str(role_system.uuid)),
                    relation("dummy_permission_delete"),
                    subject("rbac", "principal", "*"),
                )
            ),
        )
        for binding in role_custom.binding_mappings.all():
            v2_role_id = binding.mappings["role"]["id"]
            self.assertEqual(
                0,
                relation_tuples.count_tuples(
                    all_of(
                        resource("rbac", "role", v2_role_id),
                        relation("dummy_permission_delete"),
                        subject("rbac", "principal", "*"),
                    )
                ),
            )

    @patch("management.role.definer.destructive_ok", return_value=True)
    def test_seed_permissions_failure_preserves_stale_permissions(self, _):
        """Test that an exception during permission seeding aborts permission deletion."""
        stale_permission = Permission.objects.create(permission="dummy:stale:permission", tenant=self.public_tenant)

        original_update_or_create = Permission.objects.update_or_create
        failed = False

        def fail_once(*args, **kwargs):
            nonlocal failed
            if not failed:
                failed = True
                raise RuntimeError("Simulated failure during permission seeding")
            return original_update_or_create(*args, **kwargs)

        with patch.object(Permission.objects, "update_or_create", side_effect=fail_once):
            with enable_logging(), self.assertLogs("management.role.definer", level="WARNING") as cm:
                seed_permissions()

        self.assertTrue(failed, "Expected update_or_create to have failed at least once")
        self.assertTrue(
            any("Permissions cannot be removed due to prior errors" in msg for msg in cm.output),
            "Expected warning log about permissions not being removed due to prior errors",
        )
        self.assertTrue(
            Permission.objects.filter(id=stale_permission.id).exists(),
            "Stale permission should not be deleted when seeding encounters an error",
        )

    def is_create_event(self, relation: str, evt: ReplicationEvent) -> bool:
        return evt.event_type == ReplicationEventType.CREATE_SYSTEM_ROLE and any(
            t.relation == relation for t in evt.add
        )

    def is_remove_event(self, relation: str, evt: ReplicationEvent) -> bool:
        return evt.event_type == ReplicationEventType.DELETE_SYSTEM_ROLE and any(
            t.relation == relation for t in evt.remove
        )

    def is_update_event(self, relation: str, evt: ReplicationEvent) -> bool:
        return evt.event_type == ReplicationEventType.UPDATE_SYSTEM_ROLE and any(
            t.relation == relation for t in evt.add
        )

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    def test_seed_roles_new_role(self, mock_replicate):
        self._seed_roles_and_permissions()
        self.assertTrue(
            any(self.is_create_event("inventory_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
        )

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch("management.role.definer.destructive_ok")
    @patch("builtins.open", new_callable=mock_open, read_data='{"roles": []}')
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_delete_role(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_destructive_ok,
        mock_replicate,
    ):
        mock_destructive_ok.return_value = True
        # mock files
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        # create a role in the database that's not in config
        role_to_delete = Role.objects.create(name="dummy_role_delete", system=True, tenant=self.public_tenant)
        permission = get_or_create_test_permission("inventory:hosts:read")
        _ = Access.objects.create(permission=permission, role=role_to_delete, tenant=self.public_tenant)

        role_to_delete.save()

        seed_roles()

        self.assertTrue(
            any(self.is_remove_event("inventory_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
        )

        # verify role was deleted from the database
        self.assertFalse(Role.objects.filter(id=role_to_delete.id).exists())

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch("management.role.definer.destructive_ok")
    @patch("builtins.open", new_callable=mock_open, read_data='{"roles": []}')
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_delete_role_removes_role_binding_relations(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_destructive_ok,
        mock_replicate,
    ):
        """Seeding a system role away removes its role bindings' relations, and only those."""
        mock_destructive_ok.return_value = True
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        relation_tuples = InMemoryTuples()
        replicator = InMemoryRelationReplicator(relation_tuples)
        mock_replicate.side_effect = replicator.replicate

        fixture = RbacFixture(V2TenantBootstrapService(replicator))
        bootstrapped = fixture.bootstrap_tenant(self.tenant)
        role_to_delete = fixture.new_system_role(name="dummy_role_delete", permissions=["inventory:hosts:read"])
        group, principals = fixture.new_group(name="binding_group", users=["binding_user"], tenant=self.tenant)

        binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=SeededRoleV2.objects.get(v1_source=role_to_delete),
            resource_type="workspace",
            resource_id=str(bootstrapped.default_workspace.id),
        )
        binding.update_groups([group])
        binding.update_principals([("group", principals[0])])

        # A binding on an unrelated role, sharing the same workspace and group, must be left alone.
        other_binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=CustomRoleV2.objects.create(name="unrelated_role", tenant=self.tenant),
            resource_type="workspace",
            resource_id=str(bootstrapped.default_workspace.id),
        )
        other_binding.update_groups([group])

        binding_relations = binding.all_tuples()
        other_binding_relations = other_binding.all_tuples()
        for relation_tuple in [*binding_relations, *other_binding_relations]:
            relation_tuples.add(relation_tuple)

        seed_roles()

        self.assertFalse(Role.objects.filter(id=role_to_delete.id).exists())
        self.assertFalse(RoleBinding.objects.filter(id=binding.id).exists())
        for relation_tuple in binding_relations:
            self.assertNotIn(relation_tuple, relation_tuples)

        self.assertTrue(RoleBinding.objects.filter(id=other_binding.id).exists())
        for relation_tuple in other_binding_relations:
            self.assertIn(relation_tuple, relation_tuples)

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch("management.role.definer.destructive_ok")
    @patch("builtins.open", new_callable=mock_open, read_data='{"roles": []}')
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_delete_role_removes_unmigrated_binding_mapping_relations(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_destructive_ok,
        mock_replicate,
    ):
        """A BindingMapping never migrated to a RoleBinding still has its relations removed."""
        mock_destructive_ok.return_value = True
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        relation_tuples = InMemoryTuples()
        replicator = InMemoryRelationReplicator(relation_tuples)
        mock_replicate.side_effect = replicator.replicate

        fixture = RbacFixture(V2TenantBootstrapService(replicator))
        bootstrapped = fixture.bootstrap_tenant(self.tenant)
        role_to_delete = fixture.new_system_role(name="dummy_role_delete", permissions=["inventory:hosts:read"])
        group, _ = fixture.new_group(name="binding_group", users=["binding_user"], tenant=self.tenant)

        v2_role = SeededRoleV2.objects.get(v1_source=role_to_delete)
        binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=v2_role,
            resource_type="workspace",
            resource_id=str(bootstrapped.default_workspace.id),
        )
        binding.update_groups([group])
        mapping = BindingMapping.for_role_binding(binding.as_migration_value(), role_to_delete, v2_role)
        mapping.save(force_insert=True)
        mapping_relations = mapping.as_tuples()
        # The binding's role, resource and group relations -- a seeded role contributes no
        # permissions of its own to a mapping.
        self.assertEqual(len(mapping_relations), 3)

        # Legacy state: the mapping was written before RoleBinding existed and never migrated.
        binding.delete()

        for relation_tuple in mapping_relations:
            relation_tuples.add(relation_tuple)

        seed_roles()

        self.assertFalse(Role.objects.filter(id=role_to_delete.id).exists())
        self.assertFalse(BindingMapping.objects.filter(id=mapping.id).exists())
        for relation_tuple in mapping_relations:
            self.assertNotIn(relation_tuple, relation_tuples)

    def test_role_binding_relations_to_remove_does_not_repeat_migrated_mapping(self):
        """A mapping already migrated to a RoleBinding contributes its relations only once."""
        replicator = InMemoryRelationReplicator(InMemoryTuples())
        fixture = RbacFixture(V2TenantBootstrapService(replicator))
        bootstrapped = fixture.bootstrap_tenant(self.tenant)
        role = fixture.new_system_role(name="dummy_role_bound", permissions=["inventory:hosts:read"])
        group, _ = fixture.new_group(name="binding_group", users=["binding_user"], tenant=self.tenant)

        v2_role = SeededRoleV2.objects.get(v1_source=role)
        binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=v2_role,
            resource_type="workspace",
            resource_id=str(bootstrapped.default_workspace.id),
        )
        binding.update_groups([group])
        mapping = BindingMapping.for_role_binding(binding.as_migration_value(), role, v2_role)
        mapping.save(force_insert=True)

        self.assertCountEqual(_role_binding_relations_to_remove(role), binding.all_tuples())

    def test_role_binding_relations_stream_subjects_and_deduplicate_sources(self):
        """Subject streams match snapshots without per-binding queries or duplicate principals."""
        replicator = InMemoryRelationReplicator(InMemoryTuples())
        fixture = RbacFixture(V2TenantBootstrapService(replicator))
        bootstrapped = fixture.bootstrap_tenant(self.tenant)
        role = fixture.new_system_role(name="streamed_role", permissions=["inventory:hosts:read"])
        groups_and_users = [
            fixture.new_group(name=f"stream_group_{i}", users=[f"stream_user_{i}"], tenant=self.tenant)
            for i in range(3)
        ]
        binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=SeededRoleV2.objects.get(v1_source=role),
            resource_type="workspace",
            resource_id=str(bootstrapped.default_workspace.id),
        )
        binding.update_groups([group for group, _ in groups_and_users])
        principals = [principals[0] for _, principals in groups_and_users]
        binding.update_principals([("first", principal) for principal in principals])
        RoleBindingPrincipal.objects.create(binding=binding, principal=principals[0], source="second")
        other_binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=binding.role,
            resource_type="workspace",
            resource_id="another-workspace",
        )
        other_binding.update_principals([("first", principals[0])])
        expected = binding.all_tuples() + other_binding.all_tuples()

        with (
            self.assertNumQueries(4),
            patch.object(RoleBinding, "all_tuples", side_effect=AssertionError),
            patch("management.role.definer._BINDING_RELATION_CHUNK_SIZE", 2),
        ):
            actual = list(_role_binding_relations_to_remove(role))

        self.assertCountEqual(actual, expected)
        self.assertEqual(len(actual), len(set(actual)))

    @override_settings(REPLICATION_TO_RELATION_ENABLED=False)
    @patch("management.role.definer.RoleBinding")
    @patch("management.role.definer.destructive_ok")
    @patch("builtins.open", new_callable=mock_open, read_data='{"roles": []}')
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_delete_role_skips_binding_query_when_replication_disabled(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_destructive_ok,
        mock_role_binding,
    ):
        """No role binding is loaded when replication is disabled, but the role is still deleted."""
        mock_destructive_ok.return_value = True
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        role_to_delete = Role.objects.create(name="dummy_role_delete", system=True, tenant=self.public_tenant)

        self._seed_roles_and_permissions()

        mock_role_binding.objects.filter.assert_not_called()
        self.assertFalse(Role.objects.filter(id=role_to_delete.id).exists())

    @override_settings(REPLICATION_TO_RELATION_ENABLED=True)
    @patch("management.role.definer.SeedingInventoryApiDualWriteHandler")
    def test_replicate_system_role_deletion_locks_role_before_collecting_relations(self, mock_handler_class):
        """The role, its binding mappings and role bindings are locked before relations are collected."""
        role = Role.objects.create(name="dummy_role_lock", system=True, tenant=self.public_tenant)
        mock_handler = mock_handler_class.return_value
        mock_handler.replication_enabled.return_value = True
        calls = []
        mock_handler.replicate_deleted_system_role.side_effect = lambda extra_remove: calls.append("replicate")

        with patch("management.role.definer._lock_role_for_deletion") as mock_lock:
            mock_lock.side_effect = lambda r: calls.append("lock")
            replicate_system_role_deletion(role)

        mock_lock.assert_called_once_with(role)
        self.assertEqual(calls, ["lock", "replicate"])

    def test_lock_role_for_deletion_locks_role_rows(self):
        """Locking inside a transaction succeeds with bindings and mappings present."""
        replicator = InMemoryRelationReplicator(InMemoryTuples())
        fixture = RbacFixture(V2TenantBootstrapService(replicator))
        bootstrapped = fixture.bootstrap_tenant(self.tenant)
        role = fixture.new_system_role(name="dummy_role_lock_rows", permissions=["inventory:hosts:read"])
        v2_role = SeededRoleV2.objects.get(v1_source=role)
        binding = RoleBinding.objects.create(
            tenant=self.tenant,
            role=v2_role,
            resource_type="workspace",
            resource_id=str(bootstrapped.default_workspace.id),
        )
        BindingMapping.for_role_binding(binding.as_migration_value(), role, v2_role).save(force_insert=True)

        with transaction.atomic(), CaptureQueriesContext(connection) as queries:
            _lock_role_for_deletion(role)

        locking = [q["sql"] for q in queries.captured_queries if "FOR UPDATE" in q["sql"]]
        locked_tables = [
            table
            for sql in locking
            for table in (
                "management_role",
                "management_bindingmapping",
                "management_rolev2",
                "management_rolebinding",
            )
            if f'FROM "{table}"' in sql
        ]
        # BindingMapping must be locked before RoleV2: the V1 group-role removal path locks a mapping
        # and then inserts a RoleBinding, which key-share locks its RoleV2. The reverse order deadlocks.
        self.assertEqual(
            locked_tables,
            ["management_role", "management_bindingmapping", "management_rolev2", "management_rolebinding"],
            locking,
        )

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data='{"roles": [{"name": "dummy_role_update", "system": true, "version": 3, "access": [{"permission": "dummy:hosts:read"}]}]}',
    )
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_update_role(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_replicate,
    ):
        # mock files
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        get_or_create_test_permission("dummy:hosts:read")

        # create a role in the database that exists in config
        Role.objects.create(name="dummy_role_update", system=True, version=1, tenant=self.public_tenant)

        seed_roles()

        self.assertTrue(
            any(self.is_update_event("dummy_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
        )

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    def test_seed_roles_create_and_delete_role(
        self,
        mock_replicate,
    ):
        # seed to create role
        self._seed_roles_and_permissions()
        self.assertTrue(
            any(self.is_create_event("inventory_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
        )

        # seed to remove role
        with (
            patch("os.path.isfile") as mock_isfile,
            patch("os.listdir") as mock_listdir,
            patch("builtins.open", mock_open(read_data='{"roles": []}')) as mock_file,
            patch("management.role.definer.destructive_ok") as mock_destructive_ok,
        ):
            # mock files
            mock_destructive_ok.return_value = True
            mock_listdir.return_value = ["role.json"]
            mock_isfile.return_value = True

            seed_roles()

            self.assertTrue(
                any(self.is_remove_event("inventory_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
            )

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data='{"roles": [{"name": "existing_system_role", "system": true, "version": 1, "access": [{"permission": "dummy:hosts:read"}]}, {"name": "role_wants_update", "system": true, "version": 3, "access": [{"permission": "dummy:hosts:write"}]}]}',
    )
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_existing_role_add_tuples(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_replicate,
    ):
        # mock files
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        read_permission = get_or_create_test_permission("dummy:hosts:read")
        get_or_create_test_permission("dummy:hosts:write")

        # create a role in the database that exists in config with no changes.
        existing_role = Role.objects.create(
            name="existing_system_role",
            system=True,
            version=1,
            tenant=self.public_tenant,
        )
        _ = Access.objects.create(permission=read_permission, role=existing_role, tenant=self.public_tenant)

        existing_role.save()

        # create a role in the database that exists in config with changes.
        Role.objects.create(name="role_wants_update", system=True, version=1, tenant=self.public_tenant)

        seed_roles(force_create_relationships=True)

        self.assertTrue(
            any(self.is_create_event("dummy_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
        )
        self.assertTrue(
            any(self.is_update_event("dummy_hosts_write", args[0]) for args, _ in mock_replicate.call_args_list)
        )

    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data='{"roles": [{"name": "dummy_role_update", "system": true, "version": 3, "access": [{"permission": '
        '"dummy:hosts:read"}]}]}',
    )
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_does_not_update_custom_roles_of_the_same_name(self, mock_isfile, mock_listdir, mock_open):
        # mock files
        mock_listdir.return_value = ["role.json"]
        mock_isfile.return_value = True

        get_or_create_test_permission("dummy:hosts:read")

        # create a role in the database that exists in config for both public tenant and custom tenant
        Role.objects.create(name="dummy_role_update", system=True, version=1, tenant=self.public_tenant)
        custom = Role.objects.create(name="dummy_role_update", system=False, version=1, tenant=self.tenant)

        seed_roles()

        self.assertFalse(Role.objects.get(pk=custom.pk).system)

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data='{"roles": [{"name": "test_seeding_role", "display_name": "Test Seeding Role", "system": true, "version": 1, "platform_default": true, "access": [{"permission": "inventory:hosts:read"}]}]}',
    )
    @patch("os.listdir")
    @patch("os.path.isfile")
    def test_seed_roles_generate_relations_for_role(
        self,
        mock_isfile,
        mock_listdir,
        mock_open,
        mock_replicate,
    ):
        """Test that seed_roles generates relations for roles using _generate_relations_for_role."""
        # Mock the file system to return our test role config
        mock_listdir.return_value = ["test_role.json"]
        mock_isfile.return_value = True

        get_or_create_test_permission("inventory:hosts:read")

        # Call seed_roles which should trigger _generate_relations_for_role
        seed_roles()

        # Verify the role was created
        role = Role.objects.get(name="test_seeding_role", tenant=self.public_tenant)
        self.assertTrue(role.system)
        self.assertTrue(role.platform_default)

        # Verify that replicate was called (which means _generate_relations_for_role was executed)
        self.assertTrue(mock_replicate.called)

        # Verify the replication event was for creating a system role
        self.assertTrue(
            any(self.is_create_event("inventory_hosts_read", args[0]) for args, _ in mock_replicate.call_args_list)
        )

    def test_force_conflict(self):
        """Test that attempting to set both force_create_relationships and force_update_relationships fails."""
        self.assertRaises(
            ValueError,
            seed_roles,
            force_create_relationships=True,
            force_update_relationships=True,
        )

    @override_settings(REPLICATION_TO_RELATION_ENABLED=True)
    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    def test_force_update_relationships(self, replicate):
        """Test that using force_update_relationships results in updating default scopes when they have changed."""
        tuples = InMemoryTuples()
        replicate.side_effect = InMemoryRelationReplicator(tuples).replicate

        seed_group()

        with override_scopes.all_default():
            self._seed_roles_and_permissions()

        policy_cache = GlobalPolicyIdService()

        default_platform_default_uuid = policy_cache.platform_default_policy_uuid()
        default_admin_default_uuid = policy_cache.admin_default_policy_uuid()
        root_platform_default_uuid = UUID(settings.SYSTEM_DEFAULT_ROOT_WORKSPACE_ROLE_UUID)
        tenant_platform_default_uuid = UUID(settings.SYSTEM_DEFAULT_TENANT_ROLE_UUID)
        tenant_admin_default_uuid = UUID(settings.SYSTEM_ADMIN_TENANT_ROLE_UUID)
        root_admin_default_uuid = UUID(settings.SYSTEM_ADMIN_ROOT_WORKSPACE_ROLE_UUID)

        initial_count = len(tuples)

        # Note that notifications_role and approval_role are platform_default, while user_access_role is admin_default.
        notifications_role = Role.objects.public_tenant_only().get(name="Notifications viewer")
        approval_role = Role.objects.public_tenant_only().get(name="Approval Approver")
        user_access_role = Role.objects.public_tenant_only().get(name="User Access administrator")

        # This role is a special case: when assigned as part of default access (only), it should always be assigned in
        # root scope. See RHCLOUD-45734 and https://github.com/project-kessel/insights-rbac/pull/2653
        inventory_role = Role.objects.public_tenant_only().get(name="Inventory Groups Administrator")

        # Assert that seed_role creates relations in the default scope for ordinary roles.
        self._assert_child(
            tuples,
            parent_uuid=default_platform_default_uuid,
            child_uuid=notifications_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=default_platform_default_uuid,
            child_uuid=approval_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=default_admin_default_uuid,
            child_uuid=user_access_role.uuid,
        )

        # As mentioned above, this role is a special case and should always have root scope.
        self._assert_child(
            tuples,
            parent_uuid=root_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )

        # Force updating the existing relationships even though the role version numbers have not changed.
        # This puts approval_role in root scope and user_access_role in tenant scope.
        #
        # inventory_role's permissions become tenant-scoped, but the admin-default assignment always stays in root
        # scope.
        with override_scopes(root="approval:actions:create", tenant="rbac:*:*,inventory:*:*"):
            seed_roles(force_update_relationships=True)

        # Assert that relations for non-default-scope roles were removed.
        self._assert_not_child(
            tuples,
            parent_uuid=default_platform_default_uuid,
            child_uuid=approval_role.uuid,
        )
        self._assert_not_child(
            tuples,
            parent_uuid=default_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )

        # Assert that we end up with the correct relations.
        self._assert_child(
            tuples,
            parent_uuid=default_platform_default_uuid,
            child_uuid=notifications_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=root_platform_default_uuid,
            child_uuid=approval_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=tenant_admin_default_uuid,
            child_uuid=user_access_role.uuid,
        )

        # inventory_role should still be in the root scope.
        self._assert_child(
            tuples,
            parent_uuid=root_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )
        self._assert_not_child(
            tuples,
            parent_uuid=tenant_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )

        self.assertEqual(
            initial_count,
            len(tuples),
            "Expected overall number of tuples not to change.",
        )

        count_after_first_update = len(tuples)

        # Check that we can also move roles between non-default scopes.
        # This puts both approval_role and inventory_role permissions in tenant scope.
        with override_scopes(root="", tenant="approval:actions:create,rbac:*:*"):
            seed_roles(force_update_relationships=True)

        # Assert that relations for non-default-scope roles were removed.
        self._assert_not_child(
            tuples,
            parent_uuid=root_platform_default_uuid,
            child_uuid=approval_role.uuid,
        )

        # Assert that we end up with the correct relations.
        self._assert_child(
            tuples,
            parent_uuid=default_platform_default_uuid,
            child_uuid=notifications_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=tenant_platform_default_uuid,
            child_uuid=approval_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=default_platform_default_uuid,
            child_uuid=approval_role.uuid,
        )
        self._assert_child(
            tuples,
            parent_uuid=tenant_admin_default_uuid,
            child_uuid=user_access_role.uuid,
        )

        # inventory_role should still not have moved.
        self._assert_child(
            tuples,
            parent_uuid=root_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )
        self._assert_not_child(
            tuples,
            parent_uuid=default_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )
        self._assert_not_child(
            tuples,
            parent_uuid=tenant_admin_default_uuid,
            child_uuid=inventory_role.uuid,
        )

        # Second force-update net tuple delta (+2): both platform-default approval roles in
        # approval_local_test.json move from ROOT-only to TENANT + DEFAULT platform parents.
        #   • Approval Approver: remove root platform parent, add tenant + default (+1)
        #   • Approval Administrator Local Test: same scope change (+1)
        # All other roles seeded here keep the same binding scopes, so their parent tuples
        # are removed and re-added unchanged (net 0).
        self.assertEqual(
            count_after_first_update + 2,
            len(tuples),
            "Both approval platform-default roles gain tenant and default workspace platform parents.",
        )

    def test_admin_default_seeded_roles_force_root_scope(self):
        """Test that all roles in ADMIN_DEFAULT_SEEDED_ROLES_FORCE_ROOT_SCOPE are overridden to ROOT."""
        for role_name in ADMIN_DEFAULT_SEEDED_ROLES_FORCE_ROOT_SCOPE:
            for derived_scope in Scope:
                result = admin_platform_parent_scopes_for_seeded_system_role(role_name, {derived_scope})
                self.assertEqual(
                    result,
                    {Scope.ROOT},
                    f"{role_name!r} with derived scope {derived_scope.name} should be forced to ROOT",
                )

    def test_admin_default_force_root_does_not_apply_to_other_roles(self):
        """Test that ordinary admin_default roles are NOT forced to ROOT."""
        result = admin_platform_parent_scopes_for_seeded_system_role("Some Other Role", {Scope.DEFAULT})
        self.assertEqual(result, {Scope.DEFAULT})


@override_settings(ATOMIC_RETRY_DISABLED=True)
class V2RoleSeedingTests(IdentityRequest):
    """Test V2 role seeding functionality."""

    def setUp(self):
        """Set up V2 role seeding tests."""
        super().setUp()
        self.public_tenant = Tenant.objects.get(tenant_name="public")
        # Clear any existing platform roles and default groups
        PlatformRoleV2.objects.all().delete()
        SeededRoleV2.objects.all().delete()
        GlobalPolicyIdService.clear_shared()

        # Ensure permissions exist for later role seeding.
        seed_permissions()

    def tearDown(self):
        """Clean up after tests."""
        GlobalPolicyIdService.clear_shared()
        super().tearDown()

    def test_seed_platform_roles_creates_all_six_roles(self):
        """Test that _seed_platform_roles creates all 6 platform roles (3 scopes × 2 access types)."""
        # Seed default groups first
        seed_group()

        # Seed platform roles
        platform_roles = _seed_platform_roles()

        # Should have 6 platform roles (3 scopes × 2 access types)
        self.assertEqual(len(platform_roles), 6)
        self.assertEqual(PlatformRoleV2.objects.count(), 6)

        # Verify all combinations exist
        for access_type in DefaultAccessType:
            for scope in CONCRETE_SCOPES:
                self.assertIn((access_type, scope), platform_roles)
                platform_role = platform_roles[(access_type, scope)]
                self.assertIsInstance(platform_role, PlatformRoleV2)
                self.assertEqual(platform_role.tenant, self.public_tenant)

    def test_seed_platform_roles_with_correct_names(self):
        """Test that platform roles are created with correct names."""
        seed_group()
        platform_roles = _seed_platform_roles()

        # Test specific role names
        user_default_role = platform_roles[(DefaultAccessType.USER, Scope.DEFAULT)]
        self.assertEqual(user_default_role.name, "User default Platform Role")
        self.assertIn("user access at default scope", user_default_role.description)

        admin_tenant_role = platform_roles[(DefaultAccessType.ADMIN, Scope.TENANT)]
        self.assertEqual(admin_tenant_role.name, "Admin tenant Platform Role")
        self.assertIn("admin access at tenant scope", admin_tenant_role.description)

    def test_seed_platform_roles_auto_creates_default_groups(self):
        """Test that _seed_platform_roles automatically creates default groups if they don't exist."""
        Group.objects.filter(platform_default=True).delete()
        Group.objects.filter(admin_default=True).delete()
        GlobalPolicyIdService.clear_shared()

        # Platform roles seeding should create groups automatically
        platform_roles = _seed_platform_roles()

        # Should have created 6 platform roles
        self.assertEqual(len(platform_roles), 6)
        self.assertEqual(PlatformRoleV2.objects.count(), 6)

        # Default groups should now exist
        self.assertTrue(Group.objects.filter(platform_default=True).exists())
        self.assertTrue(Group.objects.filter(admin_default=True).exists())

    def test_seed_platform_roles_uses_correct_uuids(self):
        """Test that platform roles are created with correct UUIDs from settings."""
        seed_group()
        platform_roles = _seed_platform_roles()

        # Test that root and tenant scope roles use UUIDs from settings
        root_user_role = platform_roles[(DefaultAccessType.USER, Scope.ROOT)]
        self.assertEqual(root_user_role.uuid, UUID(settings.SYSTEM_DEFAULT_ROOT_WORKSPACE_ROLE_UUID))

        tenant_user_role = platform_roles[(DefaultAccessType.USER, Scope.TENANT)]
        self.assertEqual(tenant_user_role.uuid, UUID(settings.SYSTEM_DEFAULT_TENANT_ROLE_UUID))

        tenant_admin_role = platform_roles[(DefaultAccessType.ADMIN, Scope.TENANT)]
        self.assertEqual(tenant_admin_role.uuid, UUID(settings.SYSTEM_ADMIN_TENANT_ROLE_UUID))

    def test_seed_platform_roles_idempotent(self):
        """Test that _seed_platform_roles can be called multiple times."""
        seed_group()

        # First seeding
        platform_roles_1 = _seed_platform_roles()
        first_count = PlatformRoleV2.objects.count()
        self.assertEqual(first_count, 6)

        # Second seeding should update, not create duplicates
        platform_roles_2 = _seed_platform_roles()
        second_count = PlatformRoleV2.objects.count()
        self.assertEqual(second_count, 6)

        self.assertEqual(platform_roles_1, platform_roles_2)

    def test_seed_v2_role_from_v1(self):
        """Test that V2 roles are created from V1 roles during seeding."""
        # Seed default groups and roles using actual role definitions
        seed_group()
        seed_roles()

        # Get all system V1 roles from the actual seeded roles
        v1_roles = Role.objects.filter(system=True, tenant=self.public_tenant)
        self.assertGreater(v1_roles.count(), 0, "Should have at least one system role")

        # Verify V2 role exists for each V1 role
        for v1_role in v1_roles:
            with self.subTest(role=v1_role.name):
                # V2 role should be created with same UUID
                v2_role = SeededRoleV2.objects.get(uuid=v1_role.uuid)
                self.assertEqual(v2_role.name, v1_role.display_name)
                self.assertEqual(v2_role.tenant, self.public_tenant)
                self.assertEqual(v2_role.v1_source, v1_role)

                # V2 role should have the same permissions as V1 role
                v1_permissions = set(access.permission for access in v1_role.access.all())
                v2_permissions = set(v2_role.permissions.all())
                self.assertEqual(v1_permissions, v2_permissions)

    def test_platform_role_has_seeded_role_as_child(self):
        """Test that platform roles have seeded roles as children after seeding."""
        # Seed default groups and roles
        seed_group()
        seed_roles()

        # Get all platform_default V1 roles
        platform_v1_roles = Role.objects.filter(platform_default=True, tenant=self.public_tenant)
        self.assertGreater(platform_v1_roles.count(), 0, "Should have at least one platform_default role")

        # For each scope, check that the user platform role has appropriate children
        policy_service = GlobalPolicyIdService.shared()

        # Check at least one scope has children
        found_child = False
        for scope in CONCRETE_SCOPES:
            # Get the user platform role for this scope
            platform_role_uuid = platform_v2_role_uuid_for(DefaultAccessType.USER, scope, policy_service)
            platform_role = PlatformRoleV2.objects.get(uuid=platform_role_uuid)

            # Get children of this platform role as SeededRoleV2 instances
            child_uuids = platform_role.children.values_list("uuid", flat=True)
            children = SeededRoleV2.objects.filter(uuid__in=child_uuids)

            if children.exists():
                found_child = True
                # Verify all children have platform_default V1 source
                for child in children:
                    self.assertIsNotNone(child.v1_source, "Child should have a V1 source")
                    self.assertTrue(child.v1_source.platform_default, "V1 source should be platform_default")

        self.assertTrue(found_child, "At least one user platform role should have children")

    def test_admin_platform_role_has_admin_seeded_role_as_child(self):
        """Test that admin platform roles have admin seeded roles as children."""
        seed_group()
        seed_roles()

        # Get all admin_default V1 roles
        admin_v1_roles = Role.objects.filter(admin_default=True, tenant=self.public_tenant)
        self.assertGreater(admin_v1_roles.count(), 0, "Should have at least one admin_default role")

        # For each scope, check that the admin platform role has appropriate children
        policy_service = GlobalPolicyIdService.shared()

        # Check at least one scope has children
        found_child = False
        for scope in CONCRETE_SCOPES:
            # Get the admin platform role for this scope
            admin_platform_role_uuid = platform_v2_role_uuid_for(DefaultAccessType.ADMIN, scope, policy_service)
            admin_platform_role = PlatformRoleV2.objects.get(uuid=admin_platform_role_uuid)

            # Get children of this admin platform role as SeededRoleV2 instances
            child_uuids = admin_platform_role.children.values_list("uuid", flat=True)
            children = SeededRoleV2.objects.filter(uuid__in=child_uuids)

            if children.exists():
                found_child = True
                # Verify all children have admin_default V1 source
                for child in children:
                    self.assertIsNotNone(child.v1_source, "Child should have a V1 source")
                    self.assertTrue(child.v1_source.admin_default, "V1 source should be admin_default")

        self.assertTrue(found_child, "At least one admin platform role should have children")

    @patch("management.role.definer.seed_group")
    def test_seed_platform_roles_calls_seed_group_when_needed(self, mock_seed_group):
        """Test that _seed_platform_roles calls seed_group when default groups are missing."""
        # Configure mock to create the groups
        mock_seed_group.side_effect = lambda: seed_group()

        Group.objects.filter(platform_default=True).delete()
        Group.objects.filter(admin_default=True).delete()
        GlobalPolicyIdService.clear_shared()

        # Seed platform roles
        platform_roles = _seed_platform_roles()

        # seed_group should have been called when DefaultGroupNotAvailableError was raised
        self.assertTrue(mock_seed_group.called)
        self.assertEqual(len(platform_roles), 6)

    def test_v2_role_parents_cleared_when_scope_changes(self):
        """Test that v2_role.parents is cleared when the role's scope changes due to settings."""
        seed_group()

        # First seeding with role in DEFAULT scope (no ROOT_SCOPE_PERMISSIONS or TENANT_SCOPE_PERMISSIONS)
        with override_scopes.all_default():
            seed_roles()

        policy_service = GlobalPolicyIdService.shared()

        # Get a platform_default role that we can track
        notifications_role = Role.objects.public_tenant_only().get(name="Notifications viewer")
        v2_role = SeededRoleV2.objects.get(uuid=notifications_role.uuid)

        # Verify initial state: v2_role should have DEFAULT scope platform role as parent
        default_platform_role_uuid = platform_v2_role_uuid_for(DefaultAccessType.USER, Scope.DEFAULT, policy_service)
        default_platform_role = PlatformRoleV2.objects.get(uuid=default_platform_role_uuid)

        self.assertCountEqual(
            list(v2_role.parents.all()),
            [default_platform_role],
            "v2_role should have DEFAULT platform role as parent initially",
        )

        # Now change scope by adding a permission to the root scope.
        # "notifications:*:*" will match any notifications permission.
        with override_scopes(root="notifications:*:*"):
            seed_roles()

        # Refresh from database
        v2_role.refresh_from_db()

        # Get the ROOT scope platform role
        root_platform_role_uuid = platform_v2_role_uuid_for(DefaultAccessType.USER, Scope.ROOT, policy_service)
        root_platform_role = PlatformRoleV2.objects.get(uuid=root_platform_role_uuid)

        # Verify: old parent (DEFAULT) should be removed, new parent (ROOT) should be present
        parents = list(v2_role.parents.all())
        self.assertCountEqual(
            parents,
            [root_platform_role],
            "Scope change to ROOT should leave a single ROOT platform parent",
        )

    def test_v2_role_parents_cleared_when_scope_changes_to_tenant(self):
        """Test that v2_role.parents reflect binding scopes when tenant scope is introduced."""
        seed_group()

        # First seeding with role in DEFAULT scope
        with override_scopes.all_default():
            seed_roles()

        policy_service = GlobalPolicyIdService.shared()

        # Get a platform_default role
        notifications_role = Role.objects.public_tenant_only().get(name="Notifications viewer")
        v2_role = SeededRoleV2.objects.get(uuid=notifications_role.uuid)

        # Verify initial state: DEFAULT scope
        default_platform_role_uuid = platform_v2_role_uuid_for(DefaultAccessType.USER, Scope.DEFAULT, policy_service)
        default_platform_role = PlatformRoleV2.objects.get(uuid=default_platform_role_uuid)

        self.assertCountEqual(list(v2_role.parents.all()), [default_platform_role])

        # notifications:notifications:read becomes TENANT-scoped; integrations:endpoints:read stays DEFAULT.
        with override_scopes(tenant="notifications:*:*"):
            seed_roles()

        v2_role.refresh_from_db()

        # Get the TENANT scope platform role
        tenant_platform_role_uuid = platform_v2_role_uuid_for(DefaultAccessType.USER, Scope.TENANT, policy_service)
        tenant_platform_role = PlatformRoleV2.objects.get(uuid=tenant_platform_role_uuid)

        parents = list(v2_role.parents.all())
        self.assertCountEqual(
            parents,
            [default_platform_role, tenant_platform_role],
            "Mixed TENANT and DEFAULT permissions should yield both platform parents",
        )

    def test_v2_role_seeded_for_unchanged_v1_role(self):
        """Test that V2 role is seeded even when V1 role is unchanged."""
        seed_group()
        seed_roles()

        # Get a V1 role and its V2 counterpart
        v1_role = Role.objects.public_tenant_only().get(name="Notifications viewer")
        v2_role = SeededRoleV2.objects.get(uuid=v1_role.uuid)

        # Delete the V2 role to simulate V2 tables being newly added
        v2_role.delete()
        self.assertFalse(SeededRoleV2.objects.filter(uuid=v1_role.uuid).exists())

        # Seed again - V1 role is unchanged but V2 should be recreated
        seed_roles()

        # V2 role should exist again
        self.assertTrue(SeededRoleV2.objects.filter(uuid=v1_role.uuid).exists())
        v2_role = SeededRoleV2.objects.get(uuid=v1_role.uuid)
        self.assertEqual(v2_role.v1_source, v1_role)

    def test_non_default_role_has_no_parent(self):
        """Test that a role that's neither platform_default nor admin_default has no parents."""
        seed_group()
        seed_roles()

        # Find a role that's neither platform_default nor admin_default
        non_default_role = (
            Role.objects.public_tenant_only().filter(platform_default=False, admin_default=False).first()
        )

        self.assertIsNotNone(non_default_role, "Should have at least one non-default role")

        # Get its V2 counterpart
        v2_role = SeededRoleV2.objects.get(uuid=non_default_role.uuid)

        # Should have no parents
        self.assertEqual(
            v2_role.parents.count(),
            0,
            "Non-default role should have no parents",
        )

    def test_v2_role_permissions_updated_when_v1_changes(self):
        """Test that V2 role permissions are updated when V1 role permissions change."""
        seed_group()
        seed_roles()

        # Get a V1 role and its V2 counterpart
        v1_role = Role.objects.public_tenant_only().get(name="Notifications viewer")
        v2_role = SeededRoleV2.objects.get(uuid=v1_role.uuid)

        # Record initial permissions
        initial_v2_permissions = set(v2_role.permissions.all())
        self.assertGreater(len(initial_v2_permissions), 0, "Should have initial permissions")

        # Add a new permission to V1 role
        new_permission = get_or_create_test_permission("test:resource:action")
        Access.objects.create(permission=new_permission, role=v1_role, tenant=self.public_tenant)

        # Bump version to trigger update
        v1_role.version += 1
        v1_role.save()

        # Seed again
        seed_roles()

        # V2 role should have the new permission
        v2_role.refresh_from_db()
        v2_permissions = set(v2_role.permissions.all())

        # V2 should now match V1's permissions (which were reset during seeding)
        v1_permissions = set(access.permission for access in v1_role.access.all())
        self.assertEqual(v2_permissions, v1_permissions)


@override_settings(
    REPLICATION_TO_RELATION_ENABLED=True,
    SYSTEM_DEFAULT_TENANT_ROLE_UUID="3c9e6f1a-8b2d-4e5c-9a7f-1d3b5c8e2a4f",
    SYSTEM_DEFAULT_ROOT_WORKSPACE_ROLE_UUID="5e8a2c4f-9d1b-4c7e-8f3a-6d2b9c1e5a7f",
    SYSTEM_ADMIN_TENANT_ROLE_UUID="a7f3c8b2-1d4e-4f9a-8c6d-2b5e7a9f1c3d",
    SYSTEM_ADMIN_ROOT_WORKSPACE_ROLE_UUID="9b4c7e1f-3a5d-4f8c-9e2a-7c1d5b8f3a6e",
)
@override_scopes(root="advisor:*:*", tenant="subscriptions:*:*")
@patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
class SeedMixedScopeTest(IdentityRequest):
    """Test that seeding a mixed-scope system role attaches to multiple platform parents."""

    def setUp(self):
        super().setUp()
        self.public_tenant = Tenant.objects.get(tenant_name="public")

    def test_seed_mixed_scope_system_role_multiple_platform_parents(self, replicate):
        """A mixed-scope system role generates platform parent relations at each binding scope."""
        tuples = InMemoryTuples()
        replicate.side_effect = InMemoryRelationReplicator(tuples).replicate

        # Create a system role with mixed permissions directly (bypasses full seeding).
        resource_service = ConfiguredImplicitResourceService.from_settings()

        role = Role.objects.create(
            name="Mixed Scope Test Role",
            system=True,
            platform_default=True,
            tenant=self.public_tenant,
        )
        # subscriptions → TENANT, advisor → ROOT
        sub_perm = get_or_create_test_permission("subscriptions:organization:read")
        adv_perm = get_or_create_test_permission("advisor:recommendation:read")
        Access.objects.create(role=role, permission=sub_perm, tenant=self.public_tenant)
        Access.objects.create(role=role, permission=adv_perm, tenant=self.public_tenant)

        # Verify the role is mixed TENANT + ROOT
        binding_scopes = resource_service.binding_scopes_for_role(role)
        self.assertEqual(sorted(binding_scopes), sorted([Scope.TENANT, Scope.ROOT]))

        # Replicate as new system role via the SeedingHandler
        handler = SeedingInventoryApiDualWriteHandler(role=role, replicator=InMemoryRelationReplicator(tuples))
        handler.replicate_new_system_role()

        # The handler should generate platform parent relations for BOTH scopes.
        # It generates child relations: platform_role#child@this_role
        platform_tenant_uuid = settings.SYSTEM_DEFAULT_TENANT_ROLE_UUID
        platform_root_uuid = settings.SYSTEM_DEFAULT_ROOT_WORKSPACE_ROLE_UUID

        tenant_parent_tuples = tuples.find_tuples(
            all_of(
                resource("rbac", "role", platform_tenant_uuid),
                relation("child"),
                subject("rbac", "role", str(role.uuid)),
            )
        )
        self.assertEqual(
            len(tenant_parent_tuples),
            1,
            "Mixed-scope role should have TENANT platform parent relation",
        )

        root_parent_tuples = tuples.find_tuples(
            all_of(
                resource("rbac", "role", platform_root_uuid),
                relation("child"),
                subject("rbac", "role", str(role.uuid)),
            )
        )
        self.assertEqual(
            len(root_parent_tuples),
            1,
            "Mixed-scope role should have ROOT platform parent relation",
        )

    def test_existing_tenant_only_role_splits_on_re_seed(self, replicate):
        """A role initially seeded at TENANT-only scope gains a ROOT parent when re-seeded with mixed permissions."""
        tuples = InMemoryTuples()
        replicate.side_effect = InMemoryRelationReplicator(tuples).replicate

        platform_tenant_uuid = settings.SYSTEM_DEFAULT_TENANT_ROLE_UUID
        platform_root_uuid = settings.SYSTEM_DEFAULT_ROOT_WORKSPACE_ROLE_UUID

        # Phase 1: create a role with only TENANT-scoped permissions.
        role = Role.objects.create(
            name="Re-seed Split Role",
            system=True,
            platform_default=True,
            tenant=self.public_tenant,
        )
        sub_perm = get_or_create_test_permission("subscriptions:organization:read")
        Access.objects.create(role=role, permission=sub_perm, tenant=self.public_tenant)

        handler = SeedingInventoryApiDualWriteHandler(role=role, replicator=InMemoryRelationReplicator(tuples))
        handler.replicate_new_system_role()

        # Only TENANT parent should exist.
        tenant_tuples_before = tuples.find_tuples(
            all_of(
                resource("rbac", "role", platform_tenant_uuid),
                relation("child"),
                subject("rbac", "role", str(role.uuid)),
            )
        )
        self.assertEqual(len(tenant_tuples_before), 1, "Should start with TENANT parent")

        root_tuples_before = tuples.find_tuples(
            all_of(
                resource("rbac", "role", platform_root_uuid),
                relation("child"),
                subject("rbac", "role", str(role.uuid)),
            )
        )
        self.assertEqual(len(root_tuples_before), 0, "Should NOT have ROOT parent initially")

        # Phase 2: add a ROOT-scoped permission (advisor) and re-seed.
        adv_perm = get_or_create_test_permission("advisor:recommendation:read")
        Access.objects.create(role=role, permission=adv_perm, tenant=self.public_tenant)

        handler2 = SeedingInventoryApiDualWriteHandler(role=role, replicator=InMemoryRelationReplicator(tuples))
        handler2.prepare_for_update()
        handler2.replicate_update_system_role()

        # Now BOTH parents should exist.
        tenant_tuples_after = tuples.find_tuples(
            all_of(
                resource("rbac", "role", platform_tenant_uuid),
                relation("child"),
                subject("rbac", "role", str(role.uuid)),
            )
        )
        self.assertEqual(len(tenant_tuples_after), 1, "Should still have TENANT parent after split")

        root_tuples_after = tuples.find_tuples(
            all_of(
                resource("rbac", "role", platform_root_uuid),
                relation("child"),
                subject("rbac", "role", str(role.uuid)),
            )
        )
        self.assertEqual(len(root_tuples_after), 1, "Should now also have ROOT parent after split")
