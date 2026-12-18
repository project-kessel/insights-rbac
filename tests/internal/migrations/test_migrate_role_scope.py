from django.db.models import F
from django.test import override_settings
from internal.migrations.migrate_role_scope import migrate_role_scope_if_changed
from management.permission.scope_model import GlobalScopeState
from management.permission.scope_service import Scope
from management.role.model import RoleScopeState
from management.role.v2_model import RoleV2
from migration_tool.in_memory_tuples import InMemoryRelationReplicator
from tests.management.role.test_dual_write import DualWriteTestCase
from tests.v2_util import override_scopes


@override_settings(ATOMIC_RETRY_DISABLED=True)
@override_scopes.all_default()
class MigrateRoleScopeTest(DualWriteTestCase):
    def setUp(self):
        super().setUp()

        self.system_role = self.given_v1_system_role("system role", ["rbac:*:*"])
        self.custom_role = self.given_v1_role("custom role", ["inventory:*:*"])

        self.group, _ = self.given_group("group", ["p1"])
        self.given_roles_assigned_to_group(self.group, [self.system_role, self.custom_role])

    def _do_migrate(self):
        migrate_role_scope_if_changed(self.system_role, InMemoryRelationReplicator(self.tuples))
        migrate_role_scope_if_changed(self.custom_role, InMemoryRelationReplicator(self.tuples))

    def _do_test_migrate_system_role(self, migrate_before: bool):
        self.expect_1_role_binding_to_workspace(
            self.default_workspace(),
            for_v2_roles=[str(self.system_role.uuid)],
            for_groups=[str(self.group.uuid)],
        )

        if migrate_before:
            self._do_migrate()

        self.enterContext(override_scopes(root="rbac:*:*", tenant=""))
        self._do_migrate()

        self.system_role.scope_state.refresh_from_db()
        self.assertEqual(self.system_role.scope_state.scope_version_lower_bound, GlobalScopeState.get_latest_version())
        self.assertEqual(self.system_role.scope_state.migrated_role_version, self.system_role.version)

        self.expect_1_role_binding_to_workspace(
            self.root_workspace(),
            for_v2_roles=[str(self.system_role.uuid)],
            for_groups=[str(self.group.uuid)],
        )

    def _do_test_migrate_custom_role(self, migrate_before: bool):
        self.expect_1_role_binding_to_workspace(
            self.default_workspace(),
            for_v2_roles=[str(RoleV2.objects.get(v1_source=self.custom_role).uuid)],
            for_groups=[str(self.group.uuid)],
        )

        if migrate_before:
            self._do_migrate()

        self.enterContext(override_scopes(root="inventory:*:*", tenant=""))
        self._do_migrate()

        self.custom_role.scope_state.refresh_from_db()
        self.assertEqual(self.custom_role.scope_state.scope_version_lower_bound, GlobalScopeState.get_latest_version())

        self.expect_1_role_binding_to_workspace(
            self.root_workspace(),
            for_v2_roles=[str(RoleV2.objects.get(v1_source=self.custom_role).uuid)],
            for_groups=[str(self.group.uuid)],
        )

    def test_migrate_unmigrated_system_role(self):
        self._do_test_migrate_system_role(migrate_before=False)

    def test_migrate_system_role_permission_scope_change(self):
        self._do_test_migrate_system_role(migrate_before=True)

    def test_migrate_unmigrated_custom_role(self):
        self._do_test_migrate_custom_role(migrate_before=False)

    def test_migrate_custom_role_permission_scope_change(self):
        self._do_test_migrate_custom_role(migrate_before=True)

    @override_scopes(root="rbac:*:*")
    def test_migrate_updated_system_role(self):
        self._do_migrate()
        scope_version = GlobalScopeState.get_latest_version()

        self.system_role.scope_state.refresh_from_db()
        self.assertEqual(self.system_role.scope_state.scope_version_lower_bound, scope_version)
        self.assertEqual(self.system_role.scope_state.migrated_role_version, self.system_role.version)

        self.expect_1_role_binding_to_workspace(
            self.root_workspace(),
            for_v2_roles=[str(self.system_role.uuid)],
            for_groups=[str(self.group.uuid)],
        )

        self.system_role.access.all().delete()
        self.system_role.version += 1
        self.system_role.save()

        self._do_migrate()

        self.system_role.scope_state.refresh_from_db()
        self.assertEqual(self.system_role.scope_state.scope_version_lower_bound, scope_version)
        self.assertEqual(self.system_role.scope_state.migrated_role_version, self.system_role.version)

        self.expect_1_role_binding_to_workspace(
            self.default_workspace(),
            for_v2_roles=[str(self.system_role.uuid)],
            for_groups=[str(self.group.uuid)],
        )

    def test_no_migrate_previously_migrated_role(self):
        self.expect_1_role_binding_to_workspace(
            self.default_workspace(),
            for_v2_roles=[str(self.system_role.uuid)],
            for_groups=[str(self.group.uuid)],
        )

        self._do_migrate()

        self.enterContext(override_scopes(root="rbac:*:*"))

        self.system_role.scope_state.scope_version_lower_bound = GlobalScopeState.get_latest_version()
        self.system_role.scope_state.save()

        # We've updated the role's scope state to say that it was migrated to the latest scope version,
        # so it shouldn't be migrated here.
        self.expect_1_role_binding_to_workspace(
            self.default_workspace(),
            for_v2_roles=[str(self.system_role.uuid)],
            for_groups=[str(self.group.uuid)],
        )

    @override_settings(REPLICATION_TO_RELATION_ENABLED=False)
    def test_no_migrate_without_replication(self):
        RoleScopeState.objects.all().delete()

        self._do_migrate()
        self.assertFalse(RoleScopeState.objects.filter(role=self.system_role).exists())
        self.assertFalse(RoleScopeState.objects.filter(role=self.custom_role).exists())
