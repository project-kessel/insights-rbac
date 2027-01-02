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
"""Test the parity check tasks module."""

from unittest.mock import patch

from django.conf import settings
from django.test import SimpleTestCase, override_settings
from management.group.model import Group
from management.models import CustomRoleV2, Permission
from management.parity_check import ParityJobResult
from management.principal.model import Principal
from management.tasks import run_kessel_parity_checks_in_worker
from management.tenant_mapping.model import TenantMapping
from management.workspace.model import Workspace
from tests.celery_util import recorded_outcomes
from tests.identity_request import IdentityRequest
from tests.v2_util import bootstrap_tenant_for_v2_test, get_or_create_test_permission

BOOTSTRAP_CHECKER_PATH = (
    "management.inventory_checker.inventory_api_check.BootstrappedTenantInventoryChecker.check_bootstrapped_tenant"
)
KESSEL_PARITY_TASK = "management.tasks.run_kessel_parity_checks_in_worker"
ACCESS_PARITY_TASK = "management.tasks.run_parity_access_checks_in_worker"


class ParityCheckTasksTest(IdentityRequest):
    """Test the Kessel parity check tasks."""

    @staticmethod
    def _format_log_call(c):
        """Format a single mock log call, handling both f-string and %s-style messages."""
        if not c.args:
            return ""
        if len(c.args) > 1:
            return c.args[0] % c.args[1:]
        return c.args[0]

    @classmethod
    def _collect_log_text(cls, mock_logger):
        """Collect all info, warning, and exception log calls into a single string for assertion."""
        all_calls = mock_logger.info.call_args_list + mock_logger.warning.call_args_list
        all_calls += mock_logger.exception.call_args_list
        return "\n".join(cls._format_log_call(c) for c in all_calls)

    def setUp(self):
        """Set up the parity check task tests."""
        super().setUp()

        self.tenant.refresh_from_db()
        bootstrap_result = bootstrap_tenant_for_v2_test(self.tenant)

        self.root_workspace = bootstrap_result.root_workspace
        self.default_workspace = bootstrap_result.default_workspace

        self.child_workspace = Workspace.objects.create(
            name="Child Workspace",
            type=Workspace.Types.STANDARD,
            tenant=self.tenant,
            parent=self.default_workspace,
        )

        self.tenant_mapping = self.tenant.tenant_mapping

        # Mock bootstrap checker by default so existing tests aren't affected
        self.mock_bootstrap_checker = self.enterContext(patch(BOOTSTRAP_CHECKER_PATH, return_value=(True, [])))

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="")
    def test_parity_check_task_no_org_ids_configured(self):
        """Test parity check task when no org_ids are configured."""
        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result, {"message": "No org_ids configured"})

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="   ,  ,  ")
    def test_parity_check_task_empty_org_ids_list(self):
        """Test parity check task when org_ids list is empty after stripping."""
        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result, {"message": "No org_ids configured"})

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="999999999")
    def test_parity_check_task_tenant_not_found(self):
        """Test parity check task when tenant is not found."""
        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["total_tenants"], 0)
        self.assertEqual(result["tenants_not_found"], 1)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 0)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_no_workspaces_to_check(self, mock_check_workspace):
        """Test parity check task when there are no workspace pairs to check."""
        # Delete child workspace so only root exists (which is excluded from checks)
        self.child_workspace.delete()
        self.default_workspace.delete()

        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        result = run_kessel_parity_checks_in_worker()

        # Should not call checker since no pairs
        mock_check_workspace.assert_not_called()

        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["total_workspace_pairs_checked"], 0)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)
        self.assertEqual(len(result["tenants_checked"]), 1)
        self.assertEqual(result["tenants_checked"][0]["org_id"], "test_org_id")
        self.assertEqual(result["tenants_checked"][0]["workspace_pairs_checked"], 0)
        self.assertFalse(result["tenants_checked"][0]["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_all_checks_pass(self, mock_check_workspace):
        """Test parity check task when all workspace checks pass."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Mock the checker to return True (all checks pass)
        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker()

        # Should call checker with 2 workspace pairs (default and child, excluding root)
        mock_check_workspace.assert_called_once()
        called_pairs = mock_check_workspace.call_args[0][0]
        self.assertEqual(len(called_pairs), 2)

        # Verify result
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["total_workspace_pairs_checked"], 2)
        self.assertEqual(result["passed_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 0)
        self.assertEqual(result["tenants_not_found"], 0)
        self.assertEqual(len(result["tenants_checked"]), 1)
        self.assertEqual(result["tenants_checked"][0]["org_id"], "test_org_id")
        self.assertEqual(result["tenants_checked"][0]["workspace_pairs_checked"], 2)
        self.assertTrue(result["tenants_checked"][0]["passed"])

        # Verify timing data is present
        self.assertIn("duration_seconds", result["tenants_checked"][0])
        self.assertIn("timing", result)
        self.assertIn("avg_seconds", result["timing"])
        self.assertIn("p95_seconds", result["timing"])
        self.assertIn("p99_seconds", result["timing"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_checks_fail(self, mock_check_workspace):
        """Test parity check task when workspace checks fail."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Mock the checker to return False (checks failed)
        mock_check_workspace.return_value = (False, [])

        result = run_kessel_parity_checks_in_worker()

        # Should call checker
        mock_check_workspace.assert_called_once()

        # Verify result
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["total_workspace_pairs_checked"], 2)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)
        self.assertEqual(result["tenants_not_found"], 0)
        self.assertEqual(len(result["tenants_checked"]), 1)
        self.assertEqual(result["tenants_checked"][0]["org_id"], "test_org_id")
        self.assertEqual(result["tenants_checked"][0]["workspace_pairs_checked"], 2)
        self.assertFalse(result["tenants_checked"][0]["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id, test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_deduplicates_org_ids(self, mock_check_workspace):
        """Test parity check task deduplicates org_ids and only processes a tenant once."""
        # Update tenant org_id to match the duplicated org_id in settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Mock the checker to return True
        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker()

        # Only one tenant should be processed despite duplicate org_id
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(len(result["tenants_checked"]), 1)
        self.assertEqual(result["tenants_checked"][0]["org_id"], "test_org_id")

        # Ensure the workspace checker is only called once (not twice)
        mock_check_workspace.assert_called_once()

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_1, test_org_2, 999999")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_multiple_orgs(self, mock_check_workspace):
        """Test parity check task with multiple org_ids (some valid, some not)."""
        # Update tenant org_id to match first in list
        self.tenant.org_id = "test_org_1"
        self.tenant.save()

        # Create second tenant
        from api.models import Tenant

        tenant2 = Tenant.objects.create(
            tenant_name="acct2",
            account_id="54321",
            org_id="test_org_2",
            ready=True,
        )
        root2 = Workspace.objects.create(
            name=Workspace.SpecialNames.ROOT,
            type=Workspace.Types.ROOT,
            tenant=tenant2,
            parent=None,
        )
        default2 = Workspace.objects.create(
            name=Workspace.SpecialNames.DEFAULT,
            type=Workspace.Types.DEFAULT,
            tenant=tenant2,
            parent=root2,
        )

        # Mock the checker to return True for first, False for second
        mock_check_workspace.side_effect = [(True, []), (False, [])]

        result = run_kessel_parity_checks_in_worker()

        # Should call checker twice (once for each valid tenant)
        self.assertEqual(mock_check_workspace.call_count, 2)

        # Verify result
        self.assertEqual(result["total_tenants"], 2)
        self.assertEqual(result["total_workspace_pairs_checked"], 3)  # 2 from tenant1, 1 from tenant2
        self.assertEqual(result["passed_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 1)
        self.assertEqual(result["tenants_not_found"], 1)  # Third org_id
        self.assertEqual(len(result["tenants_checked"]), 2)

        # Clean up - delete workspaces in correct order (child before parent), then tenant
        default2.delete()
        root2.delete()
        tenant2.delete()

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_workspace_pairs_format(self, mock_check_workspace):
        """Test that workspace pairs are formatted correctly as (child_id, parent_id) tuples."""
        # Update tenant org_id
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Mock the checker
        mock_check_workspace.return_value = (True, [])

        run_kessel_parity_checks_in_worker()

        # Get the workspace pairs passed to the checker
        called_pairs = mock_check_workspace.call_args[0][0]

        # Verify pairs are tuples of string UUIDs
        for pair in called_pairs:
            self.assertIsInstance(pair, tuple)
            self.assertEqual(len(pair), 2)
            workspace_id, parent_id = pair
            self.assertIsInstance(workspace_id, str)
            self.assertIsInstance(parent_id, str)

        # Verify expected pairs exist (default->root, child->default)
        workspace_ids = [str(self.default_workspace.id), str(self.child_workspace.id)]
        parent_ids = [str(self.root_workspace.id), str(self.default_workspace.id)]

        for workspace_id, parent_id in zip(workspace_ids, parent_ids):
            self.assertIn((workspace_id, parent_id), called_pairs)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_handles_checker_exception(self, mock_check_workspace):
        """Test that the task handles exceptions from the checker gracefully."""
        # Update tenant org_id
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Mock the checker to raise an exception (e.g., gRPC network error)
        mock_check_workspace.side_effect = Exception("gRPC connection timeout")

        result = run_kessel_parity_checks_in_worker()

        # Should have attempted to call checker
        mock_check_workspace.assert_called_once()

        # Verify result shows failure but task completed
        self.assertEqual(result["total_tenants"], 1)  # Counted before exception
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)
        self.assertEqual(len(result["tenants_checked"]), 1)
        self.assertEqual(result["tenants_checked"][0]["org_id"], "test_org_id")
        self.assertEqual(result["tenants_checked"][0]["workspace_pairs_checked"], 2)
        self.assertFalse(result["tenants_checked"][0]["workspace_check_passed"])
        self.assertFalse(result["tenants_checked"][0]["passed"])
        self.assertIn("error", result["tenants_checked"][0])
        self.assertIn("gRPC connection timeout", result["tenants_checked"][0]["error"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_with_custom_roles_all_pass(self, mock_check_workspace, mock_check_role_perms):
        """Test parity check when both workspace and custom role checks pass."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Create custom roles with permissions
        role1 = CustomRoleV2.objects.create(name="role1", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        role2 = CustomRoleV2.objects.create(name="role2", tenant=self.tenant)
        perm2 = get_or_create_test_permission("inventory:hosts:write")
        role2.permissions.add(perm2)

        # Mock both checkers to return True
        mock_check_workspace.return_value = (True, [])
        mock_check_role_perms.return_value = True

        result = run_kessel_parity_checks_in_worker()

        # Verify workspace check was called
        mock_check_workspace.assert_called_once()

        # Verify custom role checks were called (once per role)
        self.assertEqual(mock_check_role_perms.call_count, 2)

        # Verify result
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["total_workspace_pairs_checked"], 2)
        self.assertEqual(result["total_custom_roles_checked"], 2)
        self.assertEqual(result["passed_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 0)
        self.assertEqual(len(result["tenants_checked"]), 1)

        tenant_result = result["tenants_checked"][0]
        self.assertEqual(tenant_result["org_id"], "test_org_id")
        self.assertTrue(tenant_result["workspace_check_passed"])
        self.assertTrue(tenant_result["custom_role_check_passed"])
        self.assertTrue(tenant_result["passed"])
        self.assertEqual(tenant_result["custom_roles_checked"], 2)
        self.assertEqual(len(tenant_result["role_results"]), 2)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_custom_role_fails_workspace_passes(self, mock_check_workspace, mock_check_role_perms):
        """Test parity check when workspace passes but custom role check fails."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Create a custom role
        role1 = CustomRoleV2.objects.create(name="role1", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        # Mock workspace check to pass, custom role check to fail
        mock_check_workspace.return_value = (True, [])
        mock_check_role_perms.return_value = False

        result = run_kessel_parity_checks_in_worker()

        # Verify result - tenant fails because custom role check failed
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["workspace_check_passed"])
        self.assertFalse(tenant_result["custom_role_check_passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_workspace_fails_custom_role_passes(self, mock_check_workspace, mock_check_role_perms):
        """Test parity check when custom role passes but workspace check fails."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Create a custom role
        role1 = CustomRoleV2.objects.create(name="role1", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        # Mock workspace check to fail, custom role check to pass
        mock_check_workspace.return_value = (False, [])
        mock_check_role_perms.return_value = True

        result = run_kessel_parity_checks_in_worker()

        # Verify result - tenant fails because workspace check failed
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["workspace_check_passed"])
        self.assertTrue(tenant_result["custom_role_check_passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_no_custom_roles(self, mock_check_workspace, mock_check_role_perms):
        """Test parity check when tenant has no custom roles."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Mock workspace check to pass
        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker()

        # Verify custom role checker was never called
        mock_check_role_perms.assert_not_called()

        # Verify result - tenant passes based on workspace check only
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["total_custom_roles_checked"], 0)
        self.assertEqual(result["passed_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 0)

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["workspace_check_passed"])
        self.assertTrue(tenant_result["custom_role_check_passed"])
        self.assertTrue(tenant_result["passed"])
        self.assertEqual(tenant_result["custom_roles_checked"], 0)
        self.assertEqual(len(tenant_result["role_results"]), 0)

    @override_settings(PARITY_CHECK_ENABLED=False, PARITY_CHECK_ORG_IDS="test_org_id")
    def test_parity_check_task_disabled(self):
        """Test parity check task returns early when disabled."""
        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result, {"message": "Parity checks disabled"})

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_task_handles_custom_role_checker_exception(
        self, mock_check_workspace, mock_check_role_perms
    ):
        """Test that the task handles exceptions from the custom role checker gracefully."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        CustomRoleV2.objects.create(name="role1", tenant=self.tenant)

        mock_check_workspace.return_value = (True, [])
        mock_check_role_perms.side_effect = RuntimeError("gRPC connection timeout")

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)
        self.assertEqual(len(result["tenants_checked"]), 1)
        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["passed"])
        self.assertEqual(tenant_result["workspace_pairs_checked"], 2)
        self.assertTrue(tenant_result["workspace_check_passed"])
        self.assertIn("error", tenant_result)
        self.assertIn("gRPC connection timeout", tenant_result["error"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_custom_role_with_no_permissions(self, mock_check_workspace, mock_check_role_perms):
        """Test parity check when custom role has no permissions."""
        # Update tenant org_id to match settings
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        # Create a custom role with no permissions
        CustomRoleV2.objects.create(name="empty-role", tenant=self.tenant)

        # Mock workspace check to pass
        mock_check_workspace.return_value = (True, [])
        # Empty permission list returns True
        mock_check_role_perms.return_value = True

        result = run_kessel_parity_checks_in_worker()

        # Verify custom role checker was called once (for the role with no permissions)
        self.assertEqual(mock_check_role_perms.call_count, 1)
        # Verify the call was with empty tuple list
        call_args = mock_check_role_perms.call_args[0]
        self.assertEqual(len(call_args[0]), 0)

        # Verify result
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["total_custom_roles_checked"], 1)
        self.assertEqual(result["passed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["passed"])
        self.assertEqual(tenant_result["custom_roles_checked"], 1)
        self.assertEqual(tenant_result["role_results"][0]["permission_count"], 0)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_bootstrap_parity_success_updates_stats(self, mock_check_workspace):
        """Bootstrap parity success should increment counters and mark tenant as passed."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (True, [])

        bootstrap_details = [
            {"name": "default_workspace_parent", "exists": True},
            {"name": "root_workspace_parent", "exists": True},
        ]
        self.mock_bootstrap_checker.return_value = (True, bootstrap_details)

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["total_bootstrap_checks"], 2)
        self.assertEqual(result["passed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertEqual(tenant_result["bootstrap_checks"], 2)
        self.assertTrue(tenant_result["bootstrap_check_passed"])
        self.assertEqual(tenant_result["bootstrap_details"], bootstrap_details)
        self.assertTrue(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_bootstrap_parity_failure_marks_tenant_failed(self, mock_check_workspace):
        """Bootstrap parity failure should mark tenant as failed even when other checks pass."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (True, [])

        bootstrap_details = [
            {"name": "default_workspace_parent", "exists": True},
            {"name": "root_workspace_parent", "exists": False},
        ]
        self.mock_bootstrap_checker.return_value = (False, bootstrap_details)

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["total_bootstrap_checks"], 2)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertEqual(tenant_result["bootstrap_checks"], 2)
        self.assertFalse(tenant_result["bootstrap_check_passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_bootstrap_parity_no_tenant_mapping(self, mock_check_workspace):
        """Missing TenantMapping should skip bootstrap check and fail the tenant."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        self.tenant_mapping.delete()
        self.tenant.refresh_from_db()

        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker()

        self.mock_bootstrap_checker.assert_not_called()
        self.assertEqual(result["total_bootstrap_checks"], 0)
        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["bootstrap_check_passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_bootstrap_parity_missing_root_workspace(self, mock_check_workspace):
        """Missing root workspace should skip bootstrap check and fail the tenant."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (True, [])

        self.child_workspace.delete()
        self.default_workspace.delete()
        self.root_workspace.delete()

        result = run_kessel_parity_checks_in_worker()

        self.mock_bootstrap_checker.assert_not_called()
        self.assertEqual(result["total_bootstrap_checks"], 0)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["bootstrap_check_passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_bootstrap_parity_exception_still_counts_tenant(self, mock_check_workspace):
        """When the bootstrap checker raises, the tenant is still counted and marked failed."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (True, [])
        self.mock_bootstrap_checker.side_effect = Exception("gRPC unavailable")

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["passed"])
        self.assertIn("error", tenant_result)
        self.assertIn("gRPC unavailable", tenant_result["error"])
        self.assertEqual(tenant_result["bootstrap_checks"], 0)
        self.assertEqual(tenant_result["bootstrap_details"], [])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_with_groups_all_pass(self, mock_check_workspace, mock_check_group):
        """Test parity check when group-principal checks pass."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        p2 = Principal.objects.create(username="user2", tenant=self.tenant, user_id="uid2")
        group1.principals.add(p1, p2)

        mock_check_workspace.return_value = (True, [])
        mock_check_group.return_value = {
            "group_uuid": str(group1.uuid),
            "principal_relations": [
                {"id": "localhost/uid1", "relation_exists": True},
                {"id": "localhost/uid2", "relation_exists": True},
            ],
        }

        result = run_kessel_parity_checks_in_worker()

        mock_check_group.assert_called_once()
        self.assertEqual(result["total_groups_checked"], 1)
        self.assertEqual(result["total_group_principal_relations_checked"], 2)
        self.assertEqual(result["passed_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 0)

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["group_principal_check_passed"])
        self.assertEqual(tenant_result["groups_checked"], 1)
        self.assertEqual(len(tenant_result["group_results"]), 1)
        self.assertEqual(tenant_result["group_results"][0]["principal_count"], 2)
        self.assertTrue(tenant_result["group_results"][0]["passed"])
        self.assertTrue(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_group_principal_fails(self, mock_check_workspace, mock_check_group):
        """Test parity check fails when group-principal relation is missing."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        group1.principals.add(p1)

        mock_check_workspace.return_value = (True, [])
        mock_check_group.return_value = {
            "group_uuid": str(group1.uuid),
            "principal_relations": [
                {"id": "localhost/uid1", "relation_exists": False},
            ],
        }

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["group_principal_check_passed"])
        self.assertFalse(tenant_result["group_results"][0]["passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_group_no_principals(self, mock_check_workspace, mock_check_group):
        """Test parity check passes for groups with no principals."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        Group.objects.create(name="empty-group", tenant=self.tenant)

        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker()

        mock_check_group.assert_not_called()

        self.assertEqual(result["total_groups_checked"], 1)
        self.assertEqual(result["total_group_principal_relations_checked"], 0)
        self.assertEqual(result["passed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["group_principal_check_passed"])
        self.assertEqual(tenant_result["group_results"][0]["principal_count"], 0)
        self.assertTrue(tenant_result["group_results"][0]["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_principal_without_user_id(self, mock_check_workspace, mock_check_group):
        """Test that principals without user_id are filtered out gracefully."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p_no_uid = Principal.objects.create(username="no-uid", tenant=self.tenant, user_id=None)
        group1.principals.add(p_no_uid)

        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker()

        mock_check_group.assert_not_called()

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["group_principal_check_passed"])
        self.assertEqual(tenant_result["group_results"][0]["principal_count"], 0)
        self.assertTrue(tenant_result["group_results"][0]["passed"])
        self.assertTrue(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_multiple_groups(self, mock_check_workspace, mock_check_group):
        """Test parity check with multiple groups per tenant."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        group2 = Group.objects.create(name="group2", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        p2 = Principal.objects.create(username="user2", tenant=self.tenant, user_id="uid2")
        group1.principals.add(p1)
        group2.principals.add(p2)

        mock_check_workspace.return_value = (True, [])
        mock_check_group.side_effect = [
            {
                "group_uuid": str(group1.uuid),
                "principal_relations": [{"id": "localhost/uid1", "relation_exists": True}],
            },
            {
                "group_uuid": str(group2.uuid),
                "principal_relations": [{"id": "localhost/uid2", "relation_exists": False}],
            },
        ]

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(mock_check_group.call_count, 2)
        self.assertEqual(result["total_groups_checked"], 2)
        self.assertEqual(result["total_group_principal_relations_checked"], 2)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["group_principal_check_passed"])
        self.assertTrue(tenant_result["group_results"][0]["passed"])
        self.assertFalse(tenant_result["group_results"][1]["passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_group_fails_others_pass(self, mock_check_workspace, mock_check_role_perms, mock_check_group):
        """Test that tenant fails when only group-principal check fails."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        role1 = CustomRoleV2.objects.create(name="role1", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        group1.principals.add(p1)

        mock_check_workspace.return_value = (True, [])
        mock_check_role_perms.return_value = True
        mock_check_group.return_value = {
            "group_uuid": str(group1.uuid),
            "principal_relations": [{"id": f"{settings.PRINCIPAL_USER_DOMAIN}/uid1", "relation_exists": False}],
        }

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertTrue(tenant_result["workspace_check_passed"])
        self.assertTrue(tenant_result["custom_role_check_passed"])
        self.assertFalse(tenant_result["group_principal_check_passed"])
        self.assertFalse(tenant_result["passed"])

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_group_checker_exception(self, mock_check_workspace, mock_check_group):
        """Test that the task handles exceptions from the group-principal checker gracefully."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        group1.principals.add(p1)

        mock_check_workspace.return_value = (True, [])
        mock_check_group.side_effect = RuntimeError("gRPC connection timeout")

        result = run_kessel_parity_checks_in_worker()

        self.assertEqual(result["passed_tenants"], 0)
        self.assertEqual(result["failed_tenants"], 1)

        tenant_result = result["tenants_checked"][0]
        self.assertFalse(tenant_result["passed"])
        self.assertIn("error", tenant_result)
        self.assertIn("gRPC connection timeout", tenant_result["error"])

    @override_settings(PARITY_CHECK_ENABLED=False)
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_with_explicit_org_ids_bypasses_enabled_gate(self, mock_check_workspace):
        """Test that providing org_ids directly bypasses PARITY_CHECK_ENABLED gate."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        mock_check_workspace.return_value = (True, [])

        # Even though PARITY_CHECK_ENABLED=False, explicit org_ids should work
        result = run_kessel_parity_checks_in_worker(org_ids=["test_org_id"])

        mock_check_workspace.assert_called_once()
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["passed_tenants"], 1)
        self.assertEqual(result["failed_tenants"], 0)

    @override_settings(PARITY_CHECK_ENABLED=False)
    def test_parity_check_without_org_ids_respects_enabled_gate(self):
        """Test that calling without org_ids still respects PARITY_CHECK_ENABLED."""
        result = run_kessel_parity_checks_in_worker()
        self.assertEqual(result, {"message": "Parity checks disabled"})

    @override_settings(PARITY_CHECK_ENABLED=False)
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_explicit_org_ids_deduplicates(self, mock_check_workspace):
        """Test that explicit org_ids are deduplicated."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker(org_ids=["test_org_id", "test_org_id", "test_org_id"])

        # Should only process the tenant once
        mock_check_workspace.assert_called_once()
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(len(result["tenants_checked"]), 1)

    @override_settings(PARITY_CHECK_ENABLED=False)
    def test_parity_check_explicit_empty_org_ids_returns_no_configured(self):
        """Test that passing empty org_ids list returns no org_ids configured message."""
        result = run_kessel_parity_checks_in_worker(org_ids=[])
        self.assertEqual(result, {"message": "No org_ids configured"})

    @override_settings(PARITY_CHECK_ENABLED=False)
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_parity_check_explicit_org_ids_strips_whitespace(self, mock_check_workspace):
        """Test that explicit org_ids are stripped of whitespace."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        mock_check_workspace.return_value = (True, [])

        result = run_kessel_parity_checks_in_worker(org_ids=["  test_org_id  "])

        mock_check_workspace.assert_called_once()
        self.assertEqual(result["total_tenants"], 1)
        self.assertEqual(result["tenants_checked"][0]["org_id"], "test_org_id")

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_per_sub_check_logging_all_pass(self, mock_check_workspace, mock_check_role_perms, mock_check_group):
        """Test that per-sub-check breakdown appears in logs when all checks pass."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        role1 = CustomRoleV2.objects.create(name="role1", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        group1.principals.add(p1)

        mock_check_workspace.return_value = (True, [])
        mock_check_role_perms.return_value = True
        mock_check_group.return_value = {
            "group_uuid": str(group1.uuid),
            "principal_relations": [{"id": "localhost/uid1", "relation_exists": True}],
        }

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("Workspace hierarchy: PASSED", log_text)
        self.assertIn("Custom roles:        PASSED", log_text)
        self.assertIn("Bootstrap:           PASSED", log_text)
        self.assertIn("Group-principal:     PASSED", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_per_sub_check_logging_mixed_results(self, mock_check_workspace, mock_check_role_perms, mock_check_group):
        """Test that per-sub-check breakdown shows FAILED for failing sub-checks."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        role1 = CustomRoleV2.objects.create(name="role1", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        group1 = Group.objects.create(name="group1", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        group1.principals.add(p1)

        mock_check_workspace.return_value = (False, [])
        mock_check_role_perms.return_value = True
        mock_check_group.return_value = {
            "group_uuid": str(group1.uuid),
            "principal_relations": [{"id": "localhost/uid1", "relation_exists": False}],
        }

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("Workspace hierarchy: FAILED", log_text)
        self.assertIn("Custom roles:        PASSED", log_text)
        self.assertIn("Bootstrap:           PASSED", log_text)
        self.assertIn("Group-principal:     FAILED", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_final_summary_includes_seeded_role_result(self, mock_check_workspace):
        """Test that the final summary log includes seeded role hierarchy result."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        mock_check_workspace.return_value = (True, [])

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("Seeded role hierarchy: PASSED", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_per_sub_check_logging_includes_item_counts(self, mock_check_workspace):
        """Test that per-sub-check breakdown includes item counts."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        mock_check_workspace.return_value = (True, [])

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("2 pairs", log_text)
        self.assertIn("0 roles", log_text)
        self.assertIn("0 groups", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_sub_check_log_uses_info_when_all_pass(self, mock_check_workspace):
        """Test that sub-check breakdown is logged at INFO level when all checks pass."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (True, [])

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        info_text = "\n".join(self._format_log_call(c) for c in mock_logger.info.call_args_list)
        warning_text = "\n".join(self._format_log_call(c) for c in mock_logger.warning.call_args_list)
        self.assertIn("Sub-check results for tenant", info_text)
        self.assertNotIn("Sub-check results for tenant", warning_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_sub_check_log_uses_warning_when_any_fail(self, mock_check_workspace):
        """Test that sub-check breakdown is logged at WARNING level when any check fails."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (False, [])

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        info_text = "\n".join(self._format_log_call(c) for c in mock_logger.info.call_args_list)
        warning_text = "\n".join(self._format_log_call(c) for c in mock_logger.warning.call_args_list)
        self.assertNotIn("Sub-check results for tenant", info_text)
        self.assertIn("Sub-check results for tenant", warning_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_detailed_failure_shows_missing_workspace_pairs(self, mock_check_workspace):
        """Test that failed workspace pairs appear as MISSING lines in the log."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (
            False,
            [
                {"workspace_id": "ws-1", "parent_id": "ws-root", "exists": True},
                {"workspace_id": "ws-2", "parent_id": "ws-root", "exists": False},
            ],
        )

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("MISSING: rbac/workspace:ws-2#parent@rbac/workspace:ws-root", log_text)
        self.assertNotIn("rbac/workspace:ws-1", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.CustomRolePermissionChecker.check_custom_role_permissions"
    )
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_detailed_failure_shows_failed_roles(self, mock_check_workspace, mock_check_role_perms):
        """Test that failed custom roles appear as FAILED lines in the log."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        role1 = CustomRoleV2.objects.create(name="my-failing-role", tenant=self.tenant)
        perm1 = get_or_create_test_permission("inventory:hosts:read")
        role1.permissions.add(perm1)

        mock_check_workspace.return_value = (True, [])
        mock_check_role_perms.return_value = False

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn(
            f"MISSING (my-failing-role): rbac/role:{role1.uuid}#inventory_hosts_read@rbac/principal:*", log_text
        )

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_detailed_failure_shows_missing_bootstrap_checks(self, mock_check_workspace):
        """Test that failed bootstrap checks appear as MISSING lines in the log."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        mock_check_workspace.return_value = (True, [])

        bootstrap_details = [
            {
                "name": "default_workspace_parent",
                "check": "rbac/workspace:ws-1#parent@rbac/workspace:ws-2",
                "exists": True,
            },
            {"name": "root_workspace_tenant", "check": "rbac/workspace:ws-r#tenant@rbac/tenant:t-1", "exists": False},
        ]
        self.mock_bootstrap_checker.return_value = (False, bootstrap_details)

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("MISSING: root_workspace_tenant (rbac/workspace:ws-r#tenant@rbac/tenant:t-1)", log_text)
        self.assertNotIn("MISSING: default_workspace_parent", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch("management.inventory_checker.inventory_api_check.GroupPrincipalInventoryChecker.check_relationships")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_detailed_failure_shows_failed_groups(self, mock_check_workspace, mock_check_group):
        """Test that failed groups appear as FAILED lines in the log."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        group1 = Group.objects.create(name="my-failing-group", tenant=self.tenant)
        p1 = Principal.objects.create(username="user1", tenant=self.tenant, user_id="uid1")
        group1.principals.add(p1)

        mock_check_workspace.return_value = (True, [])
        mock_check_group.return_value = {
            "group_uuid": str(group1.uuid),
            "principal_relations": [{"id": f"{settings.PRINCIPAL_USER_DOMAIN}/uid1", "relation_exists": False}],
        }

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        expected_tuple = (
            f"MISSING (my-failing-group): rbac/group:{group1.uuid}"
            f"#member@rbac/principal:{settings.PRINCIPAL_USER_DOMAIN}/uid1"
        )
        self.assertIn(expected_tuple, log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_detailed_failure_caps_at_20_items(self, mock_check_workspace):
        """Test that detailed failure output caps at 20 items with a '... and N more' suffix."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()

        pair_results = [{"workspace_id": f"ws-{i}", "parent_id": "root", "exists": False} for i in range(25)]
        mock_check_workspace.return_value = (False, pair_results)

        with patch("management.tasks.logger") as mock_logger:
            run_kessel_parity_checks_in_worker()

        log_text = self._collect_log_text(mock_logger)
        self.assertIn("MISSING: rbac/workspace:ws-0#parent@rbac/workspace:root", log_text)
        self.assertIn("MISSING: rbac/workspace:ws-19#parent@rbac/workspace:root", log_text)
        self.assertNotIn("ws-20", log_text)
        self.assertIn("... and 5 more", log_text)

    @override_settings(PARITY_CHECK_ENABLED=True, PARITY_CHECK_ORG_IDS="test_org_id")
    @patch(
        "management.inventory_checker.inventory_api_check.WorkspaceRelationInventoryChecker.check_workspace_descendants"
    )
    def test_metrics_follow_the_check_results(self, mock_check_workspace):
        """The task catches its errors, so the metrics must come from the results of the checks."""
        self.tenant.org_id = "test_org_id"
        self.tenant.save()
        cases = {
            "all checks pass": ({"return_value": (True, [])}, {}, {"success": 1}),
            "relation missing": ({"return_value": (False, [])}, {}, {"failed": 1}),
            "check raises": ({"side_effect": RuntimeError("Kessel unavailable")}, {}, {"failed": 1}),
            "one org unknown": ({"return_value": (True, [])}, {"org_ids": ["test_org_id", "0"]}, {"failed": 1}),
        }
        for name, (check, kwargs, expected) in cases.items():
            with self.subTest(name):
                mock_check_workspace.reset_mock(return_value=True, side_effect=True)
                mock_check_workspace.configure_mock(**check)
                self.assertEqual(recorded_outcomes(KESSEL_PARITY_TASK, **kwargs), expected)

    def test_metrics_count_runs_without_checks_as_skipped(self):
        """A disabled or unconfigured task did not check anything."""
        for name, flags in {
            "disabled": {"PARITY_CHECK_ENABLED": False},
            "no orgs": {"PARITY_CHECK_ENABLED": True, "PARITY_CHECK_ORG_IDS": ""},
        }.items():
            with self.subTest(name), override_settings(**flags):
                self.assertEqual(recorded_outcomes(KESSEL_PARITY_TASK), {"skipped": 1})


class ParityAccessCheckTaskMetricsTest(SimpleTestCase):
    """Test the outcome recorded for the workspace access parity task."""

    def test_metrics_follow_the_check_results(self):
        """Mismatches and errors are failures, and so is a run that checked nobody."""
        cases = {
            "all match": (ParityJobResult(checks_passed=2), {"success": 1}),
            "one mismatch": (ParityJobResult(checks_passed=1, checks_failed=1), {"failed": 1}),
            "job error": (ParityJobResult(checks_passed=1, errors=["boom"]), {"failed": 1}),
            "nothing checked": (ParityJobResult(), {"failed": 1}),
        }
        for name, (result, expected) in cases.items():
            with self.subTest(name), patch("management.parity_check.run_parity_checks", return_value=result):
                self.assertEqual(recorded_outcomes(ACCESS_PARITY_TASK), expected)
