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
"""Test the GroupV2ViewSet."""

import uuid
from base64 import b64encode
from importlib import reload
from json import dumps as json_dumps
from unittest.mock import patch
from urllib.parse import urlencode

import requests
from django.db import connection
from django.db.models import ProtectedError
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import clear_url_caches, reverse
from management import v2_urls
from management.audit_log.model import AuditLog
from management.authorization.invalid_token import InvalidTokenError
from management.authorization.missing_authorization import MissingAuthorizationError
from management.authorization.unable_meet_prerequisites import UnableMeetPrerequisitesError
from management.group.inventory_api_dual_write_group_handler import InventoryApiDualWriteGroupHandler
from management.group.model import Group
from management.group.v2_service import GroupV2Service
from management.inventory_replicator.inventory_replicator import ReplicationEventType
from management.permissions.group_v2_access import GroupV2KesselAccessPermission
from management.policy.model import Policy
from management.principal.it_service_mocks import MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN
from management.principal.model import Principal
from management.principal.unexpected_status_code_from_it import UnexpectedStatusCodeFromITError
from management.role.model import Role
from management.role.v2_model import CustomRoleV2
from management.role_binding.model import RoleBinding, RoleBindingGroup
from management.tenant_mapping.v2_activation import assert_v1_write_allowed, is_v2_opted_in, set_v2_opt_in_state
from management.utils import ProblemType
from rest_framework import status
from rest_framework.test import APIClient
from tests.identity_request import IdentityRequest
from tests.logging_util import enable_logging
from tests.v2_util import (
    assert_problem_details_response_with,
    bootstrap_tenant_for_v2_test,
    is_problem_details_response,
)

from api.common import RH_IDENTITY_HEADER
from api.models import Tenant
from rbac import urls

ACCESS_CHECK_TARGET = "management.permissions.group_v2_access.WorkspaceInventoryAccessChecker.check_resource_access"
TOKEN_VALIDATION_TARGET = "management.authorization.token_validator.ITSSOTokenValidator.validate_token_and_org_id"
IT_SERVICE_ACCOUNTS_TARGET = "management.principal.it_service.ITService.request_service_accounts"


@override_settings(V2_APIS_ENABLED=True, ATOMIC_RETRY_DISABLED=True)
class GroupV2ViewTestBase(IdentityRequest):
    """Shared setup for GroupV2ViewSet tests."""

    def setUp(self):
        """Set up test data."""
        reload(urls)
        clear_url_caches()
        super().setUp()
        bootstrap_tenant_for_v2_test(self.tenant)
        self.client = APIClient()

        set_v2_opt_in_state(self.tenant, True)

        self.enterContext(
            patch(
                "management.permissions.group_v2_access.get_kessel_principal_id",
                return_value="localhost/test-user-id",
            )
        )
        self.mock_check_access = self.enterContext(patch(ACCESS_CHECK_TARGET, return_value=True))
        self.mock_dual_write = self.enterContext(
            patch("management.group.v2_service.InventoryApiDualWriteGroupHandler")
        )

        self.user_1 = Principal.objects.create(username="user_1", tenant=self.tenant)
        self.user_2 = Principal.objects.create(username="user_2", tenant=self.tenant)
        self.service_account = Principal.objects.create(
            username="service-account-abc",
            service_account_id="abc",
            type=Principal.Types.SERVICE_ACCOUNT,
            tenant=self.tenant,
        )

        self.group_a = Group.objects.create(name="alpha", description="first", tenant=self.tenant)
        self.group_a.principals.add(self.user_1, self.user_2, self.service_account)
        self.group_b = Group.objects.create(name="beta", tenant=self.tenant)
        self.group_b.principals.add(self.user_1)

        self.role_1 = CustomRoleV2.objects.create(name="role_1", tenant=self.tenant)
        self.role_2 = CustomRoleV2.objects.create(name="role_2", tenant=self.tenant)

    def tearDown(self):
        """Tear down test data."""
        clear_url_caches()
        super().tearDown()

    def _bind(self, group, role, resource_id="ws-1"):
        binding = RoleBinding.objects.create(
            role=role, resource_type="workspace", resource_id=resource_id, tenant=self.tenant
        )
        RoleBindingGroup.objects.create(group=group, binding=binding)
        return binding

    def _list_url(self):
        return reverse("v2_management:groups-list")

    def _detail_url(self, group_uuid):
        return reverse("v2_management:groups-detail", kwargs={"uuid": str(group_uuid)})

    def _principals_url(self, group_uuid):
        return self._detail_url(group_uuid) + "principals/"

    def _principal_detail_url(self, group_uuid, principal_uuid):
        return self._principals_url(group_uuid) + f"{principal_uuid}/"

    def _list(self, **params):
        return self.client.get(self._list_url(), params, **self.headers)

    def _names(self, response):
        return [g["name"] for g in response.json()["data"]]

    def _tenant_group_names(self, response):
        """Return names from the response that belong to groups created by this test (excludes bootstrap groups)."""
        own = set(Group.objects.filter(tenant=self.tenant).values_list("name", flat=True))
        return [n for n in self._names(response) if n in own]


class GroupV2ListViewTest(GroupV2ViewTestBase):
    """Tests for listing groups."""

    def test_list_returns_tenant_groups_with_counts(self):
        """Groups are listed with user-only principal counts and distinct role counts."""
        self._bind(self.group_a, self.role_1, "ws-1")
        self._bind(self.group_a, self.role_1, "ws-2")
        self._bind(self.group_a, self.role_2, "ws-1")

        response = self._list(name="alpha")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        data = response.json()["data"]
        self.assertEqual(len(data), 1)
        group = data[0]
        self.assertEqual(group["uuid"], str(self.group_a.uuid))
        self.assertEqual(group["name"], "alpha")
        self.assertEqual(group["description"], "first")
        self.assertEqual(group["principal_count"], 2)
        self.assertEqual(group["role_count"], 2)
        self.assertFalse(group["system"])
        self.assertFalse(group["platform_default"])
        self.assertFalse(group["admin_default"])
        self.assertCountEqual(
            group.keys(),
            [
                "uuid",
                "name",
                "description",
                "principal_count",
                "role_count",
                "created",
                "modified",
                "system",
                "platform_default",
                "admin_default",
            ],
        )

    def test_list_uses_offset_pagination(self):
        """The list response uses offset pagination meta and links."""
        response = self._list(limit=1)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        body = response.json()
        self.assertEqual(len(body["data"]), 1)
        self.assertEqual(body["meta"]["count"], Group.objects.filter(tenant=self.tenant).count())
        self.assertIn("next", body["links"])

    def test_list_excludes_other_tenant_groups(self):
        """Groups from other tenants are never returned."""
        other_tenant = self.tenant.__class__.objects.create(tenant_name="other", org_id="other-org")
        Group.objects.create(name="alpha-other", tenant=other_tenant)

        response = self._list(name="alpha")

        self.assertEqual(self._names(response), ["alpha"])

    def test_list_filter_by_name_glob(self):
        """Name filter supports glob patterns."""
        response = self._list(name="b*")

        self.assertEqual(self._names(response), ["beta"])

    def test_list_filter_by_uuid(self):
        """Comma-separated UUIDs filter the list."""
        response = self._list(uuid=f"{self.group_a.uuid},{self.group_b.uuid}")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._names(response), ["alpha", "beta"])

    def test_list_filter_by_uuid_ignores_empty_values(self):
        """An empty uuid filter is ignored instead of matching nothing."""
        response = self._list(uuid=",")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_list_filter_by_invalid_uuid(self):
        """An invalid UUID in the filter is rejected."""
        response = self._list(uuid="not-a-uuid")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["errors"][0]["field"], "uuid")

    def test_list_filter_by_flags(self):
        """Boolean flag filters narrow the list; omitted flags do not filter."""
        Group.objects.create(name="sys", system=True, tenant=self.tenant)

        response = self._list(system="true")
        self.assertEqual(self._tenant_group_names(response), ["sys"])

        response = self._list(system="false", name="a")
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

        response = self._list(platform_default="false", admin_default="false")
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta", "sys"])

    def test_list_order_by(self):
        """order_by supports name, modified, principal_count and role_count with '-' for descending."""
        self._bind(self.group_b, self.role_1)

        cases = {
            "name": ["alpha", "beta"],
            "-name": ["beta", "alpha"],
            "principal_count": ["beta", "alpha"],
            "-principal_count": ["alpha", "beta"],
            "role_count": ["alpha", "beta"],
            "-role_count": ["beta", "alpha"],
        }
        for order_by, expected in cases.items():
            with self.subTest(order_by=order_by):
                response = self._list(order_by=order_by, uuid=f"{self.group_a.uuid},{self.group_b.uuid}")
                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertEqual(self._names(response), expected)

    def test_list_order_by_modified(self):
        """order_by=-modified returns the most recently modified group first."""
        self.group_a.save()

        response = self._list(order_by="-modified", uuid=f"{self.group_a.uuid},{self.group_b.uuid}")

        self.assertEqual(self._names(response), ["alpha", "beta"])

    def test_list_order_by_blank_uses_default(self):
        """A blank order_by falls back to the default name ordering."""
        response = self._list(order_by="", uuid=f"{self.group_b.uuid},{self.group_a.uuid}")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha", "beta"])

    def test_list_order_by_invalid(self):
        """Invalid order_by values are rejected with 400."""
        for value in ("uuid", "-", "name,modified", "-principals"):
            with self.subTest(order_by=value):
                response = self._list(order_by=value)
                self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
                self.assertEqual(response.json()["errors"][0]["field"], "order_by")

    def test_list_denied_without_read_permission(self):
        """Listing requires rbac_groups_read."""
        self.mock_check_access.return_value = False

        response = self._list()

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_read")


class GroupV2ListAdvancedFiltersViewTest(GroupV2ViewTestBase):
    """Tests for the role-based and principal-based group list filters."""

    def setUp(self):
        """Set up role bindings: alpha has role_1 and role_2 (role_2 on two workspaces), beta has role_2."""
        super().setUp()
        self._bind(self.group_a, self.role_1, "ws-1")
        self._bind(self.group_a, self.role_2, "ws-1")
        self._bind(self.group_a, self.role_2, "ws-2")
        self._bind(self.group_b, self.role_2, "ws-3")

    def _other_tenant(self):
        return self.tenant.__class__.objects.create(tenant_name="other", org_id="other-org")

    def test_filter_by_username_substring(self):
        """username matches groups with a member whose username contains the value."""
        response = self._list(username="user_2")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])

    def test_filter_by_username_returns_distinct_groups(self):
        """A group with several matching members is returned once."""
        response = self._list(username="user")

        self.assertEqual(self._names(response), ["alpha", "beta"])
        self.assertEqual(response.json()["meta"]["count"], 2)

    def test_filter_by_username_glob(self):
        """username supports '*' glob patterns."""
        response = self._list(username="user_*")

        self.assertEqual(self._names(response), ["alpha", "beta"])

    def test_filter_by_username_excludes_service_accounts(self):
        """username only matches user-type principals, not service accounts sharing the field."""
        response = self._list(username="service-account-abc")

        self.assertEqual(self._names(response), [])

    def test_filter_by_wildcard_username_still_excludes_service_account_only_groups(self):
        """username='*' matches every name but still requires a user-type principal, per its documented scope."""
        service_only = Group.objects.create(name="service-only", tenant=self.tenant)
        service_only.principals.add(self.service_account)

        response = self._list(username="*")

        names = self._tenant_group_names(response)
        self.assertCountEqual(names, ["alpha", "beta"])
        self.assertNotIn("service-only", names)

    def test_filter_by_blank_username_is_ignored(self):
        """A blank username does not filter."""
        response = self._list(username="")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_filter_by_exclude_username(self):
        """exclude_username drops groups with a member whose username contains the value."""
        response = self._list(exclude_username="user_2")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._tenant_group_names(response), ["beta"])

    def test_filter_by_exclude_username_keeps_groups_without_members_once(self):
        """Groups with no or several non-matching members are returned exactly once."""
        empty = Group.objects.create(name="empty", tenant=self.tenant)
        other = Group.objects.create(name="other", tenant=self.tenant)
        other.principals.add(
            Principal.objects.create(username="carol", tenant=self.tenant),
            Principal.objects.create(username="dave", tenant=self.tenant),
        )

        response = self._list(exclude_username="user", uuid=f"{self.group_a.uuid},{empty.uuid},{other.uuid}")

        self.assertEqual(self._names(response), ["empty", "other"])
        self.assertEqual(response.json()["meta"]["count"], 2)

    def test_exclude_username_ignores_service_accounts(self):
        """exclude_username only matches user-type principals, so a service account username has no effect."""
        response = self._list(exclude_username="service-account-abc")

        self.assertEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_username_and_exclude_username_are_mutually_exclusive(self):
        """Supplying both username and exclude_username is rejected with 400 Problem JSON."""
        response = self._list(username="user_1", exclude_username="user_2")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response["Content-Type"], "application/problem+json")
        error = response.json()["errors"][0]
        self.assertEqual(error["field"], "exclude_username")
        self.assertEqual(error["message"], "username and exclude_username are mutually exclusive.")

    def test_blank_username_with_exclude_username_is_allowed(self):
        """A blank username does not conflict with exclude_username."""
        response = self._list(username="", exclude_username="user_2")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._tenant_group_names(response), ["beta"])

    def test_filter_by_role_names_any(self):
        """role_names defaults to 'any' and returns each matching group once."""
        response = self._list(role_names="role_1,role_2")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha", "beta"])
        self.assertEqual(response.json()["meta"]["count"], 2)

        response = self._list(role_names="role_1", role_discriminator="any")
        self.assertEqual(self._names(response), ["alpha"])

    def test_filter_by_role_names_all(self):
        """role_discriminator=all requires every named role."""
        response = self._list(role_names="role_1,role_2", role_discriminator="all")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])

    def test_filter_by_role_names_is_case_insensitive_exact_match(self):
        """Role names match case-insensitively but not as substrings."""
        response = self._list(role_names=" ROLE_1 ")
        self.assertEqual(self._names(response), ["alpha"])

        response = self._list(role_names="role")
        self.assertEqual(self._names(response), [])

    def test_filter_by_role_names_keeps_counts(self):
        """Filtering by roles does not inflate the principal and role count annotations."""
        response = self._list(role_names="role_1,role_2", role_discriminator="all")

        group = response.json()["data"][0]
        self.assertEqual(group["principal_count"], 2)
        self.assertEqual(group["role_count"], 2)

    def test_role_names_rejects_too_many_entries(self):
        """role_names with more than the allowed number of comma-separated entries is rejected."""
        response = self._list(role_names=",".join(f"role_{i}" for i in range(51)))

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["errors"][0]["field"], "role_names")

    def test_role_names_dedupes_before_enforcing_entry_cap(self):
        """Repeated role_names entries count once against the entry cap, not per raw occurrence."""
        response = self._list(role_names=",".join(["role_1"] * 60))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])

    def test_filter_by_empty_role_names_is_ignored(self):
        """A role_names value with no names does not filter."""
        response = self._list(role_names=" , ")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_role_discriminator_without_role_names_is_ignored(self):
        """role_discriminator alone does not filter."""
        response = self._list(role_discriminator="all")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_invalid_role_discriminator(self):
        """Unknown role_discriminator values are rejected."""
        response = self._list(role_names="role_1", role_discriminator="some")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["errors"][0]["field"], "role_discriminator")

    def test_filter_by_principals_requires_all(self):
        """principals returns only groups containing every named principal."""
        response = self._list(principals="user_1,USER_2")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])

        response = self._list(principals="user_1")
        self.assertEqual(self._names(response), ["alpha", "beta"])

    def test_filter_by_principals_is_exact_match(self):
        """principals does not match username substrings."""
        response = self._list(principals="user")

        self.assertEqual(self._names(response), [])

    def test_filter_by_principals_keeps_counts(self):
        """Filtering by principals does not inflate the principal and role count annotations."""
        response = self._list(principals="user_1,user_2")

        group = response.json()["data"][0]
        self.assertEqual(group["principal_count"], 2)
        self.assertEqual(group["role_count"], 2)

    def test_filter_by_principals_excludes_service_accounts(self):
        """principals only matches user-type principals, not service accounts sharing the username field."""
        response = self._list(principals="service-account-abc")

        self.assertEqual(self._names(response), [])

    def test_principals_rejects_too_many_entries(self):
        """principals with more than the allowed number of comma-separated entries is rejected."""
        response = self._list(principals=",".join(f"user_{i}" for i in range(51)))

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["errors"][0]["field"], "principals")

    def test_principals_dedupes_before_enforcing_entry_cap(self):
        """Repeated principals entries count once against the entry cap, not per raw occurrence."""
        response = self._list(principals=",".join(["user_1"] * 60))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._names(response), ["alpha", "beta"])

    def test_filter_by_empty_principals_is_ignored(self):
        """A principals value with no usernames does not filter."""
        response = self._list(principals=",")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_scope_principal_returns_requester_groups(self):
        """scope=principal returns only groups the calling user belongs to."""
        requester = Principal.objects.create(username=self.user_data["username"], tenant=self.tenant)
        self.group_b.principals.add(requester)

        response = self._list(scope="principal")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["beta"])

    def test_scope_principal_without_membership_returns_nothing(self):
        """scope=principal returns no groups when the calling user belongs to none."""
        response = self._list(scope="principal")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), [])

    def test_username_and_principals_ignore_cross_tenant_principal_link(self):
        """A group whose principals M2M links to a cross-tenant Principal never matches on that principal."""
        other_tenant = self._other_tenant()
        cross_tenant_principal = Principal.objects.create(username="cross_tenant_user", tenant=other_tenant)
        self.group_b.principals.add(cross_tenant_principal)

        response = self._list(username="cross_tenant_user")
        self.assertEqual(self._names(response), [])

        response = self._list(principals="cross_tenant_user")
        self.assertEqual(self._names(response), [])

        response = self._list(scope="principal")
        self.assertNotIn("beta", self._names(response))

    def test_scope_org_id_returns_all_groups(self):
        """scope=org_id (the default) does not filter."""
        response = self._list(scope="org_id")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._tenant_group_names(response), ["alpha", "beta"])

    def test_invalid_scope(self):
        """Unknown scope values are rejected."""
        response = self._list(scope="account")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["errors"][0]["field"], "scope")

    def test_role_names_combined_with_order_by(self):
        """role_names narrows the result set and order_by still sorts the matching groups."""
        response = self._list(role_names="role_2", order_by="principal_count")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["beta", "alpha"])

        response = self._list(role_names="role_2", order_by="-principal_count")
        self.assertEqual(self._names(response), ["alpha", "beta"])

    def test_principals_combined_with_role_names(self):
        """Principal and role filters apply together."""
        response = self._list(principals="user_1", role_names="role_1")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])

    def test_username_principals_and_role_names_combined_keep_counts(self):
        """Three join-multiplying filters combined still resolve to one row with correct count annotations."""
        response = self._list(
            username="user_2",
            principals="user_1,user_2",
            role_names="role_1,role_2",
            role_discriminator="all",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])
        group = response.json()["data"][0]
        self.assertEqual(group["principal_count"], 2)
        self.assertEqual(group["role_count"], 2)

    def test_filters_exclude_other_tenant_groups(self):
        """Principal and role filters never return another tenant's groups."""
        other_tenant = self._other_tenant()
        other_group = Group.objects.create(name="alpha-other", tenant=other_tenant)
        other_group.principals.add(Principal.objects.create(username="user_1", tenant=other_tenant))
        other_group.principals.add(Principal.objects.create(username=self.user_data["username"], tenant=other_tenant))
        other_role = CustomRoleV2.objects.create(name="role_1", tenant=other_tenant)
        other_binding = RoleBinding.objects.create(
            role=other_role, resource_type="workspace", resource_id="ws-1", tenant=other_tenant
        )
        RoleBindingGroup.objects.create(group=other_group, binding=other_binding)

        cases = (
            {"username": "user_1"},
            {"exclude_username": "user_1"},
            {"principals": "user_1"},
            {"role_names": "role_1"},
            {"role_names": "role_1", "role_discriminator": "all"},
            {"scope": "principal"},
        )
        for params in cases:
            with self.subTest(params=params):
                response = self._list(**params)
                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertNotIn("alpha-other", self._names(response))


class GroupV2ListSelfAccessViewTest(GroupV2ViewTestBase):
    """Tests for the self-access exception when the requester lacks rbac_groups_read."""

    def setUp(self):
        """Deny rbac_groups_read for all tests in this class; self-access must still work."""
        super().setUp()
        self.mock_check_access.return_value = False
        self.requester = Principal.objects.create(username=self.user_data["username"], tenant=self.tenant)

    def test_scope_principal_allowed_without_read_permission(self):
        """scope=principal grants the self-access exception and returns only the requester's groups."""
        self.group_b.principals.add(self.requester)

        response = self._list(scope="principal")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["beta"])

    def test_exact_username_match_allowed_without_read_permission(self):
        """username=<requester's own username> grants the self-access exception."""
        self.group_b.principals.add(self.requester)

        response = self._list(username=self.user_data["username"])

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["beta"])

    def test_self_access_with_no_memberships_returns_empty_list(self):
        """A requester who belongs to no groups gets 200 with an empty list, not an error."""
        response = self._list(scope="principal")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), [])

    def test_username_case_mismatch_denied(self):
        """A differently-cased username does not qualify for self-access (V1 parity: case-sensitive)."""
        response = self._list(username=self.user_data["username"].upper())

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_username_wildcard_matching_self_as_substring_denied(self):
        """A wildcard pattern that happens to match the requester's username as a substring is still denied."""
        response = self._list(username=f"{self.user_data['username']}*")

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_username_substring_of_self_denied(self):
        """A substring of the requester's own username (not an exact match) is still denied."""
        response = self._list(username=self.user_data["username"][:-1])

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_other_username_denied(self):
        """A username that is not the requester's own does not qualify for self-access."""
        response = self._list(username="user_1")

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_self_access_ignores_other_filter_params(self):
        """Once self-access is granted, extra filter params (e.g. name) do not narrow the result further."""
        self.group_b.principals.add(self.requester)

        response = self._list(username=self.user_data["username"], name="does-not-match-anything")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["beta"])

    def test_exclude_username_of_self_alone_denied(self):
        """exclude_username=<self> alone does not qualify for self-access.

        Excluding the requester's own username would surface groups the requester does NOT belong
        to -- the opposite of "list my own groups" -- so it is deliberately not one of the two
        self-access query shapes (unlike username=<self>, which is). username and exclude_username
        are mutually exclusive at the input-serializer level, so this is the only way
        exclude_username=<self> can ever reach the permission check.
        """
        response = self._list(exclude_username=self.user_data["username"])

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_username_and_exclude_username_of_self_together_rejected(self):
        """username=<self> combined with exclude_username=<self> still 400s, not 200.

        The permission layer only inspects username when deciding self-access, so it grants the
        exception here (username == requester's own username). But input_serializer.is_valid() in
        GroupV2ViewSet.list() runs before self_access_only is ever consulted by the service, and its
        general username/exclude_username mutual-exclusivity check (see
        test_username_and_exclude_username_are_mutually_exclusive) fires unconditionally. So this
        combination is rejected with the same 400 as any other username+exclude_username pairing --
        self_access_only never gets a chance to ignore exclude_username for this request.
        """
        response = self._list(username=self.user_data["username"], exclude_username=self.user_data["username"])

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        error = response.json()["errors"][0]
        self.assertEqual(error["field"], "exclude_username")
        self.assertEqual(error["message"], "username and exclude_username are mutually exclusive.")

    @patch("rbac.middleware.backfill_remote_principal")
    def test_self_access_does_not_leak_groups_of_case_distinct_principal(self, _mock_backfill):
        """A legacy uppercase principal with a case-distinct username must not leak its groups.

        Principal.save() lowercases on save but has no backfill migration, so legacy rows like
        "Alice" can coexist with "alice" in the same tenant. The self-access filter must use a
        case-sensitive match so "alice" never sees groups belonging to "Alice".

        The middleware's backfill_remote_principal also uses username__iexact and would crash with
        MultipleObjectsReturned when both case variants exist, so it is mocked here to isolate
        the service-layer fix under test.
        """
        legacy_username = self.user_data["username"].upper()
        # bulk_create bypasses Principal.save() (which lowercases), simulating a pre-normalization row.
        legacy_principal = Principal(username=legacy_username, tenant=self.tenant, type=Principal.Types.USER)
        Principal.objects.bulk_create([legacy_principal])
        legacy_group = Group.objects.create(name="legacy-only", tenant=self.tenant)
        legacy_group.principals.add(legacy_principal)

        # The requester (lowercase) also belongs to group_b.
        self.group_b.principals.add(self.requester)

        response = self._list(scope="principal")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        names = self._names(response)
        self.assertIn("beta", names)
        self.assertNotIn("legacy-only", names)

    def test_self_access_not_granted_for_retrieve(self):
        """The self-access exception is scoped to list only; retrieve still requires rbac_groups_read."""
        response = self.client.get(self._detail_url(self.group_b.uuid), **self.headers)

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)


class GroupV2RetrieveViewTest(GroupV2ViewTestBase):
    """Tests for retrieving a group."""

    def test_retrieve_group(self):
        """A group is returned with its counts."""
        self._bind(self.group_a, self.role_1)

        response = self.client.get(self._detail_url(self.group_a.uuid), **self.headers)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        data = response.json()
        self.assertEqual(data["uuid"], str(self.group_a.uuid))
        self.assertEqual(data["principal_count"], 2)
        self.assertEqual(data["role_count"], 1)
        self.assertNotIn("principals", data)
        self.assertNotIn("roles", data)

    def test_retrieve_not_found(self):
        """Unknown groups return 404."""
        response = self.client.get(self._detail_url(uuid.uuid4()), **self.headers)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_retrieve_other_tenant_group_not_found(self):
        """Groups from other tenants return 404."""
        other_tenant = self.tenant.__class__.objects.create(tenant_name="other", org_id="other-org")
        other_group = Group.objects.create(name="other", tenant=other_tenant)

        response = self.client.get(self._detail_url(other_group.uuid), **self.headers)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_retrieve_invalid_uuid(self):
        """A malformed UUID returns 404 rather than a server error."""
        url = self._list_url() + "not-a-uuid/"

        response = self.client.get(url, **self.headers)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)


class GroupV2PublicDefaultGroupsViewTest(GroupV2ViewTestBase):
    """Tests for the public tenant's default groups falling back into list/retrieve (V1 parity)."""

    def setUp(self):
        """Create the public tenant's platform and admin default groups, and non-admin request headers."""
        super().setUp()
        public_tenant = Tenant.objects.get(tenant_name=Tenant.PUBLIC_TENANT_NAME)
        self.public_platform_default = Group.objects.create(
            name="default access", platform_default=True, system=True, tenant=public_tenant
        )
        self.public_admin_default = Group.objects.create(
            name="default admin access", admin_default=True, system=True, tenant=public_tenant
        )
        non_admin_context = self._create_request_context(self.customer_data, self.user_data, is_org_admin=False)
        self.non_admin_headers = non_admin_context["request"].META
        self.missing_org_admin_flag_headers = self._headers_missing_org_admin_flag()

    def _headers_missing_org_admin_flag(self):
        """Build headers whose identity.user block omits the is_org_admin key entirely.

        This mirrors real identity headers where 'is_org_admin' is absent (middleware.py reads it with
        .get(), leaving request.user.admin as None), as opposed to _create_request_context which always
        sets an explicit True/False value.
        """
        identity = self._build_identity(
            self.user_data, self.customer_data.get("account_id"), self.customer_data.get("org_id"), True, False
        )
        del identity["identity"]["user"]["is_org_admin"]
        mock_header = b64encode(json_dumps(identity).encode("utf-8"))
        return {RH_IDENTITY_HEADER: mock_header}

    def _retrieve(self, group_uuid, headers=None):
        return self.client.get(self._detail_url(group_uuid), **(headers or self.headers))

    def test_list_includes_public_default_groups_for_org_admin(self):
        """Org admins see both public default groups alongside the tenant's own groups, with counts unaffected."""
        self._bind(self.group_a, self.role_1)

        response = self._list()

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._names(response), ["alpha", "beta", "default access", "default admin access"])
        by_name = {g["name"]: g for g in response.json()["data"]}
        group = by_name["default access"]
        self.assertEqual(group["uuid"], str(self.public_platform_default.uuid))
        self.assertTrue(group["system"])
        self.assertTrue(group["platform_default"])
        self.assertFalse(group["admin_default"])
        self.assertEqual(group["principal_count"], 0)
        self.assertEqual(group["role_count"], 0)
        # The OR-ed public-fallback filter must not alter the Count annotations for tenant-owned groups.
        self.assertEqual(by_name["alpha"]["principal_count"], 2)
        self.assertEqual(by_name["alpha"]["role_count"], 1)
        self.assertEqual(by_name["beta"]["principal_count"], 1)
        self.assertEqual(by_name["beta"]["role_count"], 0)

    def test_list_excludes_public_admin_default_group_for_non_admin(self):
        """Non-admins see the public platform default group but never the public admin default group."""
        response = self.client.get(self._list_url(), **self.non_admin_headers)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._names(response), ["alpha", "beta", "default access"])

    def test_list_and_retrieve_treat_missing_org_admin_flag_as_non_admin(self):
        """A missing is_org_admin key (request.user.admin is None) must not 500 -- treat it as non-admin."""
        headers = self.missing_org_admin_flag_headers

        response = self.client.get(self._list_url(), **headers)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._names(response), ["alpha", "beta", "default access"])

        response = self._retrieve(self.public_platform_default.uuid, headers)
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        response = self._retrieve(self.public_admin_default.uuid, headers)
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_list_tenant_default_group_replaces_public_one(self):
        """A tenant-owned default group fully replaces its public counterpart; the other flag still falls back."""
        Group.objects.create(name="Custom default group", platform_default=True, tenant=self.tenant)

        response = self._list()
        self.assertCountEqual(self._names(response), ["alpha", "beta", "Custom default group", "default admin access"])

        Group.objects.create(name="Custom admin group", admin_default=True, tenant=self.tenant)

        response = self._list()
        self.assertCountEqual(self._names(response), ["alpha", "beta", "Custom default group", "Custom admin group"])

    def test_list_exclude_username_omits_public_default_groups(self):
        """exclude_username drops the public default groups regardless of admin status (V1 parity)."""
        for headers in (self.headers, self.non_admin_headers):
            with self.subTest(org_admin=headers is self.headers):
                response = self.client.get(self._list_url(), {"exclude_username": "user_2"}, **headers)

                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertEqual(self._names(response), ["beta"])

    def test_list_flag_filters_surface_public_default_groups(self):
        """platform_default/admin_default filters return the public group when the tenant has no own copy."""
        cases = [
            (self.headers, {"platform_default": "true"}, ["default access"]),
            (self.headers, {"admin_default": "true"}, ["default admin access"]),
            (self.headers, {"system": "true"}, ["default access", "default admin access"]),
            (self.non_admin_headers, {"admin_default": "true"}, []),
        ]
        for headers, params, expected in cases:
            with self.subTest(params=params, org_admin=headers is self.headers):
                response = self.client.get(self._list_url(), params, **headers)

                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertEqual(self._names(response), expected)

    def test_list_scope_principal_excludes_public_default_groups(self):
        """scope=principal never matches public default groups, since they have no principal rows."""
        requester = Principal.objects.create(username=self.user_data["username"], tenant=self.tenant)
        self.group_b.principals.add(requester)

        response = self._list(scope="principal")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["beta"])

    def test_list_role_names_excludes_public_default_groups(self):
        """role_names filters out public default groups, which have no role bindings, even when they'd fall back."""
        self._bind(self.group_a, self.role_1)

        response = self._list(role_names="role_1")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._names(response), ["alpha"])

    def test_list_orders_filters_and_paginates_tenant_and_public_groups_together(self):
        """Ordering, name filtering and pagination treat tenant and public groups as one combined set."""
        Group.objects.create(name="gamma", tenant=self.tenant)
        Group.objects.create(name="access-team", tenant=self.tenant)

        response = self._list(order_by="name")
        self.assertEqual(
            self._names(response),
            ["access-team", "alpha", "beta", "default access", "default admin access", "gamma"],
        )

        response = self._list(order_by="-name")
        self.assertEqual(
            self._names(response),
            ["gamma", "default admin access", "default access", "beta", "alpha", "access-team"],
        )

        response = self._list(name="access")
        self.assertEqual(self._names(response), ["access-team", "default access", "default admin access"])

        response = self._list(order_by="name", limit=2, offset=2)
        self.assertEqual(self._names(response), ["beta", "default access"])
        self.assertEqual(response.json()["meta"]["count"], 6)

    def test_list_with_public_default_groups_is_a_single_query(self):
        """The public default group fallback is a subquery, so listing still runs a single query."""
        service = GroupV2Service(tenant=self.tenant)

        with self.assertNumQueries(1):
            groups = list(service.list({}, is_org_admin=True))

        self.assertIn(self.public_admin_default, groups)

    def test_retrieve_public_default_groups(self):
        """Org admins can retrieve both public default groups; non-admins only the platform default group."""
        cases = [
            (self.headers, self.public_platform_default, status.HTTP_200_OK),
            (self.headers, self.public_admin_default, status.HTTP_200_OK),
            (self.non_admin_headers, self.public_platform_default, status.HTTP_200_OK),
            (self.non_admin_headers, self.public_admin_default, status.HTTP_404_NOT_FOUND),
        ]
        for headers, group, expected_status in cases:
            with self.subTest(group=group.name, org_admin=headers is self.headers):
                response = self._retrieve(group.uuid, headers)

                self.assertEqual(response.status_code, expected_status)
                if expected_status == status.HTTP_200_OK:
                    data = response.json()
                    self.assertEqual(data["uuid"], str(group.uuid))
                    self.assertEqual(data["principal_count"], 0)
                    self.assertEqual(data["role_count"], 0)

    def test_retrieve_public_default_group_replaced_by_tenant_copy_not_found(self):
        """Once the tenant owns a default group, its public counterpart is no longer retrievable."""
        for flag, public_group in (
            ("platform_default", self.public_platform_default),
            ("admin_default", self.public_admin_default),
        ):
            with self.subTest(flag=flag):
                Group.objects.create(name=f"custom {flag}", tenant=self.tenant, **{flag: True})

                response = self._retrieve(public_group.uuid)

                self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_write_actions_on_public_default_group_not_found(self):
        """Update, delete and every principals action return 404 for public default groups and change nothing.

        BOP and the principal backfill are patched only so the test can assert they are never reached:
        every action must 404 before any external call. Patching them (instead of leaving them out) keeps
        the guard explicit -- an unpatched proxy would only fail the test by coincidence, through an
        unreachable host, and would attempt a real HTTP call from a unit test.
        """
        mock_proxy = self.enterContext(patch("management.principal.proxy.PrincipalProxy.request_filtered_principals"))
        mock_backfill = self.enterContext(patch("management.group.v2_view.backfill_remote_principals"))

        for group in (self.public_platform_default, self.public_admin_default):
            original_name = group.name
            detail_url = self._detail_url(group.uuid)
            principals_url = self._principals_url(group.uuid)
            requests_by_action = {
                "update": lambda: self.client.put(detail_url, {"name": "renamed"}, format="json", **self.headers),
                "destroy": lambda: self.client.delete(detail_url, **self.headers),
                "list principals": lambda: self.client.get(principals_url, **self.headers),
                "add principals": lambda: self.client.post(
                    principals_url, {"usernames": ["user_1"]}, format="json", **self.headers
                ),
                "remove principals": lambda: self.client.delete(principals_url + "?usernames=user_1", **self.headers),
                "remove principal": lambda: self.client.delete(
                    self._principal_detail_url(group.uuid, self.user_1.uuid), **self.headers
                ),
            }
            for action_name, send in requests_by_action.items():
                with self.subTest(group=group.name, action=action_name):
                    response = send()

                    self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

            group.refresh_from_db()
            self.assertEqual(group.name, original_name)
            self.assertFalse(group.principals.exists())

        self.mock_dual_write.assert_not_called()
        mock_proxy.assert_not_called()
        mock_backfill.assert_not_called()
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2).exists())


class GroupV2CreateViewTest(GroupV2ViewTestBase):
    """Tests for creating a group."""

    def _create(self, body):
        return self.client.post(self._list_url(), body, format="json", **self.headers)

    def test_create_group(self):
        """A group is created, audited and returned with zero counts."""
        response = self._create({"name": "gamma", "description": "third"})

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        data = response.json()
        group = Group.objects.get(tenant=self.tenant, name="gamma")
        self.assertEqual(data["uuid"], str(group.uuid))
        self.assertEqual(data["description"], "third")
        self.assertEqual(data["principal_count"], 0)
        self.assertEqual(data["role_count"], 0)
        self.assertFalse(data["system"])

        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, resource_uuid=group.uuid)
        self.assertEqual(log.action, AuditLog.CREATE)
        self.assertEqual(log.description, "Created V2 group: gamma")
        self.assertEqual(log.tenant, self.tenant)

    def test_create_ignores_read_only_flags(self):
        """Protected flags cannot be set through the API."""
        response = self._create({"name": "gamma", "system": True, "platform_default": True, "admin_default": True})

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        group = Group.objects.get(tenant=self.tenant, name="gamma")
        self.assertFalse(group.system or group.platform_default or group.admin_default)

    def test_create_duplicate_name(self):
        """A duplicate name returns 400 with the already-exists problem type and nothing is audited."""
        response = self._create({"name": "alpha"})

        assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST, ProblemType.ALREADY_EXISTS)

        body = response.json()
        self.assertEqual(body["detail"], "A group with name 'alpha' already exists for this tenant.")
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2).exists())

    def test_create_validation_errors(self):
        """Missing, too long and reserved names are rejected."""
        for body, field in (
            ({}, "name"),
            ({"name": ""}, "name"),
            ({"name": "x" * 151}, "name"),
            ({"name": "Default access"}, "name"),
            ({"name": "ok", "description": "x" * 1001}, "description"),
        ):
            with self.subTest(body=body):
                response = self._create(body)
                assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST)
                self.assertEqual(response.json()["errors"][0]["field"], field)

    def test_create_requires_write_permission(self):
        """Creating requires rbac_groups_write."""
        self.mock_check_access.return_value = False

        response = self._create({"name": "gamma"})

        assert_problem_details_response_with(self, response, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")
        self.assertFalse(Group.objects.filter(tenant=self.tenant, name="gamma").exists())

    def test_create_requires_workspaces_enabled(self):
        """Writes are blocked when the org is not using workspaces."""
        set_v2_opt_in_state(self.tenant, False)

        response = self._create({"name": "gamma"})
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    @patch("management.group.v2_view.group_obj_change_notification_handler")
    def test_create_sends_notification_on_commit(self, mock_notify):
        """The created-group notification is deferred until the transaction commits."""
        with self.captureOnCommitCallbacks() as callbacks:
            response = self._create({"name": "gamma"})
            mock_notify.assert_not_called()

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        group = Group.objects.get(tenant=self.tenant, name="gamma")
        mock_notify.assert_called_once_with(response.wsgi_request.user, group, "created")

    @patch("management.group.v2_view.group_obj_change_notification_handler", side_effect=RuntimeError("kafka down"))
    def test_create_notification_failure_does_not_fail_request(self, mock_notify):
        """A failing notification is logged and does not affect the response."""
        with self.captureOnCommitCallbacks(execute=True):
            response = self._create({"name": "gamma"})

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        mock_notify.assert_called_once()


class GroupV2UpdateViewTest(GroupV2ViewTestBase):
    """Tests for updating a group."""

    def _update(self, group, body):
        return self.client.put(self._detail_url(group.uuid), body, format="json", **self.headers)

    def test_update_group(self):
        """Name and description are updated and the edit is audited."""
        self._bind(self.group_a, self.role_1)

        response = self._update(self.group_a, {"name": "alpha-renamed", "description": "changed"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        data = response.json()
        self.assertEqual(data["name"], "alpha-renamed")
        self.assertEqual(data["description"], "changed")
        self.assertEqual(data["principal_count"], 2)
        self.assertEqual(data["role_count"], 1)
        self.group_a.refresh_from_db()
        self.assertEqual(self.group_a.name, "alpha-renamed")

        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, resource_uuid=self.group_a.uuid)
        self.assertEqual(log.action, AuditLog.EDIT)
        self.assertEqual(log.description, "V2 group alpha:\nEdited name\nEdited description")

    def test_update_without_description_audits_cleared_description(self):
        """PUT without description clears it, and the audit entry records the change."""
        response = self._update(self.group_a, {"name": "alpha"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIsNone(response.json()["description"])
        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, resource_uuid=self.group_a.uuid)
        self.assertEqual(log.description, "V2 group alpha:\nEdited description")

    def test_update_null_description_on_group_without_description(self):
        """A null description on a group without one is not reported as an edit."""
        response = self._update(self.group_b, {"name": "beta", "description": None})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, resource_uuid=self.group_b.uuid)
        self.assertEqual(log.description, "V2 group beta")

    @patch("management.group.v2_view.group_obj_change_notification_handler")
    def test_update_sends_notification_on_commit(self, mock_notify):
        """The updated-group notification is sent after commit."""
        with self.captureOnCommitCallbacks(execute=True):
            response = self._update(self.group_a, {"name": "alpha-renamed"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.group_a.refresh_from_db()
        mock_notify.assert_called_once_with(response.wsgi_request.user, self.group_a, "updated")

    def test_update_system_group_rejected(self):
        """System groups cannot be updated."""
        group = Group.objects.create(name="sys", system=True, tenant=self.tenant)

        response = self._update(group, {"name": "renamed"})

        assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST, ProblemType.PROTECTED_OBJECT)
        self.assertEqual(response.json()["detail"], "Groups with system=true may not be updated.")
        group.refresh_from_db()
        self.assertEqual(group.name, "sys")
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2).exists())

    def test_update_platform_and_admin_default_groups_allowed(self):
        """Non-system platform_default and admin_default groups allow name/description updates."""
        for flag in ("platform_default", "admin_default"):
            with self.subTest(flag=flag):
                group = Group.objects.create(name=f"{flag}-group", tenant=self.tenant, **{flag: True})

                response = self._update(group, {"name": f"{flag}-renamed", "description": "d"})

                self.assertEqual(response.status_code, status.HTTP_200_OK)
                group.refresh_from_db()
                self.assertEqual(group.name, f"{flag}-renamed")
                self.assertTrue(getattr(group, flag))

    def test_update_duplicate_name(self):
        """Renaming to an existing name returns 400 already-exists and rolls back the audit entry."""
        response = self._update(self.group_a, {"name": "beta"})

        assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST, ProblemType.ALREADY_EXISTS)
        self.group_a.refresh_from_db()
        self.assertEqual(self.group_a.name, "alpha")
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2).exists())

    def test_update_not_found(self):
        """Updating an unknown group returns 404."""
        response = self.client.put(self._detail_url(uuid.uuid4()), {"name": "x"}, format="json", **self.headers)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_update_requires_write_permission(self):
        """Updating requires rbac_groups_write."""
        self.mock_check_access.return_value = False

        response = self._update(self.group_a, {"name": "renamed"})

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")

    def test_patch_not_allowed(self):
        """PATCH is not part of the contract."""
        response = self.client.patch(
            self._detail_url(self.group_a.uuid), {"name": "renamed"}, format="json", **self.headers
        )

        self.assertEqual(response.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)


class GroupV2DestroyViewTest(GroupV2ViewTestBase):
    """Tests for deleting a group."""

    def _delete(self, group_uuid):
        return self.client.delete(self._detail_url(group_uuid), **self.headers)

    def test_delete_group(self):
        """A custom group without role bindings is deleted, replicated and audited."""
        group_uuid = self.group_a.uuid

        response = self._delete(group_uuid)

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(Group.objects.filter(uuid=group_uuid).exists())

        self.mock_dual_write.assert_called_once()
        self.assertEqual(self.mock_dual_write.call_args.args[1], ReplicationEventType.DELETE_GROUP)
        removed = self.mock_dual_write.return_value.replicate_removed_principals.call_args.args[0]
        self.assertCountEqual(removed, [self.user_1, self.user_2, self.service_account])

        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, resource_uuid=group_uuid)
        self.assertEqual(log.action, AuditLog.DELETE)
        self.assertEqual(log.description, "Deleted V2 group: alpha")

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator._save_replication_event")
    def test_delete_group_replicates_member_removal(self, mock_save_event):
        """Deleting a group writes removal of its user member tuples to the outbox."""
        self.user_1.user_id = "1111"
        self.user_1.save()
        self.user_2.user_id = "2222"
        self.user_2.save()
        group_uuid = str(self.group_a.uuid)

        with patch("management.group.v2_service.InventoryApiDualWriteGroupHandler", InventoryApiDualWriteGroupHandler):
            response = self._delete(group_uuid)

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        event = mock_save_event.call_args.args[0]
        self.assertEqual(event["relations_to_add"], [])
        removed = {
            (r["resource"]["id"], r["relation"], r["subject"]["subject"]["id"]) for r in event["relations_to_remove"]
        }
        self.assertEqual(
            removed,
            {(group_uuid, "member", "redhat/1111"), (group_uuid, "member", "redhat/2222")},
        )

    def test_delete_protected_groups_rejected(self):
        """System, platform_default and admin_default groups return 400."""
        for flag in ("system", "platform_default", "admin_default"):
            with self.subTest(flag=flag):
                group = Group.objects.create(name=f"{flag}-group", tenant=self.tenant, **{flag: True})

                response = self._delete(group.uuid)

                assert_problem_details_response_with(
                    self, response, status.HTTP_400_BAD_REQUEST, ProblemType.PROTECTED_OBJECT
                )
                self.assertEqual(response.json()["detail"], f"Groups with {flag}=true may not be deleted.")
                self.assertTrue(Group.objects.filter(uuid=group.uuid).exists())
        self.mock_dual_write.assert_not_called()

    def test_delete_group_with_role_bindings_conflict(self):
        """A group referenced by role bindings returns 409 and is kept."""
        self._bind(self.group_a, self.role_1, "ws-1")
        self._bind(self.group_a, self.role_2, "ws-1")

        response = self._delete(self.group_a.uuid)

        assert_problem_details_response_with(self, response, status.HTTP_409_CONFLICT)
        body = response.json()
        self.assertEqual(
            body["detail"],
            "Group is referenced by 2 active role binding(s). "
            "Remove the group from all role bindings before deleting it.",
        )
        self.assertTrue(Group.objects.filter(uuid=self.group_a.uuid).exists())
        self.mock_dual_write.assert_not_called()
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2).exists())

    def test_delete_group_with_legacy_policy_role_conflict(self):
        """A group referenced only by a legacy v1 Policy/Role assignment returns 409 and is kept.

        role_binding_entries only covers v2 RoleBindingGroup rows; tenants still on v1-era
        Policy-based role assignments would otherwise pass that guard and be deleted while
        leaving orphaned SpiceDB tuples behind.
        """
        legacy_role = Role.objects.create(name="legacy_role", tenant=self.tenant)
        policy = Policy.objects.create(name="legacy_policy", group=self.group_a, tenant=self.tenant)
        policy.roles.add(legacy_role)

        response = self._delete(self.group_a.uuid)

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        body = response.json()
        self.assertEqual(body["status"], 409)
        self.assertEqual(
            body["detail"],
            "Group is referenced by 1 active role binding(s). "
            "Remove the group from all role bindings before deleting it.",
        )
        self.assertTrue(Group.objects.filter(uuid=self.group_a.uuid).exists())
        self.mock_dual_write.assert_not_called()
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2).exists())

    def test_delete_protected_error_race_maps_to_conflict(self):
        """A ProtectedError raised by the ORM (binding added concurrently) still maps to 409.

        The dual-write handler is constructed before group.delete() (matching V1 ordering), so
        construction itself is not a signal of success -- replication must not have run.
        """
        with patch.object(Group, "delete", side_effect=ProtectedError("protected", {object()})):
            response = self._delete(self.group_a.uuid)

        assert_problem_details_response_with(self, response, status.HTTP_409_CONFLICT)
        self.mock_dual_write.return_value.replicate_removed_principals.assert_not_called()

    @patch("management.group.v2_view.group_obj_change_notification_handler")
    def test_delete_sends_notification_on_commit(self, mock_notify):
        """The deleted-group notification is sent after commit."""
        group_uuid = self.group_a.uuid

        with self.captureOnCommitCallbacks(execute=True):
            response = self._delete(group_uuid)

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        mock_notify.assert_called_once()
        user, group, operation = mock_notify.call_args.args
        self.assertEqual((user, group.uuid, operation), (response.wsgi_request.user, group_uuid, "deleted"))

    def test_delete_not_found(self):
        """Deleting an unknown group returns 404."""
        response = self._delete(uuid.uuid4())

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_delete_requires_write_permission(self):
        """Deleting requires rbac_groups_write."""
        self.mock_check_access.return_value = False

        response = self._delete(self.group_a.uuid)

        assert_problem_details_response_with(self, response, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")
        self.assertTrue(Group.objects.filter(uuid=self.group_a.uuid).exists())


class GroupV2ServiceQueryTest(GroupV2ViewTestBase):
    """Query-count checks for the annotated queryset."""

    def test_list_counts_do_not_cause_n_plus_one(self):
        """Counts come from annotations, so the list query count does not grow with the number of groups."""
        for i in range(5):
            group = Group.objects.create(name=f"extra-{i}", tenant=self.tenant)
            group.principals.add(self.user_1)
            self._bind(group, self.role_1, f"ws-{i}")

        service = GroupV2Service(tenant=self.tenant)
        with self.assertNumQueries(1):
            groups = list(service.list({}))
        self.assertTrue(all(hasattr(g, "principal_count_annotation") for g in groups))

    def test_scope_principal_with_falsy_requester_username_returns_nothing(self):
        """scope=principal returns an empty queryset (not an error) when requester_username is falsy.

        This can happen for callers without a normal user identity, e.g. a PSK/service-to-service caller.
        """
        service = GroupV2Service(tenant=self.tenant)

        for falsy_username in (None, ""):
            with self.subTest(requester_username=falsy_username):
                queryset = service.list({"scope": GroupV2Service.PRINCIPAL_SCOPE}, requester_username=falsy_username)
                self.assertEqual(list(queryset), [])

    def test_self_access_only_restricts_to_requester_groups(self):
        """self_access_only=True returns only the requester's own groups."""
        service = GroupV2Service(tenant=self.tenant)

        queryset = service.list({}, requester_username=self.user_1.username, self_access_only=True)

        self.assertEqual([g.name for g in queryset], ["alpha", "beta"])

    def test_self_access_only_ignores_other_filter_params(self):
        """self_access_only=True ignores username/exclude_username/scope and any other filter param."""
        service = GroupV2Service(tenant=self.tenant)

        queryset = service.list(
            {
                "username": "user_2",
                "exclude_username": self.user_1.username,
                "scope": GroupV2Service.ORG_ID_SCOPE,
                "name": "does-not-match",
            },
            requester_username=self.user_1.username,
            self_access_only=True,
        )

        self.assertEqual([g.name for g in queryset], ["alpha", "beta"])

    def test_self_access_only_with_falsy_requester_username_returns_nothing(self):
        """self_access_only=True returns an empty queryset (not an error) when requester_username is falsy."""
        service = GroupV2Service(tenant=self.tenant)

        for falsy_username in (None, ""):
            with self.subTest(requester_username=falsy_username):
                queryset = service.list({}, requester_username=falsy_username, self_access_only=True)
                self.assertEqual(list(queryset), [])

    def test_self_access_only_honors_order_by(self):
        """self_access_only=True still applies the requested order_by."""
        service = GroupV2Service(tenant=self.tenant)

        queryset = service.list({"order_by": "-name"}, requester_username=self.user_1.username, self_access_only=True)

        self.assertEqual([g.name for g in queryset], ["beta", "alpha"])


class GroupV2ListPrincipalsViewTest(GroupV2ViewTestBase):
    """Tests for listing a group's member principals."""

    def _list_principals(self, group_uuid, **params):
        return self.client.get(self._principals_url(group_uuid), params, **self.headers)

    def _usernames(self, response):
        return [p["username"] for p in response.json()["data"]]

    def test_list_defaults_to_user_type(self):
        """Without principal_type, only user principals are returned."""
        response = self._list_principals(self.group_a.uuid)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._usernames(response), ["user_1", "user_2"])

    def test_list_service_account_type(self):
        """principal_type=service-account returns only service accounts."""
        response = self._list_principals(self.group_a.uuid, principal_type="service-account")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._usernames(response), ["service-account-abc"])

    def test_list_all_type(self):
        """principal_type=all returns both users and service accounts."""
        response = self._list_principals(self.group_a.uuid, principal_type="all")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._usernames(response), ["user_1", "user_2", "service-account-abc"])

    def test_list_filter_by_username(self):
        """The username filter narrows by substring."""
        response = self._list_principals(self.group_a.uuid, username="user_1")

        self.assertEqual(self._usernames(response), ["user_1"])

    def test_list_filter_by_principal_username(self):
        """principal_username filters across the current principal_type selection."""
        response = self._list_principals(self.group_a.uuid, principal_type="all", principal_username="service")

        self.assertEqual(self._usernames(response), ["service-account-abc"])

    def test_list_filter_by_service_account_name_excludes_matching_users(self):
        """service_account_name is scoped to service accounts and never matches a user principal by username."""
        user_service = Principal.objects.create(username="service-user", tenant=self.tenant)
        self.group_a.principals.add(user_service)

        response = self._list_principals(self.group_a.uuid, principal_type="all", service_account_name="service")

        self.assertEqual(self._usernames(response), ["service-account-abc"])

    def test_list_filter_by_service_account_description_excludes_matching_users(self):
        """service_account_description is scoped to service accounts and never matches a user principal by username."""
        user_service = Principal.objects.create(username="service-user", tenant=self.tenant)
        self.group_a.principals.add(user_service)

        response = self._list_principals(
            self.group_a.uuid, principal_type="all", service_account_description="service"
        )

        self.assertEqual(self._usernames(response), ["service-account-abc"])

    def test_list_filter_by_service_account_name_and_description_are_ored(self):
        """service_account_name and service_account_description are independent OR-ed criteria, not ANDed.

        Each filter degrades to matching on username; supplying both together must not require a single
        username to contain both substrings simultaneously.
        """
        other_sa = Principal.objects.create(
            username="service-account-other",
            service_account_id="other",
            type=Principal.Types.SERVICE_ACCOUNT,
            tenant=self.tenant,
        )
        self.group_a.principals.add(other_sa)

        response = self._list_principals(
            self.group_a.uuid,
            principal_type="all",
            service_account_name="abc",
            service_account_description="other",
        )

        self.assertCountEqual(self._usernames(response), ["service-account-abc", "service-account-other"])

    def test_list_service_account_name_ignored_when_principal_type_defaults_to_user(self):
        """service_account_name is a documented no-op when principal_type defaults to 'user', not a zeroing filter."""
        response = self._list_principals(self.group_a.uuid, service_account_name="anything")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(self._usernames(response), ["user_1", "user_2"])

    def test_list_filter_by_service_account_client_ids(self):
        """service_account_client_ids matches membership by client ID."""
        response = self._list_principals(self.group_a.uuid, service_account_client_ids="abc,nonexistent")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self._usernames(response), ["service-account-abc"])

    def test_list_service_account_client_ids_incompatible_with_other_filters(self):
        """service_account_client_ids cannot be combined with any other filter parameter."""
        response = self._list_principals(self.group_a.uuid, service_account_client_ids="abc", username="user_1")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_list_excludes_non_members(self):
        """A principal that is not a member of the group is not returned."""
        response = self._list_principals(self.group_b.uuid)

        self.assertEqual(self._usernames(response), ["user_1"])

    def test_list_excludes_cross_account_principals(self):
        """Cross-account principals are synthetic and never returned, even if a member of the group."""
        cross_account = Principal.objects.create(username="cross-account-user", cross_account=True, tenant=self.tenant)
        self.group_a.principals.add(cross_account)

        response = self._list_principals(self.group_a.uuid)

        self.assertCountEqual(self._usernames(response), ["user_1", "user_2"])

    def test_list_uses_offset_pagination(self):
        """The list response uses offset pagination meta."""
        response = self._list_principals(self.group_a.uuid, principal_type="all", limit=1)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        body = response.json()
        self.assertEqual(len(body["data"]), 1)
        self.assertEqual(body["meta"]["count"], 3)

    def test_list_other_tenant_group_not_found(self):
        """Listing principals for another tenant's group returns 404."""
        other_tenant = self.tenant.__class__.objects.create(tenant_name="other", org_id="other-org")
        other_group = Group.objects.create(name="other", tenant=other_tenant)

        response = self._list_principals(other_group.uuid)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_list_group_count_reflects_all_tenant_groups(self):
        """group_count for a principal counts membership across all tenant-local groups, not just the queried group.

        Regression: starting from group.principals (related manager) could cause the Count annotation
        to be limited to the queried group only.  Using Principal.objects.filter(pk__in=...) avoids this.
        """
        # user_1 is in group_a and group_b (2 groups); user_2 is in group_a only (1 group).
        response = self._list_principals(self.group_a.uuid)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        by_username = {p["username"]: p for p in response.json()["data"]}
        self.assertEqual(by_username["user_1"]["group_count"], 2)
        self.assertEqual(by_username["user_2"]["group_count"], 1)

    def test_list_denied_without_read_permission(self):
        """Listing group principals requires rbac_groups_read."""
        self.mock_check_access.return_value = False

        response = self._list_principals(self.group_a.uuid)

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_read")


class GroupV2AddPrincipalsViewTest(GroupV2ViewTestBase):
    """Tests for adding principals to a group."""

    def setUp(self):
        """Add a tenant user not yet in any group used by these tests."""
        super().setUp()
        self.user_3 = Principal.objects.create(username="user_3", tenant=self.tenant)
        self.service_account_2 = Principal.objects.create(
            username="service-account-xyz",
            service_account_id="xyz",
            type=Principal.Types.SERVICE_ACCOUNT,
            tenant=self.tenant,
        )

        # Mock BOP proxy: return data for usernames that exist as user-type Principals in this
        # tenant's local DB, simulating BOP validating org membership.
        def _mock_bop(usernames, org_id=None, limit=None, offset=None, options=None):
            found = Principal.objects.filter(
                username__in=[u.lower() if isinstance(u, str) else u for u in usernames],
                tenant=self.tenant,
                type=Principal.Types.USER,
            )
            return {
                "status_code": 200,
                "data": [
                    {
                        "username": p.username,
                        "user_id": str(p.user_id) if p.user_id else f"uid-{p.username}",
                        "org_id": org_id or self.tenant.org_id,
                        "is_active": True,
                        "is_org_admin": False,
                    }
                    for p in found
                ],
            }

        self.mock_proxy = self.enterContext(
            patch(
                "management.principal.proxy.PrincipalProxy.request_filtered_principals",
                side_effect=_mock_bop,
            )
        )
        self.mock_backfill = self.enterContext(patch("management.group.v2_view.backfill_remote_principals"))

        # Mock IT: return the requested client IDs that IT knows about, each with a user ID.
        self.it_client_ids = {"abc", "xyz"}
        self.it_user_ids = {client_id: f"sa-{uuid.uuid4()}" for client_id in ("abc", "xyz", "new-sa")}

        def _mock_it(bearer_token, client_ids=None):
            return [
                {"clientId": client_id, "userId": self.it_user_ids[client_id]}
                for client_id in client_ids
                if client_id in self.it_client_ids
            ]

        self.mock_validate_token = self.enterContext(
            patch(TOKEN_VALIDATION_TARGET, return_value=("bearer-token", self.tenant.org_id))
        )
        self.mock_it = self.enterContext(patch(IT_SERVICE_ACCOUNTS_TARGET, side_effect=_mock_it))

    def _add(self, group_uuid, body):
        return self.client.post(self._principals_url(group_uuid), body, format="json", **self.headers)

    def test_add_by_username(self):
        """A user is added by username and the full group is returned."""
        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        data = response.json()
        self.assertEqual(data["uuid"], str(self.group_b.uuid))
        self.assertEqual(data["principal_count"], 2)
        self.assertTrue(self.group_b.principals.filter(pk=self.user_3.pk).exists())

        self.mock_dual_write.assert_called_once()
        self.assertEqual(self.mock_dual_write.call_args.args[1], ReplicationEventType.ADD_PRINCIPALS_TO_GROUP)
        added = self.mock_dual_write.return_value.replicate_new_principals.call_args.args[0]
        self.assertEqual(added, [self.user_3])

        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, action=AuditLog.ADD)
        self.assertEqual(log.secondary_resource_uuid, self.user_3.uuid)

    def test_add_username_case_insensitive(self):
        """Usernames are matched case-insensitively, since Principal stores them lower case."""
        response = self._add(self.group_b.uuid, {"usernames": ["USER_3"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(self.group_b.principals.filter(pk=self.user_3.pk).exists())

    def test_add_by_service_account(self):
        """A service account is added by client ID."""
        response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(self.group_b.principals.filter(pk=self.service_account_2.pk).exists())

    def test_add_duplicate_usernames_deduplicated(self):
        """Duplicate identifiers in the same request are resolved to a distinct set."""
        response = self._add(self.group_b.uuid, {"usernames": ["user_3", "user_3"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.json()["principal_count"], 2)
        added = self.mock_dual_write.return_value.replicate_new_principals.call_args.args[0]
        self.assertEqual(len(added), 1)

    def test_add_many_duplicate_usernames_not_rejected(self):
        """The batch-size limit applies to the deduplicated identifier count, not the raw request payload.

        Matches the bulk-remove endpoint, which parses its comma-separated identifiers into a set before
        enforcing MAX_BULK_PRINCIPALS.
        """
        response = self._add(self.group_b.uuid, {"usernames": ["user_3"] * 101})

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_add_already_member_is_a_no_op(self):
        """Re-adding an existing member resolves successfully but replicates and audit-logs nothing."""
        response = self._add(self.group_a.uuid, {"usernames": ["user_1"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.json()["principal_count"], 2)
        self.mock_dual_write.assert_not_called()
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2, action=AuditLog.ADD).exists())

    def test_add_mixed_new_and_existing_member_replicates_only_new(self):
        """When some identifiers are already members, only the newly added ones are replicated/audit-logged."""
        response = self._add(self.group_a.uuid, {"usernames": ["user_1", "user_3"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        added = self.mock_dual_write.return_value.replicate_new_principals.call_args.args[0]
        self.assertEqual(added, [self.user_3])
        self.assertEqual(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2, action=AuditLog.ADD).count(), 1)

    def test_add_empty_body_rejected(self):
        """An empty body is rejected at the serializer layer."""
        for body in ({}, {"usernames": []}, {"usernames": [], "service_accounts": []}):
            with self.subTest(body=body):
                response = self._add(self.group_b.uuid, body)
                self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_add_too_many_usernames_rejected(self):
        """A request exceeding the maximum batch size is rejected at the serializer layer."""
        response = self._add(self.group_b.uuid, {"usernames": [f"user_{i}" for i in range(101)]})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_add_unknown_username_not_found(self):
        """An unknown username returns 404 and adds nothing."""
        response = self._add(self.group_b.uuid, {"usernames": ["user_3", "no-such-user"]})

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    @patch("management.principal.backfill.capture_exception")
    def test_add_rejects_user_id_mismatch(self, mock_capture):
        """Reject add when local Principal.user_id disagrees with BOP; do not dual-write."""
        self.user_3.user_id = "16777216"
        self.user_3.save(update_fields=["user_id"])
        self.mock_proxy.side_effect = None
        self.mock_proxy.return_value = {
            "status_code": 200,
            "data": [
                {
                    "username": "user_3",
                    "user_id": "51856862",
                    "org_id": self.tenant.org_id,
                    "is_active": True,
                    "is_org_admin": False,
                }
            ],
        }

        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertIn("user_id mismatch", response.json()["detail"])
        self.assertFalse(self.group_b.principals.filter(pk=self.user_3.pk).exists())
        self.mock_dual_write.assert_not_called()
        self.mock_backfill.assert_not_called()
        mock_capture.assert_called_once()

    def test_add_system_group_rejected(self):
        """System groups cannot have principals added."""
        group = Group.objects.create(name="sys", system=True, tenant=self.tenant)

        response = self._add(group.uuid, {"usernames": ["user_3"]})

        assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST, ProblemType.PROTECTED_OBJECT)
        self.assertEqual(response.json()["detail"], "Groups with system=true may not be modified.")
        self.mock_dual_write.return_value.replicate_new_principals.assert_not_called()

    def test_add_platform_and_admin_default_groups_allowed(self):
        """platform_default and admin_default groups allow adding members."""
        for flag in ("platform_default", "admin_default"):
            with self.subTest(flag=flag):
                group = Group.objects.create(name=f"{flag}-group", tenant=self.tenant, **{flag: True})

                response = self._add(group.uuid, {"usernames": ["user_3"]})

                self.assertEqual(response.status_code, status.HTTP_200_OK)
                group.principals.remove(self.user_3)

    def test_add_requires_write_permission(self):
        """Adding principals requires rbac_groups_write."""
        self.mock_check_access.return_value = False

        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")
        self.assertFalse(self.group_b.principals.filter(pk=self.user_3.pk).exists())

    def test_add_group_not_found(self):
        """Adding principals to an unknown group returns 404 before any external validation or backfill.

        The identifiers are unknown too, so the response also proves the group is resolved first: the 404
        reports the missing group rather than listing the invalid identifiers.
        """
        response = self._add(uuid.uuid4(), {"usernames": ["no-such-user"], "service_accounts": ["no-such-sa"]})

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        self.assertEqual(response.json()["detail"], "No Group matches the given query.")
        self.mock_proxy.assert_not_called()
        self.mock_backfill.assert_not_called()
        self.mock_validate_token.assert_not_called()
        self.mock_it.assert_not_called()

    def test_add_to_public_default_group_not_found_skips_external_validation(self):
        """A public default group is not writable, so the 404 comes back without calling BOP or IT."""
        public_default = Group.objects.create(
            name="default access",
            platform_default=True,
            system=True,
            tenant=Tenant.objects.get(tenant_name=Tenant.PUBLIC_TENANT_NAME),
        )
        self.it_client_ids.add("new-sa")

        # Retrieve resolves the group, so the 404 below is about the group not being writable rather than
        # about it being invisible -- without this the test would still pass if public defaults stopped
        # resolving at all.
        retrieved = self.client.get(self._detail_url(public_default.uuid), **self.headers)
        self.assertEqual(retrieved.status_code, status.HTTP_200_OK)

        response = self._add(public_default.uuid, {"usernames": ["user_3"], "service_accounts": ["new-sa"]})

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        self.mock_proxy.assert_not_called()
        self.mock_backfill.assert_not_called()
        self.mock_validate_token.assert_not_called()
        self.mock_it.assert_not_called()
        self.assertFalse(Principal.objects.filter(tenant=self.tenant, service_account_id="new-sa").exists())
        self.assertFalse(public_default.principals.exists())

    def test_add_cross_account_principal_not_found(self):
        """A cross-account principal is not resolvable through this local-lookup endpoint."""
        Principal.objects.create(username="cross-account-user", cross_account=True, tenant=self.tenant)

        response = self._add(self.group_b.uuid, {"usernames": ["cross-account-user"]})

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_add_replication_failure_rolls_back_membership(self):
        """A replication failure inside atomic_block() rolls back the M2M membership change."""
        self.mock_dual_write.return_value.replicate_new_principals.side_effect = Exception("replication failed")
        self.client.raise_request_exception = False

        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        self.assertEqual(response.status_code, status.HTTP_500_INTERNAL_SERVER_ERROR)
        self.assertFalse(self.group_b.principals.filter(pk=self.user_3.pk).exists())

    def test_add_validates_usernames_via_bop(self):
        """User principals are validated against BOP before being added to the group."""
        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.mock_proxy.assert_called_once()
        call_args = self.mock_proxy.call_args
        self.assertEqual(sorted(call_args.args[0]), ["user_3"])
        self.mock_backfill.assert_called_once()

    def test_add_bop_proxy_error_returns_error(self):
        """A BOP proxy error is surfaced as an error response without modifying group membership."""
        self.mock_proxy.side_effect = None
        self.mock_proxy.return_value = {
            "status_code": 502,
            "errors": [{"detail": "BOP unavailable", "status": "502", "source": "principals"}],
        }

        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        assert_problem_details_response_with(self, response, status.HTTP_503_SERVICE_UNAVAILABLE)
        self.assertEqual(str(response.headers["Retry-After"]), "1")
        self.assertFalse(self.group_b.principals.filter(pk=self.user_3.pk).exists())

    def test_add_bop_skipped_for_service_account_only_request(self):
        """BOP validation is only for user principals; service-account-only requests skip it."""
        response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.mock_proxy.assert_not_called()
        self.mock_backfill.assert_not_called()

    def test_add_service_account_validated_via_it(self):
        """Service accounts are validated against IT with the caller's validated bearer token."""
        response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.mock_validate_token.assert_called_once()
        self.mock_it.assert_called_once_with(bearer_token="bearer-token", client_ids=["xyz"])

    def test_add_service_account_token_org_mismatch_not_found(self):
        """A bearer token not scoped to the tenant's org is rejected like an unknown client ID."""
        for description, token_org_id in [
            ("a different org", "some-other-org"),
            ("no org claim at all, which fails closed", None),
        ]:
            with self.subTest(description=description):
                self.mock_validate_token.return_value = ("bearer-token", token_org_id)

                response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

                self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
                self.assertFalse(self.group_b.principals.filter(pk=self.service_account_2.pk).exists())
                self.mock_it.assert_not_called()

    def test_add_service_account_token_org_mismatch_logs_warning(self):
        """The org mismatch that triggers the 404 is logged with both org IDs, and never with the token."""
        self.mock_validate_token.return_value = ("bearer-token", "some-other-org")

        with enable_logging(), self.assertLogs("management.group.v2_view", level="WARNING") as logs:
            self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

        self.assertEqual(len(logs.output), 1)
        self.assertIn(f"tenant_org_id={self.tenant.org_id}", logs.output[0])
        self.assertIn("token_org_id=some-other-org", logs.output[0])
        self.assertNotIn("bearer-token", logs.output[0])
        self.assertNotIn("xyz", logs.output[0])

    def test_add_duplicate_service_accounts_validated_once(self):
        """Duplicate client IDs are deduplicated before the single IT call."""
        response = self._add(self.group_b.uuid, {"service_accounts": ["xyz", "xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.mock_it.assert_called_once_with(bearer_token="bearer-token", client_ids=["xyz"])
        added = self.mock_dual_write.return_value.replicate_new_principals.call_args.args[0]
        self.assertEqual(added, [self.service_account_2])

    def test_add_username_only_skips_it(self):
        """Username-only requests neither require a bearer token nor call IT."""
        response = self._add(self.group_b.uuid, {"usernames": ["user_3"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.mock_validate_token.assert_not_called()
        self.mock_it.assert_not_called()

    def test_add_unknown_service_account_not_found(self):
        """A client ID unknown to IT fails the whole request with 404 and mutates nothing."""
        response = self._add(self.group_b.uuid, {"usernames": ["user_3"], "service_accounts": ["xyz", "unknown"]})

        assert_problem_details_response_with(self, response, status.HTTP_404_NOT_FOUND)
        self.assertEqual(response.json()["detail"], "Principal(s) not found: unknown.")
        self.assertCountEqual(self.group_b.principals.all(), [self.user_1])
        self.assertFalse(Principal.objects.filter(tenant=self.tenant, service_account_id="unknown").exists())
        self.mock_dual_write.assert_not_called()

    def test_add_unknown_username_and_unknown_service_account_reported_together(self):
        """An unknown username and an unknown client ID in the same request both surface in one 404."""
        response = self._add(
            self.group_b.uuid, {"usernames": ["user_3", "no-such-user"], "service_accounts": ["xyz", "unknown"]}
        )

        assert_problem_details_response_with(self, response, status.HTTP_404_NOT_FOUND)
        self.assertEqual(response.json()["detail"], "Principal(s) not found: no-such-user, unknown.")
        self.assertCountEqual(self.group_b.principals.all(), [self.user_1])
        self.mock_dual_write.assert_not_called()

    def test_add_service_account_backfills_missing_principal(self):
        """A client ID known to IT but not to RBAC gets a local Principal created with IT's user ID."""
        self.it_client_ids.add("new-sa")

        response = self._add(self.group_b.uuid, {"service_accounts": ["new-sa"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        principal = Principal.objects.get(tenant=self.tenant, service_account_id="new-sa")
        self.assertEqual(principal.username, "service-account-new-sa")
        self.assertEqual(principal.type, Principal.Types.SERVICE_ACCOUNT)
        self.assertEqual(principal.user_id, self.it_user_ids["new-sa"])
        self.assertTrue(self.group_b.principals.filter(pk=principal.pk).exists())

    def _register_service_access_token(self, client_id):
        """Make IT report the given client ID as a service access token, and return its user ID.

        Wraps the shared IT mock rather than replacing it, so a request mixing a service access token
        with a regular service account still resolves both.
        """
        self.it_client_ids.add(client_id)
        self.it_user_ids.setdefault(client_id, f"sa-{uuid.uuid4()}")
        base_side_effect = self.mock_it.side_effect

        def _mock_it_with_service_access_token(bearer_token, client_ids=None):
            service_accounts = base_side_effect(bearer_token, client_ids=client_ids)
            for service_account in service_accounts:
                if service_account["clientId"] == client_id:
                    service_account["service_account_type"] = MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN
                    service_account["time_expires"] = 1713876532
            return service_accounts

        self.mock_it.side_effect = _mock_it_with_service_access_token

        return self.it_user_ids[client_id]

    def test_add_by_service_access_token(self):
        """A service access token is added to a group by client ID, like a regular service account.

        This is the V2 principal-assignment path the Workspaces picker drives. It validates against IT
        and reads only clientId and userId, so the service access token attributes are inert here -- but
        nothing else exercises this path with a service access token at all, and the user ID matters
        beyond the add: principal_resource_id() is built from it, so a service access token without one
        would join the group and be granted nothing.
        """
        user_id = self._register_service_access_token("sat-new")

        response = self._add(self.group_b.uuid, {"service_accounts": ["sat-new"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        principal = Principal.objects.get(tenant=self.tenant, service_account_id="sat-new")
        self.assertEqual(principal.username, "service-account-sat-new")
        self.assertEqual(principal.type, Principal.Types.SERVICE_ACCOUNT)
        self.assertEqual(principal.user_id, user_id)
        self.assertEqual(principal.service_account_type, MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN)
        self.assertTrue(self.group_b.principals.filter(pk=principal.pk).exists())

    def test_add_service_account_stores_no_mode(self):
        """An ordinary service account is stored with a null mode, since IT omits the attribute for one.

        NULL therefore means "IT said nothing", which is indistinguishable from "not learned yet" -- that
        ambiguity is by design and is what the reconciliation job exists to narrow.
        """
        self.it_client_ids.add("plain-sa")
        self.it_user_ids["plain-sa"] = f"sa-{uuid.uuid4()}"

        response = self._add(self.group_b.uuid, {"service_accounts": ["plain-sa"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIsNone(
            Principal.objects.get(tenant=self.tenant, service_account_id="plain-sa").service_account_type
        )

    def test_add_service_access_token_mode_fill_does_not_write_user_id(self):
        """Filling only the mode must not write user_id back from the snapshot read before it.

        This backfill runs outside the request transaction, so a concurrent request may fill user_id
        between that snapshot and the write. Writing both columns together would put the stale NULL
        back and leave the principal with no resource ID for its membership replication, so each
        column gets its own NULL-guarded statement. The race itself is not reproducible in a unit
        test; what is checkable, and what regressed, is that the mode-only path never names user_id.
        """
        client_id = "sat-no-user-id"
        self.it_client_ids.add(client_id)
        self.mock_it.side_effect = lambda bearer_token, client_ids=None: [
            {"clientId": client_id, "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN}
            for requested in client_ids
            if requested == client_id
        ]
        Principal.objects.create(
            username=f"service-account-{client_id}",
            service_account_id=client_id,
            type=Principal.Types.SERVICE_ACCOUNT,
            user_id=None,
            tenant=self.tenant,
        )

        with CaptureQueriesContext(connection) as queries:
            response = self._add(self.group_b.uuid, {"service_accounts": [client_id]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        principal = Principal.objects.get(tenant=self.tenant, service_account_id=client_id)
        self.assertEqual(principal.service_account_type, MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN)
        self.assertIsNone(principal.user_id, "IT returned no user ID, so none should have been invented")

        principal_updates = [
            query["sql"]
            for query in queries.captured_queries
            if query["sql"].lstrip().upper().startswith("UPDATE") and "management_principal" in query["sql"]
        ]
        self.assertTrue(principal_updates, "the mode should have been written")
        for sql in principal_updates:
            self.assertNotIn("user_id", sql, "a mode-only backfill must not name the user_id column")

    def test_add_service_access_token_populates_missing_mode(self):
        """A principal already stored without a mode gets one from IT on a later group add.

        This is how a principal created by username lookup, which never sees an IT payload, acquires its
        mode. Without it the column would stay null for every such principal forever.
        """
        self._register_service_access_token("sat-existing-mode")
        Principal.objects.create(
            username="service-account-sat-existing-mode",
            service_account_id="sat-existing-mode",
            type=Principal.Types.SERVICE_ACCOUNT,
            user_id="already-set",
            service_account_type=None,
            tenant=self.tenant,
        )

        response = self._add(self.group_b.uuid, {"service_accounts": ["sat-existing-mode"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        principal = Principal.objects.get(tenant=self.tenant, service_account_id="sat-existing-mode")
        self.assertEqual(principal.service_account_type, MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN)
        self.assertEqual(principal.user_id, "already-set", "an existing user ID must not be overwritten")

    def test_add_service_access_token_alongside_service_account(self):
        """A single request may mix a service access token and a regular service account."""
        self._register_service_access_token("sat-new")

        response = self._add(self.group_b.uuid, {"service_accounts": ["sat-new", "xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertCountEqual(
            self.group_b.principals.filter(type=Principal.Types.SERVICE_ACCOUNT).values_list(
                "service_account_id", flat=True
            ),
            ["sat-new", "xyz"],
        )

    def test_add_service_access_token_populates_missing_user_id(self):
        """A lazily created principal gets its user ID from IT when a service access token is added."""
        user_id = self._register_service_access_token("sat-existing")
        Principal.objects.create(
            username="service-account-sat-existing",
            service_account_id="sat-existing",
            type=Principal.Types.SERVICE_ACCOUNT,
            user_id=None,
            tenant=self.tenant,
        )

        response = self._add(self.group_b.uuid, {"service_accounts": ["sat-existing"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        principal = Principal.objects.get(tenant=self.tenant, service_account_id="sat-existing")
        self.assertEqual(principal.user_id, user_id)

    def test_add_service_access_token_is_distinguishable_in_the_member_list(self):
        """A service access token added through V2 is distinguishable from a service account when listed.

        The add-then-list round trip the picker performs, and the reason the mode is persisted at all:
        the console renders its Token label from this response. "type" stays "service-account" for both
        kinds, so the console must read service_account_type to tell them apart.
        """
        self._register_service_access_token("sat-new")
        self.assertEqual(
            status.HTTP_200_OK, self._add(self.group_b.uuid, {"service_accounts": ["sat-new", "xyz"]}).status_code
        )

        response = self.client.get(
            self._principals_url(self.group_b.uuid), {"principal_type": "service-account"}, **self.headers
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        listed = {entry["service_account_id"]: entry for entry in response.json()["data"]}
        self.assertCountEqual(listed, ["sat-new", "xyz"])
        self.assertEqual("service-account", listed["sat-new"]["type"], 'both kinds keep type="service-account"')
        self.assertEqual("service-account", listed["xyz"]["type"])
        self.assertEqual(MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN, listed["sat-new"]["service_account_type"])
        self.assertIsNone(
            listed["xyz"]["service_account_type"],
            "an ordinary service account reports a null sub-kind rather than omitting the field, because"
            " V2 renders model fields and cannot distinguish 'IT said nothing' from 'not learned yet'",
        )

    def test_list_member_principals_filtered_by_service_account_type(self):
        """The member list can be narrowed to one sub-kind, server-side so counts and paging stay right."""
        self._register_service_access_token("sat-new")
        self.assertEqual(
            status.HTTP_200_OK, self._add(self.group_b.uuid, {"service_accounts": ["sat-new", "xyz"]}).status_code
        )

        response = self.client.get(
            self._principals_url(self.group_b.uuid),
            {
                "principal_type": "service-account",
                "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
            },
            **self.headers,
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        body = response.json()
        self.assertEqual([entry["service_account_id"] for entry in body["data"]], ["sat-new"])
        self.assertEqual(body["meta"]["count"], 1, "the count must reflect the filter, not the unfiltered membership")

    def test_list_member_principals_without_filter_returns_both_kinds(self):
        """Omitting the sub-kind filter keeps returning both kinds, including unknown ones."""
        self._register_service_access_token("sat-new")
        self.assertEqual(
            status.HTTP_200_OK, self._add(self.group_b.uuid, {"service_accounts": ["sat-new", "xyz"]}).status_code
        )

        response = self.client.get(
            self._principals_url(self.group_b.uuid), {"principal_type": "service-account"}, **self.headers
        )

        self.assertCountEqual([entry["service_account_id"] for entry in response.json()["data"]], ["sat-new", "xyz"])

    def test_list_member_principals_blank_service_account_type_returns_both_kinds(self):
        """A blank or whitespace sub-kind filter is treated as omitted, like every other filter parameter.

        Without the normalizer, whitespace would survive as a truthy value and filter every row out.
        """
        self._register_service_access_token("sat-new")
        self.assertEqual(
            status.HTTP_200_OK, self._add(self.group_b.uuid, {"service_accounts": ["sat-new", "xyz"]}).status_code
        )

        for blank_value in ("", " "):
            with self.subTest(filter_value=blank_value):
                response = self.client.get(
                    self._principals_url(self.group_b.uuid),
                    {"principal_type": "service-account", "service_account_type": blank_value},
                    **self.headers,
                )

                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertCountEqual(
                    [entry["service_account_id"] for entry in response.json()["data"]], ["sat-new", "xyz"]
                )

    def test_list_member_principals_service_account_type_noop_under_user_default(self):
        """The sub-kind filter has no effect under the principal_type default of 'user'.

        ANDing a sub-kind onto the user default would silently return nothing, so the filter is skipped
        for that case, matching service_account_name/description and the TypeSpec contract.
        """
        self._register_service_access_token("sat-new")
        self.assertEqual(
            status.HTTP_200_OK, self._add(self.group_b.uuid, {"service_accounts": ["sat-new"]}).status_code
        )
        self.assertEqual(status.HTTP_200_OK, self._add(self.group_b.uuid, {"usernames": ["user_1"]}).status_code)

        response = self.client.get(
            self._principals_url(self.group_b.uuid),
            {"service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN},
            **self.headers,
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            [entry["username"] for entry in response.json()["data"]],
            ["user_1"],
            "under the user default the sub-kind filter must be a documented no-op, not an empty AND",
        )

    def test_add_service_account_populates_missing_user_id(self):
        """An existing service account Principal without a user ID gets it from IT; nothing else changes."""
        response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.service_account_2.refresh_from_db()
        self.assertEqual(self.service_account_2.user_id, self.it_user_ids["xyz"])
        self.assertEqual(self.service_account_2.username, "service-account-xyz")
        self.assertEqual(self.service_account_2.service_account_id, "xyz")
        self.assertEqual(self.service_account_2.type, Principal.Types.SERVICE_ACCOUNT)

    def test_add_service_account_keeps_existing_user_id(self):
        """An existing service account Principal's user ID is never overwritten."""
        self.service_account_2.user_id = "existing-user-id"
        self.service_account_2.save()

        response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.service_account_2.refresh_from_db()
        self.assertEqual(self.service_account_2.user_id, "existing-user-id")

    @override_settings(IT_BYPASS_IT_CALLS=True)
    def test_add_service_account_it_bypass_backfills_locally(self):
        """With IT calls bypassed, IT is not called but unknown client IDs are still backfilled and added."""
        response = self._add(self.group_b.uuid, {"service_accounts": ["not-in-it"]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.mock_it.assert_not_called()
        principal = Principal.objects.get(tenant=self.tenant, service_account_id="not-in-it")
        self.assertEqual(principal.username, "service-account-not-in-it")
        self.assertIsNone(principal.user_id)
        self.assertTrue(self.group_b.principals.filter(pk=principal.pk).exists())

    def test_add_service_account_token_errors(self):
        """Token errors propagate to the V2 exception handler and nothing is added."""
        for error, expected_status in (
            (MissingAuthorizationError(), status.HTTP_401_UNAUTHORIZED),
            (InvalidTokenError("bad token"), status.HTTP_401_UNAUTHORIZED),
            (UnableMeetPrerequisitesError("no jwks"), status.HTTP_500_INTERNAL_SERVER_ERROR),
        ):
            with self.subTest(error=type(error).__name__):
                self.mock_validate_token.side_effect = error

                response = self._add(self.group_b.uuid, {"service_accounts": ["xyz"]})

                self.assertEqual(response.status_code, expected_status)
                self.assertEqual(response.json()["status"], expected_status)
                self.assertFalse(self.group_b.principals.filter(pk=self.service_account_2.pk).exists())
                self.mock_it.assert_not_called()

    def test_add_service_account_it_unavailable(self):
        """IT connection errors and unexpected IT statuses return 503 and nothing is added."""
        for error in (requests.exceptions.ConnectionError(), UnexpectedStatusCodeFromITError()):
            with self.subTest(error=type(error).__name__):
                self.mock_it.side_effect = error

                response = self._add(self.group_b.uuid, {"usernames": ["user_3"], "service_accounts": ["xyz"]})

                assert_problem_details_response_with(self, response, status.HTTP_503_SERVICE_UNAVAILABLE)
                self.assertEqual(str(response.headers["Retry-After"]), "1")
                self.assertEqual(response.json()["detail"], "Unable to validate service accounts.")
                self.assertCountEqual(self.group_b.principals.all(), [self.user_1])
                self.mock_proxy.assert_not_called()
                self.mock_dual_write.assert_not_called()


class GroupV2PrincipalsMethodDispatchTest(GroupV2ViewTestBase):
    """Tests that the mixed-method principals route dispatches strictly by HTTP method."""

    def _url(self, **params):
        return self._principals_url(self.group_a.uuid) + "?" + urlencode(params)

    def test_head_with_removal_params_removes_nothing(self):
        """HEAD is a read even with write permission and removal-style query params."""
        response = self.client.head(self._url(usernames="user_1", service_accounts="abc"), **self.headers)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_read")
        self.assertCountEqual(self.group_a.principals.all(), [self.user_1, self.user_2, self.service_account])
        self.mock_dual_write.assert_not_called()
        self.assertFalse(AuditLog.objects.filter(resource_type=AuditLog.GROUP_V2, action=AuditLog.REMOVE).exists())

    def test_unsupported_methods_not_allowed(self):
        """Methods other than GET/HEAD/POST/DELETE return 405, are checked as writes, and change nothing.

        DRF resolves these straight to its own 405 handler before the `principals()` body runs (only
        GET/HEAD/POST/DELETE are bound for this route), so this exercises the permission class's fail-closed
        handling of an unset `view.action`, not a branch inside `principals()` itself.
        """
        for method in ("put", "patch"):
            with self.subTest(method=method):
                response = getattr(self.client, method)(
                    self._url(usernames="user_1"), {"usernames": ["user_1"]}, format="json", **self.headers
                )

                self.assertEqual(response.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
                self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")
                self.assertCountEqual(self.group_a.principals.all(), [self.user_1, self.user_2, self.service_account])
                self.mock_dual_write.assert_not_called()


class GroupV2RemovePrincipalsBulkViewTest(GroupV2ViewTestBase):
    """Tests for bulk-removing principals from a group."""

    def _remove(self, group_uuid, **params):
        url = self._principals_url(group_uuid)
        if params:
            url += "?" + urlencode(params)
        return self.client.delete(url, **self.headers)

    def test_remove_by_username(self):
        """A user is removed by username."""
        response = self._remove(self.group_a.uuid, usernames="user_1")

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(self.group_a.principals.filter(pk=self.user_1.pk).exists())

        self.mock_dual_write.assert_called_once()
        self.assertEqual(self.mock_dual_write.call_args.args[1], ReplicationEventType.REMOVE_PRINCIPALS_FROM_GROUP)
        removed = self.mock_dual_write.return_value.replicate_removed_principals.call_args.args[0]
        self.assertEqual(removed, [self.user_1])

        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, action=AuditLog.REMOVE)
        self.assertEqual(log.secondary_resource_uuid, self.user_1.uuid)

    def test_remove_by_service_account(self):
        """A service account is removed by client ID."""
        response = self._remove(self.group_a.uuid, service_accounts="abc")

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(self.group_a.principals.filter(pk=self.service_account.pk).exists())

    def test_remove_missing_query_params_rejected(self):
        """Neither usernames nor service_accounts is a 400."""
        response = self._remove(self.group_a.uuid)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_remove_too_many_usernames_rejected(self):
        """A request exceeding the maximum batch size is rejected at the serializer layer."""
        usernames = ",".join(f"user_{i}" for i in range(101))

        response = self._remove(self.group_a.uuid, usernames=usernames)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_remove_unmatched_identifier_leaves_membership_unchanged(self):
        """One unmatched identifier aborts the whole request; nothing is removed."""
        response = self._remove(self.group_a.uuid, usernames="user_1,no-such-user")

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        self.assertCountEqual(self.group_a.principals.all(), [self.user_1, self.user_2, self.service_account])
        self.mock_dual_write.return_value.replicate_removed_principals.assert_not_called()

    def test_remove_non_member_principal_not_found(self):
        """A principal that exists tenant-wide but is not a member of this group returns 404."""
        response = self._remove(self.group_b.uuid, usernames="user_2")
        assert_problem_details_response_with(self, response, status.HTTP_404_NOT_FOUND)

    def test_remove_duplicate_usernames_deduplicated(self):
        """Duplicate identifiers in the query params are resolved to a distinct set and removed exactly once."""
        response = self._remove(self.group_a.uuid, usernames="user_1,user_1")

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(self.group_a.principals.filter(pk=self.user_1.pk).exists())
        removed = self.mock_dual_write.return_value.replicate_removed_principals.call_args.args[0]
        self.assertEqual(len(removed), 1)

    def test_remove_replication_failure_rolls_back_membership(self):
        """A replication failure inside atomic_block() rolls back the M2M membership change."""
        self.mock_dual_write.return_value.replicate_removed_principals.side_effect = Exception("replication failed")
        self.client.raise_request_exception = False

        response = self._remove(self.group_a.uuid, usernames="user_1")

        self.assertEqual(response.status_code, status.HTTP_500_INTERNAL_SERVER_ERROR)
        self.assertTrue(self.group_a.principals.filter(pk=self.user_1.pk).exists())

    def test_remove_system_group_rejected(self):
        """System groups cannot have principals removed."""
        group = Group.objects.create(name="sys", system=True, tenant=self.tenant)
        group.principals.add(self.user_1)

        response = self._remove(group.uuid, usernames="user_1")

        assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST, ProblemType.PROTECTED_OBJECT)
        self.assertTrue(group.principals.filter(pk=self.user_1.pk).exists())

    def test_remove_requires_write_permission(self):
        """Removing principals requires rbac_groups_write."""
        self.mock_check_access.return_value = False

        response = self._remove(self.group_a.uuid, usernames="user_1")

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")
        self.assertTrue(self.group_a.principals.filter(pk=self.user_1.pk).exists())


class GroupV2RemovePrincipalViewTest(GroupV2ViewTestBase):
    """Tests for removing a single principal from a group."""

    def _remove(self, group_uuid, principal_uuid):
        return self.client.delete(self._principal_detail_url(group_uuid, principal_uuid), **self.headers)

    def test_remove_principal(self):
        """A member principal is removed by UUID, without needing bulk query parameters.

        A 204 here (rather than the bulk route's 400 for missing query params) confirms the
        single-remove route is not swallowed by the bulk DELETE route.
        """
        response = self._remove(self.group_a.uuid, self.user_1.uuid)

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(self.group_a.principals.filter(pk=self.user_1.pk).exists())

        self.mock_dual_write.assert_called_once()
        self.assertEqual(self.mock_dual_write.call_args.args[1], ReplicationEventType.REMOVE_PRINCIPALS_FROM_GROUP)
        removed = self.mock_dual_write.return_value.replicate_removed_principals.call_args.args[0]
        self.assertEqual(removed, [self.user_1])

        log = AuditLog.objects.get(resource_type=AuditLog.GROUP_V2, action=AuditLog.REMOVE)
        self.assertEqual(log.secondary_resource_uuid, self.user_1.uuid)

    def test_remove_principal_not_a_member_not_found(self):
        """A principal that exists tenant-wide but is not a member of this group returns 404, not 500."""
        response = self._remove(self.group_b.uuid, self.service_account.uuid)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_remove_principal_unknown_uuid_not_found(self):
        """An unknown principal UUID returns 404."""
        response = self._remove(self.group_a.uuid, uuid.uuid4())

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_remove_principal_malformed_uuid_not_found(self):
        """A malformed UUID that still matches the route regex returns 404, not 500."""
        response = self._remove(self.group_a.uuid, "abc-def")

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_remove_principal_system_group_rejected(self):
        """System groups cannot have principals removed."""
        group = Group.objects.create(name="sys", system=True, tenant=self.tenant)
        group.principals.add(self.user_1)

        response = self._remove(group.uuid, self.user_1.uuid)

        assert_problem_details_response_with(self, response, status.HTTP_400_BAD_REQUEST, ProblemType.PROTECTED_OBJECT)
        self.assertTrue(group.principals.filter(pk=self.user_1.pk).exists())

    def test_remove_principal_requires_write_permission(self):
        """Removing a principal requires rbac_groups_write."""
        self.mock_check_access.return_value = False

        response = self._remove(self.group_a.uuid, self.user_1.uuid)

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.mock_check_access.call_args.kwargs["relation"], "rbac_groups_write")
        self.assertTrue(self.group_a.principals.filter(pk=self.user_1.pk).exists())

    def test_remove_principal_replication_failure_rolls_back_membership(self):
        """A replication failure inside atomic_block() rolls back the M2M membership change."""
        self.mock_dual_write.return_value.replicate_removed_principals.side_effect = Exception("replication failed")
        self.client.raise_request_exception = False

        response = self._remove(self.group_a.uuid, self.user_1.uuid)

        self.assertEqual(response.status_code, status.HTTP_500_INTERNAL_SERVER_ERROR)
        self.assertTrue(self.group_a.principals.filter(pk=self.user_1.pk).exists())


class GroupV2AccessPermissionTest(IdentityRequest):
    """Tests for GroupV2KesselAccessPermission relation selection."""

    def _request(self, method):
        return type("Request", (), {"method": method})()

    def test_missing_tenant_denied_even_for_self_access_query(self):
        """A request with no tenant is denied before the self-access exception is ever considered.

        This must fail closed without ever calling Kessel: a tenant-less request has no org resource
        ID to check access against, so has_permission must return False at that guard regardless of
        whether the query params would otherwise qualify for the self-access exception.
        """
        permission = GroupV2KesselAccessPermission()
        view = type("View", (), {"action": "list"})()
        user = type("User", (), {"username": "alice", "org_id": "org-id"})()
        request = type(
            "Request",
            (),
            {"user": user, "query_params": {"scope": "principal"}, "tenant": None, "method": "GET", "path": "/x"},
        )()

        self.assertFalse(permission.has_permission(request, view))

    def test_relation_for_actions(self):
        """Write actions require rbac_groups_write, everything else rbac_groups_read."""
        permission = GroupV2KesselAccessPermission()
        for action, method, relation in (
            ("list", "GET", "rbac_groups_read"),
            ("retrieve", "GET", "rbac_groups_read"),
            ("create", "POST", "rbac_groups_write"),
            ("update", "PUT", "rbac_groups_write"),
            ("destroy", "DELETE", "rbac_groups_write"),
            ("principals", "GET", "rbac_groups_read"),
            ("principals", "HEAD", "rbac_groups_read"),
            ("principals", "OPTIONS", "rbac_groups_read"),
            ("principals", "POST", "rbac_groups_write"),
            ("principals", "DELETE", "rbac_groups_write"),
            ("principals", "PUT", "rbac_groups_write"),
            ("principals", "PATCH", "rbac_groups_write"),
            ("principals", None, "rbac_groups_write"),
            ("remove_principal", "DELETE", "rbac_groups_write"),
            (None, "PATCH", "rbac_groups_write"),
        ):
            with self.subTest(action=action, method=method):
                view = type("View", (), {"action": action})()
                self.assertEqual(permission._get_relation(view, self._request(method)), relation)


class GroupV2SelfAccessRequestTest(IdentityRequest):
    """Tests for GroupV2KesselAccessPermission._is_self_access_request."""

    def _self_access_request(self, username, query_params):
        user = type("User", (), {"username": username})()
        return type("Request", (), {"user": user, "query_params": query_params})()

    def test_scope_principal_matches(self):
        """scope=principal qualifies, regardless of the username param."""
        permission = GroupV2KesselAccessPermission()
        request = self._self_access_request("alice", {"scope": "principal"})
        self.assertTrue(permission._is_self_access_request(request))

    def test_exact_username_match(self):
        """An exact, case-sensitive match of username to the requester's own username qualifies."""
        permission = GroupV2KesselAccessPermission()
        request = self._self_access_request("alice", {"username": "alice"})
        self.assertTrue(permission._is_self_access_request(request))

    def test_username_case_mismatch_does_not_match(self):
        """A differently-cased username does not qualify (V1 parity: case-sensitive)."""
        permission = GroupV2KesselAccessPermission()
        request = self._self_access_request("alice", {"username": "Alice"})
        self.assertFalse(permission._is_self_access_request(request))

    def test_username_wildcard_substring_does_not_match(self):
        """A wildcard/substring match on the requester's own username does not qualify."""
        permission = GroupV2KesselAccessPermission()
        request = self._self_access_request("alice", {"username": "alic*"})
        self.assertFalse(permission._is_self_access_request(request))

    def test_no_matching_query_params_does_not_match(self):
        """Query params unrelated to the two self-access shapes do not qualify."""
        permission = GroupV2KesselAccessPermission()
        request = self._self_access_request("alice", {"name": "foo"})
        self.assertFalse(permission._is_self_access_request(request))

    def test_blank_requester_username_fails_closed(self):
        """A request with no username on request.user (e.g. a service account identity) never qualifies."""
        permission = GroupV2KesselAccessPermission()
        for blank_username in (None, ""):
            with self.subTest(username=blank_username):
                request = self._self_access_request(blank_username, {"scope": "principal"})
                self.assertFalse(permission._is_self_access_request(request))


class GroupV2RouteGatingTest(IdentityRequest):
    """Tests for V2 route registration."""

    @override_settings(V2_APIS_ENABLED=False)
    def test_route_not_registered_when_v2_disabled(self):
        """The groups route is only served when V2 APIs are enabled."""
        reload(urls)
        clear_url_caches()
        try:
            response = self.client.get("/api/rbac/v2/groups/", **self.headers)
            self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

            response = self.client.get(f"/api/rbac/v2/groups/{uuid.uuid4()}/principals/", **self.headers)
            self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        finally:
            clear_url_caches()

    def test_groups_registered_in_v2_router(self):
        """The v2 router exposes the groups list and detail routes."""
        names = {pattern.name for pattern in v2_urls.ROUTER.urls}
        self.assertIn("groups-list", names)
        self.assertIn("groups-detail", names)
