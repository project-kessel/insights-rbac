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
"""Test the utils module."""

import uuid
from unittest import mock
from unittest.mock import Mock

import requests
from django.test import override_settings
from management.authorization.token_validator import ITSSOTokenValidator
from management.exceptions import InventoryAuthUnavailableError
from management.models import Access, Group, Permission, Policy, Principal, Role
from management.principal.view import VALID_PRINCIPAL_TYPE_VALUE
from management.utils import (
    access_for_principal,
    account_id_for_tenant,
    build_system_user_from_token,
    get_inventory_auth_metadata,
    get_principal,
    get_principal_for_auth,
    get_principal_from_request,
    groups_for_principal,
    is_valid_uuid,
    policies_for_principal,
    roles_for_principal,
    validate_and_get_key,
    validate_and_get_key_multi,
    validate_psk,
    value_to_list,
)
from rest_framework import serializers
from tests.identity_request import IdentityRequest
from tests.v2_util import get_or_create_test_permission

from api.models import Tenant, User

SERVICE_ACCOUNT_KEY = "service-account"


class UtilsTests(IdentityRequest):
    """Test the utils module."""

    def setUp(self):
        """Set up the utils tests."""
        super().setUp()

        # setup principal
        self.principal = Principal.objects.create(username="principalA", tenant=self.tenant)
        service_account_uuid = str(uuid.uuid4())
        self.service_account = Principal.objects.create(
            username=f"service-account-{service_account_uuid}",
            tenant=self.tenant,
            type=Principal.Types.SERVICE_ACCOUNT,
            service_account_id=service_account_uuid,
        )

        # setup data for the principal
        self.roleA = Role.objects.create(name="roleA", tenant=self.tenant)
        self.permission = get_or_create_test_permission("app:*:*")
        self.accessA = Access.objects.create(permission=self.permission, role=self.roleA, tenant=self.tenant)
        self.policyA = Policy.objects.create(name="policyA", tenant=self.tenant)
        self.policyA.roles.add(self.roleA)
        self.groupA = Group.objects.create(name="groupA", tenant=self.tenant)
        self.groupA.policies.add(self.policyA)
        self.groupA.principals.add(self.principal)

        # setup data the principal does not have access to
        self.roleB = Role.objects.create(name="roleB", tenant=self.tenant)
        self.accessB = Access.objects.create(permission=self.permission, role=self.roleB, tenant=self.tenant)
        self.policyB = Policy.objects.create(name="policyB", tenant=self.tenant)
        self.policyB.roles.add(self.roleB)
        self.groupB = Group.objects.create(name="groupB", tenant=self.tenant)
        self.groupB.policies.add(self.policyB)

        # setup default group/role which all tenant users
        # should inherit without explicit association
        self.default_role = Role.objects.create(
            name="default role", platform_default=True, system=True, tenant=self.tenant
        )
        self.default_access = Access.objects.create(
            permission=self.permission, role=self.default_role, tenant=self.tenant
        )
        self.default_policy = Policy.objects.create(name="default policy", system=True, tenant=self.tenant)
        self.default_policy.roles.add(self.default_role)
        self.default_group = Group.objects.create(
            name="default group", system=True, platform_default=True, tenant=self.tenant
        )
        self.default_group.policies.add(self.default_policy)

        # setup admin default group/role which all tenant admin users
        # should inherit without explicit association
        self.default_admin_role = Role.objects.create(
            name="default admin role", platform_default=False, system=True, tenant=self.tenant, admin_default=True
        )
        self.default_admin_access = Access.objects.create(
            permission=self.permission, role=self.default_admin_role, tenant=self.tenant
        )
        self.default_admin_policy = Policy.objects.create(name="default admin policy", system=True, tenant=self.tenant)
        self.default_admin_policy.roles.add(self.default_admin_role)
        self.default_admin_group = Group.objects.create(
            name="default admin access", system=True, platform_default=False, tenant=self.tenant, admin_default=True
        )
        self.default_admin_group.policies.add(self.default_admin_policy)

    def tearDown(self):
        """Tear down the utils tests."""
        Group.objects.all().delete()
        Principal.objects.all().delete()
        Policy.objects.all().delete()
        Role.objects.all().delete()
        Access.objects.all().delete()

        # Clear principal cache to avoid stale data between tests
        from management.utils import PRINCIPAL_CACHE

        PRINCIPAL_CACHE.delete_all_principals_for_tenant(self.tenant.org_id)

    def test_access_for_principal(self):
        """Test that we get the correct access for a principal."""
        kwargs = {"application": "app"}
        access = access_for_principal(self.principal, self.tenant, **kwargs)
        self.assertCountEqual(access, [self.accessA, self.default_access])

    def test_access_for_org_admin(self):
        """Test that an org admin has access to admin_default groups"""
        kwargs = {"application": "app", "is_org_admin": True}
        access = access_for_principal(self.principal, self.tenant, **kwargs)
        self.assertCountEqual(access, [self.accessA, self.default_access, self.default_admin_access])

    def test_access_for_non_org_admin(self):
        """Test that a non-(org admin) doesn't have access to admin_default groups"""
        kwargs = {"application": "app", "is_org_admin": False}
        access = access_for_principal(self.principal, self.tenant, **kwargs)
        self.assertCountEqual(access, [self.accessA, self.default_access])

    def test_groups_for_principal(self):
        """Test that we get the correct groups for a principal."""
        groups = groups_for_principal(self.principal, self.tenant)
        self.assertCountEqual(groups, [self.groupA, self.default_group])

    def test_groups_for_service_account(self):
        """Test that we get no default groups for a service account."""
        groups = groups_for_principal(self.service_account, self.tenant)
        self.assertCountEqual(groups, [])

    def test_groups_for_service_account_with_custom_group(self):
        """Test that we get the correct groups for a service account with a custom group."""
        group = Group.objects.create(name="custom group", tenant=self.tenant)
        group.principals.add(self.service_account)
        groups = groups_for_principal(self.service_account, self.tenant)
        self.assertCountEqual(groups, [group])

    def test_policies_for_principal(self):
        """Test that we get the correct groups for a principal."""
        policies = policies_for_principal(self.principal, self.tenant)
        self.assertCountEqual(policies, [self.policyA, self.default_policy])

    def test_roles_for_principal(self):
        """Test that we get the correct groups for a principal."""
        roles = roles_for_principal(self.principal, self.tenant)
        self.assertCountEqual(roles, [self.roleA, self.default_role])

    def test_account_number_from_tenant_name(self):
        """Test that we get the expected account number from a tenant name."""
        tenant = Tenant.objects.create(tenant_name="acct1234")
        self.assertEqual(account_id_for_tenant(tenant), "1234")

    @mock.patch("management.utils.verify_principal_with_proxy")
    def test_get_principal_created(self, mocked):
        """Test that when a user principal does not exist in the database, it gets created with user_id."""
        # Build a non existent user principal.
        user = User()
        user.username = "abcde"
        mocked.return_value = {
            "status_code": 200,
            "data": [{"username": "abcde", "user_id": "5840588", "is_org_admin": False}],
        }

        request = mock.Mock()
        request.user = user
        request.tenant = self.tenant
        request.query_params = {}

        # Attempt to fetch the principal from the database. Since it does not exist, it should create one.
        returned_principal = get_principal(username=user.username, request=request)

        # Assert that the returned principal has the correct user_id.
        self.assertEqual(returned_principal.user_id, "5840588")

        # Assert that the principal was properly created in the database with the BOP user_id.
        created_principal = Principal.objects.get(username=user.username)
        self.assertEqual(created_principal.type, "user")
        self.assertEqual(created_principal.username, user.username)
        self.assertEqual(created_principal.user_id, "5840588")

    @mock.patch("management.utils.verify_principal_with_proxy")
    def test_get_username_principal_not_service_account_validated(self, verify_principal_with_proxy: Mock):
        """Test that the username gets validated only when it is not a service account username."""
        # Create a database principal in order to make the function under test get it from the database, and to make
        # sure that we are calling the first "verify_principal_with_proxy" call and not the one in the exception
        # handling block.
        database_principal = Principal()
        database_principal.cross_account = False
        database_principal.tenant = self.tenant
        database_principal.type = "user"
        database_principal.username = "clearly-not-a-service-account-db"
        database_principal.user_id = "1234567890"
        database_principal.save()

        request = mock.Mock()
        request.tenant = self.tenant
        request.user.user_id = "1234567890"

        # Provide a realistic BOP response so the return value is used correctly when creating principals.
        verify_principal_with_proxy.return_value = {
            "status_code": 200,
            "data": [
                {"username": "clearly-not-another-service-account", "user_id": "9876543210", "is_org_admin": False}
            ],
        }

        # Call the function under test with the database principal's username and the "from_query" flag as "True", so
        # that we execute the "verify_principal_with_proxy" function from the "try" block, and not the "except" one.
        fetched_result = get_principal(username=database_principal.username, request=request, from_query=True)

        # Verify that the principal validation function got called.
        verify_principal_with_proxy.assert_called_with(
            username=database_principal.username, request=request, verify_principal=True
        )

        self.assertEqual(
            database_principal.uuid,
            fetched_result.uuid,
            "this flags that the fetched principal is not the one created to avoid executing the code in the"
            " exception handling block",
        )

        # Call the function under test again which should create the new principal, and run the
        # "verify_principal_with_proxy" method from the "except" block, and not from the "try" block.
        username = "clearly-not-another-service-account"

        created_result = get_principal(username=username, request=request, from_query=False)

        # Verify that the principal validation function got called.
        verify_principal_with_proxy.assert_called_with(username=username, request=request, verify_principal=True)

        self.assertNotEqual(
            database_principal.uuid,
            created_result.uuid,
            "this flags that the specified username is from the database principal created in the test, but in"
            "this case we were expecting a new principal to be created",
        )

        # Verify that the created principal has the user_id from the BOP response.
        self.assertEqual(created_result.user_id, "9876543210")

    def test_get_principal_service_account_created(self):
        """Test that when a service account principal does not exist in the database, it gets created."""
        client_id = uuid.uuid4()
        service_account_username = f"service-account-{client_id}"

        # Ensure the service account does not exist
        self.assertFalse(Principal.objects.filter(username=service_account_username, tenant=self.tenant).exists())

        request = mock.Mock()
        request.tenant = self.tenant
        request.query_params = {}

        # Attempt to fetch the service account principal from the database. Since it does not exist, it should create
        # one.
        get_principal(username=service_account_username, request=request)

        # Assert that the service account was properly created in the database.
        created_service_account = Principal.objects.get(username=service_account_username)
        self.assertEqual(created_service_account.service_account_id, str(client_id))
        self.assertEqual(created_service_account.type, "service-account")
        self.assertEqual(created_service_account.username, service_account_username)

    @mock.patch("management.utils.PRINCIPAL_CACHE")
    @mock.patch("management.models.Principal.objects.get")
    def test_get_principal_cache_hit(self, mock_principal_get, mock_cache):
        """Test that when there's a cache hit, the principal is fetched from the cache and Principal.objects.get is not called."""
        username = "cached_user"

        # Create a mock principal that will be returned from the cache.
        cached_principal = Principal.objects.create(username=username, tenant=self.tenant)

        # Mock the cache to return the principal —cache hit—.
        mock_cache.get_principal.return_value = cached_principal

        request = mock.Mock()
        request.tenant = self.tenant
        request.query_params = {}

        # Call the function under test.
        result = get_principal(username=username, request=request)

        # Verify that the cache was called with the correct parameters.
        mock_cache.get_principal.assert_called_once_with(self.tenant.org_id, username)

        # Verify that Principal.objects.get was NOT called —since we got a cache hit—.
        mock_principal_get.assert_not_called()

        # Verify that the returned principal is the one from the cache.
        self.assertEqual(result, cached_principal)
        self.assertEqual(result.username, username)

    @mock.patch("management.utils.PRINCIPAL_CACHE")
    def test_get_principal_cache_miss_and_cache(self, mock_cache):
        """Test that when there's a cache miss, the principal gets fetched from the database and then cached."""
        username = "database_user"

        # Create a principal in the database that will be fetched when cache misses.
        database_principal = Principal.objects.create(username=username, tenant=self.tenant)

        # Mock the cache to return None —cache miss—.
        mock_cache.get_principal.return_value = None

        request = mock.Mock()
        request.tenant = self.tenant
        request.query_params = {}

        # Call the function under test.
        result = get_principal(username=username, request=request)

        # Verify that the cache was called first to check for existing principal
        mock_cache.get_principal.assert_called_once_with(self.tenant.org_id, username)

        # Verify that the principal was cached after being fetched from the database.
        mock_cache.cache_principal.assert_called_once_with(org_id=self.tenant.org_id, principal=database_principal)

        # Verify that the returned principal is the one from the database
        self.assertEqual(result, database_principal)
        self.assertEqual(result.username, username)

    @mock.patch("management.utils.PRINCIPAL_CACHE")
    @mock.patch("management.utils.verify_principal_with_proxy")
    def test_get_principal_cache_miss_principal_created_and_cached(self, mock_verify_principal, mock_cache):
        """Test that when there's a cache miss and the principal doesn't exist in the database, it gets created and cached."""
        username = "new_user"

        # Ensure the principal does not exist in the database.
        self.assertFalse(Principal.objects.filter(username=username, tenant=self.tenant).exists())

        # Mock the cache to return None —cache miss—.
        mock_cache.get_principal.return_value = None

        # Mock the verify_principal_with_proxy to avoid external service calls.
        mock_verify_principal.return_value = {
            "status_code": 200,
            "data": [{"username": username, "user_id": "999001", "is_org_admin": False}],
        }

        request = mock.Mock()
        request.tenant = self.tenant
        request.query_params = {}

        # Call the function under test.
        result = get_principal(username=username, request=request)

        # Verify that the cache was called first to check for the existing principal.
        mock_cache.get_principal.assert_called_once_with(self.tenant.org_id, username)

        # Verify that the newly created principal was cached
        mock_cache.cache_principal.assert_called_once_with(org_id=self.tenant.org_id, principal=result)

        # Verify that the returned principal was created in the database
        self.assertEqual(result.username, username)
        self.assertEqual(result.tenant, self.tenant)
        self.assertEqual(result.type, "user")
        self.assertEqual(result.user_id, "999001")

        # Verify that the principal actually exists in the database
        created_principal = Principal.objects.get(username=username, tenant=self.tenant)
        self.assertEqual(created_principal, result)

    def test_get_principal_user_tenant_passed(self):
        """Test that user tenant is honored when it is passed to get principal."""
        username = "test_user"

        request = mock.Mock()
        request.tenant = self.tenant
        request.query_params = {}

        # create a different tenant and add a principal to it
        tenant = Tenant.objects.create(tenant_name="test_tenant", org_id="12345")
        Principal.objects.create(username=username, tenant=tenant)

        principal = get_principal(username=username, request=request, user_tenant=tenant)

        # Assert that the service account was properly created in the database.
        self.assertEqual(principal.username, username)

    def test_get_principal_from_request_created(self):
        """Test that when a principal does not exist in the database, it gets created with user_id from identity."""
        username = "abcde"

        request = mock.Mock()
        request.tenant = self.tenant
        request.user = User()
        request.user.username = username
        request.user.user_id = "52567473"
        request.query_params = {}

        # Attempt to fetch the principal from the database. Since it does not exist, it should create one.
        # When called without a username query param, verify_principal=False so BOP is not called;
        # user_id falls back to the identity header (request.user.user_id).
        principal = get_principal_from_request(request=request)

        # Assert that the returned principal has the correct username and user_id.
        self.assertEqual(principal.username, username)
        self.assertEqual(principal.user_id, "52567473")

        # Assert that the principal was properly created in the database with the identity header user_id.
        created_principal = Principal.objects.get(username=username)
        self.assertEqual(created_principal.type, "user")
        self.assertEqual(created_principal.username, username)
        self.assertEqual(created_principal.user_id, "52567473")

    @mock.patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "org_id": "100001",
                    "is_org_admin": False,
                    "is_internal": False,
                    "user_id": "52567473",
                    "username": "abcde",
                    "account_number": "1111111",
                    "is_active": True,
                }
            ],
        },
    )
    def test_get_principal_from_request_created_from_query(self, mock_request_principals):
        """Test that when a principal is looked up via query param, BOP is called with return_id and user_id is set."""
        username = "abcde"

        request = mock.Mock()
        request.tenant = self.tenant
        request.user = User()
        request.user.username = "other_user"
        request.user.org_id = self.tenant.org_id
        request.user.admin = True
        request.query_params = {"username": username}

        # Attempt to fetch the principal from the database via username query param.
        principal = get_principal_from_request(request=request)

        # Assert that the returned principal has the correct username and user_id.
        self.assertEqual(principal.username, username)
        self.assertEqual(principal.user_id, "52567473")

        # Assert that the principal was properly created in the database with BOP user_id.
        created_principal = Principal.objects.get(username=username)
        self.assertEqual(created_principal.type, "user")
        self.assertEqual(created_principal.username, username)
        self.assertEqual(created_principal.user_id, "52567473")
        mock_request_principals.assert_called_once()
        self.assertTrue(mock_request_principals.call_args.kwargs.get("options", {}).get("return_id"))

    @mock.patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "org_id": "100001",
                    "is_org_admin": False,
                    "is_internal": False,
                    "username": "abcde",
                    "account_number": "1111111",
                    "is_active": True,
                }
            ],
        },
    )
    def test_get_principal_from_request_no_cross_user_id_fallback(self, mock_request_principals):
        """Test that user_id from identity header is NOT assigned to a different user's principal."""
        username = "abcde"

        request = mock.Mock()
        request.tenant = self.tenant
        request.user = User()
        request.user.username = "other_user"
        request.user.user_id = "99999999"
        request.user.org_id = self.tenant.org_id
        request.user.admin = True
        request.query_params = {"username": username}

        # BOP returns the user but without user_id; the fallback must NOT use the requester's user_id.
        principal = get_principal_from_request(request=request)

        self.assertEqual(principal.username, username)
        self.assertIsNone(principal.user_id)

        created_principal = Principal.objects.get(username=username)
        self.assertIsNone(created_principal.user_id)

    @mock.patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "org_id": "100001",
                    "is_org_admin": False,
                    "is_internal": False,
                    "id": 52567473,
                    "username": "other_user",
                    "account_number": "1111111",
                    "is_active": True,
                }
            ],
        },
    )
    def test_get_principal_from_request_ignore_username_query_param(self, mock_request_principals):
        """Test that ignore_username_query_param=True ignores the username query parameter."""
        Principal.objects.create(username="other_user", tenant=self.tenant, user_id="other-uid")
        self.principal.user_id = "principal-a-uid"
        self.principal.save()

        request = mock.Mock()
        request.tenant = self.tenant
        request.user = User()
        request.user.username = self.principal.username
        request.query_params = {"username": "other_user"}

        result = get_principal_from_request(request=request, ignore_username_query_param=True)
        self.assertEqual(result.username, self.principal.username)
        mock_request_principals.assert_not_called()

    @mock.patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "org_id": "100001",
                    "is_org_admin": False,
                    "is_internal": False,
                    "id": 52567473,
                    "username": "other_user",
                    "account_number": "1111111",
                    "is_active": True,
                }
            ],
        },
    )
    def test_get_principal_for_auth_helper(self, mock_request_principals):
        """Test that get_principal_for_auth helper ignores the username query parameter."""
        Principal.objects.create(username="other_user", tenant=self.tenant, user_id="other-uid")
        self.principal.user_id = "principal-a-uid"
        self.principal.save()

        request = mock.Mock()
        request.tenant = self.tenant
        request.user = User()
        request.user.username = self.principal.username
        request.query_params = {"username": "other_user"}

        result = get_principal_for_auth(request)
        self.assertEqual(result.username, self.principal.username)
        mock_request_principals.assert_not_called()

    @mock.patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "org_id": "100001",
                    "is_org_admin": False,
                    "is_internal": False,
                    "id": 52567473,
                    "username": "other_user",
                    "account_number": "1111111",
                    "is_active": True,
                }
            ],
        },
    )
    def test_get_principal_from_request_default_uses_query_param(self, mock_request_principals):
        """Test that default behavior still uses the username query parameter."""
        Principal.objects.create(username="other_user", tenant=self.tenant, user_id="other-uid")

        request = mock.Mock()
        request.tenant = self.tenant
        request.user = User()
        request.user.username = self.principal.username
        request.user.admin = True
        request.query_params = {"username": "other_user"}

        result = get_principal_from_request(request=request)
        mock_request_principals.assert_called_once()
        self.assertEqual(result.username, "other_user")

    def test_validate_and_get_key_success(self):
        """Test we can validate the query param value."""
        query_key = "type"
        query_value = "service-account"
        params = {query_key: query_value}
        valid_values = ["user", "service-account"]
        default_value = "user"
        required = False
        result = validate_and_get_key(params, query_key, valid_values, default_value, required)

        self.assertEqual(result, query_value)

    def test_validate_and_get_key_invalid(self):
        """Test we get error with invalid query param value."""
        query_key = "type"
        query_value = "foo"
        params = {query_key: query_value}
        valid_values = ["user", "service-account"]
        default_value = "user"
        required = False
        with self.assertRaises(serializers.ValidationError) as assertion:
            validate_and_get_key(params, query_key, valid_values, default_value, required)

        expected_err = (
            f"{query_key} query parameter value '{query_value}' is invalid. {valid_values} are valid inputs."
        )
        self.assertEqual(assertion.exception.detail.get("detail"), expected_err)

    def test_validate_and_get_key_required_invalid(self):
        """Test we get error with missing required query parameter value."""
        query_key = "type"
        params = {}
        valid_values = ["user", "service-account"]
        required = True
        with self.assertRaises(serializers.ValidationError) as assertion:
            validate_and_get_key(params, query_key, valid_values, required=required)

        expected_err = f"Query parameter '{query_key}' is required."
        self.assertEqual(assertion.exception.detail.get("detail"), expected_err)

    def test_validate_and_get_key_required_success(self):
        """Test we get the default value if the mandatory parameter is not provided."""
        query_key = "type"
        params = {}
        valid_values = ["user", "service-account"]
        default_value = "user"
        required = True

        result = validate_and_get_key(params, query_key, valid_values, default_value=default_value, required=required)
        self.assertEqual(result, default_value)

    def test_validate_and_get_key_param_not_provided(self):
        """Test we get None if the optional parameter is not provided (without default value)."""
        query_key = "type"
        params = {}
        valid_values = ["user", "service-account"]
        required = False

        result = validate_and_get_key(params, query_key, valid_values, required=required)
        self.assertIsNone(result)

    def test_validate_and_get_key_param_default_value(self):
        """Test we get the default value if the optional parameter is not provided."""
        query_key = "type"
        params = {}
        valid_values = ["user", "service-account"]
        default_value = "user"
        required = False

        result = validate_and_get_key(params, query_key, valid_values, default_value=default_value, required=required)
        self.assertEqual(result, default_value)

        # The default value is used even if the query key is part of the request
        # for example /principals/?type=
        params = {query_key: ""}

        result = validate_and_get_key(params, query_key, valid_values, default_value=default_value, required=required)
        self.assertEqual(result, default_value)

    def test_validate_and_get_key_param_invalid_type_query_param(self):
        """
        Test we get error with missing required query parameter value
        as strings for 'type' query param which values are class instances.
        """
        query_key = "type"
        query_value = "foo"
        params = {query_key: query_value}
        valid_values = VALID_PRINCIPAL_TYPE_VALUE
        default_value = "user"
        required = False
        with self.assertRaises(serializers.ValidationError) as assertion:
            validate_and_get_key(params, query_key, valid_values, default_value, required)

        expected_err = (
            f"type query parameter value 'foo' is invalid. {[str(v) for v in valid_values]} are valid inputs."
        )
        self.assertEqual(assertion.exception.detail.get("detail"), expected_err)

    def test_validate_and_get_key_multi_success(self):
        """Test we can validate comma-separated query param values."""
        params = {"type": "standard,ungrouped-hosts"}
        valid_values = ["standard", "ungrouped-hosts", "root", "default", "all"]
        result = validate_and_get_key_multi(params, "type", valid_values, default_value="all")
        self.assertEqual(result, ["standard", "ungrouped-hosts"])

    def test_validate_and_get_key_multi_single_value(self):
        """Test multi-value validator works with a single value."""
        params = {"type": "standard"}
        valid_values = ["standard", "ungrouped-hosts", "all"]
        result = validate_and_get_key_multi(params, "type", valid_values, default_value="all")
        self.assertEqual(result, ["standard"])

    def test_validate_and_get_key_multi_whitespace_and_case(self):
        """Test multi-value validator strips whitespace and lowercases."""
        params = {"type": " Standard , UNGROUPED-HOSTS "}
        valid_values = ["standard", "ungrouped-hosts", "all"]
        result = validate_and_get_key_multi(params, "type", valid_values, default_value="all")
        self.assertEqual(result, ["standard", "ungrouped-hosts"])

    def test_validate_and_get_key_multi_invalid(self):
        """Test multi-value validator raises on invalid value."""
        params = {"type": "standard,invalid"}
        valid_values = ["standard", "ungrouped-hosts", "all"]
        with self.assertRaises(serializers.ValidationError) as assertion:
            validate_and_get_key_multi(params, "type", valid_values, default_value="all")
        message = str(assertion.exception.detail.get("detail"))
        self.assertIn("invalid", message)
        self.assertIn("Allowed values", message)

    def test_validate_and_get_key_multi_default(self):
        """Test multi-value validator returns default when param is absent."""
        params = {}
        valid_values = ["standard", "ungrouped-hosts", "all"]
        result = validate_and_get_key_multi(params, "type", valid_values, default_value="all")
        self.assertEqual(result, ["all"])

    def test_is_valid_uuid(self):
        """Test boolean UUID method check"""
        self.assertEqual(is_valid_uuid("0195f781-8363-7a02-8f1e-93ff24f14936"), True)
        self.assertEqual(is_valid_uuid("foo"), False)
        self.assertEqual(is_valid_uuid(""), False)
        self.assertEqual(is_valid_uuid([]), False)
        self.assertEqual(is_valid_uuid(["0195f781-8363-7a02-8f1e-93ff24f14936"]), False)
        self.assertEqual(is_valid_uuid(None), False)
        self.assertEqual(is_valid_uuid(True), False)

    def test_value_to_list(self):
        """Test returning value to a list"""
        self.assertEqual(value_to_list(1), [1])
        self.assertEqual(value_to_list("foo"), ["foo"])
        self.assertEqual(value_to_list(True), [True])
        self.assertEqual(value_to_list([1]), [1])
        self.assertEqual(value_to_list(["foo"]), ["foo"])
        self.assertEqual(value_to_list([True]), [True])


@override_settings(
    SYSTEM_USERS={"test-system-user": {"admin": True, "is_service_account": True, "allow_any_org": True}}
)
class SystemUserFromTokenTests(IdentityRequest):
    """Test the build_system_user_from_token functionality."""

    def setUp(self):
        """Set up the build_system_user_from_token tests."""
        super().setUp()
        self.test_user_id = "test-system-user"
        self.test_account = "1111111"
        self.test_org_id = "12345"
        self.test_request_org_id = "54321"

    def _create_mock_user(self, username=None):
        """Create a mock user."""
        mock_user = User()
        mock_user.user_id = self.test_user_id
        mock_user.account = self.test_account
        mock_user.org_id = self.test_org_id
        if username:
            mock_user.username = username
        return mock_user

    def _create_mock_request(self):
        """Create a mock request."""
        request = mock.Mock()
        request.META = {
            "HTTP_X_RH_RBAC_ORG_ID": self.test_request_org_id,
            "HTTP_X_RH_RBAC_ACCOUNT": self.test_request_org_id,
        }
        return request

    def _assert_system_user_fields(self, result_user, expected_username):
        """Assert that the system user fields are set correctly."""
        self.assertIsNotNone(result_user)
        self.assertEqual(result_user.username, expected_username)
        self.assertEqual(result_user.user_id, self.test_user_id)
        self.assertEqual(result_user.org_id, self.test_request_org_id)
        self.assertEqual(result_user.account, self.test_request_org_id)
        self.assertTrue(result_user.system)
        self.assertTrue(result_user.admin)
        self.assertTrue(result_user.is_service_account)

    @mock.patch.object(ITSSOTokenValidator, "get_user_from_bearer_token")
    def test_build_system_user_from_token(self, mock_get_user):
        """Test that fields are set when building a system user from token."""
        mock_user = self._create_mock_user()
        mock_get_user.return_value = mock_user
        request = self._create_mock_request()

        token_validator = ITSSOTokenValidator()
        result_user = build_system_user_from_token(request, token_validator)

        self._assert_system_user_fields(result_user, self.test_user_id)

    @mock.patch.object(ITSSOTokenValidator, "get_user_from_bearer_token")
    def test_build_system_user_from_token_username(self, mock_get_user):
        """Test that the username is not overwritten when already set."""
        existing_username = "foo"
        mock_user = self._create_mock_user(username=existing_username)
        mock_get_user.return_value = mock_user
        request = self._create_mock_request()

        token_validator = ITSSOTokenValidator()
        result_user = build_system_user_from_token(request, token_validator)

        self._assert_system_user_fields(result_user, existing_username)


class ValidatePskTests(IdentityRequest):
    """Test validate_psk uses constant-time comparison."""

    PSK_CONFIG = {
        "test-client": {"secret": "primary-secret-value", "alt-secret": "alt-secret-value"},
        "no-alt-client": {"secret": "only-primary"},
    }

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_valid_primary_key(self):
        """Test that a valid primary PSK returns True."""
        self.assertTrue(validate_psk("primary-secret-value", "test-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_valid_alt_key(self):
        """Test that a valid alt PSK returns True."""
        self.assertTrue(validate_psk("alt-secret-value", "test-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_invalid_key(self):
        """Test that an invalid PSK returns False."""
        self.assertFalse(validate_psk("wrong-secret", "test-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_unknown_client_id(self):
        """Test that an unknown client_id returns False."""
        self.assertFalse(validate_psk("primary-secret-value", "unknown-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_none_psk(self):
        """Test that None PSK does not raise and returns False."""
        self.assertFalse(validate_psk(None, "test-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_none_primary_key_in_config(self):
        """Test that missing secret in config does not raise."""
        config_with_none = {"partial-client": {}}
        with override_settings(SERVICE_PSKS=config_with_none):
            self.assertFalse(validate_psk("some-psk", "partial-client"))

    @override_settings(SERVICE_PSKS={})
    def test_empty_psks_config(self):
        """Test that empty SERVICE_PSKS returns False."""
        self.assertFalse(validate_psk("any-value", "any-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_no_alt_secret_valid_primary(self):
        """Test client with only primary secret, no alt-secret key."""
        self.assertTrue(validate_psk("only-primary", "no-alt-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_no_alt_secret_wrong_psk(self):
        """Test client with only primary secret rejects wrong PSK."""
        self.assertFalse(validate_psk("wrong", "no-alt-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_empty_string_psk(self):
        """Test that empty string PSK does not match real secrets."""
        self.assertFalse(validate_psk("", "test-client"))
        self.assertFalse(validate_psk("", "unknown-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_non_ascii_psk(self):
        """Test that non-ASCII PSK is rejected, not a TypeError."""
        self.assertFalse(validate_psk("\u00e9\u00e8\u00ea", "test-client"))
        self.assertFalse(validate_psk("\U0001f600", "test-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_valid_psk_wrong_client_id(self):
        """PSK valid for one client must not authenticate a different client."""
        self.assertFalse(validate_psk("primary-secret-value", "no-alt-client"))

    @override_settings(SERVICE_PSKS={"test-client": {"secret": "", "alt-secret": "real-key"}})
    def test_empty_string_secret_in_config(self):
        """Empty string secret in config should not match empty PSK."""
        self.assertTrue(validate_psk("real-key", "test-client"))
        self.assertFalse(validate_psk("", "test-client"))

    @override_settings(SERVICE_PSKS=PSK_CONFIG)
    def test_psk_type_mismatch_triggers_type_error(self):
        """Verify that TypeError (e.g. bytes vs str) is caught and returns False."""
        with (
            mock.patch(
                "management.utils.hmac.compare_digest",
                side_effect=TypeError("type mismatch"),
            ),
            mock.patch("management.utils.logger.warning") as warning,
        ):
            self.assertFalse(validate_psk("some-psk", "test-client"))
        warning.assert_called_once()


class InventoryAuthTimeoutAdapterTests(IdentityRequest):
    """Test _InventoryAuthTimeoutAdapter applies bounded timeouts correctly."""

    def setUp(self):
        """Set up test data."""
        super().setUp()
        from management.utils import _InventoryAuthTimeoutAdapter

        self.adapter = _InventoryAuthTimeoutAdapter()

    @mock.patch("requests.adapters.HTTPAdapter.send")
    def test_applies_timeout_when_none_supplied(self, mock_super_send):
        """Adapter injects bounded timeout when no timeout is supplied."""
        mock_super_send.return_value = Mock()
        self.adapter.send(Mock())
        _, kwargs = mock_super_send.call_args
        self.assertEqual(kwargs["timeout"], (5, 10))

    @mock.patch("requests.adapters.HTTPAdapter.send")
    def test_overrides_explicit_timeout_none(self, mock_super_send):
        """Adapter replaces an explicit timeout=None with the bounded timeout tuple."""
        mock_super_send.return_value = Mock()
        self.adapter.send(Mock(), timeout=None)
        _, kwargs = mock_super_send.call_args
        self.assertEqual(kwargs["timeout"], (5, 10))

    @mock.patch("requests.adapters.HTTPAdapter.send")
    def test_preserves_caller_timeout(self, mock_super_send):
        """Adapter does not override a caller-supplied non-None timeout."""
        mock_super_send.return_value = Mock()
        self.adapter.send(Mock(), timeout=30)
        _, kwargs = mock_super_send.call_args
        self.assertEqual(kwargs["timeout"], 30)


class GetInventoryAuthMetadataTests(IdentityRequest):
    """Test get_inventory_auth_metadata builds/fails auth metadata correctly."""

    @override_settings(EPH_ENV=False)
    @mock.patch("management.utils.inventory_auth_credentials")
    def test_returns_empty_metadata_when_credentials_not_configured(self, mock_credentials):
        """Test that no credentials configured means unauthenticated (local/non-ephemeral)."""
        mock_credentials._client_id = ""
        mock_credentials._client_secret = ""
        mock_credentials.client_id = ""
        mock_credentials.client_secret = ""
        self.assertEqual(get_inventory_auth_metadata(), [])

    @override_settings(EPH_ENV=True, INVENTORY_API_TOKEN_URL="http://keycloak/token")
    @mock.patch("management.utils.inventory_auth_credentials")
    @mock.patch("management.utils._build_inventory_auth_credentials")
    @mock.patch("management.inventory_ephemeral_sa.ensure_ephemeral_inventory_sa")
    def test_ephemeral_bootstraps_credentials_in_flight(self, mock_ensure, mock_build, mock_credentials):
        """First ephemeral call has no Vault creds — resolve Keycloak SA in-process."""
        mock_credentials._client_id = ""
        mock_credentials._client_secret = ""
        mock_credentials.client_id = ""
        mock_credentials.client_secret = ""
        mock_ensure.return_value = ("rbac-inventory-api", "secret")
        new_credentials = Mock()
        new_credentials._client_id = "rbac-inventory-api"
        new_credentials._client_secret = "secret"
        new_credentials.get_token.return_value = Mock(access_token="the-token")
        mock_build.return_value = new_credentials
        self.assertEqual(get_inventory_auth_metadata(), [("authorization", "Bearer the-token")])
        mock_ensure.assert_called_once()
        mock_build.assert_called_once_with("rbac-inventory-api", "secret")

    @override_settings(EPH_ENV=True)
    @mock.patch("management.utils.inventory_auth_credentials")
    @mock.patch(
        "management.inventory_ephemeral_sa.ensure_ephemeral_inventory_sa",
        side_effect=RuntimeError("keycloak down"),
    )
    def test_ephemeral_bootstrap_failure_raises(self, mock_ensure, mock_credentials):
        """Ephemeral must not fall back to empty Bearer when Keycloak bootstrap fails."""
        from management.exceptions import InventoryAuthUnavailableError

        mock_credentials._client_id = ""
        mock_credentials._client_secret = ""
        mock_credentials.client_id = ""
        mock_credentials.client_secret = ""
        with self.assertRaises(InventoryAuthUnavailableError):
            get_inventory_auth_metadata()

    @mock.patch("management.utils.inventory_auth_credentials")
    def test_returns_bearer_metadata_when_token_fetched(self, mock_credentials):
        """Test that a fetched token is wrapped as gRPC bearer metadata."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.return_value = Mock(access_token="the-token")
        self.assertEqual(get_inventory_auth_metadata(), [("authorization", "Bearer the-token")])

    @mock.patch("management.utils.inventory_auth_credentials")
    def test_raises_when_token_fetch_fails(self, mock_credentials):
        """Test that a failed token fetch raises instead of silently returning unauthenticated metadata."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.side_effect = Exception("SSO unreachable")
        with self.assertRaises(Exception):
            get_inventory_auth_metadata()

    @mock.patch("management.utils.time.sleep")
    @mock.patch("management.utils.inventory_auth_credentials")
    def test_wraps_transient_token_fetch_failure(self, mock_credentials, mock_sleep):
        """Transient OAuth connection failures become a service-unavailable domain error."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.side_effect = requests.exceptions.ConnectionError("SSO reset connection")

        with self.assertRaises(InventoryAuthUnavailableError) as context:
            get_inventory_auth_metadata()

        self.assertIsInstance(context.exception.__cause__, requests.exceptions.ConnectionError)

    @mock.patch("management.utils.time.sleep")
    @mock.patch("management.utils.inventory_auth_token_retries_total")
    @mock.patch("management.utils.inventory_auth_credentials")
    def test_retries_transient_token_fetch_failure(self, mock_credentials, mock_retries, mock_sleep):
        """Transient token connection failures are retried and can recover."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.side_effect = [
            requests.exceptions.ConnectionError("SSO reset connection"),
            Mock(access_token="the-token"),
        ]

        self.assertEqual(get_inventory_auth_metadata(), [("authorization", "Bearer the-token")])
        self.assertEqual(mock_credentials.get_token.call_count, 2)
        mock_retries.inc.assert_called_once_with()
        mock_sleep.assert_called_once_with(0.25)
        mock_credentials._session.close.assert_called_once_with()

    @mock.patch("management.utils.time.sleep")
    @mock.patch("management.utils.inventory_auth_token_failures_total")
    @mock.patch("management.utils.inventory_auth_credentials")
    def test_exhausts_transient_token_fetch_retries(self, mock_credentials, mock_failures, mock_sleep):
        """Exhausted token connection retries preserve the service-unavailable error."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        error = requests.exceptions.ConnectionError("SSO reset connection")
        mock_credentials.get_token.side_effect = [error, error, error]

        with self.assertRaises(InventoryAuthUnavailableError):
            get_inventory_auth_metadata()

        self.assertEqual(mock_credentials.get_token.call_count, 3)
        self.assertEqual(mock_credentials._session.close.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 2)
        mock_failures.inc.assert_called_once_with()

    @mock.patch("management.utils.inventory_auth_credentials")
    def test_wraps_http_error_as_unavailable(self, mock_credentials):
        """HTTPError (e.g. SSO returns 503) is wrapped as InventoryAuthUnavailableError."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.side_effect = requests.exceptions.HTTPError("503 Server Error")

        with self.assertRaises(InventoryAuthUnavailableError) as context:
            get_inventory_auth_metadata()

        self.assertIsInstance(context.exception.__cause__, requests.exceptions.HTTPError)

    @mock.patch("management.utils.inventory_auth_credentials")
    def test_wraps_ssl_error_as_unavailable(self, mock_credentials):
        """SSLError during token fetch is wrapped as InventoryAuthUnavailableError."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.side_effect = requests.exceptions.SSLError("SSL handshake failed")

        with self.assertRaises(InventoryAuthUnavailableError) as context:
            get_inventory_auth_metadata()

        self.assertIsInstance(context.exception.__cause__, requests.exceptions.SSLError)

    @override_settings(INVENTORY_API_TOKEN_URL="https://user:pass@sso.example.com/token")
    @mock.patch("management.utils.inventory_auth_credentials")
    def test_logs_hostname_not_netloc(self, mock_credentials):
        """Log message must use .hostname (no userinfo) instead of .netloc."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.side_effect = requests.exceptions.ConnectionError("down")

        with self.assertRaises(InventoryAuthUnavailableError):
            with mock.patch("management.utils.logger") as mock_logger:
                get_inventory_auth_metadata()
                # The warning call should log hostname ("sso.example.com"), never netloc ("user:pass@sso.example.com")
                args = mock_logger.warning.call_args[0]
                self.assertEqual(args[1], "sso.example.com")

    @mock.patch("management.utils.inventory_auth_credentials")
    def test_raises_when_access_token_missing(self, mock_credentials):
        """Test that a token response without an access_token raises instead of sending 'Bearer None'."""
        mock_credentials._client_id = "client-id"
        mock_credentials._client_secret = "client-secret"
        mock_credentials.get_token.return_value = Mock(access_token=None)
        with self.assertRaises(RuntimeError):
            get_inventory_auth_metadata()
