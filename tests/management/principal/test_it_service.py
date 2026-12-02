#
# Copyright 2024 Red Hat, Inc.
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
"""Test the principal model."""

import typing
import uuid
from unittest import mock

import requests
from django.conf import settings
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from management.group.model import Group
from management.principal.it_service import (
    ITService,
    IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT,
    IT_KEY_SERVICE_ACCOUNT_TYPE,
    UnexpectedStatusCodeFromITError,
)
from management.principal.it_service_mocks import (
    MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
    generate_it_service_accounts,
)
from management.principal.model import Principal
from rest_framework import serializers, status
from tests.identity_request import IdentityRequest
from tests.logging_util import enable_logging

from api.models import Tenant, User

# IT path to fetch the service accounts.
IT_PATH_GET_SERVICE_ACCOUNTS = "/service_accounts/v1"

# Keys for the "options" dictionary. The "options" dictionary represents the query parameters passed by the calling
# client.
SERVICE_ACCOUNT_DESCRIPTION_KEY = "service_account_description"
SERVICE_ACCOUNT_NAME_KEY = "service_account_name"


class ITServiceTests(IdentityRequest):
    """Test the IT service class"""

    def setUp(self):
        # Set up some settings so that the class builds IT's URL.
        settings.IT_SERVICE_HOST = "localhost"
        settings.IT_SERVICE_BASE_PATH = "/"
        settings.IT_SERVICE_PORT = "999"
        settings.IT_SERVICE_PROTOCOL_SCHEME = "http"
        settings.IT_SERVICE_TIMEOUT_SECONDS = 10

        self.it_service = ITService()

    def test_it_service_singleton(self):
        """Test that the IT Service class only gets instantiated once."""
        class_instances = [
            ITService(),
            ITService(),
            ITService(),
            ITService(),
            ITService(),
        ]

        for instance in class_instances:
            self.assertEqual(
                self.it_service,
                instance,
                "no new instances of the IT service class should have been created since it is supposed to be a singleton",
            )

    def _create_mock_it_service_accounts(self, number: int) -> list[dict[str, typing.Any]]:
        """Create mock service accounts as returned by IT.

        Every other account is a service access token, so that the callers which fetch accounts from IT exercise
        both shapes on every fetch path without needing a separate test each. Alternating by index rather than
        randomising keeps the mix predictable for callers which only request a slice of the accounts.
        """
        service_accounts: list[dict] = []
        for i in range(number):
            client_id = str(uuid.uuid4())

            service_account = {
                "clientId": client_id,
                "name": f"name-{client_id}",
                "description": f"description-{client_id}",
                "createdBy": f"createdBy-{client_id}",
                "createdAt": f"createdAt-{client_id}",
            }

            # Note IT's "type" key holds the service account type, and is unrelated to the "type" RBAC returns, which stays
            # "service-account" for both shapes. IT leaves these keys out for regular service accounts.
            if i % 2 == 0:
                service_account[IT_KEY_SERVICE_ACCOUNT_TYPE] = MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN
                service_account[IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT] = 1713876532 + i

            service_accounts.append(service_account)

        return service_accounts

    def _create_database_service_account_principals(self, tenant: Tenant, number: int) -> list[Principal]:
        """Create service account principals in the database"""
        created_service_account_principals: list[Principal] = []
        for i in range(number):
            client_id = str(uuid.uuid4())
            created_service_account_principals.append(
                Principal.objects.create(
                    username=f"service-account-{client_id}",
                    service_account_id=client_id,
                    type=Principal.Types.SERVICE_ACCOUNT,
                    tenant=tenant,
                )
            )

        return created_service_account_principals

    def _create_database_service_account_principals_two_tenants(self) -> (list[Principal], list[Principal]):
        """Create service account principals with the "self.tenant" and a new tenant"""
        # Create the service accounts we expect to work with throughout the test.
        tenant_one_service_account_number = 5
        tenant_one_service_accounts = self._create_database_service_account_principals(
            tenant=self.tenant, number=tenant_one_service_account_number
        )

        # Create another tenant and associate some service accounts to it, to make sure that the function under test
        # only fetches the ones associated with the above user.
        another_tenant = Tenant()
        another_tenant.account_id = "12345-another-account-id"
        another_tenant.org_id = "12345-another-org-id"
        another_tenant.tenant_name = "another tenant"
        another_tenant.save()

        tenant_another_service_accounts_number = 7
        tenant_two_service_accounts = self._create_database_service_account_principals(
            tenant=another_tenant, number=tenant_another_service_accounts_number
        )

        return tenant_one_service_accounts, tenant_two_service_accounts

    def _create_two_rbac_groups_with_service_accounts(self) -> (Group, Group):
        """Create two RBAC groups with two and three service associated accounts respectively."""
        tenant_one_service_accounts, _ = self._create_database_service_account_principals_two_tenants()
        self.assertEqual(
            5,
            len(tenant_one_service_accounts),
            "unexpected number of service accounts created",
        )

        # Create a group which will hold the service accounts we are going to perform assertions with.
        group_a: Group = Group.objects.create(name="group_a", tenant=self.tenant)

        group_a.principals.add(tenant_one_service_accounts[0])
        group_a.principals.add(tenant_one_service_accounts[1])
        group_a.save()

        # Create another group to double-check that service accounts do not get mixed.
        group_b: Group = Group.objects.create(name="group_b", tenant=self.tenant)
        group_b.principals.add(tenant_one_service_accounts[2])
        group_b.principals.add(tenant_one_service_accounts[3])
        group_b.principals.add(tenant_one_service_accounts[4])
        group_b.save()

        return group_a, group_b

    def _assert_created_sa_and_result_are_same(
        self, created_database_sa_principals: list[Principal], function_result: list[dict]
    ) -> None:
        """Assert that the returned representation of service accounts matches the Principals found in the database.

        This verifies the output of, e.g., get_service_accounts.

        The assertions make sure that the returned results from the function actually match the created service
        account principals in the test.
        """

        # Make it easier to find the service accounts by their client ID.
        result_sas_by_client_id: dict[str[dict, str]] = {}
        for sa in function_result:
            result_sas_by_client_id[sa["clientId"]] = sa

        # Assert that the only service accounts in the result are the ones from the tenant associated to the user
        # that was passed to the function under test.
        for sa_principal in created_database_sa_principals:
            sa = result_sas_by_client_id.get(sa_principal.service_account_id)
            if not sa:
                self.fail(
                    f"the service account principal {sa_principal} was not found in the resulting list of service"
                    f" accounts {result_sas_by_client_id}"
                )

            self.assertEqual(
                sa_principal.service_account_id,
                sa["clientId"],
                "the mocked service account's client ID should be the service account principal's ID",
            )

            self.assertEqual(
                f"{sa_principal.service_account_id}-name",
                sa["name"],
                "the mocked service account's name is unexpected",
            )

            self.assertEqual(
                f"{sa_principal.service_account_id}-description",
                sa["description"],
                "the mocked service account's description is unexpected",
            )

            self.assertEqual(
                sa_principal.username,
                sa["owner"],
                'the mocked service account\'s "owner" field is unexpected',
            )

        self.assertEqual(
            True,
            "time_created" in sa,
            'the mocked service account does not have the expected "time_created" field',
        )

        self.assertEqual(
            Principal.Types.SERVICE_ACCOUNT,
            sa["type"],
            "the mocked service account does not have the expected type",
        )

    def _assert_IT_to_RBAC_model_transformations(
        self, it_service_accounts: list[dict[str, typing.Any]], rbac_service_accounts: list[dict[str, typing.Any]]
    ) -> None:
        """Assert that the service accounts coming from IT were correctly transformed into our model"""
        # Rearrange RBAC's service accounts by client ID for an easier search later on.
        rbac_service_accounts_by_cid: dict[str, dict[str, str]] = {}
        for rbac_sa in rbac_service_accounts:
            rbac_sa_cid = rbac_sa.get("clientId")
            if not rbac_sa_cid:
                self.fail(f'the transformed service account does not have the "clientId" property: {rbac_sa}')

            rbac_service_accounts_by_cid[rbac_sa_cid] = rbac_sa

        # Make all the assertions for the contents.
        for it_sa in it_service_accounts:
            client_id = it_sa.get("clientId")
            if not client_id:
                self.fail(f'the IT service account dictionary does not have the "clientId" property: {it_sa}')

            rbac_sa = rbac_service_accounts_by_cid.get(client_id)
            if not rbac_sa:
                self.fail(
                    f"the transformed RBAC service accounts do not contain a service account with client ID"
                    f' "{client_id}". RBAC service accounts: {rbac_service_accounts_by_cid}'
                )

            # Assert that the client IDs are the same.
            rbac_sa_client_id = rbac_sa.get("clientId")
            if not rbac_sa_client_id:
                self.fail(f'the transformed RBAC service account does not contain the "clientId" property: {rbac_sa}')

            self.assertEqual(rbac_sa_client_id, client_id, "the client IDs for the RBAC and IT models do not match")

            # Assert that the names are the same.
            rbac_sa_name = rbac_sa.get("name")
            if not rbac_sa_name:
                self.fail(f'the transformed RBAC service account does not contain the "name" property: {rbac_sa}')

            it_sa_name = it_sa.get("name")
            if not it_sa_name:
                self.fail(f'the IT service account does not contain the "name" property: {it_sa}')

            self.assertEqual(rbac_sa_name, it_sa_name, "the names for the RBAC and IT models do not match")

            # Assert that the descriptions are the same.
            rbac_sa_description = rbac_sa.get("description")
            if not rbac_sa_description:
                self.fail(
                    f'the transformed RBAC service account does not contain the "description" property: {rbac_sa}'
                )

            it_sa_description = it_sa.get("description")
            if not it_sa_description:
                self.fail(f'the IT service account does not contain the "description" property: {it_sa}')

            self.assertEqual(
                rbac_sa_description, it_sa_description, "the descriptions for the RBAC and IT models do not match"
            )

            # Assert that the created by fields are the same.
            rbac_sa_created_by = rbac_sa.get("owner")
            if not rbac_sa_created_by:
                self.fail(f'the transformed RBAC service account does not contain the "owner" property: {rbac_sa}')

            it_sa_created_by = it_sa.get("createdBy")
            if not it_sa_created_by:
                self.fail(f'the IT service account does not contain the "createdBy" property: {it_sa}')

            self.assertEqual(
                rbac_sa_created_by,
                it_sa_created_by,
                "the owner and created by fields for the RBAC and IT models do not match",
            )

            # Assert that the created at fields are the same.
            rbac_sa_created_at = rbac_sa.get("time_created")
            if not rbac_sa_created_at:
                self.fail(
                    f'the transformed RBAC service account does not contain the "time_created" property: {rbac_sa}'
                )

            it_sa_created_at = it_sa.get("createdAt")
            if not it_sa_created_at:
                self.fail(f'the IT service account does not contain the "createdBy" property: {it_sa}')

            self.assertEqual(
                rbac_sa_created_at,
                it_sa_created_at,
                "the time created and created at fields for the RBAC and IT models do not match",
            )

            # Assert that the service access token attributes survived the round trip. The mapping rules
            # themselves are covered by the transformation tests; what this guards is that the fetching,
            # pagination and client ID filtering in between do not drop the fields on their way back out.
            it_sa_mode = it_sa.get(IT_KEY_SERVICE_ACCOUNT_TYPE)
            if it_sa_mode:
                self.assertEqual(
                    it_sa_mode,
                    rbac_sa.get("service_account_type"),
                    "the service_account_type for the RBAC and IT models do not match",
                )

                self.assertEqual(
                    it_sa.get(IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT),
                    rbac_sa.get("time_expires"),
                    "the time expires and expiration fields for the RBAC and IT models do not match",
                )
            else:
                self.assertNotIn(
                    "service_account_type",
                    rbac_sa,
                    "a service account which IT did not flag should come back without the service_account_type key",
                )

                self.assertNotIn(
                    "time_expires",
                    rbac_sa,
                    "a service account which IT did not flag should come back without the time expires key",
                )

    def _assert_service_account_call(
        self, call, client_ids_assert: typing.Callable[[list[str]], None], *args, **kwargs
    ):
        # This must be checked using client_ids_condition.
        assert kwargs.get("params", {}).get("clientId") is None

        self.assertEqual(call.args, args, "Incorrect positional arguments for call.")

        call_kwargs: dict[str, typing.Any] = dict(call.kwargs)
        call_params: dict[str, typing.Any] = dict(call.kwargs.get("params", {}))

        call_client_ids = call_params.pop("clientId", [])
        call_kwargs["params"] = call_params

        self.assertLessEqual(len(call_client_ids), 1, "IT only supports requesting a single client ID.")

        client_ids_assert(call_client_ids)
        self.assertEqual(kwargs, call_kwargs, "Incorrect keyword arguments for call.")

    class FakeIT:
        _service_accounts: list[dict]

        def __init__(self, service_accounts: list[dict]):
            self._service_accounts = list(service_accounts)

        def get(self, *args, **kwargs) -> mock.Mock:
            first = kwargs["params"]["first"]
            max = kwargs["params"]["max"]

            filtered: list[dict]

            raw_client_ids = kwargs["params"].get("clientId", [])

            if raw_client_ids:
                if len(raw_client_ids) > 1:
                    raise ValueError(f"Only a single clientId is supported, but got: {raw_client_ids}")

                client_id = raw_client_ids[0]
                filtered = [account for account in self._service_accounts if account["clientId"] == client_id]
            else:
                filtered = self._service_accounts

            # The underlying IT API returns an empty array for a request out of range, and so will this.
            result = filtered[first : (first + max)]

            return mock.Mock(
                json=lambda: result,
                status_code=status.HTTP_200_OK,
            )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_single_page(self, get: mock.Mock):
        """Test that the function under test can handle fetching a single page of service accounts from IT"""
        # Create a fake IT service with service accounts.
        mocked_service_accounts = self._create_mock_it_service_accounts(5)

        get.__name__ = "get"
        get.side_effect = ITServiceTests.FakeIT(mocked_service_accounts).get

        bearer_token_mock = "bearer-token-mock"

        # Call the function under test.
        result: list[dict] = self.it_service.request_service_accounts(bearer_token=bearer_token_mock)

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # Build the expected parameters to be seen in the "get" function's assertion call.
        parameters = {"first": 0, "max": 100}

        # Assert that the "get" function was called with the expected arguments.
        get.assert_called_with(
            url=it_url,
            headers={"Authorization": f"Bearer {bearer_token_mock}"},
            params=parameters,
            timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
        )

        # Assert that the payload is correct.
        self._assert_IT_to_RBAC_model_transformations(
            it_service_accounts=mocked_service_accounts, rbac_service_accounts=result
        )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_client_ids_small(self, get: mock.Mock):
        """Test that the function under test uses client IDs when few service accounts are needed."""
        # Create a fake IT service with service accounts.
        mocked_service_accounts = self._create_mock_it_service_accounts(400)
        requested_service_accounts = mocked_service_accounts[0:2]

        get.__name__ = "get"
        get.side_effect = ITServiceTests.FakeIT(mocked_service_accounts).get

        bearer_token_mock = "bearer-token-mock"

        # Request some additional client IDs to ensure they are properly filtered out.
        # Ensure the total count is greater than 2 to avoid the fast path.
        # Ensure the total count is at most 4 so that client IDs are used (rather than requesting all accounts).
        client_ids = [account["clientId"] for account in requested_service_accounts] + [
            str(uuid.uuid4()) for _ in range(2)
        ]

        # Call the function under test.
        result: list[dict] = self.it_service.request_service_accounts(
            bearer_token=bearer_token_mock, client_ids=client_ids
        )

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # We expect one call to determine what strategy to use, then four additional calls to request actual data.
        calls = get.call_args_list
        self.assertEqual(5, len(calls))

        # Check for the initial call to determine how many service accounts exist.
        self._assert_service_account_call(
            call=calls[0],
            url=it_url,
            headers={"Authorization": f"Bearer {bearer_token_mock}"},
            params={"first": 399, "max": 1},
            timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
            client_ids_assert=lambda call_client_ids: self.assertEqual([], call_client_ids),
        )

        # Build the expected parameters to be seen in the "get" function's assertion call, other than clientId.
        base_parameters = {"first": 0, "max": 100}

        seen_client_ids = set()

        for call in calls[1:]:
            self._assert_service_account_call(
                call=call,
                client_ids_assert=lambda call_client_ids: self.assertTrue(
                    seen_client_ids.isdisjoint(call_client_ids),
                    f"Duplicate client IDs requested. Seen: {seen_client_ids}. This batch: {call_client_ids}.",
                ),
                url=it_url,
                headers={"Authorization": f"Bearer {bearer_token_mock}"},
                params=base_parameters,
                timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
            )

            seen_client_ids.update(call.kwargs["params"]["clientId"])

        self.assertSetEqual(set(client_ids), seen_client_ids, "Expected all client IDs to be requested.")

        # Check that we filtered out unexpected service accounts.
        self.assertTrue(set(client_ids).issuperset(set(account["clientId"] for account in result)))

        # Assert that the payload is correct.
        self._assert_IT_to_RBAC_model_transformations(
            it_service_accounts=requested_service_accounts, rbac_service_accounts=result
        )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_client_ids_large(self, get: mock.Mock):
        """Test that the function under test does not use client IDs when many service accounts are needed."""
        # Create a fake IT service with service accounts.
        mocked_service_accounts = self._create_mock_it_service_accounts(400)
        requested_service_accounts = mocked_service_accounts[0:3]

        get.__name__ = "get"
        get.side_effect = ITServiceTests.FakeIT(mocked_service_accounts).get

        bearer_token_mock = "bearer-token-mock"

        # Request some additional client IDs to ensure they are properly filtered out.
        # Ensure the total count is greater than 2 to avoid the fast path.
        # Ensure the total count is greater than 4 so that all service accounts are requested.
        client_ids = [account["clientId"] for account in requested_service_accounts] + [
            str(uuid.uuid4()) for _ in range(2)
        ]

        # Call the function under test.
        result: list[dict] = self.it_service.request_service_accounts(
            bearer_token=bearer_token_mock, client_ids=client_ids
        )

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # We expect one call to determine what strategy to use, then five additional calls to request actual data
        # (starting at 0, 100, 200, 300, and 400).
        calls = get.call_args_list
        self.assertEqual(6, len(calls))

        # Check for the initial call to determine how many service accounts exist.
        self._assert_service_account_call(
            call=calls[0],
            url=it_url,
            headers={"Authorization": f"Bearer {bearer_token_mock}"},
            params={"first": 499, "max": 1},
            timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
            client_ids_assert=lambda call_client_ids: self.assertEqual([], call_client_ids),
        )

        for data_call_index, call in enumerate(calls[1:]):
            self._assert_service_account_call(
                call=call,
                client_ids_assert=lambda call_client_ids: self.assertEqual([], call_client_ids),
                url=it_url,
                headers={"Authorization": f"Bearer {bearer_token_mock}"},
                params={"first": data_call_index * 100, "max": 100},
                timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
            )

        # Check that we filtered out unexpected service accounts.
        self.assertTrue(set(client_ids).issuperset(set(account["clientId"] for account in result)))

        # Assert that the payload is correct.
        self._assert_IT_to_RBAC_model_transformations(
            it_service_accounts=requested_service_accounts, rbac_service_accounts=result
        )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_multiple_pages(self, get: mock.Mock):
        """Test that the function under test can handle fetching multiple pages from IT"""
        # Create a fake IT service with service accounts.
        mocked_service_accounts = self._create_mock_it_service_accounts(300)

        # Make sure the "get" function returns multiple pages of service accounts.
        first_hundred_sas = mocked_service_accounts[0:100]
        second_hundred_sas = mocked_service_accounts[100:200]
        third_hundred_sas = mocked_service_accounts[200:300]

        get.__name__ = "get"
        get.side_effect = [
            mock.Mock(
                json=lambda: first_hundred_sas,
                status_code=status.HTTP_200_OK,
            ),
            mock.Mock(
                json=lambda: second_hundred_sas,
                status_code=status.HTTP_200_OK,
            ),
            mock.Mock(
                json=lambda: third_hundred_sas,
                status_code=status.HTTP_200_OK,
            ),
            mock.Mock(
                json=lambda: [],
                status_code=status.HTTP_200_OK,
            ),
        ]

        bearer_token_mock = "bearer-token-mock"

        # Call the function under test.
        result: list[dict] = self.it_service.request_service_accounts(bearer_token=bearer_token_mock)

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # Assert that the "get" function is called with the expected arguments for the multiple pages.
        parameters_first_call = {"first": 0, "max": 100}
        parameters_second_call = {"first": 100, "max": 100}
        parameters_third_call = {"first": 200, "max": 100}
        parameters_fourth_call = {"first": 300, "max": 100}

        get.assert_has_calls(
            [
                mock.call(
                    url=it_url,
                    headers={"Authorization": f"Bearer {bearer_token_mock}"},
                    params=parameters_first_call,
                    timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
                ),
                mock.call(
                    url=it_url,
                    headers={"Authorization": f"Bearer {bearer_token_mock}"},
                    params=parameters_second_call,
                    timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
                ),
                mock.call(
                    url=it_url,
                    headers={"Authorization": f"Bearer {bearer_token_mock}"},
                    params=parameters_third_call,
                    timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
                ),
                mock.call(
                    url=it_url,
                    headers={"Authorization": f"Bearer {bearer_token_mock}"},
                    params=parameters_fourth_call,
                    timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
                ),
            ]
        )

        # Assert that the payload is correct.
        self._assert_IT_to_RBAC_model_transformations(
            it_service_accounts=mocked_service_accounts, rbac_service_accounts=result
        )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_unexpected_status_code(self, get: mock.Mock):
        """Test that the function under test raises an exception when an unexpected status code is received from IT"""
        get.__name__ = "get"
        get.return_value = mock.Mock(
            json=[],
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

        bearer_token_mock = "bearer-token-mock"

        # Call the function under test.
        try:
            self.it_service.request_service_accounts(bearer_token=bearer_token_mock)
            self.fail("the function under test should have raised an exception on an unexpected status code")
        except Exception as e:
            self.assertIsInstance(
                e,
                UnexpectedStatusCodeFromITError,
                "unexpected exception raised when the status code received from IT is unexpected",
            )

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # Build the expected parameters to be seen in the "get" function's assertion call.
        parameters = {"first": 0, "max": 100}

        # Assert that the "get" function was called with the expected arguments.
        get.assert_called_with(
            url=it_url,
            headers={"Authorization": f"Bearer {bearer_token_mock}"},
            params=parameters,
            timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
        )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_connection_error(self, get: mock.Mock):
        """Test that the function under test raises an exception a connection error happens when connecting to IT"""
        get.__name__ = "get"
        get.side_effect = requests.exceptions.ConnectionError

        bearer_token_mock = "bearer-token-mock"

        # Call the function under test.
        try:
            self.it_service.request_service_accounts(bearer_token=bearer_token_mock)
            self.fail(
                "the function under test should have raised an exception when hitting a connection error with IT"
            )
        except Exception as e:
            self.assertIsInstance(
                e,
                requests.exceptions.ConnectionError,
                "unexpected exception raised when there is a connection error to IT",
            )

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # Build the expected parameters to be seen in the "get" function's assertion call.
        parameters = {"first": 0, "max": 100}

        # Assert that the "get" function was called with the expected arguments.
        get.assert_called_with(
            url=it_url,
            headers={"Authorization": f"Bearer {bearer_token_mock}"},
            params=parameters,
            timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
        )

    @mock.patch("management.principal.it_service.requests.get")
    def test_request_service_accounts_timeout(self, get: mock.Mock):
        """Test that the function under test raises an exception a connection error happens when connecting to IT"""
        get.__name__ = "get"
        get.side_effect = requests.exceptions.Timeout

        bearer_token_mock = "bearer-token-mock"

        # Call the function under test.
        try:
            self.it_service.request_service_accounts(bearer_token=bearer_token_mock)
            self.fail("the function under test should have raised an exception when having a timeout with IT")
        except Exception as e:
            self.assertIsInstance(
                e,
                requests.exceptions.Timeout,
                "unexpected exception raised when there is a timeout with IT",
            )

        # Build IT's URL for the function call's assertion.
        it_url = (
            f"{settings.IT_SERVICE_PROTOCOL_SCHEME}://{settings.IT_SERVICE_HOST}:{settings.IT_SERVICE_PORT}"
            f"{settings.IT_SERVICE_BASE_PATH}{IT_PATH_GET_SERVICE_ACCOUNTS}"
        )

        # Build the expected parameters to be seen in the "get" function's assertion call.
        parameters = {"first": 0, "max": 100}

        # Assert that the "get" function was called with the expected arguments.
        get.assert_called_with(
            url=it_url,
            headers={"Authorization": f"Bearer {bearer_token_mock}"},
            params=parameters,
            timeout=settings.IT_SERVICE_TIMEOUT_SECONDS,
        )

    @mock.patch("management.principal.it_service.ITService._is_service_account_valid")
    def test_is_service_account_valid_by_username_client_id(self, _is_service_account_valid: mock.Mock):
        """Test that the function under test calls the underlying function with the unmodified client ID."""
        client_uuid = str(uuid.uuid4())
        user = User()

        self.it_service.is_service_account_valid_by_username(user=user, service_account_username=client_uuid)

        _is_service_account_valid.assert_called_with(user=user, client_id=client_uuid)

    @mock.patch("management.principal.it_service.ITService._is_service_account_valid")
    def test_is_service_account_valid_by_username_full(self, _is_service_account_valid: mock.Mock):
        """Test that the function under test calls the underlying function by stripping the service account prefix."""
        client_uuid = uuid.uuid4()
        username = f"service-account-{client_uuid}"
        user = User()

        self.it_service.is_service_account_valid_by_username(user=user, service_account_username=username)

        _is_service_account_valid.assert_called_with(user=user, client_id=str(client_uuid))

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    @override_settings(IT_BYPASS_IT_CALLS=True)
    def test_is_service_account_valid_bypass_it_calls(self, _):
        """Test that the function under test assumes service accounts to always be valid when bypassing IT calls."""
        self.assertEqual(
            True,
            self.it_service._is_service_account_valid(user=User(), client_id="mocked-cid"),
            "when IT calls are bypassed, a service account should always be validated as if it existed",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_is_service_account_valid(self, request_service_accounts: mock.Mock):
        """Tests that the service account is considered valid when there is a match between the response from IT and the requested service account"""
        user = User()
        user.bearer_token = "mocked-bt"

        expected_client_id = str(uuid.uuid4())
        request_service_accounts.return_value = [{"clientId": expected_client_id}]

        self.assertEqual(
            True,
            self.it_service._is_service_account_valid(user=user, client_id=expected_client_id),
            "when IT responds with a single service account and it matches, the function under test should return 'True'",
        )

        request_service_accounts.return_value = [
            {"clientId": str(uuid.uuid4())},
            {"clientId": str(uuid.uuid4())},
            {"clientId": expected_client_id},
        ]

        self.assertEqual(
            True,
            self.it_service._is_service_account_valid(user=user, client_id=expected_client_id),
            "when IT responds with multiple service accounts and one of them matches, the function under test should return 'True'",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_is_service_account_invalid(self, request_service_accounts: mock.Mock):
        """Tests that the service account is considered invalid when there isn't a match between the response from IT and the requested service account"""
        user = User()
        user.bearer_token = "mocked-bt"

        expected_client_id = str(uuid.uuid4())
        request_service_accounts.return_value = []

        self.assertEqual(
            False,
            self.it_service._is_service_account_valid(user=user, client_id=expected_client_id),
            "when IT responds with a single service account and it does not match, the function under test should return 'False'",
        )

        request_service_accounts.return_value = [
            {"clientId": str(uuid.uuid4())},
            {"clientId": str(uuid.uuid4())},
            {"clientId": str(uuid.uuid4())},
        ]

        self.assertEqual(
            False,
            self.it_service._is_service_account_valid(user=user, client_id=expected_client_id),
            "when IT responds with multiple service accounts and none of them match, the function under test should return 'False'",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_is_service_account_valid_zero_results_from_it(self, request_service_accounts: mock.Mock):
        """Test that the function under test treats an empty result from IT as an invalid service account."""
        request_service_accounts.return_value = []
        user = User()
        user.bearer_token = "mocked-bt"

        self.assertEqual(
            False,
            self.it_service._is_service_account_valid(user=user, client_id="mocked-cid"),
            "when IT returns an empty array for the given client ID, the service account should be considered invalid",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_is_service_account_valid_one_matching_result_from_it(self, request_service_accounts: mock.Mock):
        """Test that the function under test positively validates the given service account if IT responds with that service account."""
        client_id = "client-id-123"
        request_service_accounts.return_value = [{"clientId": client_id}]
        user = User()
        user.bearer_token = "mocked-bt"

        self.assertEqual(
            True,
            self.it_service._is_service_account_valid(user=user, client_id=client_id),
            "when IT returns the requested service account via the client ID, the function under test should return True",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_is_service_account_valid_not_matching_result_from_it(self, request_service_accounts: mock.Mock):
        """Test that the function under test does not validate the given service account if IT does not return a response with a proper service account."""
        client_id = "client-id-123"
        request_service_accounts.return_value = [{"clientId": "different-client-id"}]
        user = User()
        user.bearer_token = "mocked-bt"

        self.assertEqual(
            False,
            self.it_service._is_service_account_valid(user=user, client_id=client_id),
            "when IT returns a service account which doesn't match the provided client ID, the function under test should return False",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_is_service_account_valid_multiple_results_from_it(self, request_service_accounts: mock.Mock):
        """
        Test that the function under test returns False
        when IT returns multiple service accounts for a single client ID.
        """
        request_service_accounts.return_value = [{}, {}]
        user = User()
        user.bearer_token = "mocked-bt"

        self.assertEqual(
            False,
            self.it_service._is_service_account_valid(user=user, client_id="mocked_cid"),
            "when IT returns more service accounts than the ones requested, the function under test should return False",
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the expected service accounts"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Create the service accounts we expect to work with throughout the test, and more tenants in a different
        # tenant, to make sure that we only fetch the ones belonging to the above user.
        tenant_one_service_accounts, _ = self._create_database_service_account_principals_two_tenants()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(tenant_one_service_accounts)

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options={"limit": 100, "offset": 0})
        self.assertEqual(
            len(tenant_one_service_accounts),
            count,
            "unexpected number of service accounts fetched for the tenant",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=tenant_one_service_accounts, function_result=result
        )

    @override_settings(IT_BYPASS_IT_CALLS=True)
    def test_get_service_accounts_bypass_it_calls(self):
        """Test that bypassing IT calls makes the function return the service account principals from the database"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Create the service accounts we expect to work with throughout the test, and more tenants in a different
        # tenant, to make sure that we only fetch the ones belonging to the above user.
        tenant_one_service_accounts, _ = self._create_database_service_account_principals_two_tenants()

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options={"limit": 100, "offset": 0})
        self.assertEqual(
            len(tenant_one_service_accounts),
            count,
            "unexpected number of service accounts fetched for the tenant",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=tenant_one_service_accounts, function_result=result
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts_filter_usernames(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the expected service accounts filtered by the specified usernames"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Create the service accounts we expect to work with throughout the test, and more tenants in a different
        # tenant, to make sure that we only fetch the ones belonging to the above user.
        tenant_one_service_accounts, _ = self._create_database_service_account_principals_two_tenants()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(tenant_one_service_accounts)

        # Leave aside the two service accounts that we expect the function under test should return.
        first_sa: Principal = tenant_one_service_accounts[0]
        second_sa: Principal = tenant_one_service_accounts[1]

        # Set the options for the filter.
        options = {
            "limit": 100,
            "offset": 0,
            "usernames": f"{first_sa.username},{second_sa.username}",
        }

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options=options)
        self.assertEqual(
            2,
            count,
            "unexpected number of service accounts fetched for the tenant",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=[first_sa, second_sa], function_result=result
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts_filter_partial_match_username(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the expected service account when filtering by partial match criteria"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Create the service accounts we expect to work with throughout the test, and more tenants in a different
        # tenant, to make sure that we only fetch the ones belonging to the above user.
        tenant_one_service_accounts, _ = self._create_database_service_account_principals_two_tenants()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(tenant_one_service_accounts)

        # Leave aside the service account that we expect the function under test should return.
        first_sa: Principal = tenant_one_service_accounts[0]

        # Simulate that the user has specified a partial username to verify that the match criteria option works.
        first_sa_username = first_sa.username[:-10]

        # Set the options for the filter.
        options = {
            "limit": 100,
            "offset": 0,
            "match_criteria": "partial",
            "usernames": f"{first_sa_username}",
        }

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options=options)
        self.assertEqual(
            1,
            count,
            "unexpected number of service accounts fetched for the tenant",
        )

        self._assert_created_sa_and_result_are_same(created_database_sa_principals=[first_sa], function_result=result)

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts_filter_full_match_username(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the expected service account when filtering by full match criteria"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Create the service accounts we expect to work with throughout the test, and more tenants in a different
        # tenant, to make sure that we only fetch the ones belonging to the above user.
        tenant_one_service_accounts, _ = self._create_database_service_account_principals_two_tenants()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(tenant_one_service_accounts)

        # Leave aside the service account that we expect the function under test should return.
        first_sa: Principal = tenant_one_service_accounts[0]

        # Simulate that the user has specified a partial username to verify that the match criteria option works.
        first_sa_username = first_sa.username[:-10]

        # Set the options for the filter. This time we specify the trimmed username again, which should not produce
        # any results with the "full" match criteria.
        options = {
            "limit": 100,
            "offset": 0,
            "match_criteria": "full",
            "usernames": f"{first_sa_username}",
        }

        # First assert that with a made up username no results are returned.
        _, first_count = self.it_service.get_service_accounts(user=user, options=options)
        self.assertEqual(
            0,
            first_count,
            "no service accounts should have been fetched when an incorrect username is passed to the filter",
        )

        # Now correct the username and make sure the filter works as expected.
        options["usernames"] = f"{first_sa.username}"

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options=options)
        self.assertEqual(
            1,
            count,
            "unexpected number of service accounts fetched for the tenant",
        )

        self._assert_created_sa_and_result_are_same(created_database_sa_principals=[first_sa], function_result=result)

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts_group(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the service accounts from the given group"""
        group_a, _ = self._create_two_rbac_groups_with_service_accounts()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        sa_principals_should_be_in_group: list[Principal] = group_a.principals.all()
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(
            sa_principals_should_be_in_group
        )

        # Create a user with the tenant that was used to create the service accounts and the group.
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Call the function under test.
        result = self.it_service.get_service_accounts_group(group=group_a, user=user)

        self.assertEqual(
            2,
            len(result),
            "only two service accounts were added to the group, and a different number of them is present",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=sa_principals_should_be_in_group, function_result=result
        )

    @override_settings(IT_BYPASS_IT_CALLS=True)
    def test_get_service_accounts_group_bypass_it_calls(self):
        """Test the function under test returns the service accounts from the given group"""
        group_a, _ = self._create_two_rbac_groups_with_service_accounts()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        sa_principals_should_be_in_group: list[Principal] = group_a.principals.all()

        # Create a user with the tenant that was used to create the service accounts and the group.
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Call the function under test.
        result = self.it_service.get_service_accounts_group(group=group_a, user=user)

        self.assertEqual(
            2,
            len(result),
            "only two service accounts were added to the group, and a different number of them is present",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=sa_principals_should_be_in_group, function_result=result
        )

    def test_get_service_accounts_group_username_only(self):
        """
        Test the function returns the list of service account usernames with query
        parameter username_only='true'.
        """
        group_a, _ = self._create_two_rbac_groups_with_service_accounts()
        expected_usernames = [sa.username for sa in group_a.principals.all()]

        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Call the function under test.
        options = {"username_only": "true"}
        result = self.it_service.get_service_accounts_group(group=group_a, user=user, options=options)

        self.assertEqual(
            2,
            len(result),
            "only two service accounts were added to the group, and a different number of them is present",
        )

        for item in result:
            self.assertIn(
                item["username"],
                expected_usernames,
                f'the service account with username \'{item["username"]}\' is not present in the list of expected '
                f"usernames '{expected_usernames}'",
            )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts_group_filter_by_username(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the filtered service accounts by username from the given group"""
        group_a, _ = self._create_two_rbac_groups_with_service_accounts()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        sa_principals_should_be_in_group: list[Principal] = group_a.principals.all()
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(
            sa_principals_should_be_in_group
        )

        # Create a user with the tenant that was used to create the service accounts and the group.
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Set up the options for the function. The username is trimmed and set, to check that the "contains" condition
        # works as expected.
        options = {"principal_username": sa_principals_should_be_in_group[0].username[:-10].strip("service-account-")}

        # Call the function under test.
        result = self.it_service.get_service_accounts_group(group=group_a, user=user, options=options)

        self.assertEqual(
            1,
            len(result),
            "only a single service account should have been fetched after applying the username filter",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=[sa_principals_should_be_in_group[0]], function_result=result
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_get_service_accounts_group_filter_by_description_name(self, request_service_accounts: mock.Mock):
        """Test the function under test returns the filtered service accounts by name and description"""
        group_a, _ = self._create_two_rbac_groups_with_service_accounts()

        # We are simulating that we are calling the "request_service_accounts" method, which in turn, would call IT.
        # However, we are going to reuse the mock method to generate the IT service accounts that should match the
        # ones from the database.
        sa_principals_should_be_in_group: list[Principal] = group_a.principals.all()
        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(
            sa_principals_should_be_in_group
        )
        # Also make sure to grab the resulting service accounts, since we will need them to be able to filter them by
        # their description and/or their name.
        sa_principals_output = self.it_service._get_mock_service_accounts(sa_principals_should_be_in_group)

        # Create a user with the tenant that was used to create the service accounts and the group.
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Set up the options for the function. Start by specifying just the description of one of the accounts.
        second_sa_description: str = sa_principals_output[1]["description"]
        options_by_description = {SERVICE_ACCOUNT_DESCRIPTION_KEY: second_sa_description[:-10]}

        # Call the function under test.
        result_by_description = self.it_service.get_service_accounts_group(
            group=group_a, user=user, options=options_by_description
        )

        self.assertEqual(
            1,
            len(result_by_description),
            "only a single service account should have been fetched after applying the description filter",
        )

        # Make sure the second service account was found by its description.
        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=[sa_principals_should_be_in_group[1]], function_result=result_by_description
        )

        # Now try fetching the first service account by its name.
        first_sa_name: str = sa_principals_output[0]["name"]
        options_by_name = {SERVICE_ACCOUNT_NAME_KEY: first_sa_name[:-10]}

        # Call the function under test.
        result_by_name = self.it_service.get_service_accounts_group(group=group_a, user=user, options=options_by_name)

        self.assertEqual(
            1,
            len(result_by_name),
            "only a single service account should have been fetched after applying the name filter",
        )

        # Make sure the first service account was found by its name.
        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=[sa_principals_should_be_in_group[0]], function_result=result_by_name
        )

        # Finally attempt fetching the first service account by applying both the description and the name filters.
        first_sa_description: str = sa_principals_output[0]["description"]
        options_by_description_and_name = {
            SERVICE_ACCOUNT_DESCRIPTION_KEY: first_sa_description[:-10],
            SERVICE_ACCOUNT_NAME_KEY: first_sa_name[:-10],
        }

        # Call the function under test.
        result_description_and_name = self.it_service.get_service_accounts_group(
            group=group_a, user=user, options=options_by_description_and_name
        )

        self.assertEqual(
            1,
            len(result_description_and_name),
            "only a single service account should have been fetched after applying the name filter",
        )

        # Make sure the first service account was found by both its description and name.
        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=[sa_principals_should_be_in_group[0]],
            function_result=result_description_and_name,
        )

    def test_username_is_service_account(self) -> None:
        """Test that the username is correctly identified as a service account."""
        username = f"service-account-{uuid.uuid4()}"
        self.assertEqual(
            ITService.is_username_service_account(username),
            True,
            f"the given username '{username}' should have been identified as a service account username",
        )

    def test_username_is_not_service_account(self) -> None:
        """Test that the provided usernames are correctly identified as not service accounts."""
        usernames: list[str] = [
            "foo",
            "bar",
            f"serivce-account-{uuid.uuid4()}",
            f"service-acount-{uuid.uuid4()}",
            str(uuid.uuid4()),
        ]

        for username in usernames:
            self.assertEqual(
                ITService.is_username_service_account(username),
                False,
                f"the given username '{username}' should have not been identified as a service account username",
            )

    def test_username_cra_credential_format_is_not_a_service_account(self) -> None:
        """Test that the CRA credential format for a service access token is not taken for a username.

        A service access token is presented to the container registry as "|service-account-{client_id}". Per
        CIAM-ADR-00094 the preferred_username claim stays in the plain form, so the pipe prefixed string should
        never reach RBAC. It is worth pinning because we derive client IDs by stripping a prefix off the
        username: silently accepting the pipe would produce a wrong client ID rather than an error.
        """
        client_id = uuid.uuid4()

        self.assertFalse(
            ITService.is_username_service_account(f"|service-account-{client_id}"),
            "the CRA credential format should not be identified as a service account username",
        )

    def test_extract_client_id_rejects_cra_credential_format(self) -> None:
        """Test that a client ID is not extracted out of the CRA credential format for a service access token."""
        client_id = uuid.uuid4()

        try:
            ITService.extract_client_id_service_account_username(username=f"|service-account-{client_id}")
            self.fail("the CRA credential format should have been rejected instead of having a client ID extracted")
        except serializers.ValidationError as ve:
            self.assertEqual(
                "Invalid ClientId for a Service Account username",
                str(ve.detail.get("detail")),
                "unexpected error message when the CRA credential format is given",
            )

        # The bare pipe prefixed client ID should be rejected for the same reason.
        try:
            ITService.extract_client_id_service_account_username(username=f"|{client_id}")
            self.fail("a pipe prefixed client ID should have been rejected")
        except serializers.ValidationError as ve:
            self.assertEqual(
                "Invalid ClientId for a Service Account username",
                str(ve.detail.get("detail")),
                "unexpected error message when a pipe prefixed client ID is given",
            )

    def test_extract_client_id_service_account_username(self) -> None:
        """Test that the client ID is correctly extracted from the service account's username"""
        client_id = uuid.uuid4()

        # Call the function under test with just the client ID. It should return it as is.
        self.assertEqual(
            client_id,
            ITService.extract_client_id_service_account_username(username=str(client_id)),
            "the client ID should be returned when it is passed to the function under test",
        )

        # Call the function under test with the whole prefix, and check that the client ID is correctly identified.
        self.assertEqual(
            client_id,
            ITService.extract_client_id_service_account_username(username=f"service-account-{client_id}"),
            "the client ID was not correctly extracted from a full username",
        )

        # Call the function under test with a username without client ID (UUID).
        try:
            self.assertFalse(ITService.extract_client_id_service_account_username(username="abcde"))
            self.fail(
                "when providing an invalid UUID as the client ID to be extracted, the function under test should raise an error"
            )
        except serializers.ValidationError as ve:
            self.assertEqual(
                "Invalid ClientId for a Service Account username",
                str(ve.detail.get("detail")),
                "unexpected error message when providing an invalid UUID as the client ID",
            )

        # Call the function under test with an invalid username which contains a bad formed UUID.
        try:
            ITService.extract_client_id_service_account_username(username="service-account-xxxxx")
            self.fail(
                "when providing an invalid UUID as the client ID to be extracted, the function under test should raise an error"
            )
        except serializers.ValidationError as ve:
            self.assertEqual(
                "Invalid format for a Service Account username",
                str(ve.detail.get("detail")),
                "unexpected error message when providing an invalid UUID as the client ID",
            )

    def test_generate_service_accounts_report_in_group_zero_matches(self):
        """Test that the function under test is able to flag service accounts as not present in a group"""
        # Create a group for the principals.
        group = Group(name="it-service-group", platform_default=False, system=False, tenant=self.tenant)
        group.save()

        # Add the principal accounts to make sure that we are only working with service accounts. If we weren't, these
        # principals below should give us unexpected results in our assertions.
        group.principals.add(Principal.objects.create(username="user-1", tenant=self.tenant))
        group.principals.add(Principal.objects.create(username="user-2", tenant=self.tenant))
        group.principals.add(Principal.objects.create(username="user-3", tenant=self.tenant))

        # Create three service accounts for the group. Since these will not be specified in the "client_ids" parameter
        # of the function under test, they should not show up in the results.
        sa_1 = Principal.objects.create(
            username=f"service-account-{uuid.uuid4()}",
            service_account_id=uuid.uuid4(),
            type="service-account",
            tenant=self.tenant,
        )
        sa_2 = Principal.objects.create(
            username=f"service-account-{uuid.uuid4()}",
            service_account_id=uuid.uuid4(),
            type="service-account",
            tenant=self.tenant,
        )
        sa_3 = Principal.objects.create(
            username=f"service-account-{uuid.uuid4()}",
            service_account_id=uuid.uuid4(),
            type="service-account",
            tenant=self.tenant,
        )

        # Add the service account principals.
        group.principals.add(sa_1)
        group.principals.add(sa_2)
        group.principals.add(sa_3)
        group.save()

        # Simulate that a few client IDs were specified in the request.
        request_client_ids = set[str]()
        request_client_ids.add(str(uuid.uuid4()))
        request_client_ids.add(str(uuid.uuid4()))
        request_client_ids.add(str(uuid.uuid4()))

        # Call the function under test.
        result: dict[str, bool] = self.it_service.generate_service_accounts_report_in_group(
            group=group, client_ids=request_client_ids
        )
        # Assert that only the specified client IDs are present in the result.
        self.assertEqual(3, len(result))

        # Assert that all the service accounts were flagged as not present in the group.
        for client_id, is_present_in_group in result.items():
            # Make sure the specified client IDs are in the set.
            self.assertEqual(
                True,
                client_id in request_client_ids,
                "expected to find the specified client ID from the request in the returning result",
            )
            # Make sure they are all set to "false" since there shouldn't be any of those client IDs in the group.
            self.assertEqual(
                False,
                is_present_in_group,
                "the client ID should have not been found in the group, since the group had no service accounts",
            )

    def test_generate_service_accounts_report_in_group_mixed_results(self):
        """
        Test that the function under test is able to correctly flag the service accounts when there are mixed results
        """
        # Create a group and associate principals to it.
        group = Group(name="it-service-group", platform_default=False, system=False, tenant=self.tenant)
        group.save()

        # Add the principal accounts to make sure that we are only working with service accounts. If we weren't, these
        # principals below should give us unexpected results in our assertions.
        group.principals.add(Principal.objects.create(username="user-1", tenant=self.tenant))
        group.principals.add(Principal.objects.create(username="user-2", tenant=self.tenant))
        group.principals.add(Principal.objects.create(username="user-3", tenant=self.tenant))
        group.save()

        client_uuid_1 = uuid.uuid4()
        client_uuid_2 = uuid.uuid4()
        sa_1 = Principal.objects.create(
            username=f"service-account-{client_uuid_1}",
            service_account_id=client_uuid_1,
            type="service-account",
            tenant=self.tenant,
        )
        sa_2 = Principal.objects.create(
            username=f"service-account-{client_uuid_2}",
            service_account_id=client_uuid_2,
            type="service-account",
            tenant=self.tenant,
        )

        # Add the service accounts to the group.
        group.principals.add(sa_1)
        group.principals.add(sa_2)
        group.save()

        # Create a set with the service accounts that will go in the group. It will make it easier to make assertions
        # below.
        group_service_accounts_set = {str(sa_1.service_account_id), str(sa_2.service_account_id)}

        # Create more service accounts that should not show in the results, since they're not going to be specified in
        # the "client_ids" parameter.
        sa_3 = Principal.objects.create(
            username=f"service-account-{uuid.uuid4()}",
            service_account_id=uuid.uuid4(),
            type="service-account",
            tenant=self.tenant,
        )
        sa_4 = Principal.objects.create(
            username=f"service-account-{uuid.uuid4()}",
            service_account_id=uuid.uuid4(),
            type="service-account",
            tenant=self.tenant,
        )
        sa_5 = Principal.objects.create(
            username=f"service-account-{uuid.uuid4()}",
            service_account_id=uuid.uuid4(),
            type="service-account",
            tenant=self.tenant,
        )

        # Add the service accounts that should not show up in the results.
        group.principals.add(sa_3)
        group.principals.add(sa_4)
        group.principals.add(sa_5)
        group.save()

        # Create the service accounts' client IDs that will be specified in the request.
        not_in_group = uuid.uuid4()
        not_in_group_2 = uuid.uuid4()
        not_in_group_3 = uuid.uuid4()

        # Also, create a set with the service accounts that will NOT go in the group to make it easier to assert that
        # the results flag them as such.
        service_accounts_not_in_group_set = {
            str(not_in_group),
            str(not_in_group_2),
            str(not_in_group_3),
        }

        # Add all the UUIDs to a set to pass it to the function under test.
        request_client_ids = set[str]()
        request_client_ids.add(str(not_in_group))
        request_client_ids.add(str(not_in_group_2))
        request_client_ids.add(str(not_in_group_3))

        # Specify the service accounts' UUIDs here too, because the function under test should flag them as present in
        # the group.
        request_client_ids.add(str(client_uuid_1))
        request_client_ids.add(str(client_uuid_2))

        # Call the function under test.
        result: dict[str, bool] = self.it_service.generate_service_accounts_report_in_group(
            group=group, client_ids=request_client_ids
        )

        # Assert that all the specified client IDs are present in the result.
        self.assertEqual(5, len(result))

        # Assert that the mixed matches are identified correctly.
        for client_id, is_it_present_in_group in result.items():
            # If the value is "true" it should be present in the service accounts' result set from above. Else, it
            # means that the specified client IDs were not part of the group, and that they should have been flagged
            # as such.
            if is_it_present_in_group:
                self.assertEqual(
                    True,
                    client_id in group_service_accounts_set,
                    "a client ID which was not part of the group was incorrectly flagged as if it was",
                )
            else:
                self.assertEqual(
                    True,
                    client_id in service_accounts_not_in_group_set,
                    "a client ID which was part of the group was incorrectly flagged as if it wasn't",
                )

    def test_generate_service_accounts_report_in_group_full_match(self):
        """Test that the function under test is able to flag service accounts as all being present in the group."""
        # Create a group and associate principals to it.
        group = Group(name="it-service-group", platform_default=False, system=False, tenant=self.tenant)
        group.save()

        # Add the principal accounts to make sure that we are only working with service accounts. If we weren't, these
        # principals below should give us unexpected results in our assertions.
        group.principals.add(Principal.objects.create(username="user-1", tenant=self.tenant))
        group.principals.add(Principal.objects.create(username="user-2", tenant=self.tenant))
        group.principals.add(Principal.objects.create(username="user-3", tenant=self.tenant))

        # Create the service accounts to be associated with the group.
        client_uuid_1 = uuid.uuid4()
        client_uuid_2 = uuid.uuid4()
        client_uuid_3 = uuid.uuid4()
        client_uuid_4 = uuid.uuid4()
        client_uuid_5 = uuid.uuid4()
        sa_1 = Principal.objects.create(
            username=f"service-account-{client_uuid_1}",
            service_account_id=client_uuid_1,
            type="service-account",
            tenant=self.tenant,
        )
        sa_2 = Principal.objects.create(
            username=f"service-account-{client_uuid_2}",
            service_account_id=client_uuid_2,
            type="service-account",
            tenant=self.tenant,
        )
        sa_3 = Principal.objects.create(
            username=f"service-account-{client_uuid_3}",
            service_account_id=client_uuid_3,
            type="service-account",
            tenant=self.tenant,
        )
        sa_4 = Principal.objects.create(
            username=f"service-account-{client_uuid_4}",
            service_account_id=client_uuid_4,
            type="service-account",
            tenant=self.tenant,
        )
        sa_5 = Principal.objects.create(
            username=f"service-account-{client_uuid_5}",
            service_account_id=client_uuid_5,
            type="service-account",
            tenant=self.tenant,
        )

        # Create a set with the service accounts that will go in the group. It will make it easier to make assertions
        # below.
        group_service_accounts_set = {
            str(sa_1.service_account_id),
            str(sa_2.service_account_id),
            str(sa_3.service_account_id),
            str(sa_4.service_account_id),
            str(sa_5.service_account_id),
        }

        # Add the service accounts to the group.
        group.principals.add(sa_1)
        group.principals.add(sa_2)
        group.principals.add(sa_3)
        group.principals.add(sa_4)
        group.principals.add(sa_5)
        group.save()

        # Simulate that a few client IDs were specified in the request.
        request_client_ids = set[str]()
        request_client_ids.add(str(client_uuid_1))
        request_client_ids.add(str(client_uuid_2))
        request_client_ids.add(str(client_uuid_3))
        request_client_ids.add(str(client_uuid_4))
        request_client_ids.add(str(client_uuid_5))

        # Call the function under test.
        result: dict[str, bool] = self.it_service.generate_service_accounts_report_in_group(
            group=group, client_ids=request_client_ids
        )

        # Assert that all the specified client IDs are present in the result.
        self.assertEqual(5, len(result))

        # Assert that all the results are flagged as being part of the group.
        for client_id, is_present_in_group in result.items():
            self.assertEqual(
                True,
                client_id in request_client_ids,
                "expected to find the specified client ID from the request in the returning result",
            )
            self.assertEqual(
                True,
                client_id in group_service_accounts_set,
                "expected to find the client ID from the result set in the service accounts' group set",
            )
            # Make sure they are all set to "true" since all the specified client IDs should be in the group.
            self.assertEqual(
                True,
                is_present_in_group,
                "the client ID should have been found in the group, since the group had all the service accounts added to it",
            )

    def test_transform_incoming_payload(self) -> None:
        """Test that the payload transformation works as expected"""
        client_id = str(uuid.uuid4())
        name = "service-account-name"
        description = "service-account-description"
        created_by = "service-account-owner"
        created_at = "service-account-creation-time"

        it_service_account = {
            "clientId": client_id,
            "name": name,
            "description": description,
            "createdBy": created_by,
            "createdAt": created_at,
        }

        # Call the function under test.
        result = self.it_service._transform_incoming_payload(service_account_from_it_service=it_service_account)

        # Assert that the transformation was correct.
        result_client_id = result["clientId"]
        if not result_client_id:
            self.fail('the "clientId" field is not present in the resulting model')

        self.assertEqual(client_id, result_client_id, 'the "clientId" field was not correctly transformed')

        result_name = result["name"]
        if not result_name:
            self.fail('the "name" field is not present in the resulting model')

        self.assertEqual(name, result_name, 'the "name" field was not correctly transformed')

        result_description = result["description"]
        if not result_description:
            self.fail('the "description" field is not present in the resulting model')

        self.assertEqual(description, result_description, 'the "description" field was not correctly transformed')

        result_owner = result["owner"]
        if not result_owner:
            self.fail('the "owner" field is not present in the resulting model')

        self.assertEqual(created_by, result_owner, 'the "owner" field was not correctly transformed')

        result_time_created = result["time_created"]
        if not result_time_created:
            self.fail('the "time_created" field is not present in the resulting model')

        self.assertEqual(created_at, result_time_created, 'the "time_created" field was not correctly transformed')

    def test_transform_incoming_payload_service_access_token(self) -> None:
        """Test that the service access token attributes from IT are mapped into our response structure."""
        client_id = str(uuid.uuid4())
        expiration = 1800000000

        it_service_account = {
            "clientId": client_id,
            "name": "service-account-name",
            "description": "service-account-description",
            "createdBy": "service-account-owner",
            "createdAt": 1700000000,
            IT_KEY_SERVICE_ACCOUNT_TYPE: MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
            IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT: expiration,
        }

        # Call the function under test.
        result = self.it_service._transform_incoming_payload(service_account_from_it_service=it_service_account)

        self.assertEqual(
            MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
            result.get("service_account_type"),
            'IT\'s type attribute should have been mapped to the "service_account_type" field',
        )

        self.assertEqual(
            expiration,
            result.get("time_expires"),
            'IT\'s expiration attribute should have been mapped to the "time_expires" field',
        )

        self.assertEqual(
            "service-account",
            result["type"],
            'the "type" field distinguishes service accounts from users and must stay "service-account" for service'
            ' access tokens, since the SA/SAT distinction is carried by the "service_account_type" field instead',
        )

    def test_transform_incoming_payload_raw_it_wire_keys(self) -> None:
        """Test transformation using literal IT wire keys rather than imported constants.

        This guards against a mapping regression where the constants themselves drift from IT's actual contract,
        so the keys here are literal strings taken from keycloak-idp!2655 and CIAM-ADR-00090 rather than from
        our own constants. Asserting through the constants would only prove we are self-consistent: that is how
        "expiration" survived here until the identity service's own merge request showed the key is "expiresAt".
        """
        client_id = str(uuid.uuid4())
        expires_at = 1800000000

        # Literal IT wire keys — NOT using IT_KEY_SERVICE_ACCOUNT_TYPE / IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT.
        it_service_account = {
            "clientId": client_id,
            "name": "raw-wire-name",
            "description": "raw-wire-description",
            "createdBy": "raw-wire-owner",
            "createdAt": 1700000000,
            "type": "service_access_token",
            "expiresAt": expires_at,
        }

        result = self.it_service._transform_incoming_payload(service_account_from_it_service=it_service_account)

        self.assertEqual(
            "service_access_token",
            result.get("service_account_type"),
            'literal IT wire key "type" must map to "service_account_type" in the response',
        )
        self.assertEqual(
            expires_at,
            result.get("time_expires"),
            'literal IT wire key "expiresAt" must map to "time_expires" in the response',
        )
        self.assertEqual(
            "service-account",
            result["type"],
            'the response "type" must stay "service-account" regardless of the IT wire "type" value',
        )
        self.assertEqual(client_id, result["clientId"], "clientId must be passed through")
        self.assertEqual("raw-wire-owner", result["owner"], '"createdBy" must map to "owner"')
        self.assertEqual(1700000000, result["time_created"], '"createdAt" must map to "time_created"')

    def test_transform_incoming_payload_regular_service_account(self) -> None:
        """Test that a service account without the service access token attributes is transformed unchanged."""
        it_service_account = {
            "clientId": str(uuid.uuid4()),
            "name": "service-account-name",
            "description": "service-account-description",
            "createdBy": "service-account-owner",
            "createdAt": 1700000000,
        }

        # Call the function under test.
        result = self.it_service._transform_incoming_payload(service_account_from_it_service=it_service_account)

        self.assertNotIn(
            "service_account_type",
            result,
            'the "service_account_type" field should be left out entirely when IT does not send the attribute, since an absent value'
            " means a regular service account",
        )

        self.assertNotIn(
            "time_expires",
            result,
            'the "time_expires" field should be left out entirely when IT does not send the attribute',
        )

        self.assertEqual("service-account", result["type"], 'the "type" field should be unchanged')

    def test_transform_incoming_payload_unexpected_service_access_token_values(self) -> None:
        """Test how the transformation handles type and expiration values we do not expect from IT."""
        base_service_account = {
            "clientId": str(uuid.uuid4()),
            "name": "service-account-name",
            "createdBy": "service-account-owner",
            "createdAt": 1700000000,
        }

        # An unrecognised service account type is passed through rather than dropped or rejected. RBAC proxies what IT sends here,
        # and the closed set of valid values is enforced where the field is consumed, not where it is mapped.
        unrecognised_mode = self.it_service._transform_incoming_payload(
            service_account_from_it_service={
                **base_service_account,
                IT_KEY_SERVICE_ACCOUNT_TYPE: "some-mode-we-do-not-know-about",
            }
        )

        self.assertEqual(
            "some-mode-we-do-not-know-about",
            unrecognised_mode.get("service_account_type"),
            "an unrecognised service account type from IT should be passed through untouched",
        )

        self.assertEqual(
            "service-account",
            unrecognised_mode["type"],
            'an unrecognised service account type should not affect the "type" field',
        )

        # Falsy values are treated as absent, consistent with every other field in the transformation.
        falsy_values = self.it_service._transform_incoming_payload(
            service_account_from_it_service={
                **base_service_account,
                IT_KEY_SERVICE_ACCOUNT_TYPE: "",
                IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT: 0,
            }
        )

        self.assertNotIn(
            "service_account_type", falsy_values, "an empty service account type should be treated as an absent one"
        )
        self.assertNotIn("time_expires", falsy_values, "a zero expiration should be treated as an absent one")

        # The response field is an integer, so an expiration which cannot be represented as one is dropped
        # rather than failing serialization of the whole service account.
        invalid_expiration = self.it_service._transform_incoming_payload(
            service_account_from_it_service={
                **base_service_account,
                IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT: "not-an-integer",
            }
        )
        self.assertNotIn(
            "time_expires",
            invalid_expiration,
            "an expiration that cannot be represented as an integer should be omitted",
        )

        # The realistic case: IT persists expiresAt as a Keycloak client attribute, and those are always
        # strings. A numeric string must come back as an int so that the flat principals endpoint, which
        # passes the value through untouched, agrees with the group principals endpoint, which runs it
        # through an IntegerField.
        string_expiry = self.it_service._transform_incoming_payload(
            service_account_from_it_service={
                **base_service_account,
                IT_KEY_SERVICE_ACCOUNT_EXPIRES_AT: "1800000000",
            }
        )
        self.assertEqual(
            1800000000,
            string_expiry.get("time_expires"),
            "a numeric string expiry from IT must be coerced to an int, not passed through as a string",
        )

    def test_service_account_sort_key_timestamps_are_numeric(self) -> None:
        """Test that timestamp fields sort numerically rather than as strings."""
        # Timestamps with a differing number of digits are the case a string sort gets wrong: as strings "999"
        # sorts after "1000".
        service_accounts = [
            {"clientId": "c", "time_expires": 1000},
            {"clientId": "a", "time_expires": 999},
            {"clientId": "b", "time_expires": 1001},
        ]

        service_accounts.sort(key=lambda sa: self.it_service._service_account_sort_key(sa, "time_expires"))

        self.assertEqual(
            ["a", "c", "b"],
            [sa["clientId"] for sa in service_accounts],
            "the timestamps should have been compared as numbers, not as strings",
        )

    def test_service_account_sort_key_missing_and_string_fields(self) -> None:
        """Test the sort key for service accounts missing a timestamp, and for the non-timestamp fields.

        The sort key is a tuple ``(primary, tiebreaker)`` where the tiebreaker is the ``clientId``.
        """
        # A regular service account has no expiry, so it should sort after every expiring one when ascending.
        self.assertEqual(
            (float("inf"), "a"),
            self.it_service._service_account_sort_key({"clientId": "a"}, "time_expires"),
            "a service account without an expiry should sort last when ascending",
        )

        # An unknown creation time keeps sorting first, matching what the previous string based sort did.
        self.assertEqual(
            (0.0, "a"),
            self.it_service._service_account_sort_key({"clientId": "a"}, "time_created"),
            "a service account without a creation time should keep sorting first when ascending",
        )

        # A timestamp we cannot parse falls back to the same default rather than raising.
        self.assertEqual(
            (float("inf"), ""),
            self.it_service._service_account_sort_key({"time_expires": "not-a-timestamp"}, "time_expires"),
            "an unparseable timestamp should fall back to the default instead of raising",
        )
        self.assertEqual(
            (float("inf"), ""),
            self.it_service._service_account_sort_key({"time_expires": 10**1000}, "time_expires"),
            "a timestamp too large for float should fall back instead of raising",
        )

        # "NaN" and the infinities parse as floats but are not usable as sort keys, so they fall back too. NaN is
        # the one that actually breaks a sort: every comparison against it is false, so a list containing one can
        # come back out of numeric order.
        for unorderable in ("NaN", "Infinity", "-Infinity"):
            self.assertEqual(
                (float("inf"), ""),
                self.it_service._service_account_sort_key({"time_expires": unorderable}, "time_expires"),
                f'the non finite timestamp "{unorderable}" should fall back to the default',
            )

            self.assertEqual(
                (0.0, ""),
                self.it_service._service_account_sort_key({"time_created": unorderable}, "time_created"),
                f'the non finite timestamp "{unorderable}" should fall back to the default',
            )

        # Sorting a list which contains a NaN should still come back in numeric order.
        service_accounts = [
            {"clientId": "c", "time_expires": 1000},
            {"clientId": "nan", "time_expires": "NaN"},
            {"clientId": "a", "time_expires": 999},
        ]

        service_accounts.sort(key=lambda sa: self.it_service._service_account_sort_key(sa, "time_expires"))

        self.assertEqual(
            ["a", "c", "nan"],
            [sa["clientId"] for sa in service_accounts],
            "a NaN timestamp should sort with the accounts of unknown expiry rather than disturbing the order",
        )

        # Non timestamp fields keep their case insensitive string comparison with a tiebreaker.
        self.assertEqual(
            ("myserviceaccount", ""),
            self.it_service._service_account_sort_key({"name": "MyServiceAccount"}, "name"),
            "non timestamp fields should keep being compared as case insensitive strings",
        )

        self.assertEqual(
            ("", ""),
            self.it_service._service_account_sort_key({}, "name"),
            "a missing string field should keep sorting as an empty string",
        )

    def test_service_account_sort_key_tiebreaker_on_tied_timestamps(self) -> None:
        """Test that tied timestamps are broken by clientId for stable pagination."""
        # All three service accounts have no time_expires → all tie at infinity.
        # The tiebreaker on clientId should give a stable alphabetical order.
        service_accounts = [
            {"clientId": "charlie", "name": "c"},
            {"clientId": "alice", "name": "a"},
            {"clientId": "bob", "name": "b"},
        ]

        service_accounts.sort(key=lambda sa: self.it_service._service_account_sort_key(sa, "time_expires"))

        self.assertEqual(
            ["alice", "bob", "charlie"],
            [sa["clientId"] for sa in service_accounts],
            "when timestamps tie, the clientId tiebreaker should produce a stable sort order",
        )

    def test_get_mock_service_accounts_includes_both_modes(self) -> None:
        """Test that the mocked IT responses contain both regular service accounts and service access tokens."""
        # Use fixed IDs with known last hex chars so the test is deterministic.
        # is_service_access_token checks client_id[-1] in "02468ace":
        #   - IDs ending in even hex digit → SAT
        #   - IDs ending in odd hex digit → regular
        fixed_ids = [
            "00000000-0000-0000-0000-000000000000",  # SAT (ends '0')
            "00000000-0000-0000-0000-000000000001",  # regular (ends '1')
            "00000000-0000-0000-0000-000000000002",  # SAT (ends '2')
            "00000000-0000-0000-0000-000000000003",  # regular (ends '3')
            "00000000-0000-0000-0000-00000000000a",  # SAT (ends 'a')
            "00000000-0000-0000-0000-00000000000b",  # regular (ends 'b')
            "00000000-0000-0000-0000-00000000000c",  # SAT (ends 'c')
            "00000000-0000-0000-0000-00000000000d",  # regular (ends 'd')
        ]
        principals = []
        for client_id in fixed_ids:
            principal = Principal()
            principal.service_account_id = client_id
            principal.username = f"service-account-{client_id}"
            principals.append(principal)

        # Call the function under test.
        results = self.it_service._get_mock_service_accounts(service_account_principals=principals)

        service_access_tokens = [result for result in results if "service_account_type" in result]
        regular_service_accounts = [result for result in results if "service_account_type" not in result]

        self.assertTrue(
            len(service_access_tokens) > 0,
            "the mocked service accounts should contain at least one service access token so that the environments"
            " which bypass IT exercise that shape",
        )

        self.assertTrue(
            len(regular_service_accounts) > 0,
            "the mocked service accounts should contain at least one regular service account",
        )

        for service_access_token in service_access_tokens:
            self.assertEqual(
                MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
                service_access_token["service_account_type"],
                "the mocked service access token should carry the service access token type",
            )

            self.assertIn(
                "time_expires",
                service_access_token,
                "the mocked service access token should carry an expiration time",
            )

        for regular_service_account in regular_service_accounts:
            self.assertNotIn(
                "time_expires",
                regular_service_account,
                "a mocked regular service account should not carry an expiration time",
            )

        # The type is derived from the client ID so that it does not change from one request to the next.
        repeated_results = self.it_service._get_mock_service_accounts(service_account_principals=principals)

        self.assertEqual(
            [result.get("service_account_type") for result in results],
            [result.get("service_account_type") for result in repeated_results],
            "the mocked service account type should be stable for a given service account across calls",
        )

    def test_mock_service_accounts_preserve_user_id_when_available(self) -> None:
        """The bypass path should expose the same userId field as an IT response when it is known."""
        principals = [
            Principal(
                service_account_id="00000000-0000-0000-0000-000000000000",
                username="with-user-id",
                user_id="service-account-user-id",
            ),
            Principal(
                service_account_id="00000000-0000-0000-0000-000000000001",
                username="without-user-id",
                user_id=None,
            ),
        ]

        raw_accounts = list(generate_it_service_accounts(principals))
        self.assertEqual("service-account-user-id", raw_accounts[0]["userId"])
        self.assertNotIn("userId", raw_accounts[1])

        transformed_accounts = self.it_service._get_mock_service_accounts(principals)
        self.assertEqual("service-account-user-id", transformed_accounts[0]["userId"])
        self.assertNotIn("userId", transformed_accounts[1])

    def _saved_service_account(self, client_id: str, service_account_type=None) -> Principal:
        """Create a stored service account principal for the reconciliation tests."""
        return Principal.objects.create(
            username=f"service-account-{client_id}",
            service_account_id=client_id,
            type=Principal.Types.SERVICE_ACCOUNT,
            service_account_type=service_account_type,
            tenant=self.tenant,
        )

    def test_merge_reconciles_a_missing_service_account_type(self) -> None:
        """Test that listing fills in a sub-kind the database does not have yet.

        V2 reads the database, so it can only distinguish a service access token once this column is set.
        A principal created from a username alone never sees an IT payload, so without this it would stay
        NULL forever. The read path is the only place RBAC holds both the principal and a bearer token for
        IT -- there are no service-account credentials of its own to run a job with.
        """
        client_id = str(uuid.uuid4())
        principal = self._saved_service_account(client_id)

        results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals={client_id: principal},
            it_service_accounts=[
                {"clientId": client_id, "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN}
            ],
            options={},
        )

        self.assertEqual(1, len(results))
        self.assertEqual(client_id, results[0]["clientId"])
        self.assertEqual(principal.username, results[0]["username"])
        self.assertEqual(MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN, results[0]["service_account_type"])

        principal.refresh_from_db()
        self.assertEqual(MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN, principal.service_account_type)

    def test_merge_does_not_overwrite_a_known_service_account_type(self) -> None:
        """Test that an already-stored sub-kind is left alone rather than rewritten on every listing."""
        client_id = str(uuid.uuid4())
        principal = self._saved_service_account(client_id, service_account_type="already-stored")

        results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals={client_id: principal},
            it_service_accounts=[
                {"clientId": client_id, "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN}
            ],
            options={},
        )

        self.assertEqual(1, len(results))
        self.assertEqual(client_id, results[0]["clientId"])
        self.assertEqual(principal.username, results[0]["username"])
        # The response still reflects what IT sent; only the stored value is preserved.
        self.assertEqual(MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN, results[0]["service_account_type"])

        principal.refresh_from_db()
        self.assertEqual("already-stored", principal.service_account_type)

    def test_merge_does_not_reconcile_an_ordinary_service_account(self) -> None:
        """Test that an ordinary service account is left NULL and costs no write.

        IT omits the attribute for one (CIAM-ADR-00090), so there is nothing to learn. Writing a row per
        listing for every ordinary service account would be pure cost on a read path.
        """
        client_id = str(uuid.uuid4())
        principal = self._saved_service_account(client_id)

        with CaptureQueriesContext(connection) as queries:
            results = self.it_service._merge_principals_it_service_accounts(
                service_account_principals={client_id: principal},
                it_service_accounts=[{"clientId": client_id}],
                options={},
            )

        self.assertEqual(1, len(results))
        self.assertEqual(client_id, results[0]["clientId"])
        self.assertEqual(principal.username, results[0]["username"])
        self.assertNotIn("service_account_type", results[0])

        principal.refresh_from_db()
        self.assertIsNone(principal.service_account_type)
        self.assertEqual(
            [],
            [
                q["sql"]
                for q in queries.captured_queries
                if q["sql"].lstrip().startswith('UPDATE "management_principal"')
            ],
            "an ordinary service account must not trigger a write",
        )

    def test_merge_reconciliation_failure_does_not_break_the_listing(self) -> None:
        """Test that a failed backfill still returns the listing.

        Reconciliation rides along on a read. The next listing will try again, so a write failure must
        never become a failed response for the caller.
        """
        client_id = str(uuid.uuid4())
        principal = self._saved_service_account(client_id)

        with mock.patch.object(Principal.objects, "filter", side_effect=Exception("database is sulking")):
            with enable_logging(), self.assertLogs("management.principal.it_service", level="WARNING") as logs:
                results = self.it_service._merge_principals_it_service_accounts(
                    service_account_principals={client_id: principal},
                    it_service_accounts=[
                        {"clientId": client_id, "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN}
                    ],
                    options={},
                )

        # The counts in the failure log must reflect what actually happened: this failure happens
        # before any write, so 0 of 1 -- not the attempted total presented as failures.
        self.assertIn("Reconciled the service account type for 0 of 1 principal(s)", logs.output[0])

        self.assertEqual(1, len(results), "the listing must still be returned when the backfill fails")
        self.assertEqual(client_id, results[0]["clientId"])
        self.assertEqual(MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN, results[0]["service_account_type"])

        principal.refresh_from_db()
        self.assertIsNone(principal.service_account_type, "a failed backfill must not leave a half-written sub-kind")

    def test_merge_reconciliation_skips_it_rows_without_a_client_id(self) -> None:
        """Test that an IT row with a sub-kind but no client ID cannot fail the listing.

        The merge loop skips such rows, so reconciliation must skip them too rather than raising a KeyError
        outside the write guard: an opportunistic backfill must never fail the read it rides on. A row the
        merge did identify is still reconciled normally.
        """
        client_id = str(uuid.uuid4())
        principal = self._saved_service_account(client_id)

        results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals={client_id: principal},
            it_service_accounts=[
                {"service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN},
                {"clientId": client_id, "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN},
            ],
            options={},
        )

        self.assertEqual(1, len(results), "only the row with a client ID is part of the listing")
        self.assertEqual(client_id, results[0]["clientId"])

        principal.refresh_from_db()
        self.assertEqual(
            MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
            principal.service_account_type,
            "the identified row must still be reconciled",
        )

    def test_merge_principals_it_service_accounts_keeps_service_access_token_fields(self) -> None:
        """Test that merging the IT service accounts with our principals does not drop the new fields."""
        client_id = str(uuid.uuid4())

        principal = Principal()
        principal.username = f"service-account-{client_id}"

        it_service_accounts = [
            {
                "clientId": client_id,
                "service_account_type": MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
                "time_expires": 1800000000,
            }
        ]

        # Call the function under test.
        results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals={client_id: principal},
            it_service_accounts=it_service_accounts,
            options={},
        )

        self.assertEqual(1, len(results), "the service account should have been merged with our principal")
        self.assertEqual(
            MOCK_SERVICE_ACCOUNT_TYPE_SERVICE_ACCESS_TOKEN,
            results[0]["service_account_type"],
            'the "service_account_type" field should have been preserved',
        )
        self.assertEqual(1800000000, results[0]["time_expires"], 'the "time_expires" field should have been preserved')

        # When only the usernames are requested the rest of the payload is dropped, including the new fields.
        filtered_results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals={client_id: principal},
            it_service_accounts=it_service_accounts,
            options={"username_only": "true"},
        )

        self.assertEqual(
            [{"username": principal.username}],
            filtered_results,
            'the "username_only" option should still return just the username',
        )

    def test_merge_principals_it_service_accounts(self) -> None:
        """Test that the function under test correctly merges service account principals and database principals."""
        sa_client_id = str(uuid.uuid4())
        sa_two_client_id = str(uuid.uuid4())

        # We only grab the username from the service account principals from our database, so we omit the rest of the
        # fields.
        first_principal = Principal()
        first_principal.username = f"{sa_client_id}-username"

        second_principal = Principal()
        second_principal.username = f"{sa_two_client_id}-username"

        service_account_principals = {sa_client_id: first_principal, sa_two_client_id: second_principal}

        expected_first_username = f"{sa_client_id}-username"
        expected_second_username = f"{sa_two_client_id}-username"
        it_service_accounts = [
            {"clientId": sa_client_id, "username": expected_first_username, "made_up_key": "made_up_value"},
            {"clientId": sa_two_client_id, "username": expected_second_username, "made_up_key": "made_up_value"},
            {"clientId": str(uuid.uuid4()), "username": "should-not-be-picked", "made_up_key": "made_up_value"},
        ]

        # Call the function under test.
        results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals=service_account_principals, it_service_accounts=it_service_accounts, options={}
        )

        # Since we did not specify any options, we should get the two expected service account principals and all the
        # extra keys in the payload.
        self.assertEqual(
            2,
            len(results),
            "one of the IT service accounts should have been filtered out because in theory RBAC didn't have it "
            " stored in the database",
        )

        for result in results:
            self.assertEqual(
                3,
                len(result.keys()),
                "none of the keys of the service account should have been filtered out since no options were"
                " given to the function under test",
            )

            self.assertTrue(
                (result["username"] == expected_first_username) or (result["username"] == expected_second_username),
                f"the resulting service account does not have an expected username. Expected"
                f' "{expected_first_username}" or "{expected_second_username}", got the following service account:'
                f" {result}",
            )

        # Call the function under test but with the "username_only" parameter which should filter all the other keys
        # from the resulting payload.
        filtered_results = self.it_service._merge_principals_it_service_accounts(
            service_account_principals=service_account_principals,
            it_service_accounts=it_service_accounts,
            options={"username_only": "true"},
        )

        # Now, we should get the two expected service account principals and just the "username" key.
        self.assertEqual(
            2,
            len(filtered_results),
            "one of the IT service accounts should have been filtered out because in theory RBAC didn't have it "
            " stored in the database",
        )

        for filtered_result in filtered_results:
            self.assertEqual(
                1,
                len(filtered_result.keys()),
                f"only the username key in the payload should have been kept {filtered_result}",
            )

            self.assertTrue(
                (filtered_result["username"] == expected_first_username)
                or (filtered_result["username"] == expected_second_username),
                f"the resulting service account does not have an expected username. Expected"
                f' "{expected_first_username}" or "{expected_second_username}", got the following service account:'
                f" {filtered_result}",
            )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_filtered_service_accounts(self, request_service_accounts: mock.Mock):
        """Test that the function properly requests service accounts from IT and merges them with local accounts."""
        user = User()
        user.bearer_token = "mocked-bt"

        principals_tenant_one, _ = self._create_database_service_account_principals_two_tenants()

        # Select one principal to remove in order to ensure that the local and IT account lists are merged properly.
        selected_principals = principals_tenant_one[1:]

        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(selected_principals)

        filtered = self.it_service._filtered_service_accounts(
            user=user,
            service_account_principals=principals_tenant_one,
            options={},
        )

        self.assertEqual(
            1,
            request_service_accounts.call_count,
            "Expected request_service_accounts to be called once.",
        )

        self.assertSetEqual(
            {principal.service_account_id for principal in principals_tenant_one},
            set(request_service_accounts.call_args.kwargs["client_ids"]),
            "Expected request_service_accounts to be called with the service_account_ids passed to _filtered_service_accounts.",
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=selected_principals,
            function_result=filtered,
        )

    @override_settings(IT_BYPASS_IT_CALLS=True)
    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_filtered_service_accounts_bypass_it(self, request_service_accounts: mock.Mock):
        """Test that the function does not use request_service_accounts when IT_BYPASS_IT_CALLS is set."""
        user = User()
        user.bearer_token = "mocked-bt"

        principals_tenant_one, _ = self._create_database_service_account_principals_two_tenants()

        # When IT_BYPASS_IT_CALLS is set, _filter_service_accounts should return mocked accounts.
        request_service_accounts.side_effect = lambda **kwargs: self.fail(
            "Expected request_service_accounts to not be called when IT_BYPASS_IT_CALLS is set."
        )

        filtered = self.it_service._filtered_service_accounts(
            user=user,
            service_account_principals=principals_tenant_one,
            options={},
        )

        self._assert_created_sa_and_result_are_same(
            created_database_sa_principals=principals_tenant_one,
            function_result=filtered,
        )

    @mock.patch("management.principal.it_service.ITService.request_service_accounts")
    def test_filtered_service_accounts_username_only(self, request_service_accounts: mock.Mock):
        """Test that the function returns only usernames when username_only is true."""
        user = User()
        user.bearer_token = "mocked-bt"

        principals_tenant_one, _ = self._create_database_service_account_principals_two_tenants()

        # Select one principal to remove in order to ensure that the local and IT account lists are merged properly.
        selected_principals = principals_tenant_one[1:]
        expected_usernames = {principal.username for principal in selected_principals}

        request_service_accounts.return_value = self.it_service._get_mock_service_accounts(selected_principals)

        # request_service_accounts being called with the correct arguments is tested above.

        filtered = self.it_service._filtered_service_accounts(
            user=user,
            service_account_principals=principals_tenant_one,
            options={"username_only": "true"},
        )

        self.assertEqual(
            len(selected_principals),
            len(filtered),
            "Expected the same number of accounts to be returned as provided.",
        )

        for account in filtered:
            self.assertCountEqual(
                ["username"],
                account.keys(),
                f"Expected each account to have a single key when username_only is true.",
            )

            self.assertIn(account["username"], expected_usernames)

    @override_settings(IT_BYPASS_IT_CALLS=True)
    def test_principal_filtering_without_username_match_criteria_exact_skipped(self):
        """Test the function under test skips the expected service account when filtering by exact match criteria without usernames"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Set the options for the filter.
        options = {
            "limit": 10,
            "offset": 0,
            "match_criteria": "exact",
            "usernames": None,
        }

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options=options)
        self.assertEqual(
            0,
            count,
            "unexpected number of service accounts fetched for the tenant",
        )

    @override_settings(IT_BYPASS_IT_CALLS=True)
    def test_principal_filtering_without_username_match_criteria_partial_skipped(self):
        """Test the function under test skips the expected service account when match_criteria is partial without usernames"""
        user = User()
        user.account = self.tenant.account_id
        user.org_id = self.tenant.org_id

        # Set the options for the filter.
        options = {
            "limit": 10,
            "offset": 0,
            "match_criteria": "partial",
            "usernames": None,
        }

        # Call the function under test.
        result, count = self.it_service.get_service_accounts(user=user, options=options)
        self.assertEqual(
            0,
            count,
            "unexpected number of service accounts fetched for the tenant",
        )
