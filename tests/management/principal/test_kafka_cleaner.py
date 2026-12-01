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
"""Test the principal cleaner."""

import json
import time
import uuid
from functools import partial
from time import sleep
from unittest.mock import MagicMock, Mock, patch

from core.base_consumer import RebalanceListener, RetryConfig
from django.test import override_settings
from kafka.structs import TopicPartition
from management.group.definer import seed_group
from management.group.model import Group
from management.policy.model import Policy
from management.principal.cleaner import (
    PrincipalKafkaConsumer,
    clean_tenant_principals,
)
from management.principal.model import Principal
from management.tenant_mapping.model import TenantMapping
from management.workspace.model import Workspace
from migration_tool.in_memory_tuples import (
    InMemoryRelationReplicator,
    InMemoryTuples,
    all_of,
    relation,
    resource,
    subject,
)
from prometheus_client import REGISTRY
from rest_framework import status
from tests.identity_request import IdentityRequest

from api.models import Tenant


class PrincipalCleanerTests(IdentityRequest):
    """Test the principal cleaner functions."""

    def setUp(self):
        """Set up the principal cleaner tests."""
        super().setUp()
        self.group = Group(name="groupA", tenant=self.tenant)
        self.group.save()

    def test_principal_cleanup_none(self):
        """Test that we can run a principal clean up on a tenant with no principals."""
        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")
        self.assertEqual(Principal.objects.count(), 0)

    @override_settings(BYPASS_BOP_VERIFICATION=True)
    @patch("management.principal.cleaner.PROXY.request_filtered_principals")
    def test_principal_cleanup_bypass_uses_status_all(self, mock_request):
        """BYPASS cleanup must pass status=all so disabled users are not deleted."""
        Principal.objects.create(username="disabled-user", tenant=self.tenant)
        mock_request.return_value = {
            "status_code": status.HTTP_200_OK,
            "data": [{"username": "disabled-user", "is_active": False}],
        }

        clean_tenant_principals(self.tenant)

        mock_request.assert_called_once()
        _, kwargs = mock_request.call_args
        self.assertEqual(kwargs["options"].get("status"), "all")
        self.assertEqual(Principal.objects.filter(username="disabled-user").count(), 1)

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={"status_code": status.HTTP_200_OK, "data": []},
    )
    def test_principal_cleanup_skip_cross_account_principals(self, mock_request):
        """Test that principal clean up on a tenant will skip cross account principals."""
        Principal.objects.create(username="user1", tenant=self.tenant)
        Principal.objects.create(username="CAR", cross_account=True, tenant=self.tenant)
        self.assertEqual(Principal.objects.count(), 2)

        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")
        self.assertEqual(Principal.objects.count(), 1)

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={"status_code": status.HTTP_200_OK, "data": []},
    )
    def test_principal_cleanup_skips_service_account_principals(self, mock_request):
        """Test that principal clean up on a tenant will skip service account principals."""
        # Create a to-be-removed user principal and a service account that should be left untouched.
        service_account_client_id = str(uuid.uuid4())
        Principal.objects.create(username="regular user", tenant=self.tenant)
        Principal.objects.create(
            username=f"service-account-{service_account_client_id}",
            service_account_id=service_account_client_id,
            tenant=self.tenant,
            type="service-account",
        )
        self.assertEqual(Principal.objects.count(), 2)

        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")

        # Assert that the only principal left for the tenant is the service account, which should have been left
        # untouched.
        self.assertEqual(Principal.objects.count(), 1)

        service_account = Principal.objects.all().filter(type="service-account").first()
        self.assertEqual(service_account.service_account_id, service_account_client_id)
        self.assertEqual(service_account.type, "service-account")
        self.assertEqual(service_account.username, f"service-account-{service_account_client_id}")

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={"status_code": status.HTTP_200_OK, "data": []},
    )
    def test_principal_cleanup_principal_in_group(self, mock_request):
        """Test that we can run a principal clean up on a tenant with a principal in a group."""
        self.principal = Principal(username="user1", tenant=self.tenant)
        self.principal.save()
        self.group.principals.add(self.principal)
        self.group.save()
        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")
        self.assertEqual(Principal.objects.count(), 0)

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={"status_code": status.HTTP_200_OK, "data": []},
    )
    def test_principal_cleanup_principal_not_in_group(self, mock_request):
        """Test that we can run a principal clean up on a tenant with a principal not in a group."""
        self.principal = Principal(username="user1", tenant=self.tenant)
        self.principal.save()
        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")
        self.assertEqual(Principal.objects.count(), 0)

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={"status_code": status.HTTP_200_OK, "data": [{"username": "user1"}]},
    )
    def test_principal_cleanup_principal_exists(self, mock_request):
        """Test that we can run a principal clean up on a tenant with an existing principal."""
        self.principal = Principal(username="user1", tenant=self.tenant)
        self.principal.save()
        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")
        self.assertEqual(Principal.objects.count(), 1)

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={"status_code": status.HTTP_504_GATEWAY_TIMEOUT},
    )
    def test_principal_cleanup_principal_error(self, mock_request):
        """Test that we can handle a principal clean up with an unexpected error from proxy."""
        self.principal = Principal(username="user1", tenant=self.tenant)
        self.principal.save()
        try:
            clean_tenant_principals(self.tenant)
        except Exception:
            self.fail(msg="clean_tenant_principals encountered an exception")
        self.assertEqual(Principal.objects.count(), 1)


# Kafka JSON message format (converted from XML)
KAFKA_MESSAGE_BODY = json.dumps(
    {
        "CanonicalMessage": {
            "Header": {
                "System": "WEB",
                "Operation": "update",
                "Type": "User",
                "InstanceId": "660a018a6d336076b5b57fff",
                "Timestamp": "2024-03-31T20:36:27.820",
            },
            "Payload": {
                "Sync": {
                    "User": {
                        "CreatedDate": "2024-02-16T02:57:51.738",
                        "LastUpdatedDate": "2024-02-21T06:47:24.672",
                        "Identifiers": {
                            "Identifier": [
                                {"system": "WEB", "entity-name": "User", "qualifier": "id", "text": "56780000"},
                                {"system": "FOO", "entity-name": "User", "qualifier": "id", "text": "56780001"},
                            ],
                            "Reference": [
                                {"system": "WEB", "entity-name": "Customer", "qualifier": "id", "text": "17685860"},
                                {"system": "EBS", "entity-name": "Account", "qualifier": "number", "text": "11111111"},
                            ],
                        },
                        "Status": {"State": "Inactive"},
                        "Person": {
                            "FirstName": "Test",
                            "LastName": "Principal",
                            "Salutation": "Mr.",
                            "Title": "QE",
                            "Credentials": {"Login": "principal-test"},
                        },
                    }
                }
            },
        }
    }
)

KAFKA_MESSAGE_CREATION = json.dumps(
    {
        "CanonicalMessage": {
            "Header": {
                "System": "WEB",
                "Operation": "insert",
                "Type": "User",
                "InstanceId": "660a018a6d336076b5b57fff",
                "Timestamp": "2024-03-31T20:36:27.820",
            },
            "Payload": {
                "Sync": {
                    "User": {
                        "CreatedDate": "2024-02-16T02:57:51.738",
                        "LastUpdatedDate": "2024-02-21T06:47:24.672",
                        "Identifiers": {
                            "Identifier": {
                                "system": "WEB",
                                "entity-name": "User",
                                "qualifier": "id",
                                "text": "56780000",
                            },
                            "Reference": [
                                {"system": "WEB", "entity-name": "Customer", "qualifier": "id", "text": "17685860"},
                                {"system": "EBS", "entity-name": "Account", "qualifier": "number", "text": "11111111"},
                            ],
                        },
                        "Status": {"State": "Active"},
                        "Person": {
                            "FirstName": "Test",
                            "LastName": "Principal",
                            "Salutation": "Mr.",
                            "Title": "QE",
                            "Credentials": {"Login": "principal-test"},
                        },
                    }
                }
            },
        }
    }
)

KAFKA_MESSAGE_SPECIAL = json.dumps(
    {
        "CanonicalMessage": {
            "Header": {
                "System": "WEB",
                "Operation": "insert",
                "Type": "User",
                "InstanceId": "666a018a6d336076b5b57fff",
                "Timestamp": "2024-11-12T09:48:18.260",
            },
            "Payload": {
                "Sync": {
                    "User": {
                        "CreatedDate": "2024-11-12T09:48:12.978",
                        "LastUpdatedDate": "2024-11-12T09:48:14.336",
                        "Identifiers": {
                            "Identifier": {
                                "system": "WEB",
                                "entity-name": "User",
                                "qualifier": "id",
                                "text": "56780000",
                            },
                            "Reference": {
                                "system": "WEB",
                                "entity-name": "Customer",
                                "qualifier": "id",
                                "text": "17685860",
                            },
                        },
                        "Status": {"State": "Inactive"},
                        "Person": {
                            "FirstName": "Teamnado",
                            "LastName": "Test Automation",
                            "Title": "Test User",
                            "Credentials": {"Login": "principal-test"},
                        },
                    }
                }
            },
        }
    }
)


def create_mock_kafka_message(message_body, partition=0, offset=0, topic="test-topic"):
    """Create a mock Kafka message."""
    mock_message = Mock()
    mock_message.value = message_body
    mock_message.partition = partition
    mock_message.offset = offset
    mock_message.topic = topic
    return mock_message


IT_MANAGED_KAFKA_CLUSTERS = {
    "it_managed": {
        "servers": ["it-broker-1:9096", "it-broker-2:9096"],
        "auth": {
            "bootstrap_servers": ["it-broker-1:9096", "it-broker-2:9096"],
            "sasl_plain_username": "it-user",
            "sasl_plain_password": "it-pass",
            "sasl_mechanism": "SCRAM-SHA-512",
            "security_protocol": "SASL_SSL",
            "retries": 5,
        },
    },
}


@override_settings(KAFKA_CLUSTERS=IT_MANAGED_KAFKA_CLUSTERS, KAFKA_PRINCIPAL_CLEANUP_DLQ_TOPIC=None)
class PrincipalKafkaTests(IdentityRequest):
    """Test the principal processor functions with Kafka."""

    def setUp(self):
        """Set up the principal processor tests."""
        super().setUp()
        self.principal_name = "principal-test"
        self.principal_user_id = "56780000"
        self.tenant.org_id = "17685860"
        self.tenant.save()
        self.group = Group(name="groupA", tenant=self.tenant)
        self.group.save()

    def _make_consumer(self, dry_run: bool = False, partitions: int = 1) -> PrincipalKafkaConsumer:
        consumer = PrincipalKafkaConsumer(
            retry_config=RetryConfig(
                operation_max_retries=3,
                backoff_factor=2,
                max_backoff_seconds=1,
            ),
            dry_run=dry_run,
        )

        consumer._on_partitions_assigned([TopicPartition(consumer.topic, p) for p in range(partitions)])

        return consumer

    def _make_internal_consumer_mock(self, messages):
        messages = list(messages)

        mock = MagicMock()
        mock.__iter__.return_value = iter(messages)
        mock.assignment.return_value = {TopicPartition(topic=m.topic, partition=m.partition) for m in messages}
        return mock

    def _assert_committed(self, commit_mock, expected_offsets: dict[int, int]):
        self.assertEqual(commit_mock.call_count, 1)
        actual_offsets = commit_mock.call_args.kwargs["offsets"]

        self.assertCountEqual([p.partition for p in actual_offsets.keys()], expected_offsets.keys())

        for topic_partition, actual_offset in actual_offsets.items():
            self.assertEqual(actual_offset.offset, expected_offsets[topic_partition.partition])

    def _get_metric(self, name: str, labels: dict[str, str]) -> int:
        return REGISTRY.get_sample_value(name, labels) or 0

    def _get_principal_error_metric(self):
        return self._get_metric(
            "rbac_principal_consumer_messages_processed_total",
            {"message_type": "principal", "status": "error"},
        )

    def _get_unexpected_error_metric(self):
        return self._get_metric(
            "rbac_principal_consumer_messages_processed_total",
            {"message_type": "unknown", "status": "unexpected_error"},
        )

    def _get_dlq_metric(self, message_type: str):
        return self._get_metric(
            "rbac_principal_consumer_messages_processed_total",
            {"message_type": message_type, "status": "dlq"},
        )

    def _get_success_metric(self):
        return self._get_metric(
            "rbac_principal_consumer_messages_processed_total",
            {"message_type": "principal", "status": "success"},
        )

    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_principal_cleanup_none(self, consumer_mock):
        """Test that we can run a principal clean up with no messages."""
        before = self._get_success_metric()

        # Mock consumer with no messages
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        after = self._get_success_metric()
        self.assertTrue(before == after or before is None and after is None)
        consumer_instance.close.assert_called_once()

    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @patch("management.principal.cleaner.settings.SA_NAME", "test-rbac-service")
    @patch("management.principal.cleaner.settings.ENV_NAME", "ephemeral-pr-123")
    def test_consumer_group_id_includes_environment(self, consumer_mock):
        """Test that consumer group ID includes ENV_NAME to prevent cross-environment interference."""
        # Mock consumer
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        # Verify KafkaConsumer was called with group_id containing both SA_NAME and ENV_NAME
        consumer_mock.assert_called_once()
        call_kwargs = consumer_mock.call_args[1]  # Get keyword arguments
        self.assertIn("group_id", call_kwargs)
        group_id = call_kwargs["group_id"]

        # Group ID should be: {SA_NAME}-{ENV_NAME}-principal-cleanup
        expected_group_id = "test-rbac-service-ephemeral-pr-123-principal-cleanup"
        self.assertEqual(group_id, expected_group_id)

        # Verify it includes the environment name (prevents collision)
        self.assertIn("ephemeral-pr-123", group_id)
        # Verify it includes the service name
        self.assertIn("test-rbac-service", group_id)
        # Verify it includes the topic discriminator
        self.assertIn("principal-cleanup", group_id)

    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_consumer_targets_it_managed_cluster(self, consumer_mock):
        """The cleanup consumer connects to the IT-managed cluster, not the Clowder one."""
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_mock.assert_called_once()
        call_kwargs = consumer_mock.call_args[1]
        self.assertEqual(
            call_kwargs["bootstrap_servers"],
            ["it-broker-1:9096", "it-broker-2:9096"],
        )
        # SASL auth from the it_managed profile is forwarded to the consumer...
        self.assertEqual(call_kwargs["sasl_plain_username"], "it-user")
        self.assertEqual(call_kwargs["sasl_mechanism"], "SCRAM-SHA-512")
        self.assertEqual(call_kwargs["security_protocol"], "SASL_SSL")
        # ...but producer-only configs are stripped so KafkaConsumer does not reject them.
        self.assertNotIn("retries", call_kwargs)

    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(KAFKA_CLUSTERS={})
    def test_consumer_errors_when_it_managed_unconfigured(self, consumer_mock):
        """With no IT-managed cluster configured, the consumer safely no-ops (no Clowder fallback)."""
        with self.assertRaises(RuntimeError):
            self._make_consumer()

        consumer_mock.assert_not_called()

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.group.model.AccessCache")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_cleanup_principal_in_or_not_in_group(self, consumer_mock, cache_class, proxy_mock):
        """Test that we can run a principal clean up on a tenant with a principal in a group."""
        principal_name = "principal-test"
        self.principal = Principal(username=principal_name, tenant=self.tenant, user_id="56780000")
        self.principal.save()
        self.group.principals.add(self.principal)
        self.group.save()

        before = self._get_success_metric()

        # Mock consumer with one message
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        cache_mock = MagicMock()
        cache_class.return_value = cache_mock
        self._make_consumer().start_consuming()

        after = self._get_success_metric()
        self.assertFalse(Principal.objects.filter(username=principal_name).exists())
        self.group.refresh_from_db()
        self.assertFalse(self.group.principals.all())
        cache_mock.delete_policy.assert_called_once_with(self.principal.uuid)
        self.assertTrue(before + 1 == after or (before is None and after == 1))

        # When principal not in group
        self.principal = Principal(username=principal_name, tenant=self.tenant, user_id="56780000")
        self.principal.save()

        consumer_instance.__iter__.return_value = iter([mock_message])
        self._make_consumer().start_consuming()
        self.assertFalse(Principal.objects.filter(username=principal_name).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_cleanup_principal_does_not_exist(self, consumer_mock, proxy_mock):
        """Test that can run a principal clean up with a principal does not exist."""
        principal_name = "principal-keep"
        self.principal = Principal(username=principal_name, tenant=self.tenant)
        self.principal.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()
        self.assertTrue(Principal.objects.filter(username=principal_name).exists())

        consumer_instance.__iter__.return_value = iter([create_mock_kafka_message(KAFKA_MESSAGE_SPECIAL)])
        self._make_consumer().start_consuming()
        # Verify second message processing also doesn't delete the existing principal
        self.assertTrue(Principal.objects.filter(username=principal_name).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "email": "test_user@email.com",
                    "first_name": "user",
                    "last_name": "test",
                    "is_org_admin": False,
                    "is_active": True,
                }
            ],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(PRINCIPAL_CLEANUP_UPDATE_ENABLED_KAFKA=True)
    def test_principal_creation_event_updates_existing_principal(self, consumer_mock, proxy_mock):
        """Test that we can run principal creation event."""
        public_tenant = Tenant.objects.get(tenant_name="public")
        Group.objects.create(name="default", platform_default=True, tenant=public_tenant)

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        tenant = Tenant.objects.get(org_id="17685860")
        Principal.objects.create(tenant=tenant, username="principal-test")
        self._make_consumer().start_consuming()

        consumer_instance.close.assert_called_once()
        self.assertTrue(Tenant.objects.filter(org_id="17685860").exists())
        self.assertTrue(Principal.objects.filter(user_id=self.principal_user_id).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("management.principal.cleaner.retrieve_user_info_kafka")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_failure_processing_message(self, consumer_mock, retrieve_user_mock, proxy_mock):
        """Test failure handling when processing message."""
        principal_name = "principal-test"
        principal = Principal.objects.create(username=principal_name, tenant=self.tenant)
        principal.save()
        self.group.principals.add(principal)
        self.group.save()

        before = self._get_unexpected_error_metric()
        success_before = self._get_success_metric()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        retrieve_user_mock.side_effect = RuntimeError("Something went wrong")

        consumer = self._make_consumer()

        with self.assertRaises(RuntimeError):
            consumer.start_consuming()

        after = self._get_unexpected_error_metric()
        success_after = self._get_success_metric()
        self.assertTrue(Principal.objects.filter(username=principal_name).exists())
        self.group.refresh_from_db()
        self.assertTrue(self.group.principals.all())
        self.assertEqual(before + 1, after)
        self.assertTrue(success_before == success_after)

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_dry_run_mode_does_not_modify_database(self, consumer_mock, proxy_mock):
        """Test that dry-run mode processes messages but doesn't modify the database."""
        principal_name = "principal-test-dry-run"
        self.principal = Principal(username=principal_name, tenant=self.tenant, user_id="56780000")
        self.principal.save()
        self.group.principals.add(self.principal)
        self.group.save()

        # Verify principal exists before dry-run
        self.assertTrue(Principal.objects.filter(username=principal_name).exists())
        initial_principal_count = Principal.objects.count()

        # Mock consumer with one message (inactive user)
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        # Run in dry-run mode
        before_dry_run = REGISTRY.get_sample_value("rbac_principal_consumer_dry_run_messages_total") or 0
        self._make_consumer(dry_run=True).start_consuming()
        after_dry_run = REGISTRY.get_sample_value("rbac_principal_consumer_dry_run_messages_total") or 0

        # Dry-run must not call BOP (payload-only validation)
        proxy_mock.assert_not_called()

        # Verify principal still exists (dry-run didn't delete it)
        self.assertTrue(Principal.objects.filter(username=principal_name).exists())
        self.assertEqual(Principal.objects.count(), initial_principal_count)
        self.group.refresh_from_db()
        self.assertTrue(self.group.principals.filter(username=principal_name).exists())

        # Verify dry-run metric was incremented
        self.assertEqual(
            after_dry_run,
            before_dry_run + 1,
            f"Expected dry-run metric to increment by 1, but went from {before_dry_run} to {after_dry_run}",
        )

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.RBACProducer")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_DLQ_TOPIC", "test-dlq-topic")
    def test_dry_run_mode_handles_errors_gracefully(self, consumer_mock, dlq_producer_mock, proxy_mock):
        """Test that dry-run mode sends malformed messages to DLQ for inspection."""
        # Mock consumer with malformed message
        mock_message = create_mock_kafka_message(b'{"invalid": "json without required fields"}')
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        # Mock DLQ producer
        mock_dlq_instance = MagicMock()
        dlq_producer_mock.return_value = mock_dlq_instance

        # Run in dry-run mode
        before_errors = REGISTRY.get_sample_value("rbac_principal_consumer_dry_run_errors_total") or 0
        self._make_consumer(dry_run=True).start_consuming()
        after_errors = REGISTRY.get_sample_value("rbac_principal_consumer_dry_run_errors_total") or 0

        # Verify error metric was incremented
        self.assertEqual(
            after_errors,
            before_errors + 1,
            f"Expected error metric to increment by 1, but went from {before_errors} to {after_errors}",
        )

        # Verify message was sent to DLQ for inspection
        mock_dlq_instance.send_kafka_message.assert_called_once()
        dlq_call_args = mock_dlq_instance.send_kafka_message.call_args
        self.assertEqual(dlq_call_args[0][0], "test-dlq-topic")  # First positional arg is topic
        dlq_message = dlq_call_args[0][1]  # Second positional arg is the message
        self.assertTrue(dlq_message["dry_run"])  # Should be marked as dry-run
        self.assertIn("error", dlq_message)  # Should contain error details

    @patch("management.principal.cleaner.retrieve_user_info_kafka")
    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.RBACProducer")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_DLQ_TOPIC", "test-dlq-topic")
    def test_dry_run_mode_handles_transient_errors(
        self, consumer_mock, dlq_producer_mock, proxy_mock, retrieve_user_mock
    ):
        """Test that dry-run mode does NOT send transient errors to DLQ."""
        # Mock consumer with valid message
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        # Mock DLQ producer
        mock_dlq_instance = MagicMock()
        dlq_producer_mock.return_value = mock_dlq_instance

        # Mock a transient error (e.g., network timeout when calling BOP)
        retrieve_user_mock.side_effect = ConnectionError("Network timeout")

        # Run in dry-run mode
        before_errors = REGISTRY.get_sample_value("rbac_principal_consumer_dry_run_errors_total") or 0
        self._make_consumer(dry_run=True).start_consuming()
        after_errors = REGISTRY.get_sample_value("rbac_principal_consumer_dry_run_errors_total") or 0

        # Verify error metric was incremented
        self.assertEqual(
            after_errors,
            before_errors + 1,
            f"Expected error metric to increment by 1, but went from {before_errors} to {after_errors}",
        )

        # Verify message was NOT sent to DLQ (transient errors should retry, not go to DLQ)
        mock_dlq_instance.send_kafka_message.assert_not_called()

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_kafka_consumer_handles_xml_messages_from_bridge(self, consumer_mock, bootstrap_mock, proxy_mock):
        """Test that Kafka consumer can process XML messages from UMB->Kafka bridge."""
        # XML message from UMB bridge (raw UMB message body copied to Kafka)
        xml_message = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b"<CanonicalMessage>"
            b"<Header><InstanceId>test123</InstanceId></Header>"
            b"<Payload><Sync><User>"
            b"<Identifiers>"
            b'<Identifier system="WEB" entity-name="User" qualifier="id">56780000</Identifier>'
            b'<Reference system="WEB" entity-name="Customer" qualifier="id">17685860</Reference>'
            b"</Identifiers>"
            b'<Status primary="true"><State>Inactive</State></Status>'
            b"<Person><Credentials><Login>test-user</Login></Credentials></Person>"
            b"</User></Sync></Payload>"
            b"</CanonicalMessage>"
        )

        mock_message = create_mock_kafka_message(xml_message)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        # Mock bootstrap service
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        # Run in normal mode - should parse XML and call update_user
        self._make_consumer().start_consuming()

        # Verify update_user was called (XML message was successfully parsed)
        mock_service.update_user.assert_called()

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_format_detection_prefers_json_over_xml(self, consumer_mock, bootstrap_mock, proxy_mock):
        """Test that format detection tries JSON first before XML."""
        # Valid JSON message (should be parsed as JSON, not XML)
        json_message = KAFKA_MESSAGE_BODY.encode("utf-8")

        mock_message = create_mock_kafka_message(json_message)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        # Mock bootstrap service
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        # Patch retrieve_user_info_kafka and retrieve_user_info_xml to track which is called
        with patch("management.principal.cleaner.retrieve_user_info_kafka") as kafka_retrieve_mock:
            with patch("management.principal.cleaner.retrieve_user_info_xml") as xml_retrieve_mock:
                # Set up mock to return a user
                from api.models import User

                mock_user = User()
                mock_user.username = "test-user"
                mock_user.user_id = "56780000"
                mock_user.org_id = "17685860"
                mock_user.is_active = False
                kafka_retrieve_mock.return_value = mock_user

                # Run in normal mode
                self._make_consumer().start_consuming()

                # Verify JSON retrieval was called (not XML retrieval)
                kafka_retrieve_mock.assert_called_once()
                xml_retrieve_mock.assert_not_called()

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.RBACProducer")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_DLQ_TOPIC", "test-dlq-topic")
    def test_transaction_rollback_on_permanent_error_after_partial_db_write(
        self, consumer_mock, dlq_producer_mock, proxy_mock
    ):
        """Test that transaction is rolled back when permanent error occurs after partial DB writes."""
        # Create a principal that exists in DB
        principal_name = "test-principal-rollback"
        self.principal = Principal(username=principal_name, tenant=self.tenant, user_id="56780000")
        self.principal.save()
        initial_principal_count = Principal.objects.count()

        # Mock DLQ producer
        mock_dlq_instance = MagicMock()
        dlq_producer_mock.return_value = mock_dlq_instance

        # Create a message that will partially succeed then fail
        # Use a JSON message that will parse successfully but fail during processing
        malformed_json = json.dumps(
            {
                "CanonicalMessage": {
                    "Header": {
                        "System": "WEB",
                        "Operation": "update",
                        "Type": "User",
                        "InstanceId": "test123",
                        "Timestamp": "2024-03-31T20:36:27.820",
                    },
                    "Payload": {
                        "Sync": {
                            "User": {
                                # Missing required Identifiers field - will cause KeyError during retrieve_user_info_kafka
                                "Status": {"State": "Inactive"},
                                "Person": {"Credentials": {"Login": "test-user"}},
                            }
                        }
                    },
                }
            }
        )

        mock_message = create_mock_kafka_message(malformed_json.encode("utf-8"))
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        before_dlq = self._get_dlq_metric("unknown")
        self._make_consumer().start_consuming()
        after_dlq = self._get_dlq_metric("unknown")

        # Verify failure metric was incremented
        self.assertEqual(after_dlq, before_dlq + 1)

        # Verify message was sent to DLQ
        mock_dlq_instance.send_kafka_message.assert_called_once()

        # CRITICAL: Verify that the principal count hasn't changed (transaction was rolled back)
        # If the transaction wasn't rolled back, any partial DB writes would be committed
        self.assertEqual(Principal.objects.count(), initial_principal_count)
        # Original principal should still exist
        self.assertTrue(Principal.objects.filter(username=principal_name).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_dry_run_mode_does_not_call_update_user(self, consumer_mock, bootstrap_mock, proxy_mock):
        """Test that dry-run mode does not call bootstrap_service.update_user()."""
        # Mock consumer with one message
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = self._make_internal_consumer_mock([mock_message])
        consumer_mock.return_value = consumer_instance

        # Mock bootstrap service
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        # Run in dry-run mode
        self._make_consumer(dry_run=True).start_consuming()

        # Verify update_user was NOT called
        mock_service.update_user.assert_not_called()
        # Dry-run skips BOP as well
        proxy_mock.assert_not_called()

    @patch(
        "management.principal.proxy.PrincipalProxy._request_principals",
        return_value={
            "status_code": status.HTTP_200_OK,
            "data": [],
        },
    )
    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_normal_mode_calls_update_user(self, consumer_mock, bootstrap_mock, proxy_mock):
        """Test that normal mode (not dry-run) calls bootstrap_service.update_user()."""
        # Mock consumer with one message
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        # Mock bootstrap service
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        # Run in normal mode (dry_run=False)
        self._make_consumer(dry_run=False).start_consuming()

        # Verify update_user WAS called
        mock_service.update_user.assert_called()

    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("management.principal.proxy.PrincipalProxy.request_filtered_principals")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(KAFKA_PRINCIPAL_CLEANUP_BOP_BATCH_SIZE=100, PRINCIPAL_CLEANUP_UPDATE_ENABLED_KAFKA=True)
    def test_bop_batch_dedupes_duplicate_user_ids(self, consumer_mock, proxy_mock, bootstrap_mock):
        """Duplicate user_ids: one BOP call; each message still runs update_user; all offsets commit."""
        proxy_mock.return_value = {
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "is_org_admin": False,
                    "is_active": False,
                }
            ],
        }
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        # Three messages for the same user_id
        messages = [create_mock_kafka_message(KAFKA_MESSAGE_BODY, offset=i) for i in range(3)]
        consumer_instance = self._make_internal_consumer_mock(messages)
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        proxy_mock.assert_called_once()
        called_user_ids = proxy_mock.call_args[0][0]
        self.assertEqual(called_user_ids, ["56780000"])
        # BOP is deduped; DB apply still runs per message for safe at-least-once semantics
        self.assertEqual(mock_service.update_user.call_count, 3)
        self._assert_committed(consumer_instance.commit, {0: 3})

    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("management.principal.proxy.PrincipalProxy.request_filtered_principals")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(KAFKA_PRINCIPAL_CLEANUP_BOP_BATCH_SIZE=100, PRINCIPAL_CLEANUP_UPDATE_ENABLED_KAFKA=True)
    def test_bop_batch_dedupes_cross_partition_user_ids(self, consumer_mock, proxy_mock, bootstrap_mock):
        """Same user_id on different partitions: one BOP call; update_user once per message."""
        proxy_mock.return_value = {
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "is_org_admin": False,
                    "is_active": False,
                }
            ],
        }
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        messages = [
            create_mock_kafka_message(KAFKA_MESSAGE_BODY, partition=0, offset=10),
            create_mock_kafka_message(KAFKA_MESSAGE_BODY, partition=1, offset=5),
        ]
        consumer_instance = self._make_internal_consumer_mock(messages)
        consumer_mock.return_value = consumer_instance

        self._make_consumer(partitions=2).start_consuming()

        proxy_mock.assert_called_once()
        self.assertEqual(mock_service.update_user.call_count, 2)
        self._assert_committed(consumer_instance.commit, {0: 11, 1: 6})

    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("management.principal.proxy.PrincipalProxy.request_filtered_principals")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(KAFKA_PRINCIPAL_CLEANUP_BATCH_TIMEOUT_MS=5000)
    def test_batch_timeout(self, consumer_mock, proxy_mock, bootstrap_mock):
        """Test that normal mode (not dry-run) calls bootstrap_service.update_user()."""

        # Mock consumer with one message
        def generate_messages():
            for offset in range(1, 5):
                sleep(1.3)
                yield create_mock_kafka_message(KAFKA_MESSAGE_BODY, offset=offset)

                # The batch should be closed early only once 5 seconds have elapsed. Since we add 1.3 seconds of delay,
                # after 3 messages there will have been 3.9 seconds of delay (with 1.1 second of margin below 5),
                # while after 4 messages there will have been 5.2 seconds of delay (which should end the batch).
                if offset <= 3:
                    mock_service.update_user.assert_not_called()
                else:
                    mock_service.update_user.assert_called()

        proxy_mock.return_value = {
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "is_org_admin": False,
                    "is_active": False,
                }
            ],
        }

        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter(generate_messages())
        consumer_mock.return_value = consumer_instance

        # Mock bootstrap service
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        mock_service.update_user.assert_not_called()
        self._make_consumer(dry_run=False).start_consuming()

        # Just to be sure.
        mock_service.update_user.assert_called()

    @patch("management.principal.cleaner.get_tenant_bootstrap_service")
    @patch("management.principal.proxy.PrincipalProxy.request_filtered_principals")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(KAFKA_PRINCIPAL_CLEANUP_BATCH_TIMEOUT_MS=5000)
    def test_cleanup_ignore_revoked_partitions(self, consumer_mock, proxy_mock, bootstrap_mock):
        """Test that normal mode (not dry-run) calls bootstrap_service.update_user()."""
        proxy_mock.return_value = {
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "is_org_admin": False,
                    "is_active": False,
                }
            ],
        }

        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter(
            [
                create_mock_kafka_message(KAFKA_MESSAGE_BODY, partition=0),
                create_mock_kafka_message(KAFKA_MESSAGE_BODY, partition=1),
                create_mock_kafka_message(KAFKA_MESSAGE_BODY, partition=2),
            ]
        )
        consumer_mock.return_value = consumer_instance

        # Mock bootstrap service
        mock_service = MagicMock()
        bootstrap_mock.return_value = mock_service

        mock_service.update_user.assert_not_called()
        consumer = self._make_consumer(dry_run=False, partitions=3)
        consumer._on_partitions_revoked([TopicPartition(consumer.topic, 1)])
        consumer.start_consuming()

        # Should have been called only for partitions 0 and 2.
        self.assertEqual(mock_service.update_user.call_count, 2)


@override_settings(V2_BOOTSTRAP_TENANT=True, PRINCIPAL_CLEANUP_UPDATE_ENABLED_KAFKA=True)
class PrincipalKafkaTestsWithV2TenantBootstrap(PrincipalKafkaTests):
    """Test the principal processor functions with V2 tenant bootstrap enabled."""

    _tuples: InMemoryTuples

    def setUp(self):
        """Set up V2 tenant bootstrap tests."""
        super().setUp()
        seed_group()
        self._tuples = InMemoryTuples()

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_cleanup_same_principal_name_in_multiple_tenants(self, consumer_mock, proxy_mock):
        """Test that can run a principal clean up with a principal that have multiple tenants."""
        another_tenant = Tenant.objects.create(
            tenant_name="another", account_id="11111112", org_id="17685861", ready=True
        )
        self.principal = Principal.objects.create(username=self.principal_name, user_id="56780000", tenant=self.tenant)
        Principal.objects.create(username=self.principal_name, user_id="12340000", tenant=another_tenant)
        self.assertEqual(Principal.objects.filter(username=self.principal_name).count(), 2)

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_instance.close.assert_called_once()
        self.assertFalse(Principal.objects.filter(username=self.principal_name, tenant=self.tenant).exists())
        self.assertTrue(Principal.objects.filter(username=self.principal_name, tenant=another_tenant).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_cleanup_principal_does_not_exist_no_tenant(self, consumer_mock, proxy_mock):
        """Test cleanup when principal exists but tenant doesn't match."""
        principal_name = "principal-keep"
        # Create principal for a different tenant than what's in the message
        other_tenant = Tenant.objects.create(tenant_name="other", account_id="99999", org_id="99999999", ready=True)
        self.principal = Principal(username=principal_name, tenant=other_tenant)
        self.principal.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        # Principal in other tenant should remain
        self.assertTrue(Principal.objects.filter(username=principal_name, tenant=other_tenant).exists())
        consumer_instance.close.assert_called_once()

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "email": "test_user@email.com",
                    "first_name": "user",
                    "last_name": "test",
                    "is_org_admin": False,
                    "is_active": True,
                }
            ],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_principal_creation_event_bootstraps_new_tenant(self, consumer_mock, proxy_mock):
        """Test that principal creation event creates and bootstraps a new tenant."""
        Tenant.objects.get(org_id="17685860").delete()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        with patch(
            "management.principal.cleaner.OutboxReplicator", new=partial(InMemoryRelationReplicator, self._tuples)
        ):
            self._make_consumer().start_consuming()

            consumer_instance.close.assert_called_once()

            self.assertTenantBootstrappedByOrgId("17685860")
            self.assertFalse(Tenant.objects.get(org_id="17685860").ready)

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "email": "test_user@email.com",
                    "first_name": "user",
                    "last_name": "test",
                    "is_org_admin": False,
                    "is_active": True,
                }
            ],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_principal_creation_event_bootstraps_existing_tenants(self, consumer_mock, proxy_mock):
        """Test that principal creation event bootstraps existing tenant."""
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        with patch(
            "management.principal.cleaner.OutboxReplicator", new=partial(InMemoryRelationReplicator, self._tuples)
        ):
            self._make_consumer().start_consuming()

            consumer_instance.close.assert_called_once()

            self.assertTenantBootstrappedByOrgId("17685860")

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "email": "test_user@email.com",
                    "first_name": "user",
                    "last_name": "test",
                    "is_org_admin": False,
                    "is_active": True,
                }
            ],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_principal_creation_event_does_not_bootstrap_already_bootstraped_tenant(self, consumer_mock, proxy_mock):
        """Test that already bootstrapped tenant stays ready."""
        tenant = Tenant.objects.get(org_id="17685860")
        tenant.ready = True
        tenant.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_instance.close.assert_called_once()
        tenant.refresh_from_db()
        self.assertTrue(tenant.ready)

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "email": "test_user@email.com",
                    "first_name": "user",
                    "last_name": "test",
                    "is_org_admin": False,
                    "is_active": True,
                }
            ],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_principal_creation_event_does_not_create_principal(self, consumer_mock, proxy_mock):
        """Test that principal creation event creates tenant but does not create principal (upsert=False)."""
        Tenant.objects.get(org_id="17685860").delete()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_instance.close.assert_called_once()
        self.assertTrue(Tenant.objects.filter(org_id="17685860").exists())
        self.assertFalse(Principal.objects.filter(user_id=self.principal_user_id).exists())

    @patch("management.principal.proxy.PrincipalProxy.request_filtered_principals", return_value={"status_code": 500})
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_principal_creation_event_does_not_create_principal_nor_tenant(self, consumer_mock, proxy_mock):
        """Test that nothing is created when proxy returns error."""
        Tenant.objects.filter(org_id="17685860").delete()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        with self.assertRaises(Exception) as context:
            self._make_consumer().start_consuming()

        self.assertIn("BOP response missing 'data' key", str(context.exception))

        consumer_instance.close.assert_called_once()
        # Nothing should be created on proxy error
        self.assertFalse(Tenant.objects.filter(org_id="17685860").exists())
        self.assertFalse(Principal.objects.filter(username=self.principal_name).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={
            "status_code": 200,
            "data": [
                {
                    "user_id": 56780000,
                    "org_id": "17685860",
                    "username": "principal-test",
                    "email": "test_user@email.com",
                    "first_name": "user",
                    "last_name": "test",
                    "is_org_admin": False,
                    "is_active": True,
                }
            ],
        },
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(PRINCIPAL_CLEANUP_UPDATE_ENABLED_KAFKA=False)
    def test_principal_creation_event_disabled(self, consumer_mock, proxy_mock):
        """Test that when update setting is disabled we do not add tenants for new, active users."""
        Tenant.objects.get(org_id="17685860").delete()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_CREATION)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_instance.close.assert_called_once()
        self.assertFalse(Tenant.objects.filter(org_id="17685860").exists())
        self.assertFalse(Principal.objects.filter(user_id=self.principal_user_id).exists())

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("management.group.model.AccessCache")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_disable_principal_which_is_in_or_not_in_group(self, consumer_mock, cache_class, proxy_mock):
        """Test deleting a principal that is in a group when inactive."""
        principal_name = "principal-test"
        self.principal = Principal(username=principal_name, tenant=self.tenant, user_id="56780000")
        self.principal.save()
        self.group.principals.add(self.principal)
        self.group.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)  # Inactive state
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        cache_mock = MagicMock()
        cache_class.return_value = cache_mock

        self._make_consumer().start_consuming()

        # Principal should be deleted when inactive and not found in proxy
        self.assertFalse(Principal.objects.filter(username=principal_name).exists())
        cache_mock.delete_policy.assert_called_once_with(self.principal.uuid)

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("management.group.model.AccessCache")
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_disable_principal_without_user_id_in_group(self, consumer_mock, cache_class, proxy_mock):
        """Test deleting a principal without user_id that is in a group when inactive."""
        principal_name = "principal-test"
        # Principal without user_id
        self.principal = Principal(username=principal_name, tenant=self.tenant)
        self.principal.save()
        principal_uuid = self.principal.uuid
        self.group.principals.add(self.principal)
        self.group.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        cache_mock = MagicMock()
        cache_class.return_value = cache_mock

        self._make_consumer().start_consuming()

        # Principal should be deleted when inactive and not found in proxy
        self.assertFalse(Principal.objects.filter(username=principal_name).exists())
        cache_mock.delete_policy.assert_called_once_with(principal_uuid)

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_same_tenant_keeps_ready(self, consumer_mock, proxy_mock):
        """Test that ready tenant stays ready after principal event."""
        tenant = Tenant.objects.get(org_id="17685860")
        tenant.ready = True
        tenant.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        tenant.refresh_from_db()
        self.assertTrue(tenant.ready)

    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    def test_same_tenant_keeps_unready(self, consumer_mock, proxy_mock):
        """Test that unready tenant stays unready after update event."""
        tenant = Tenant.objects.get(org_id="17685860")
        tenant.ready = False
        tenant.save()

        # Update event (not insert) shouldn't bootstrap tenant
        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        tenant.refresh_from_db()
        self.assertFalse(tenant.ready)

    @patch("management.inventory_replicator.outbox_replicator.OutboxReplicator.replicate")
    @patch(
        "management.principal.proxy.PrincipalProxy.request_filtered_principals",
        return_value={"status_code": 200, "data": []},
    )
    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @override_settings(V2_BOOTSTRAP_TENANT=False)
    def test_non_bootstrapped_tenant_no_principal_disabled_user_does_not_produce_replication_event(
        self, consumer_mock, proxy_mock, replicate_mock
    ):
        """Test that non-V2 tenant with disabled user doesn't produce replication events."""
        principal_name = "principal-test"
        self.principal = Principal(username=principal_name, tenant=self.tenant, user_id="56780000")
        self.principal.save()

        mock_message = create_mock_kafka_message(KAFKA_MESSAGE_BODY)  # Inactive
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([mock_message])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        # Principal should be deleted when inactive and not found in proxy
        self.assertFalse(Principal.objects.filter(username=principal_name).exists())
        # No replication events should be produced for non-V2 tenants
        replicate_mock.assert_not_called()
        consumer_instance.close.assert_called_once()

    def assertTenantBootstrappedByOrgId(self, org_id: str):
        """Assert that a tenant has been fully bootstrapped with V2 components."""
        tenant = Tenant.objects.get(org_id=org_id)
        self.assertIsNotNone(tenant)
        mapping = TenantMapping.objects.get(tenant=tenant)
        self.assertIsNotNone(mapping)
        workspaces = list(Workspace.objects.filter(tenant=tenant))
        self.assertEqual(len(workspaces), 2)
        default = Workspace.objects.default(tenant=tenant)
        self.assertIsNotNone(default)
        root = Workspace.objects.root(tenant=tenant)
        self.assertIsNotNone(root)

        platform_default_policy = Policy.objects.get(group=Group.objects.get(platform_default=True))
        admin_default_policy = Policy.objects.get(group=Group.objects.get(admin_default=True))

        self.assertEqual(default.parent_id, root.id)
        self.assertEqual(
            1,
            self._tuples.count_tuples(
                all_of(
                    resource("rbac", "workspace", default.id),
                    relation("binding"),
                    subject("rbac", "role_binding", mapping.default_role_binding_uuid),
                )
            ),
        )
        self.assertEqual(
            1,
            self._tuples.count_tuples(
                all_of(
                    resource("rbac", "role_binding", mapping.default_role_binding_uuid),
                    relation("subject"),
                    subject("rbac", "group", mapping.default_group_uuid, "member"),
                )
            ),
        )
        self.assertEqual(
            1,
            self._tuples.count_tuples(
                all_of(
                    resource("rbac", "role_binding", mapping.default_role_binding_uuid),
                    relation("role"),
                    subject("rbac", "role", platform_default_policy.uuid),
                )
            ),
        )

        self.assertEqual(
            1,
            self._tuples.count_tuples(
                all_of(
                    resource("rbac", "workspace", default.id),
                    relation("binding"),
                    subject("rbac", "role_binding", mapping.default_admin_role_binding_uuid),
                )
            ),
        )
        self.assertEqual(
            1,
            self._tuples.count_tuples(
                all_of(
                    resource("rbac", "role_binding", mapping.default_admin_role_binding_uuid),
                    relation("subject"),
                    subject("rbac", "group", mapping.default_admin_group_uuid, "member"),
                )
            ),
        )
        self.assertEqual(
            1,
            self._tuples.count_tuples(
                all_of(
                    resource("rbac", "role_binding", mapping.default_admin_role_binding_uuid),
                    relation("role"),
                    subject("rbac", "role", admin_default_policy.uuid),
                )
            ),
        )

    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @patch("management.principal.cleaner.settings.SA_NAME", "test-rbac")
    @patch("management.principal.cleaner.settings.ENV_NAME", "stage")
    def test_kafka_config_includes_static_membership_and_timeouts(self, consumer_mock):
        """Test that kafka_config includes timeout tuning by default."""
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_mock.assert_called_once()
        call_kwargs = consumer_mock.call_args[1]

        # Assert timeout values are configured
        self.assertIn("session_timeout_ms", call_kwargs)
        self.assertIn("heartbeat_interval_ms", call_kwargs)
        self.assertIn("max_poll_interval_ms", call_kwargs)

        # Verify default values (45s session, 15s heartbeat, 300s max_poll)
        self.assertEqual(call_kwargs["session_timeout_ms"], 45000)
        self.assertEqual(call_kwargs["heartbeat_interval_ms"], 15000)
        self.assertEqual(call_kwargs["max_poll_interval_ms"], 300000)

        consumer_instance.close.assert_called_once()

    @patch("core.base_consumer.KafkaConsumer")
    @patch("management.principal.cleaner.settings.KAFKA_PRINCIPAL_CLEANUP_TOPIC", "test-topic")
    @patch("management.principal.cleaner.settings.SA_NAME", "test-rbac")
    @patch("management.principal.cleaner.settings.ENV_NAME", "stage")
    @override_settings(
        KAFKA_PRINCIPAL_CLEANUP_SESSION_TIMEOUT_MS=60000,
        KAFKA_PRINCIPAL_CLEANUP_HEARTBEAT_INTERVAL_MS=20000,
        KAFKA_PRINCIPAL_CLEANUP_MAX_POLL_INTERVAL_MS=600000,
    )
    def test_kafka_config_timeouts_configurable(self, consumer_mock):
        """Test that timeout values are configurable via settings."""
        consumer_instance = MagicMock()
        consumer_instance.__iter__.return_value = iter([])
        consumer_mock.return_value = consumer_instance

        self._make_consumer().start_consuming()

        consumer_mock.assert_called_once()
        call_kwargs = consumer_mock.call_args[1]

        # Assert custom timeout values are used
        self.assertEqual(call_kwargs["session_timeout_ms"], 60000)
        self.assertEqual(call_kwargs["heartbeat_interval_ms"], 20000)
        self.assertEqual(call_kwargs["max_poll_interval_ms"], 600000)

        consumer_instance.close.assert_called_once()
