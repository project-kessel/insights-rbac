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

"""Tests for the Inventory API replicator."""

from unittest.mock import MagicMock, patch

import grpc
from django.test import TestCase
from google.protobuf import any_pb2
from google.rpc import error_details_pb2, status_pb2

from management.inventory_replicator.inventory_api_replicator import InventoryApiReplicator
from management.inventory_replicator.types import ObjectReference, ObjectType, RelationTuple, SubjectReference


def make_relation_tuple():
    """Build a valid relationship for Inventory API request tests."""
    return RelationTuple(
        resource=ObjectReference(type=ObjectType(namespace="rbac", name="group"), id="group-1"),
        relation="member",
        subject=SubjectReference(
            subject=ObjectReference(type=ObjectType(namespace="rbac", name="principal"), id="user-1")
        ),
    )


class FailedPreconditionError(grpc.RpcError):
    """A FAILED_PRECONDITION error, optionally with the reason a real server attaches."""

    def __init__(self, message, reason=None):
        """Store the message and reason."""
        super().__init__(message)
        self._message = message
        self._reason = reason

    def code(self):
        """Return the gRPC status code."""
        return grpc.StatusCode.FAILED_PRECONDITION

    def details(self):
        """Return the error message."""
        return self._message

    def trailing_metadata(self):
        """Return the rich error status, if this error has a reason."""
        if self._reason is None:
            return ()
        detail = any_pb2.Any()
        detail.Pack(error_details_pb2.ErrorInfo(reason=self._reason))
        status = status_pb2.Status(code=self.code().value[0], message=self._message, details=[detail])
        return (("grpc-status-details-bin", status.SerializeToString()),)


class InventoryApiReplicatorTests(TestCase):
    """Test relationship writes to the Inventory API."""

    @patch("management.inventory_replicator.inventory_api_replicator.tuple_service_pb2_grpc.KesselTupleServiceStub")
    @patch("management.inventory_replicator.inventory_api_replicator.create_client_channel_inventory")
    @patch("management.inventory_replicator.inventory_api_replicator.get_inventory_auth_metadata", return_value=[])
    def test_write_relationships_accepts_protobuf_relationships(
        self, mock_auth_metadata, mock_create_channel, mock_stub_class
    ):
        """Kafka-decoded protobuf relationships are sent to CreateTuples unchanged."""
        relationship = make_relation_tuple().as_message()
        mock_stub = MagicMock()
        mock_stub_class.return_value = mock_stub

        InventoryApiReplicator().write_relationships([relationship])

        request = mock_stub.CreateTuples.call_args.args[0]
        self.assertTrue(request.upsert)
        self.assertEqual(list(request.tuples), [relationship])

    @patch("management.inventory_replicator.inventory_api_replicator.tuple_service_pb2_grpc.KesselTupleServiceStub")
    @patch("management.inventory_replicator.inventory_api_replicator.create_client_channel_inventory")
    @patch("management.inventory_replicator.inventory_api_replicator.get_inventory_auth_metadata", return_value=[])
    def test_write_relationships_converts_relation_tuples(
        self, mock_auth_metadata, mock_create_channel, mock_stub_class
    ):
        """RelationTuple inputs are converted via as_message before sending."""
        relation_tuple = make_relation_tuple()
        expected = relation_tuple.as_message()
        mock_stub = MagicMock()
        mock_stub_class.return_value = mock_stub

        InventoryApiReplicator().write_relationships([relation_tuple])

        request = mock_stub.CreateTuples.call_args.args[0]
        self.assertTrue(request.upsert)
        self.assertEqual(list(request.tuples), [expected])

    @patch("management.inventory_replicator.inventory_api_replicator.tuple_service_pb2_grpc.KesselTupleServiceStub")
    @patch("management.inventory_replicator.inventory_api_replicator.create_client_channel_inventory")
    @patch("management.inventory_replicator.inventory_api_replicator.get_inventory_auth_metadata", return_value=[])
    def test_write_relationships_handles_mixed_input(self, mock_auth_metadata, mock_create_channel, mock_stub_class):
        """Mixed RelationTuple and protobuf Relationship inputs are handled correctly."""
        relation_tuple = make_relation_tuple()
        protobuf_relationship = make_relation_tuple().as_message()
        mock_stub = MagicMock()
        mock_stub_class.return_value = mock_stub

        InventoryApiReplicator().write_relationships([relation_tuple, protobuf_relationship])

        request = mock_stub.CreateTuples.call_args.args[0]
        self.assertTrue(request.upsert)
        tuples = list(request.tuples)
        self.assertEqual(len(tuples), 2)
        self.assertEqual(tuples[0], relation_tuple.as_message())
        self.assertEqual(tuples[1], protobuf_relationship)

    @patch("management.inventory_replicator.inventory_api_replicator.logger")
    @patch("management.inventory_replicator.inventory_api_replicator.tuple_service_pb2_grpc.KesselTupleServiceStub")
    @patch("management.inventory_replicator.inventory_api_replicator.create_client_channel_inventory")
    @patch("management.inventory_replicator.inventory_api_replicator.get_inventory_auth_metadata", return_value=[])
    def test_failed_precondition_is_logged_with_its_real_cause(
        self, mock_auth_metadata, mock_create_channel, mock_stub_class, mock_logger
    ):
        """Only a lost lock is reported as an invalid fencing token; a schema mismatch names the missing relation."""
        lost_lock = "unable to satisfy write precondition"
        unknown_relation = "relation/permission `t_app_res_read` not found under definition `rbac/role`"
        cases = [
            (FailedPreconditionError(lost_lock, "ERROR_REASON_WRITE_OR_DELETE_PRECONDITION_FAILURE"), True),
            (FailedPreconditionError(lost_lock), True),
            (FailedPreconditionError(unknown_relation, "ERROR_REASON_UNKNOWN_RELATION_OR_PERMISSION"), False),
        ]
        for error, is_lost_lock in cases:
            with self.subTest(message=error.details(), is_lost_lock=is_lost_lock):
                mock_logger.reset_mock()
                mock_stub_class.return_value.CreateTuples.side_effect = error

                with self.assertRaises(grpc.RpcError):
                    InventoryApiReplicator().write_relationships([make_relation_tuple()])

                logged = mock_logger.error.call_args.args[0]
                self.assertEqual("Invalid fencing token" in logged, is_lost_lock)
                self.assertIn(error.details(), logged)
