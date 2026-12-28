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

"""InventoryReplicator which writes to the Inventory API."""

import logging
from typing import Optional

import grpc
from django.conf import settings
from google.protobuf import json_format
from google.rpc import error_details_pb2
from grpc_status import rpc_status
from kessel.inventory.v1beta2 import (
    acquire_lock_request_pb2,
    create_tuples_request_pb2,
    delete_tuples_request_pb2,
    read_tuples_request_pb2,
    relation_subject_filter_pb2,
    relation_tuple_filter_pb2,
    request_pagination_pb2,
    tuple_service_pb2_grpc,
)
from management.inventory_replicator.inventory_replicator import InventoryReplicator, ReplicationEvent
from management.inventory_replicator.types import RelationTuple
from management.utils import create_client_channel_inventory, get_inventory_auth_metadata

logger = logging.getLogger(__name__)  # pylint: disable=invalid-name

# The reason SpiceDB gives when a write is rejected because its fencing token is no longer current.
FENCING_FAILURE_REASON = "ERROR_REASON_WRITE_OR_DELETE_PRECONDITION_FAILURE"


def execute_grpc_call(operation_name, grpc_callable, fencing_check=None, log_context=None):
    """Execute a gRPC call with standardized error handling.

    Args:
        operation_name: Name of the operation for logging (e.g., "write relationships", "delete relationship")
        grpc_callable: Callable that performs the gRPC operation
        fencing_check: Optional FencingCheck protobuf for distributed locking
        log_context: Optional dict with additional context for error logging

    Returns:
        The response from the gRPC call

    Raises:
        grpc.RpcError: If the gRPC call fails
    """
    try:
        return grpc_callable()
    except grpc.RpcError as err:
        error = GRPCError(err)

        if error.is_fencing_failure:
            logger.error(
                f"Invalid fencing token during {operation_name} - partition reassigned. "
                f"Lock ID: {fencing_check.lock_id if fencing_check else 'N/A'}, "
                f"Token: {fencing_check.lock_token if fencing_check else 'N/A'}. "
                f"Inventory API error: code={error.code}, reason={error.reason}, message={error.message}"
            )
        else:
            # Build error message with context
            error_msg = (
                f"Failed to {operation_name}: "
                f"error code {error.code}, reason {error.reason}, message {error.message}"
            )

            if log_context:
                context_str = ", ".join(f"{k}: {v}" for k, v in log_context.items())
                error_msg += f", {context_str}"

            logger.error(error_msg)
        raise


class InventoryApiReplicator(InventoryReplicator):
    """Replicates relations via Inventory API over gRPC."""

    def replicate(self, event: ReplicationEvent):
        """Replicate the given event to Kessel Inventory via the gRPC API."""
        self.write_relationships(event.add)

    def acquire_lock(self, lock_id: str) -> str:
        """Acquire a lock token from the Inventory API.

        Args:
            lock_id: Unique identifier for the lock (format: "consumer-group/partition")

        Returns:
            str: The lock token

        Raises:
            grpc.RpcError: If the lock acquisition fails
        """
        metadata = get_inventory_auth_metadata()

        with create_client_channel_inventory(settings.INVENTORY_API_SERVER) as channel:
            stub = tuple_service_pb2_grpc.KesselTupleServiceStub(channel)

            request = acquire_lock_request_pb2.AcquireLockRequest(lock_id=lock_id)

            response = execute_grpc_call(
                operation_name=f"acquire lock token for {lock_id}",
                grpc_callable=lambda: stub.AcquireLock(request, metadata=metadata),
                fencing_check=None,
                log_context={"lock_id": lock_id},
            )

            logger.info(f"Successfully acquired lock token for {lock_id}: {response.lock_token}")
            return response.lock_token

    def write_relationships(self, relationships, fencing_check=None):
        """Write relationships to the Inventory API.

        Args:
            relationships: List of relationship tuples to create
            fencing_check: Optional FencingCheck protobuf for distributed locking

        Returns:
            CreateTuplesResponse from the API

        Raises:
            grpc.RpcError: If the API call fails (including FAILED_PRECONDITION for invalid fencing token)
        """
        metadata = get_inventory_auth_metadata()

        with create_client_channel_inventory(settings.INVENTORY_API_SERVER) as channel:
            stub = tuple_service_pb2_grpc.KesselTupleServiceStub(channel)

            # Build request with optional fencing check
            request_kwargs = {
                "upsert": True,
                "tuples": [
                    relationship.as_message() if isinstance(relationship, RelationTuple) else relationship
                    for relationship in relationships
                ],
            }

            if fencing_check is not None:
                request_kwargs["fencing_check"] = fencing_check

            request = create_tuples_request_pb2.CreateTuplesRequest(**request_kwargs)

            return execute_grpc_call(
                operation_name="write relationships to the inventory API server",
                grpc_callable=lambda: stub.CreateTuples(request, metadata=metadata),
                fencing_check=fencing_check,
                log_context={"relationships": relationships},
            )

    def delete_relationships(self, relationships, fencing_check=None):
        """Delete relationships using the new filter-based API.

        For each relationship, create a filter that matches it exactly and delete it.

        Args:
            relationships: List of relationship tuples to delete
            fencing_check: Optional FencingCheck protobuf for distributed locking

        Returns:
            DeleteTuplesResponse from the API (last response if multiple deletes)

        Raises:
            grpc.RpcError: If the API call fails (including FAILED_PRECONDITION for invalid fencing token)
        """
        # If no relationships to delete, return an empty response
        if not relationships:
            logger.debug("No relationships to delete, returning empty response")
            # Return a mock response with empty consistency token
            return type(
                "obj",
                (object,),
                {"consistency_token": type("obj", (object,), {"token": None})()},
            )()

        with create_client_channel_inventory(settings.INVENTORY_API_SERVER) as channel:
            stub = tuple_service_pb2_grpc.KesselTupleServiceStub(channel)

            # Delete each relationship individually using filters
            responses = []
            for relationship in relationships:
                # Create a filter that matches this specific relationship
                relation_filter = relation_tuple_filter_pb2.RelationTupleFilter(
                    resource_namespace=relationship.resource.type.namespace,
                    resource_type=relationship.resource.type.name,
                    resource_id=relationship.resource.id,
                    relation=relationship.relation,
                    subject_filter=relation_subject_filter_pb2.RelationSubjectFilter(
                        subject_namespace=relationship.subject.subject.type.namespace,
                        subject_type=relationship.subject.subject.type.name,
                        subject_id=relationship.subject.subject.id,
                        relation=relationship.subject.relation or "",
                    ),
                )

                # Build request with optional fencing check
                request_kwargs = {
                    "filter": relation_filter,
                }

                if fencing_check is not None:
                    request_kwargs["fencing_check"] = fencing_check

                request = delete_tuples_request_pb2.DeleteTuplesRequest(**request_kwargs)

                # Fetch metadata per-call: a long-running batch could otherwise outlast the token.
                response = execute_grpc_call(
                    operation_name="delete relationship from the Inventory API server",
                    grpc_callable=lambda req=request: stub.DeleteTuples(req, metadata=get_inventory_auth_metadata()),
                    fencing_check=fencing_check,
                    log_context={"relationship": relationship},
                )
                responses.append(response)

            # Return the last response (for consistency token)
            return responses[-1] if responses else None

    def read_tuples(
        self,
        resource_type: str,
        resource_id: str = "",
        relation: str = "",
        subject_type: str = "",
        subject_id: str = "",
        subject_relation: Optional[str] = None,
        resource_namespace: Optional[str] = None,
        subject_namespace: Optional[str] = None,
        pagination_limit: Optional[int] = None,
        continuation_token: Optional[str] = None,
    ) -> list[dict]:
        """Read tuples from the Inventory API.

        Args:
            resource_type: Type of the resource (e.g., "tenant", "workspace", "role_binding", "role")
            resource_id: ID of the resource (empty string for all)
            relation: Relation to filter by (empty string for all relations)
            subject_type: Type of the subject to filter by (empty string for all)
            subject_id: ID of the subject to filter by (empty string for all)
            subject_relation: Optional subject relation filter
            resource_namespace: Namespace for resource (default "rbac")
            subject_namespace: Namespace for subject (default "rbac")

        Returns:
            list[dict]: List of tuple dictionaries from Kessel

        Raises:
            grpc.RpcError: If the API call fails
        """
        if (pagination_limit is None) and (continuation_token is not None):
            raise TypeError("A pagination limit must be provided if a continuation token is.")

        # TODO: replace this check with (not resource_type and not subject_type) if Kessel gets fixed.
        if not resource_type or not subject_type:
            raise ValueError("Both resource_type and subject_type must be provided (due to a Kessel limitation)")

        if resource_namespace is None:
            resource_namespace = "rbac" if resource_type != "" else ""

        if subject_namespace is None:
            subject_namespace = "rbac" if subject_type != "" else ""

        metadata = get_inventory_auth_metadata()

        with create_client_channel_inventory(settings.INVENTORY_API_SERVER) as channel:
            stub = tuple_service_pb2_grpc.KesselTupleServiceStub(channel)

            request = read_tuples_request_pb2.ReadTuplesRequest(
                filter=relation_tuple_filter_pb2.RelationTupleFilter(
                    resource_namespace=resource_namespace,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    relation=relation,
                    subject_filter=relation_subject_filter_pb2.RelationSubjectFilter(
                        subject_namespace=subject_namespace,
                        subject_type=subject_type,
                        subject_id=subject_id,
                        relation=subject_relation,
                    ),
                ),
                pagination=(
                    request_pagination_pb2.RequestPagination(
                        limit=pagination_limit, continuation_token=continuation_token
                    )
                    if ((pagination_limit is not None) or (continuation_token is not None))
                    else None
                ),
            )

            responses = execute_grpc_call(
                operation_name="read tuples from the Inventory API server",
                grpc_callable=lambda: stub.ReadTuples(request, metadata=metadata),
                fencing_check=None,
                log_context={
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "relation": relation,
                },
            )

            result = []
            if responses:
                for r in responses:
                    result.append(json_format.MessageToDict(r))
            return result


class GRPCError:
    """A wrapper for a gRPC error."""

    code: grpc.StatusCode
    reason: str
    message: str
    metadata: dict

    def __init__(self, error: grpc.RpcError):
        """Initialize the error."""
        self.code = error.code()
        self.message = error.details()
        self.reason = "unknown"
        self.metadata = {}

        try:
            status = rpc_status.from_call(error)
            if status is not None and status.details:
                detail = status.details[0]
                info = error_details_pb2.ErrorInfo()
                detail.Unpack(info)
                self.reason = info.reason
                self.metadata = dict(info.metadata)
        except Exception as e:
            logger.debug(f"Could not extract error details: {e}")

    @property
    def is_fencing_failure(self) -> bool:
        """Whether the write was rejected because another consumer has taken the lock.

        SpiceDB also returns FAILED_PRECONDITION for schema mismatches, such as a relation it does not know, so the
        code alone is not enough. Without a reason, assume the lock was lost: that is the safe choice.
        """
        return self.code == grpc.StatusCode.FAILED_PRECONDITION and self.reason in (
            FENCING_FAILURE_REASON,
            "unknown",
            "",
        )
