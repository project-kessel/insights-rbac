from typing import Callable, Iterable, Optional, Self

from django.db import transaction
from django.test import override_settings
from django.test.utils import TestContextDecorator
from management.group.platform import GlobalPolicyIdService
from management.inventory_replicator.inventory_replicator import (
    InventoryReplicator,
    ReplicationEvent,
    WorkspaceEvent,
    WorkspaceEventStream,
)
from management.inventory_replicator.noop_replicator import NoopReplicator
from management.models import Permission, Role
from management.permission.scope_model import GlobalScopeState
from management.permission.scope_service import ConfiguredImplicitResourceService
from management.problem_details import STATUS_PROBLEM_TYPES, ProblemType
from management.role.definer import update_permission_scope_state
from management.role.v2_model import SeededRoleV2
from management.tenant_service import V2TenantBootstrapService
from management.tenant_service.tenant_service import BootstrappedTenant
from migration_tool import in_memory_tuples
from migration_tool.in_memory_tuples import (
    InMemoryRelationReplicator,
    InMemoryTuples,
    all_of,
)

from api.models import Tenant


def seed_v2_role_from_v1(role: Role) -> SeededRoleV2:
    if not role.system:
        raise ValueError("System role expected.")

    # TODO: Set up the platform-/admin-default parent/child relationships if necessary. This isn't done here yet
    #  because no code yet cares.

    v2_role, _ = SeededRoleV2.objects.update_or_create(
        tenant=role.tenant,
        uuid=role.uuid,
        v1_source=role,
        defaults=dict(
            name=role.name,
            description=role.description,
        ),
    )

    v2_role.permissions.set(Permission.objects.filter(accesses__role=role))

    return v2_role


def update_permission_scope_states_from_settings(permissions: Iterable[Permission]):
    """Update the PermissionScopeStates for the provided permissions based on the current scope settings."""
    with transaction.atomic():
        settings_service = ConfiguredImplicitResourceService.from_settings()

        new_version = GlobalScopeState.get_latest_version(for_update=True) + 1
        GlobalScopeState.set_latest_version(new_version)

        for permission in set(permissions):
            update_permission_scope_state(
                permission=permission,
                new_scope_version=new_version,
                resource_service=settings_service,
            )


class override_scopes(TestContextDecorator):
    """
    Helper for overriding permission scope settings and scope states.

    Can be used as a class or function decorator or as a context manager.
    """

    def __init__(self, tenant: str = "", root: str = "", default: str = "", all: str = ""):
        super().__init__()

        self._settings_manager = override_settings(
            TENANT_SCOPE_PERMISSIONS=tenant,
            ROOT_SCOPE_PERMISSIONS=root,
            DEFAULT_SCOPE_PERMISSIONS=default,
            ALL_SCOPE_PERMISSIONS=all,
        )

    @classmethod
    def all_default(cls) -> Self:
        return cls()

    def enable(self):
        self._settings_manager.enable()

        try:
            update_permission_scope_states_from_settings(Permission.objects.all())
        except Exception:
            self._settings_manager.disable()
            raise

    def disable(self):
        result = self._settings_manager.disable()
        update_permission_scope_states_from_settings(Permission.objects.all())

        return result


def get_or_create_test_permission(permission: str, tenant: Optional[Tenant] = None) -> Permission:
    """Get or create a test permission, defaulting to the public tenant."""
    if tenant is None:
        tenant = Tenant.objects.get(tenant_name="public")
    permission_obj, created = Permission.objects.get_or_create(permission=permission, defaults={"tenant": tenant})
    if not created and permission_obj.tenant != tenant:
        permission_obj.tenant = tenant
        permission_obj.save()

    update_permission_scope_states_from_settings([permission_obj])
    return permission_obj


def make_read_tuples_mock(tuples: InMemoryTuples) -> Callable[[str, str, str, str, str], list[dict]]:
    """Get a function with the signature of (read/iterate)_tuples_from_kessel that reads from an InMemoryTuples."""

    def read_tuples_fn(resource_type_name, resource_id, relation_name, subject_type_name, subject_id):
        """Mock function to read tuples from InMemoryTuples."""
        # Build a filter based on the provided parameters
        filters = []

        # TODO: replace this check with (not resource_type and not subject_type) if RelationsApiReplicator.read_tuples
        #  is updated.
        if not resource_type_name or not subject_type_name:
            raise ValueError("Both resource_type and subject_type must be provided (due to a Kessel limitation)")

        if resource_type_name:
            filters.append(in_memory_tuples.resource_type("rbac", resource_type_name))

        if resource_id:
            filters.append(in_memory_tuples.resource_id(resource_id))

        if relation_name:
            filters.append(in_memory_tuples.relation(relation_name))

        if subject_type_name:
            # Note that SpiceDB does not filter based on the subject relation unless it's explicitly provided (which
            # we do not do here or in the actual lookup).
            filters.append(in_memory_tuples.subject_type("rbac", subject_type_name, any_relation=True))

        if subject_id:
            filters.append(in_memory_tuples.subject_id(subject_id))

        found_tuples = tuples.find_tuples(all_of(*filters))

        # Convert to dict format matching Kessel gRPC response
        # Format: {"tuple": {"resource": {...}, "relation": "...", "subject": {...}}, ...}
        result = []
        for t in found_tuples:
            subject_dict = {
                "subject": {
                    "type": {
                        "namespace": t.subject.subject.type.namespace,
                        "name": t.subject.subject.type.name,
                    },
                    "id": t.subject.subject.id,
                },
            }
            if t.subject.relation is not None:
                subject_dict["relation"] = t.subject.relation

            result.append(
                {
                    "tuple": {
                        "resource": {
                            "type": {
                                "namespace": t.resource.type.namespace,
                                "name": t.resource.type.name,
                            },
                            "id": t.resource.id,
                        },
                        "relation": t.relation,
                        "subject": subject_dict,
                    },
                }
            )
        return result

    return read_tuples_fn


@transaction.atomic
def bootstrap_tenant_for_v2_test(tenant: Tenant, tuples: Optional[InMemoryTuples] = None) -> BootstrappedTenant:
    """
    Bootstrap a tenant for V2 testing.

    Relation writes are sent to tuples, if provided, and are otherwise discarded.
    """
    # Ensure isolation between tests.
    GlobalPolicyIdService.clear_shared()

    replicator = InMemoryRelationReplicator(tuples) if tuples is not None else NoopReplicator()
    return V2TenantBootstrapService(replicator=replicator).bootstrap_tenant(tenant, force=True)


class WorkspaceCacheReplicator(InventoryReplicator):
    _base_replicator: InventoryReplicator
    _workspace_events: dict[WorkspaceEventStream, list[WorkspaceEvent]]

    def __init__(self, base_replicator: InventoryReplicator):
        self._base_replicator = base_replicator
        self._workspace_events = {}

    def replicate(self, event: ReplicationEvent):
        return self._base_replicator.replicate(event)

    def replicate_workspace(self, event: WorkspaceEvent, event_stream: WorkspaceEventStream):
        self._workspace_events.setdefault(event_stream, []).append(event)
        return self._base_replicator.replicate_workspace(event, event_stream)

    def workspace_events_for(self, stream: WorkspaceEventStream) -> list[WorkspaceEvent]:
        return self._workspace_events.get(stream, [])

    def clear_events(self):
        self._workspace_events = {}


def is_problem_details_response(response) -> bool:
    return response.headers["content-type"] == "application/problem+json"


def assert_problem_details_response_with(test, response, status_code: int, problem_type: Optional[ProblemType] = None):
    if problem_type is None:
        problem_type = STATUS_PROBLEM_TYPES.get(status_code)

    test.assertEqual(response.status_code, status_code)
    test.assertTrue(is_problem_details_response(response))

    body = response.json()
    test.assertEqual(body["status"], status_code)
    test.assertEqual(body.get("type"), problem_type)
