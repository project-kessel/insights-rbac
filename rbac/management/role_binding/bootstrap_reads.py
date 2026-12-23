"""Include grants from V2 bootstrap in role binding reads before opt-in."""

from contextlib import contextmanager

from django.db import connection
from django.db.models import Q
from management.exceptions import DefaultBindingPrerequisiteError
from management.group.model import Group
from management.group.platform import GlobalPolicyIdService
from management.permission.scope_service import CONCRETE_SCOPES, Scope
from management.role.platform import platform_v2_role_uuid_for
from management.role.v2_model import PlatformRoleV2
from management.role_binding.model import RoleBinding
from management.tenant_mapping.model import DefaultAccessType, TenantMapping
from management.workspace.model import Workspace

from api.models import Tenant


def _missing_grants(tenant: Tenant, mapping: TenantMapping):
    """Resolve the at most six bootstrap grants using the same identities as opt-in."""
    binding_ids = mapping.role_binding_ids()
    stored = set(RoleBinding.objects.filter(tenant=tenant, uuid__in=binding_ids).values_list("uuid", flat=True))
    if len(stored) == len(binding_ids):
        return []

    roles = dict(
        PlatformRoleV2.objects.filter(tenant__tenant_name=Tenant.PUBLIC_TENANT_NAME).values_list("uuid", "pk")
    )
    workspaces = {ws.type: ws for ws in Workspace.objects.built_in(tenant=tenant)}
    public_groups = {}
    for g in Group.objects.public_tenant_only().filter(Q(platform_default=True) | Q(admin_default=True)):
        if g.admin_default:
            public_groups[DefaultAccessType.ADMIN] = g
        if g.platform_default:
            public_groups[DefaultAccessType.USER] = g
    custom_default = Group.objects.filter(tenant=tenant, platform_default=True).exists()
    policy_service = GlobalPolicyIdService.shared()
    access_types = [DefaultAccessType.ADMIN] if custom_default else [DefaultAccessType.ADMIN, DefaultAccessType.USER]

    rows = []
    for access_type in access_types:
        group = public_groups.get(access_type)
        for scope in CONCRETE_SCOPES:
            binding_uuid = mapping.default_role_binding_uuid_for(access_type, scope)
            if binding_uuid in stored:
                continue
            if group is None:
                group_name = "admin" if access_type == DefaultAccessType.ADMIN else "platform"
                raise DefaultBindingPrerequisiteError(
                    f"Public {group_name} default group matching query does not exist."
                )
            role_uuid = platform_v2_role_uuid_for(access_type, scope, policy_service)
            role_id = roles.get(role_uuid)
            if role_id is None:
                raise DefaultBindingPrerequisiteError(
                    f"Platform role {role_uuid} not found for {access_type} {scope.name.lower()} ({scope})"
                )
            if scope == Scope.TENANT:
                resource_type, resource_id = "tenant", tenant.tenant_resource_id()
                workspace = None
            else:
                workspace = workspaces.get(Workspace.Types.DEFAULT if scope == Scope.DEFAULT else Workspace.Types.ROOT)
                if not workspace:
                    raise DefaultBindingPrerequisiteError(
                        f"Missing {scope.name.lower()} workspace for tenant {tenant.org_id}"
                    )
                resource_type, resource_id = "workspace", str(workspace.id)
            # Bootstrap creates the built-in workspaces and their grants together.
            created = workspace.created if workspace else group.created
            rows.append((binding_uuid, role_id, resource_type, resource_id, group.pk, created))
    return rows


# Supply the same two relations to the page query and its ORM prefetches. This lets
# PostgreSQL filter, expand roles, order, and paginate stored and bootstrap grants
# together. Negative keys join the two read-only projections within this request.
# Group entries are limited to the tenant's bindings; otherwise PostgreSQL scans every
# tenant's entries for each binding.
_READ_RELATIONS = """
    WITH grants AS (
        SELECT -ordinality AS id, uuid, role_id, resource_type, resource_id, group_id, created
        FROM unnest(%s::uuid[], %s::bigint[], %s::text[], %s::text[], %s::bigint[], %s::timestamptz[])
             WITH ORDINALITY AS g(uuid, role_id, resource_type, resource_id, group_id, created, ordinality)
    ), management_rolebinding AS NOT MATERIALIZED (
        SELECT id, uuid, role_id, resource_type, resource_id, tenant_id FROM management_rolebinding
        WHERE tenant_id = %s AND uuid NOT IN (SELECT uuid FROM grants)
        UNION ALL
        SELECT id, uuid, role_id, resource_type, resource_id, %s FROM grants
    ), management_rolebindinggroup AS NOT MATERIALIZED (
        SELECT id, group_id, binding_id, created FROM management_rolebindinggroup
        WHERE binding_id IN (SELECT id FROM management_rolebinding)
        UNION ALL
        SELECT id, group_id, id, created FROM grants
    )
"""


@contextmanager
def include_bootstrap_grants(tenant: Tenant):
    """Evaluate a role binding page and its prefetches against this tenant's grants."""
    mapping = TenantMapping.objects.filter(tenant=tenant, v2_opted_in_at__isnull=True).first()
    rows = _missing_grants(tenant, mapping) if mapping else []
    if not rows:
        yield
        return

    parameters = [list(column) for column in zip(*rows)] + [tenant.pk, tenant.pk]

    def read_grants(execute, sql, params, many, context):
        reads_bindings = '"management_rolebinding"' in sql or '"management_rolebindinggroup"' in sql
        # Django parenthesizes the SELECT operands of compound queries on PostgreSQL.
        if reads_bindings and sql.lstrip(" (\t\r\n").startswith("SELECT "):
            return execute(_READ_RELATIONS + sql, [*parameters, *(params or ())], many, context)
        return execute(sql, params, many, context)

    with connection.execute_wrapper(read_grants):
        yield
