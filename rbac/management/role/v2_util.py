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
"""Utilities for handling V2 roles."""

from typing import Optional

from django.db.models import Q, QuerySet
from management.permission.model import Permission
from management.permission.scope_service import (
    Scope,
    permission_scope_cache,
    resolve_workspace_scope,
    scopes_for_resource_type,
)
from management.role.v2_model import RoleV2
from management.workspace.model import Workspace

from api.models import Tenant

OCM_EXTERNAL_TENANT = "ocm"

OCM_V2_ROLE_Q = Q(v1_source__ext_relation__ext_tenant__name__iexact=OCM_EXTERNAL_TENANT)


def is_ocm_v2_role(role: RoleV2) -> bool:
    """Return True when the V2 role is a seeded OCM external role."""
    v1_source = getattr(role, "v1_source", None)
    if v1_source is None:
        return False
    ext_relation = getattr(v1_source, "ext_relation", None)
    if ext_relation is None:
        return False
    ext_tenant = getattr(ext_relation, "ext_tenant", None)
    if ext_tenant is None:
        return False
    return ext_tenant.name.lower() == OCM_EXTERNAL_TENANT


def ocm_roles_allowed_for_workspace_binding(resource_type: str, resource_id: str | None, tenant: Tenant) -> bool:
    """Return True when OCM roles may appear in list or be bound for the given resource."""
    if resource_type != "workspace":
        return False
    if resource_id is None:
        return True
    return str(Workspace.objects.default(tenant=tenant).id) == str(resource_id)


def filter_v2_role_bindable_to_resource(
    tenant: Optional[Tenant], queryset: QuerySet, *, resource_type: str, resource_id: Optional[str] = None
) -> QuerySet:
    """Filter roles to those whose highest permission scope maps to resource_type.

    For ``resource_type=workspace``:
    - With ``resource_id`` the root workspace UUID: roles with at least one ROOT-scoped permission.
    - With ``resource_id`` the default workspace UUID: permissionless roles and roles that have a DEFAULT-scoped
      permission but not ROOT-scoped permissions.
    - With ``resource_id`` a standard workspace UUID: only workspace-granular roles (fallback-DEFAULT).
      Explicit-DEFAULT and permissionless roles are excluded because they represent grants that no service checks at
      standard workspace level.
    - With no ``resource_id``: roles bindable to a default workspace, as above (excluding OCM roles).

    OCM external roles are additionally excluded unless the target is the tenant's default workspace (see
    ``ocm_roles_allowed_for_workspace_binding``).
    """
    matching_scopes = scopes_for_resource_type(resource_type)
    if not matching_scopes:
        return queryset.none()

    is_standard_workspace = False
    if resource_type == "workspace":
        if resource_id is not None:
            if tenant is None:
                raise ValueError("Cannot query with workspace ID without tenant")

            result = resolve_workspace_scope(str(resource_id), tenant)
            if result is None:
                return queryset.none()
            resolved, is_standard_workspace = result
            matching_scopes = {resolved}
        else:
            matching_scopes = {Scope.DEFAULT}

    # Find roles that contain only (but at least one) ALL-scoped permission.
    all_scope_only_ids = permission_scope_cache.all_scope_only_ids()
    all_scope_only_roles = (
        queryset.filter(permissions__id__in=all_scope_only_ids)
        .exclude(permissions__in=Permission.objects.exclude(id__in=all_scope_only_ids))
        .values_list("pk", flat=True)
    )

    matching_ids = permission_scope_cache.ids_for_scopes(matching_scopes - {Scope.ALL})
    matching_scope_filter = Q(permissions__id__in=matching_ids)
    excluded_scope_filter = None

    if Scope.DEFAULT in matching_scopes:
        # Allow roles without permissions to be found for default workspace scope.
        matching_scope_filter |= Q(pk__in=queryset.exclude(permissions__isnull=False))

    if (Scope.DEFAULT in matching_scopes) and (Scope.ROOT not in matching_scopes):
        root_ids = permission_scope_cache.ids_for_scopes({Scope.ROOT})
        excluded_scope_filter = Q(permissions__id__in=root_ids)

    queryset = queryset.filter(matching_scope_filter | Q(pk__in=all_scope_only_roles))

    if excluded_scope_filter is not None:
        queryset = queryset.exclude(excluded_scope_filter)

    if is_standard_workspace:
        explicit_default_ids = permission_scope_cache.explicit_default_ids()
        if explicit_default_ids:
            queryset = queryset.exclude(permissions__id__in=explicit_default_ids)
        queryset = queryset.filter(permissions__isnull=False).distinct()

    if tenant is not None and not ocm_roles_allowed_for_workspace_binding(resource_type, resource_id, tenant):
        queryset = queryset.exclude(OCM_V2_ROLE_Q)

    queryset = queryset.distinct()

    return queryset
