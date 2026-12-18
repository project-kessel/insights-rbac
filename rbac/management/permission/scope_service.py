#
# Copyright 2025 Red Hat, Inc.
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as
#    published by the Free Software Foundation, either version 3 of the
#    License, or (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
"""Helper for determining workspace/tenant binding levels for permissions."""

import abc
import dataclasses
import logging
from enum import IntEnum
from typing import Iterable, Self

from django.conf import settings
from django.db import transaction
from django.db.models import F, QuerySet
from management.models import Role, Workspace
from management.permission.model import Permission, PermissionValue
from management.permission.scope_model import GlobalScopeState, PermissionScopeState
from management.role.v2_exceptions import PermissionsNotFoundError
from migration_tool.models import V2boundresource

from api.models import Tenant

logger = logging.getLogger(__name__)


class Scope(IntEnum):
    """
    Permission scope levels, ordered from lowest to highest.

    This represents the possible default scopes for a permission:
    * DEFAULT, for the default workspace of a tenant.
    * ROOT, for the root workspace of a tenant.
    * TENANT, for the tenant itself.
    * ALL, for permissions that are scope-agnostic (can coexist with any scope).

    Later scopes are said to be "higher" than earlier scopes, as they encompass more resources.
    """

    DEFAULT = 1
    ROOT = 2
    TENANT = 3
    ALL = 4


CONCRETE_SCOPES: frozenset[Scope] = frozenset({Scope.DEFAULT, Scope.ROOT, Scope.TENANT})
"""Scopes that correspond to real resources (tenant, root workspace, default workspace)."""


@dataclasses.dataclass(frozen=True)
class TenantScopeResources:
    """Contains the V2 resources to which default role bindings are bound for a given tenant."""

    tenant: V2boundresource
    root_workspace: V2boundresource
    default_workspace: V2boundresource

    @classmethod
    def for_models(cls, tenant: Tenant, root_workspace: Workspace, default_workspace: Workspace) -> Self:
        """Create a new instance with resources for the provided models."""
        return cls(
            tenant=V2boundresource.for_model(tenant),
            root_workspace=V2boundresource.for_model(root_workspace),
            default_workspace=V2boundresource.for_model(default_workspace),
        )

    @classmethod
    def for_tenant(cls, tenant: Tenant) -> Self:
        """Create a new instance with resources for the provided tenant (fetching models as needed)."""
        return cls.for_models(
            tenant=tenant,
            root_workspace=Workspace.objects.root(tenant=tenant),
            default_workspace=Workspace.objects.default(tenant=tenant),
        )

    def resource_for(self, scope: Scope) -> V2boundresource:
        """Return the resource to which role bindings in the given scope should be bound."""
        if scope == Scope.TENANT:
            return self.tenant

        if scope == Scope.ROOT:
            return self.root_workspace

        if scope == Scope.DEFAULT:
            return self.default_workspace

        raise ValueError(f"Unexpected scope: {scope}")


class TenantScopeResourcesCache:
    """A cache of TenantScopeResources instances for multiple tenants."""

    _workspaces: dict[Tenant, dict[Workspace.Types, Workspace]]

    def __init__(self, workspaces: dict[Tenant, dict[Workspace.Types, Workspace]]):
        """Create an instance from the internal representation."""
        self._workspaces = workspaces

    @classmethod
    def for_tenants(cls, tenants: Iterable[Tenant]) -> "TenantScopeResourcesCache":
        """Create an instance for the provided tenants."""
        tenants = list(tenants)
        raw_workspaces: QuerySet = Workspace.objects.filter(
            tenant__in=tenants, type__in=[Workspace.Types.DEFAULT, Workspace.Types.ROOT]
        )

        grouped_workspaces = {}

        # No reason to batch them, since we're keeping them all in memory anyway.
        for workspace in raw_workspaces:
            tenant_dict = grouped_workspaces.setdefault(workspace.tenant, {})

            # Default and root workspaces should be unique
            assert workspace.type not in tenant_dict

            tenant_dict[workspace.type] = workspace

        return TenantScopeResourcesCache(grouped_workspaces)

    def resources_for(self, tenant: Tenant) -> TenantScopeResources:
        """
        Return the resources for the specified tenant.

        Raises KeyError if the tenant is not known.
        """
        tenant_dict = self._workspaces[tenant]

        return TenantScopeResources.for_models(
            tenant=tenant,
            root_workspace=tenant_dict[Workspace.Types.ROOT],
            default_workspace=tenant_dict[Workspace.Types.DEFAULT],
        )


def bound_model_for_scope(
    scope: Scope,
    tenant: Tenant,
    root_workspace: Workspace,
    default_workspace: Workspace,
) -> Tenant | Workspace:
    """Get the model corresponding the provided scope."""
    # TODO: we could retrieve the default and root workspaces from the tenant here (or only do so if None is passed).
    # This is not done here because no current use case requires it.
    assert root_workspace.tenant == tenant
    assert default_workspace.tenant == tenant

    if scope == Scope.TENANT:
        return tenant

    if scope == Scope.ROOT:
        return root_workspace

    if scope == Scope.DEFAULT:
        return default_workspace

    raise ValueError(f"Unexpected scope: {scope}")


class ImplicitResourceService(abc.ABC):
    """Base class for determining the scopes of permissions."""

    @abc.abstractmethod
    def is_explicitly_scoped(self, permission: str) -> bool:
        """Return True if the permission's scope has been explicitly configured."""
        ...

    @abc.abstractmethod
    def all_scopes_for_permission(self, permission: str) -> set[Scope]:
        """Return every scope that a permission covers, including scopes of narrower patterns it subsumes.

        A permission has the union of the following scopes:
        * The scope assigned to the permission that most closely subsumes it (or, if no such permission exists,
          the DEFAULT scope).
        * If the permission is a wildcard, the scopes assigned to permissions that the permission subsumes.

        The most closely subsuming permission is searched for in the following order:
        1. Exact app:resource_type:verb match.
        2. Wildcard app:resource_type:* match.
        3. Wildcard app:*:verb match.
        4. Wildcard app:*:* match.
        5. Finally, if no prior match exists, the DEFAULT scope.

        Note that, if the permission is a wildcard, some of these steps will be redundant. For instance,
        if the permission is app:*:verb, there are only two possible matches: app:*:verb and app:*:*.
        """
        ...

    def all_scopes_for_permissions(self, permissions: Iterable[str]) -> dict[str, set[Scope]]:
        """Compute all_scopes_for_permission for many permissions at once."""
        return {p: self.all_scopes_for_permission(p) for p in set(permissions)}

    def binding_scopes_for_role(self, role: Role) -> list[Scope]:
        """Return the scopes at which bindings should be created for this role.

        If the role has mixed scopes including TENANT, TENANT is split out and the
        remaining workspace scopes are merged to the highest among them.
        ROOT+DEFAULT without TENANT collapses to ROOT (workspace parent inheritance).
        """
        # TODO: this may need to eventually take into account resource definitions for custom roles.
        return binding_scopes_for_permissions((a.permission.permission for a in role.access.all()), self)


class VersionedImplicitResourceService(ImplicitResourceService, abc.ABC):
    """Base class for determining the scopes of permissions while providing version information."""

    @abc.abstractmethod
    def latest_version(self, *, db_lock: bool = False) -> int:
        """
        Return the most recent scope version.

        The return value obeys the following rules:
        * The version must never decrease.
        * Any calls to other methods of this object that happen after this method returns must use information at
          least as recent as the version returned.
        * Any calls to other methods of this object that happen before this method is called must use information no
          more recent than the version returned.

        Together, these rules imply that, for any two calls that return the same version, any other methods of this
        object called between them use exactly the data for the version returned.

        If db_lock is true, prevents the version from changing for the remainder of the database transaction (or
        throws if this is not possible).
        """

    def acquire_db_lock(self):
        """
        Lock all relevant state so that it cannot be changed for the remainder of the database transaction.

        See latest_version.
        """
        self.latest_version(db_lock=True)


class ConfiguredImplicitResourceService(ImplicitResourceService):
    """Classifies permissions based on their scope as provided at construction."""

    _permissions_map: dict[PermissionValue, Scope]

    def __init__(
        self,
        root_scope_permissions: list[str] | None = None,
        tenant_scope_permissions: list[str] | None = None,
        default_scope_permissions: list[str] | None = None,
        all_scope_permissions: list[str] | None = None,
    ):
        """
        Create an ImplicitResourceService with specific root, tenant, default workspace, and all scope permissions.

        root_scope_permissions is a set of permissions assigned to the root workspace scope.
        tenant_scope_permissions is a set of permissions assigned to tenant scope.
        default_scope_permissions is a set of permissions assigned to the default workspace scope.
        all_scope_permissions is a set of permissions that are scope-agnostic (can coexist with any scope).

        All sets are represented as V1 permission strings (valid for _PermissionDescriptor.parse_v1).
        All sets may contain wildcards.

        See all_scopes_for_permission for how the parameters are used to compute scopes.
        """
        if root_scope_permissions is None:
            root_scope_permissions = []

        if tenant_scope_permissions is None:
            tenant_scope_permissions = []

        if default_scope_permissions is None:
            default_scope_permissions = []

        if all_scope_permissions is None:
            all_scope_permissions = []

        self._permissions_map = {}

        def add_permission(permission: PermissionValue, scope: Scope):
            previous_scope = self._permissions_map.get(permission)

            if previous_scope is not None and previous_scope != scope:
                raise ValueError(
                    f"Duplicate permission found: {permission.v1_string()} is in multiple scopes: "
                    f"{previous_scope} and {scope}"
                )

            self._permissions_map[permission] = scope

        for permission_str in root_scope_permissions:
            add_permission(PermissionValue.parse_v1(permission_str), Scope.ROOT)

        for permission_str in tenant_scope_permissions:
            add_permission(PermissionValue.parse_v1(permission_str), Scope.TENANT)

        for permission_str in default_scope_permissions:
            add_permission(PermissionValue.parse_v1(permission_str), Scope.DEFAULT)

        for permission_str in all_scope_permissions:
            add_permission(PermissionValue.parse_v1(permission_str), Scope.ALL)

    @classmethod
    def from_settings(cls) -> "ImplicitResourceService":
        """
        Create an ImplicitResourceService from the configuration in settings.

        Root workspace permissions are determined from the ROOT_SCOPE_PERMISSIONS setting. Tenant permissions are
        determined from the TENANT_SCOPE_PERMISSIONS setting. Default workspace permissions are determined from the
        DEFAULT_SCOPE_PERMISSIONS setting. All-scope permissions are determined from the ALL_SCOPE_PERMISSIONS setting.

        Each setting must be a comma-separated list of V1 permissions strings (as if for
        _PermissionDescriptor.parse_v1); spaces are trimmed from the start and each of each permission. An empty (or
        blank) string is acceptable and will be parsed to the empty list.
        """

        def parse_setting(value: str) -> list[str]:
            if value.strip() == "":
                return []

            return [p.strip() for p in value.split(",")]

        return cls(
            root_scope_permissions=parse_setting(settings.ROOT_SCOPE_PERMISSIONS),
            tenant_scope_permissions=parse_setting(settings.TENANT_SCOPE_PERMISSIONS),
            default_scope_permissions=parse_setting(settings.DEFAULT_SCOPE_PERMISSIONS),
            all_scope_permissions=parse_setting(settings.ALL_SCOPE_PERMISSIONS),
        )

    @staticmethod
    def _wildcard_candidates(parsed: PermissionValue) -> list[PermissionValue]:
        """Return the parsed value plus progressively broader wildcard variants.

        Precedence order: exact, unconstrained verb, unconstrained resource type,
        application-only.  Duplicates (when the input is already a wildcard) are
        excluded.
        """
        return [parsed] + [
            wildcard
            for wildcard in [
                parsed.with_unconstrained_verb(),
                parsed.with_unconstrained_resource_type(),
                parsed.with_application_only(),
            ]
            if wildcard != parsed
        ]

    def is_explicitly_scoped(self, permission: str) -> bool:
        """Return True if the permission matches any configured scope entry.

        A permission is explicitly scoped when it (or a wildcard that covers it) appears in root_scope_permissions,
        tenant_scope_permissions, default_scope_permissions, or all_scope_permissions.
        """
        candidates = self._wildcard_candidates(PermissionValue.parse_v1(permission))
        return any(candidate in self._permissions_map for candidate in candidates)

    def _direct_scope_for_permission(self, permission: PermissionValue) -> Scope:
        candidates = self._wildcard_candidates(permission)

        for candidate in candidates:
            scope = self._permissions_map.get(candidate)

            if scope is not None:
                return scope

        return Scope.DEFAULT

    def _subsumed_scopes_for_permission(self, permission: PermissionValue) -> set[Scope]:
        if not permission.is_wildcard:
            return set()

        return {
            configured_scope
            for configured_perm, configured_scope in self._permissions_map.items()
            if permission.subsumes(configured_perm)
        }

    def all_scopes_for_permission(self, permission: str) -> set[Scope]:
        """Return every scope that a permission covers, including scopes of narrower patterns it subsumes.

        A permission has the union of the following scopes:
        * The scope assigned to the permission that most closely subsumes it (or, if no such permission exists,
          the DEFAULT scope).
        * If the permission is a wildcard, the scopes assigned to permissions that the permission subsumes.

        The most closely subsuming permission is searched for in the following order:
        1. Exact app:resource_type:verb match.
        2. Wildcard app:resource_type:* match.
        3. Wildcard app:*:verb match.
        4. Wildcard app:*:* match.
        5. Finally, if no prior match exists, the DEFAULT scope.

        Note that, if the permission is a wildcard, some of these steps will be redundant. For instance,
        if the permission is app:*:verb, there are only two possible matches: app:*:verb and app:*:*.
        """
        parsed = PermissionValue.parse_v1(permission)

        return {
            self._direct_scope_for_permission(parsed),
            *self._subsumed_scopes_for_permission(parsed),
        }


class DatabaseImplicitResourceService(VersionedImplicitResourceService):
    """An ImplicitResourceService that uses PermissionScopeState to determine scopes."""

    def _states_for(self, permissions: set[str]) -> dict[str, PermissionScopeState]:
        if not all(isinstance(p, str) for p in permissions):
            raise TypeError(f"Expected permissions to contain only strings, but got: {permissions!r}")

        scope_states = list(
            PermissionScopeState.objects.filter(permission__permission__in=permissions)
            .distinct()
            .annotate(permission_value=F("permission__permission"))
        )

        state_by_permission = {state.permission_value: state for state in scope_states}

        found_state_permissions = set(state_by_permission.keys())
        missing_state_permissions = permissions - found_state_permissions

        if missing_state_permissions:
            stateless_permissions = list(Permission.objects.filter(permission__in=missing_state_permissions))

            if stateless_permissions:
                raise RuntimeError(
                    f"Scope state does not exist for permissions: {[p.permission for p in stateless_permissions]}"
                )
            else:
                raise PermissionsNotFoundError(list(missing_state_permissions))

        return state_by_permission

    def is_explicitly_scoped(self, permission: str) -> bool:
        """See ImplicitResourceService.is_explicitly_scoped."""
        return self._states_for({permission})[permission].is_explicitly_scoped

    def all_scopes_for_permissions(self, permissions: Iterable[str]) -> dict[str, set[Scope]]:
        """See ImplicitResourceService.all_scopes_for_permissions."""
        permissions = set(permissions)
        states = self._states_for(permissions)

        return {p: {Scope(s) for s in states[p].scopes} for p in permissions}

    def all_scopes_for_permission(self, permission: str) -> set[Scope]:
        """See ImplicitResourceService.all_scopes_for_permission."""
        return self.all_scopes_for_permissions({permission})[permission]

    def latest_version(self, *, db_lock: bool = False) -> int:
        """See VersionedImplicitResourceService.latest_version."""
        return GlobalScopeState.get_latest_version(for_share=db_lock)


SCOPE_RESOURCE_TYPE: dict[Scope, str] = {
    Scope.TENANT: "tenant",
    Scope.ROOT: "workspace",
    Scope.DEFAULT: "workspace",
}
"""Maps each Scope to the resource_type string it binds to."""

SCOPE_DISPLAY_NAME: dict[Scope, str] = {
    Scope.DEFAULT: "Default Workspace",
    Scope.ROOT: "Root Workspace",
    Scope.TENANT: "Organization",
    Scope.ALL: "Scope-Agnostic",
}
"""User-facing label for each Scope (avoids exposing internal 'tenant' terminology)."""


def scopes_for_resource_type(resource_type: str) -> set[Scope]:
    """Return all Scope values that map to the given resource_type."""
    return {scope for scope, rt in SCOPE_RESOURCE_TYPE.items() if rt == resource_type}


def scope_for_resource(resource_type: str, resource_id: str, tenant: Tenant) -> Scope | None:
    """Return the single expected Scope for a (resource_type, resource_id) pair, or None if unknown.

    * ``tenant`` -> ``Scope.TENANT``
    * ``workspace`` with the root workspace -> ``Scope.ROOT``
    * ``workspace`` with any other workspace -> ``Scope.DEFAULT``
    * anything else -> ``None``
    """
    if resource_type == "tenant":
        return Scope.TENANT
    if resource_type == "workspace":
        try:
            workspace = Workspace.objects.get(id=resource_id, tenant=tenant)
        except Workspace.DoesNotExist:
            return None
        if workspace.type == Workspace.Types.ROOT:
            return Scope.ROOT
        return Scope.DEFAULT
    return None


def resolve_workspace_scope(resource_id: str, tenant: Tenant) -> tuple[Scope, bool] | None:
    """Resolve workspace scope and standard-workspace flag in a single query.

    Returns ``(scope, is_standard_workspace)`` or ``None`` if the workspace
    does not exist for the given tenant.
    """
    try:
        ws_type = Workspace.objects.values_list("type", flat=True).get(id=resource_id, tenant=tenant)
    except Workspace.DoesNotExist:
        return None
    if ws_type == Workspace.Types.ROOT:
        return Scope.ROOT, False
    return Scope.DEFAULT, ws_type == Workspace.Types.STANDARD


def implicit_resource_service_or_default[T: ImplicitResourceService](  # noqa: D103
    service: T | None,
) -> T | VersionedImplicitResourceService:
    """Return the provided ImplicitResourceServe if not None, otherwise the default ImplicitResourceService."""
    if service is None:
        return default_implicit_resource_service

    if not isinstance(service, ImplicitResourceService):
        raise TypeError(f"Expected ImplicitResourceService: {service!r}")

    return service


class PermissionScopeCache:
    """In-process cache mapping Permission IDs to their computed Scope.

    The cache is populated lazily on first access and remains valid for the
    lifetime of the process.  Call ``invalidate()`` after any operation that
    mutates the Permission table (e.g. seeding) so the next access rebuilds
    the mapping from the database.
    """

    def __init__(self, scope_service: VersionedImplicitResourceService):
        """Create a cache backed by the given scope service."""
        self._scope_service = scope_service

        self._ids_by_scope: dict[Scope, frozenset[int]] | None = None
        self._explicit_default_ids: frozenset[int] | None = None
        self._all_scope_only_ids: frozenset[int] | None = None
        self._cached_version: int | None = None

    @transaction.atomic
    def _build(self):
        # Take a lock so that we have a consistent view of scope states.
        new_version = self._scope_service.latest_version(db_lock=True)

        if self._cached_version == new_version:
            return

        result: dict[Scope, set[int]] = {scope: set() for scope in Scope}
        explicit_default: set[int] = set()
        all_scope_only_ids: set[int] = set()

        for scope_state in PermissionScopeState.objects.all():
            scopes = {Scope(s) for s in scope_state.scopes}
            permission_id = scope_state.permission_id

            if scope_state.version > new_version:
                raise RuntimeError(
                    f"Found permission scope version {scope_state.version} larger than "
                    f"global latest version {new_version}"
                )

            if scopes == {Scope.ALL}:
                all_scope_only_ids.add(permission_id)
                continue

            scopes.discard(Scope.ALL)

            for scope in scopes:
                result[scope].add(permission_id)

                if scope == Scope.DEFAULT and scope_state.is_explicitly_scoped:
                    explicit_default.add(permission_id)

        self._ids_by_scope = {s: frozenset(ids) for s, ids in result.items()}
        self._explicit_default_ids = frozenset(explicit_default)
        self._all_scope_only_ids = frozenset(all_scope_only_ids)
        self._cached_version = new_version

    def _assert_built_value[T](self, value: T | None) -> T:
        assert self._cached_version is not None
        assert value is not None
        return value

    def ids_for_scopes(self, scopes: set[Scope]) -> frozenset[int]:
        """Return the union of Permission IDs for the given scopes."""
        if Scope.ALL in scopes:
            raise ValueError("It is not meaningful to find IDs for ALL scopes; see all_scope_only_ids.")

        ids_by_scope = self.ids_by_scope()
        return frozenset().union(*(ids_by_scope.get(s, frozenset()) for s in scopes))

    def ids_by_scope(self) -> dict[Scope, frozenset[int]]:
        """Return the cached mapping, building it on first access."""
        self._build()
        return self._assert_built_value(self._ids_by_scope)

    def explicit_default_ids(self) -> frozenset[int]:
        """Return Permission IDs that are explicitly configured as DEFAULT scope.

        These are permissions that matched a DEFAULT_SCOPE_PERMISSIONS entry,
        as opposed to fallback-DEFAULT permissions (workspace-granular) that
        simply didn't match any configured scope.
        """
        self._build()
        return self._assert_built_value(self._explicit_default_ids)

    def all_scope_only_ids(self) -> frozenset[int]:
        """Return permission IDs whose only scope is ALL."""
        self._build()
        return self._assert_built_value(self._all_scope_only_ids)

    def invalidate(self):
        """Clear the cached mapping so it is rebuilt on next access."""
        self._cached_version = None
        self._ids_by_scope = None
        self._explicit_default_ids = None
        self._all_scope_only_ids = None


default_implicit_resource_service: VersionedImplicitResourceService = DatabaseImplicitResourceService()
permission_scope_cache = PermissionScopeCache(default_implicit_resource_service)


def split_permissions_by_binding_scope(
    permissions: Iterable[str],
    resource_service: ImplicitResourceService | None = None,
) -> dict[Scope, list[str]]:
    """Group permissions by their binding scope.

    If all permissions share one scope, returns ``{scope: [all_perms]}``.
    If mixed with TENANT, returns ``{TENANT: [...], max(others): [...]}``.
    If only ROOT+DEFAULT mixed, returns ``{ROOT: [all_perms]}`` because ROOT
    inherits to DEFAULT via workspace parent chain.

    Wildcard permissions that span both TENANT and workspace scopes are placed
    in **both** groups so that the permission is effective at every level.

    ``Scope.ALL`` permissions are distributed into every concrete scope present
    in the split (or into DEFAULT when no other scopes exist).
    """
    if resource_service is None:
        resource_service = default_implicit_resource_service

    permissions = list(permissions)
    if not permissions:
        return {}

    permissions_by_scope: dict[Scope, set[str]] = {}
    for perm, scopes in resource_service.all_scopes_for_permissions(permissions).items():
        for scope in scopes:
            permissions_by_scope.setdefault(scope, set()).add(perm)

    if not permissions_by_scope:
        return {Scope.DEFAULT: permissions}

    all_perms = permissions_by_scope.pop(Scope.ALL, None)
    if all_perms:
        target_scopes = list(permissions_by_scope) if permissions_by_scope else [Scope.DEFAULT]
        for s in target_scopes:
            permissions_by_scope.setdefault(s, set()).update(all_perms)

    if Scope.DEFAULT in permissions_by_scope and Scope.ROOT in permissions_by_scope:
        permissions_by_scope[Scope.ROOT].update(permissions_by_scope[Scope.DEFAULT])
        del permissions_by_scope[Scope.DEFAULT]

    return {scope: list(scoped_perms) for scope, scoped_perms in permissions_by_scope.items()}


def binding_scopes_for_permissions(
    permissions: Iterable[str],
    resource_service: ImplicitResourceService | None = None,
) -> list[Scope]:
    """Return the distinct binding scopes needed for a set of permissions.

    If the permissions span multiple scopes and one of them is TENANT,
    TENANT is kept separate and the remaining workspace-level scopes are
    merged to the highest among them (ROOT > DEFAULT).

    If only ROOT and DEFAULT are mixed, a single ROOT scope is returned
    because workspace parent inheritance covers DEFAULT.

    Wildcard permissions (e.g. ``subscriptions:*:*``) that subsume patterns
    configured in other scopes are treated as spanning those scopes too.
    """
    split = split_permissions_by_binding_scope(permissions, resource_service)
    if not split:
        return [Scope.DEFAULT]
    return sorted(split.keys(), key=lambda s: s.value)
