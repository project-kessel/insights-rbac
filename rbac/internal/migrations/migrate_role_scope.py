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

"""Handler for system defined roles."""

import dataclasses
import itertools
import logging
from typing import Callable, Optional

from django.conf import settings
from django.db import transaction
from management.atomic_transactions import atomic_block, atomic_with_retry
from management.group.model import Group
from management.inventory_replicator.inventory_replicator import InventoryReplicator
from management.inventory_replicator.outbox_replicator import OutboxReplicator
from management.permission.model import Permission
from management.permission.scope_model import GlobalScopeState, PermissionScopeState
from management.permission.scope_service import (
    default_implicit_resource_service,
)
from management.role.model import Role, RoleScopeState
from migration_tool.migrate_binding_scope import (
    migrate_car_bindings,
    migrate_custom_role_bindings,
    migrate_system_role_bindings_for_group,
)

from api.cross_access.model import CrossAccountRequest

logger = logging.getLogger(__name__)


def _check_system_role_migration(
    role: Role,
    expected_role_version: int,
    target_scope_version: int,
) -> bool:
    """
    Return whether we can continue to migrate the scope for the provided role.
    """
    # Ensure that we're operating on the current state of the role. We don't need to lock it because seeded roles are
    # only updated in SERIALIZABLE transactions.
    role = Role.objects.filter(pk=role.pk).first()

    if role is None:
        logger.info(f"System role ({role.name!r}) concurrently deleted.")
        return False

    if not role.system:
        raise AssertionError(f"System role ({role.name!r}) became a non-system role: {role.name!r}")

    if role.version != expected_role_version:
        logger.info(f"System role ({role.name!r}) version changed from {expected_role_version} to {role.version}.")
        return False

    return True


@dataclasses.dataclass(frozen=True)
class _MigrateContext:
    """
    A bundle of all of the resources required to migrate a role's scope.

    This isn't a particularly meaningful class, but it's clearer than passing around everything separately,
    and it allows us to do type checking in exactly one place.
    """

    role: Role
    replicator: InventoryReplicator
    expected_role_version: int
    target_scope_version: int

    def assert_can_migrate(self):
        """
        Raise an exception if the role to migrate has changed concurrently such that it can no longer be migrated.

        This must be called at the start of each transaction in order to re-establish the invariants that permit us
        to run the migration. Each such transaction must also be SERIALIZABLE.
        """
        if not _check_system_role_migration(
            role=self.role,
            expected_role_version=self.expected_role_version,
            target_scope_version=self.target_scope_version,
        ):
            raise RuntimeError(f"Cannot continue migrating changed role {self.role.name!r}")


def _expected_role_scope_version(role: Role) -> int | None:
    """Returns the minimum scope version the role should be migrated to have, or None if the version is irrelevant."""
    permissions = list(Permission.objects.filter(accesses__role=role).distinct())

    if not permissions:
        return None

    scope_states = list(PermissionScopeState.objects.filter(permission__in=permissions).distinct())

    if len(scope_states) != len(permissions):
        missing = {p.permission for p in permissions} - {s.permission.permission for s in scope_states}
        raise RuntimeError(f"Found permissions without a PermissionScopeState: {missing}")

    return max(s.version for s in scope_states)


def migrate_role_scope_if_changed(v1_role: Role, replicator: Optional[InventoryReplicator] = None):
    """
    Log scope change and trigger binding migration if scope has changed.

    Whether a migration needs to be performed is determined based on the role's RoleScopeState. A migration will not be
    performed if: (a) the role no longer exists or (b) the scope we would migrate to (as determined with the provided
    ImplicitResourceService) would not match the expected scopes in the RoleScopeState (likely because the
    RoleScopeState was updated by an instance with different scope settings).
    """
    if not settings.REPLICATION_TO_RELATION_ENABLED:
        logger.info("Not migrating role scope when replication is disabled.")
        return

    if replicator is None:
        replicator = OutboxReplicator()

    with transaction.atomic():
        locked_roles = Role.objects.raw("SELECT * FROM management_role WHERE id = %s FOR SHARE", [v1_role.id])

        if len(locked_roles) == 0:
            logger.info(f"Role with pk={v1_role.pk!r} was deleted before it could be migrated.")
            return

        v1_role = locked_roles[0]
        target_scope_version = _expected_role_scope_version(v1_role)

        scope_state = RoleScopeState.objects.filter(role=v1_role).first()

        # We have to migrate if any of the following is true:
        # * The role is a system role, and it has changed since the last time it was migrated.
        # * The role has at least one permission whose scope has changed since the last time the role was migrated.
        #
        # We do not have to separately detect changes in custom roles, since their bindings are fully recomputed when
        # they are changed.
        if (
            (scope_state is not None)
            and ((not v1_role.system) or (v1_role.version == scope_state.migrated_role_version))
            and ((target_scope_version is None) or (scope_state.scope_version_lower_bound >= target_scope_version))
        ):
            logger.info(f"Role with pk={v1_role.pk!r} has an up-to-date scope version.")
            return

        # If the role has no target scope version, just update it to the most recent version.
        if target_scope_version is None:
            target_scope_version = GlobalScopeState.get_latest_version()

        if not v1_role.system:
            _migrate_custom_role(v1_role, target_scope_version, replicator)
            return

    _migrate_system_role(v1_role=v1_role, target_scope_version=target_scope_version, replicator=replicator)


def _migrate_system_role(v1_role: Role, target_scope_version: int, replicator: InventoryReplicator):
    resource_service = default_implicit_resource_service

    with atomic_block():
        # Since we both read the scope state in a SERIALIZABLE and perform all later updates in a SERIALIZABLE
        # transaction, any concurrent SERIALIZABLE transactions (even ones that don't lock the role) that use old
        # scope versions must behave as-if they committed before this transaction.
        new_scope_version = resource_service.latest_version(db_lock=True)

        if new_scope_version < target_scope_version:
            raise RuntimeError(
                f"Expected a scope version ({target_scope_version}) greater than current version {new_scope_version}"
            )

        # Lock the role FOR UPDATE to ensure that all V1 concurrent assignments of the role (which lock the role FOR
        # SHARE) have finished. This means that any subsequent assignments must happen after this transaction commits,
        # so they will see a scope version no earlier than the one we have cached.
        list(Role.objects.filter(pk=v1_role.pk).select_for_update())

    with transaction.atomic():
        # We need this to exist for synchronization purposes later.
        scope_state, _ = RoleScopeState.objects.get_or_create(role=v1_role)

    logger.info(
        f"Migrating scopes for system role {v1_role.name!r} "
        f"(old scope version: {scope_state.scope_version_lower_bound!r}, "
        f"target scope version: {target_scope_version}, "
        f"new scope version: {new_scope_version})."
    )

    context = _MigrateContext(
        role=v1_role,
        replicator=replicator,
        expected_role_version=v1_role.version,
        target_scope_version=target_scope_version,
    )

    try:
        _migrate_bindings_for_scope_change(context)
    except Exception:
        # We exit here and leave migrated unchanged, thus ensuring that we will try again if the migration is re-run.
        logger.error(f"Failed to migrate scopes for role {v1_role.name!r}", exc_info=True)
        return

    # If it's still the case that nothing has changed out from under us, we can update the scope state to show that
    # the role was migrated to the relevant scope version.
    with atomic_block():
        can_commit = _check_system_role_migration(
            role=v1_role,
            expected_role_version=v1_role.version,
            target_scope_version=target_scope_version,
        )

        if can_commit:
            if v1_role.scope_state.scope_version_lower_bound < new_scope_version:
                v1_role.scope_state.scope_version_lower_bound = new_scope_version

            v1_role.scope_state.migrated_role_version = v1_role.version
            v1_role.scope_state.save(force_update=True)

            logger.info(f"Successfully migrated binding scopes for system role {v1_role.name!r}.")
        else:
            logger.info(f"Aborted migrating scopes for system role {v1_role.name!r} immediately before committing.")


def _migrate_custom_role(v1_role: Role, target_scope_version: int, replicator: InventoryReplicator):
    migrate_custom_role_bindings(v1_role, replicator)

    v1_role.scope_state.refresh_from_db()

    if v1_role.scope_state.scope_version_lower_bound is None:
        raise RuntimeError(f"Scope state for custom role with pk={v1_role.pk!r} lacks version after migration")

    if not (v1_role.scope_state.scope_version_lower_bound >= target_scope_version):
        raise RuntimeError(
            f"Scope version for custom role with pk={v1_role.pk!r} "
            f"changed to {v1_role.scope_state.scope_version_lower_bound}, "
            f"which is less than the target of {target_scope_version}"
        )

    logger.info(
        f"Migrated custom role with pk={v1_role.pk!r} to scope version {v1_role.scope_state.scope_version_lower_bound}"
    )


def _migrate_bindings_for_scope_change(context: _MigrateContext):
    """
    Migrate bindings for a system role when its scope has changed during seeding.

    This functions in the same way as the regular binding scope migration (see
    rbac/migration_tool/migrate_binding_scope.py), except that it only migrates groups and CARs with the provided
    role.
    """
    role = context.role

    # Find all groups and CARs that have this system role assigned. (This does not need to be in a SERIALIZABLE
    # transaction, since the migration will always leave the group/CAR in a valid state, regardless of if it still
    # has the role. We assume all roles assigned after this point will have use scope data at least as recent as our
    # target, so we don't need to worry about including them.)
    groups = list(Group.objects.filter(policies__roles=role).exclude(tenant__tenant_name="public").distinct())
    cars = list(CrossAccountRequest.objects.filter(roles=role, status="approved"))

    if not groups and not cars:
        logger.info(
            "No groups or CARs found with role %s, skipping binding migration",
            role.name,
        )
        return

    migrated_groups = 0
    migrated_cars = 0

    for group_batch in itertools.batched(groups, 10):
        migrated_groups += _migrate_batch_with_fallback(_migrate_group_batch, context, list(group_batch))

    for car_batch in itertools.batched(cars, 10):
        migrated_cars += _migrate_batch_with_fallback(_migrate_car_batch, context, list(car_batch))

    logger.info(
        "Completed binding migration for system role %s: %d groups and %d CARs migrated successfully",
        role.name,
        migrated_groups,
        migrated_cars,
    )


def _migrate_batch_with_fallback[T](
    migrate_batch_fn: Callable[[_MigrateContext, list[T]], int],
    context: _MigrateContext,
    batch: list[T],
) -> int:
    try:
        # Although migrating each entity is still done individually, it's still worth it to attempt batching because it
        # saves us having to re-validate the migration for every single entity.
        return migrate_batch_fn(context, batch)
    # In the worst case where we have a persistent error condition, we'll fail while retrying the first element, so we
    # don't need to be very fine-grained here.
    except Exception:
        logger.warning("Falling back to per-model scope migration.", exc_info=True)

        migrated = 0

        for model in batch:
            migrated += migrate_batch_fn(context, [model])

        return migrated


@atomic_with_retry(retries=5)
def _migrate_group_batch(context: _MigrateContext, groups: list[Group]) -> int:
    context.assert_can_migrate()

    migrated_groups = 0

    for group in groups:
        result = migrate_system_role_bindings_for_group(group, context.replicator)

        if result > 0:
            migrated_groups += 1
            logger.debug(
                "Migrated bindings for group %s (uuid=%s) with system role %s",
                group.name,
                group.uuid,
                context.role.name,
            )

    return migrated_groups


@atomic_with_retry(retries=5)
def _migrate_car_batch(context: _MigrateContext, cars: list[CrossAccountRequest]) -> int:
    context.assert_can_migrate()

    migrated_cars = 0

    for car in cars:
        result = migrate_car_bindings(car, context.replicator)

        if result > 0:
            migrated_cars += 1
            logger.debug(
                "Migrated bindings for CAR %s with system role %s",
                car.request_id,
                context.role.name,
            )

    return migrated_cars
