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

"""Model for permission scope state."""

from django.contrib.postgres.fields import ArrayField
from django.db import connection, models
from django.db.models import Q
from django.db.models.base import Model
from django.db.models.constraints import CheckConstraint
from django.db.models.deletion import CASCADE
from django.db.models.fields import BooleanField, IntegerField, TextField
from django.db.models.fields.related import OneToOneField
from management.permission.model import Permission


class GlobalScopeState(Model):
    """
    State for permission scopes shared throughout the application.

    Two invariants must be maintained between this and all PermissionScopeStates for all transactions not themselves
    updating the global state:
    * No PermissionScopeState version that exceeds latest_version is made visible.
    * All PermissionScopeState changes associated with a given latest_version are made visible no later than the
      change to latest_version.

    Together, these rules imply that a transaction that holds a lock on the global state for a given latest_version
    will see a consistent view of all PermissionScopeStates for that latest_version.
    """

    source = TextField(default="global", unique=True)
    latest_version = IntegerField(default=1)

    @classmethod
    def _get_instance(cls, *, for_update: bool = False, for_share: bool = False) -> "GlobalScopeState":
        if (for_update or for_share) and (not connection.in_atomic_block):
            raise RuntimeError("Cannot lock state outside of a transaction.")

        if for_update:
            return cls.objects.filter(source="global").select_for_update().get()
        elif for_share:
            results = list(
                GlobalScopeState.objects.raw(
                    "SELECT * FROM management_globalscopestate WHERE source = %s FOR SHARE", params=["global"]
                )
            )

            if len(results) != 1:
                raise RuntimeError(f"Found unexpected number of GlobalScopeStates: {results}")

            return results[0]
        else:
            return cls.objects.filter(source="global").get()

    @classmethod
    def get_latest_version(cls, *, for_update: bool = False, for_share: bool = False) -> int:
        """
        Get the most recent permission scope version.

        This is the current maximum possible value for a permission's scope version.
        """
        return cls._get_instance(for_update=for_update, for_share=for_share).latest_version

    @classmethod
    def set_latest_version(cls, new_version: int):
        """
        Set the most recent permission scope version.

        The new version must be strictly higher than the current version.
        """
        state = cls._get_instance(for_update=True)
        current_version = state.latest_version

        if new_version <= current_version:
            raise ValueError(f"New scope version {new_version} cannot be less than current version {current_version}")

        state.latest_version = new_version
        state.save(force_update=True)

    class Meta:
        constraints = [
            CheckConstraint(name="single global state", condition=Q(source="global")),
            CheckConstraint(name="non-negative version", condition=Q(latest_version__gte=0)),
        ]


class PermissionScopeState(Model):
    """The scope state of a Permission."""

    # The row with a null permission is only for storing the most recent version. (We can't compute MAX(version)
    # every time because permissions can be deleted.)
    permission = OneToOneField(Permission, on_delete=CASCADE, related_name="scope_state", null=False)
    scopes = ArrayField(models.IntegerField(), null=False)
    is_explicitly_scoped = BooleanField()
    version = IntegerField()
