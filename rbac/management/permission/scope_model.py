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
from django.db import models
from django.db.models import Q
from django.db.models.base import Model
from django.db.models.constraints import CheckConstraint
from django.db.models.deletion import CASCADE
from django.db.models.fields import BooleanField, IntegerField, TextField
from django.db.models.fields.related import OneToOneField
from management.permission.model import Permission


class GlobalScopeState(Model):
    """State for permission scopes shared throughout the application."""

    source = TextField(default="global", unique=True)
    latest_version = IntegerField(default=1)

    @classmethod
    def _get_instance(cls, for_update: bool = False) -> "GlobalScopeState":
        queryset = cls.objects.filter(source="global")

        if for_update:
            queryset = queryset.select_for_update()

        return queryset.get()

    @classmethod
    def get_latest_version(cls, for_update: bool = False) -> int:
        """
        Get the most recent permission scope version.

        This is the current maximum possible value for a permission's scope version.
        """
        return cls._get_instance(for_update=for_update).latest_version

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
