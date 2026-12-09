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
"""Test the permission scope state models."""

from django.test import TestCase
from management.permission.scope_model import GlobalScopeState


class GlobalScopeStateTest(TestCase):
    def test_decrease_version(self):
        with self.assertRaises(ValueError):
            GlobalScopeState.set_latest_version(GlobalScopeState.get_latest_version() - 1)

    def test_unchanged_version(self):
        with self.assertRaises(ValueError):
            GlobalScopeState.set_latest_version(GlobalScopeState.get_latest_version())
