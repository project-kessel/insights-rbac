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
"""
Tests for permission scope functionality.
"""

from collections.abc import Iterable
from typing import Tuple

from django.db import transaction
from django.test import TestCase, override_settings
from management.models import Permission, Role
from management.permission.model import PermissionValue
from management.permission.scope_model import GlobalScopeState, PermissionScopeState
from management.permission.scope_service import (
    ConfiguredImplicitResourceService,
    DatabaseImplicitResourceService,
    ImplicitResourceService,
    PermissionScopeCache,
    Scope,
    scopes_for_resource_type,
)
from management.role.definer import update_permission_scope_state
from management.role.v2_exceptions import PermissionsNotFoundError

from api.models import Tenant
from .test_model import INVALID_PERMISSIONS_V1
from ...v2_util import get_or_create_test_permission, override_scopes

DEFAULT_APPS = [
    "advisor",
    "inventory",
    "rbac",
]


class ConstructTest(TestCase):
    def test_construct_invalid_permission(self):
        """Test that ConfiguredImplicitResourceService cannot be constructed with invalid permissions."""
        for permission in INVALID_PERMISSIONS_V1:
            with self.subTest(permission=permission):
                self.assertRaises(
                    ValueError,
                    ConfiguredImplicitResourceService,
                    root_scope_permissions=[permission],
                    tenant_scope_permissions=[],
                )

                self.assertRaises(
                    ValueError,
                    ConfiguredImplicitResourceService,
                    root_scope_permissions=["valid_app:resource:verb", permission],
                    tenant_scope_permissions=[],
                )

                self.assertRaises(
                    ValueError,
                    ConfiguredImplicitResourceService,
                    root_scope_permissions=[],
                    tenant_scope_permissions=["valid_app:resource:verb", permission],
                )

                self.assertRaises(
                    ValueError,
                    ConfiguredImplicitResourceService,
                    root_scope_permissions=[],
                    tenant_scope_permissions=[],
                    default_scope_permissions=["valid_app:resource:verb", permission],
                )

    def test_construct_conflict(self):
        """Test that ConfiguredImplicitResourceService cannot be constructed with conflicting assignments."""
        self.assertRaises(
            ValueError,
            ConfiguredImplicitResourceService,
            root_scope_permissions=["app:resource:verb"],
            tenant_scope_permissions=["app:resource:verb"],
        )

        self.assertRaises(
            ValueError,
            ConfiguredImplicitResourceService,
            root_scope_permissions=["app:resource:verb"],
            tenant_scope_permissions=[],
            default_scope_permissions=["app:resource:verb"],
        )

        self.assertRaises(
            ValueError,
            ConfiguredImplicitResourceService,
            root_scope_permissions=[],
            tenant_scope_permissions=["app:resource:verb"],
            default_scope_permissions=["app:resource:verb"],
        )

    def test_construct_all_scope_invalid_permission(self):
        """Test that ConfiguredImplicitResourceService rejects invalid all_scope_permissions."""
        for permission in INVALID_PERMISSIONS_V1:
            with self.subTest(permission=permission):
                self.assertRaises(
                    ValueError,
                    ConfiguredImplicitResourceService,
                    root_scope_permissions=[],
                    tenant_scope_permissions=[],
                    all_scope_permissions=["valid_app:resource:verb", permission],
                )

    def test_construct_all_scope_conflict_with_other_scopes(self):
        """Test that a permission in ALL scope conflicts with the same permission in other scopes."""
        self.assertRaises(
            ValueError,
            ConfiguredImplicitResourceService,
            root_scope_permissions=["app:resource:verb"],
            tenant_scope_permissions=[],
            all_scope_permissions=["app:resource:verb"],
        )

        self.assertRaises(
            ValueError,
            ConfiguredImplicitResourceService,
            root_scope_permissions=[],
            tenant_scope_permissions=["app:resource:verb"],
            all_scope_permissions=["app:resource:verb"],
        )

        self.assertRaises(
            ValueError,
            ConfiguredImplicitResourceService,
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            default_scope_permissions=["app:resource:verb"],
            all_scope_permissions=["app:resource:verb"],
        )

    def test_construct_all_scope_duplicate_same_scope(self):
        """Test that duplicate permissions within ALL scope are silently accepted."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            all_scope_permissions=["app:resource:verb", "app:resource:verb"],
        )
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("app:resource:verb"))


class PermissionScopeTest(TestCase):
    def _assert_scopes(self, scopes: Scope | set[Scope], service: ImplicitResourceService, permission: str):
        if isinstance(scopes, Scope):
            scopes = {scopes}

        actual_scopes = service.all_scopes_for_permission(permission)

        self.assertCountEqual(
            scopes,
            actual_scopes,
            f"Expected permission {permission} to have scopes {scopes}, but got {actual_scopes}",
        )

    def _assert_app_default(self, service: ImplicitResourceService, app: str):
        self._assert_scopes(Scope.DEFAULT, service, f"{app}:resource:verb")
        self._assert_scopes(Scope.DEFAULT, service, f"{app}:resource:*")
        self._assert_scopes(Scope.DEFAULT, service, f"{app}:*:verb")
        self._assert_scopes(Scope.DEFAULT, service, f"{app}:*:*")

    def test_empty_settings_default(self):
        """Test that empty scope lists result in all permissions being assigned to the default workspace."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
        )

        for app in DEFAULT_APPS:
            with self.subTest(app=app):
                self._assert_app_default(service, app)

    def test_construct_repeat(self):
        """Test that construction rejects invalid permissions."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["app:resource:verb", "app:resource:verb"],
            tenant_scope_permissions=["other_app:other_resource:other_verb", "other_app:other_resource:other_verb"],
        )

        self._assert_scopes(Scope.ROOT, service, "app:resource:verb")
        self._assert_scopes(Scope.TENANT, service, "other_app:other_resource:other_verb")

    def test_single_query_invalid_permission(self):
        """Test that all_scopes_for_permission rejects invalid permissions."""
        service = ConfiguredImplicitResourceService(root_scope_permissions=[], tenant_scope_permissions=[])

        for permission in INVALID_PERMISSIONS_V1:
            with self.subTest(permission=permission):
                self.assertRaises(ValueError, service.all_scopes_for_permission, permission)

    def test_direct_match(self):
        service = ConfiguredImplicitResourceService(root_scope_permissions=["root:resource:verb"])
        self._assert_scopes({Scope.ROOT}, service, "root:resource:verb")

    def test_direct_wildcard_match(self):
        service = ConfiguredImplicitResourceService(root_scope_permissions=["root:resource:*"])
        self._assert_scopes({Scope.ROOT}, service, "root:resource:*")

    def test_subsumed_match(self):
        service = ConfiguredImplicitResourceService(root_scope_permissions=["root:*:*"])

        self._assert_scopes({Scope.ROOT}, service, "root:resource:verb")
        self._assert_scopes({Scope.ROOT}, service, "root:resource:*")
        self._assert_scopes({Scope.ROOT}, service, "root:*:verb")

    def test_no_match_default(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["root:*:*"], tenant_scope_permissions=["tenant:*:*"]
        )

        for app in DEFAULT_APPS:
            self._assert_app_default(service, app)

    def test_match_exact_full_wildcard(self):
        """Test that an exact match takes precedence over a full wildcard."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[
                "app:resource:verb",
            ],
            tenant_scope_permissions=[
                "app:*:*",
            ],
        )

        # An exact match should take precedence.
        self._assert_scopes(Scope.ROOT, service, "app:resource:verb")

    def test_match_resource_verb_wildcard(self):
        """Test that resource and verb wildcards have the correct priority."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[
                "app:resource:*",
                "app:override_resource:verb",
            ],
            tenant_scope_permissions=[
                "app:*:verb",
                "app:resource:override_verb",
            ],
        )

        # Exact matches take precedence.
        self._assert_scopes(Scope.ROOT, service, "app:override_resource:verb")
        self._assert_scopes(Scope.TENANT, service, "app:resource:override_verb")

        # If both wildcards apply, the verb wildcard takes precedence.
        self._assert_scopes(Scope.ROOT, service, "app:resource:verb")

    def test_mixed_wildcards(self):
        """Test that multiple overlapping wildcards are handled correctly."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[
                "app:resource:*",
                "app:*:verb",
            ],
            tenant_scope_permissions=[
                "app:resource:verb",
                "app:*:*",
            ],
        )

        # Each wildcard sees both a tenant and a root permission.
        self._assert_scopes({Scope.ROOT, Scope.TENANT}, service, "app:resource:*")
        self._assert_scopes({Scope.ROOT, Scope.TENANT}, service, "app:*:verb")

        # A non-wildcard permission uses only its primary scope.
        self._assert_scopes(Scope.TENANT, service, "app:resource:verb")

        # More specific wildcards take precedence over full-app permissions.
        self._assert_scopes(Scope.ROOT, service, "app:resource:other_verb")
        self._assert_scopes(Scope.ROOT, service, "app:other_resource:verb")

    def test_direct_subsumption(self):
        service = ConfiguredImplicitResourceService(
            tenant_scope_permissions=["app:*:*"],
            root_scope_permissions=["app:resource:*"],
        )

        self._assert_scopes({Scope.TENANT, Scope.ROOT}, service, "app:*:*")

    def test_multiple_subsumption(self):
        service = ConfiguredImplicitResourceService(
            tenant_scope_permissions=["app:*:*"],
            root_scope_permissions=["app:resource:*"],
            default_scope_permissions=["app:other_resource:*"],
        )

        self._assert_scopes({Scope.TENANT, Scope.ROOT, Scope.DEFAULT}, service, "app:*:*")

    def test_specific_root_vs_broad_all(self):
        """Specific ROOT wildcard takes precedence over broad ALL wildcard."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["advisor:recommendation:*"],
            tenant_scope_permissions=[],
            all_scope_permissions=["advisor:*:*"],
        )

        self._assert_scopes({Scope.ROOT}, service, "advisor:recommendation:read")
        self._assert_scopes({Scope.ALL}, service, "advisor:system:read")

    def test_specific_default_vs_broad_all(self):
        """Specific DEFAULT wildcard takes precedence over broad ALL wildcard."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            default_scope_permissions=["rbac:role_binding:*"],
            all_scope_permissions=["rbac:*:*"],
        )

        self._assert_scopes({Scope.DEFAULT}, service, "rbac:role_binding:read")
        self._assert_scopes({Scope.ALL}, service, "rbac:group:read")

    def test_broad_all_with_multiple_specific_scopes(self):
        """Multiple specific scope patterns all take precedence over broad ALL."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["app:root_res:*"],
            tenant_scope_permissions=["app:tenant_res:*"],
            default_scope_permissions=["app:default_res:*"],
            all_scope_permissions=["app:*:*"],
        )

        self._assert_scopes({Scope.ROOT}, service, "app:root_res:read")
        self._assert_scopes({Scope.TENANT}, service, "app:tenant_res:read")
        self._assert_scopes({Scope.DEFAULT}, service, "app:default_res:read")
        self._assert_scopes({Scope.ALL}, service, "app:other_res:read")

    def test_all_scopes_for_broad_all_wildcard(self):
        """all_scopes_for_permission on broad ALL wildcard includes subsumed scopes."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=["rbac:group:*"],
            all_scope_permissions=["rbac:*:*"],
        )

        self._assert_scopes({Scope.ALL, Scope.TENANT}, service, "rbac:*:*")

    def test_split_with_overlapping_all_and_tenant(self):
        """split_permissions_by_binding_scope handles overlapping ALL + TENANT patterns."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=["rbac:group:*"],
            all_scope_permissions=["rbac:*:*"],
        )
        result = split_permissions_by_binding_scope(["rbac:group:read", "rbac:role:read"], service)
        self.assertIn(Scope.TENANT, result)
        self.assertIn("rbac:group:read", result[Scope.TENANT])
        self.assertIn("rbac:role:read", result[Scope.TENANT])

    def test_bulk(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["rbac:group:*"],
            tenant_scope_permissions=["rbac:*:*"],
        )

        self.assertEqual(
            service.all_scopes_for_permissions(["rbac:*:*", "rbac:group:*", "default:*:*"]),
            {
                "rbac:*:*": service.all_scopes_for_permission("rbac:*:*"),
                "rbac:group:*": service.all_scopes_for_permission("rbac:group:*"),
                "default:*:*": service.all_scopes_for_permission("default:*:*"),
            },
        )


class SettingsTest(TestCase):
    def test_settings_invalid(self):
        """Test that invalid settings are correctly rejected."""
        # The empty string is a valid setting, but no other invalid permission is.
        invalid_settings = set(INVALID_PERMISSIONS_V1) - {""}

        for setting in invalid_settings:
            with self.subTest(setting=setting):
                with override_settings(ROOT_SCOPE_PERMISSIONS=setting):
                    self.assertRaises(ValueError, ConfiguredImplicitResourceService.from_settings)

                with override_settings(TENANT_SCOPE_PERMISSIONS=setting):
                    self.assertRaises(ValueError, ConfiguredImplicitResourceService.from_settings)

                with override_settings(DEFAULT_SCOPE_PERMISSIONS=setting):
                    self.assertRaises(ValueError, ConfiguredImplicitResourceService.from_settings)

    def test_empty(self):
        """Test that blank settings are correctly parsed as no permissions."""
        empty_settings = [
            "",
            " ",
            "        ",
            "\t",
            "\n",
            "\r",
        ]

        for setting in empty_settings:
            with self.subTest(setting=setting):
                with override_settings(
                    ROOT_SCOPE_PERMISSIONS=setting,
                    TENANT_SCOPE_PERMISSIONS=setting,
                    DEFAULT_SCOPE_PERMISSIONS=setting,
                ):
                    service = ConfiguredImplicitResourceService.from_settings()

                    self.assertEqual(
                        {Scope.DEFAULT},
                        service.all_scopes_for_permission("app:resource:verb"),
                    )

    def test_trim(self):
        """Test that whitespace is trimmed around permissions in settings."""
        with override_settings(
            ROOT_SCOPE_PERMISSIONS="\t  root_app:resource:verb,  root_app:resource:other_verb\n",
            TENANT_SCOPE_PERMISSIONS="\n\ntenant_app:resource:verb \r",
        ):
            service = ConfiguredImplicitResourceService.from_settings()

            self.assertEqual(
                {Scope.ROOT},
                service.all_scopes_for_permission("root_app:resource:verb"),
            )

            self.assertEqual(
                {Scope.ROOT},
                service.all_scopes_for_permission("root_app:resource:other_verb"),
            )

            self.assertEqual(
                {Scope.TENANT},
                service.all_scopes_for_permission("tenant_app:resource:verb"),
            )

    def test_default_scope_permissions_trim(self):
        """Whitespace is trimmed for DEFAULT_SCOPE_PERMISSIONS like other scope settings."""
        with override_settings(
            ROOT_SCOPE_PERMISSIONS="",
            TENANT_SCOPE_PERMISSIONS="",
            DEFAULT_SCOPE_PERMISSIONS="\n  rbac:role_binding:*  \t",
        ):
            service = ConfiguredImplicitResourceService.from_settings()
            self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("rbac:role_binding:read"))

    def test_rbac_tenant_wildcard_role_binding_default_workspace(self):
        """Broad rbac tenant scope with a more specific default-workspace exception (explicit service)."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=["rbac:*:*"],
            default_scope_permissions=["rbac:role_binding:*"],
        )

        self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("rbac:role_binding:read"))
        self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("rbac:role_binding:*"))
        self.assertEqual({Scope.TENANT}, service.all_scopes_for_permission("rbac:group:read"))
        self.assertEqual({Scope.TENANT}, service.all_scopes_for_permission("rbac:role:read"))

    def test_rbac_tenant_wildcard_role_binding_default_workspace_via_settings(self):
        """Same as test_rbac_tenant_wildcard_role_binding_default_workspace using Django settings."""
        with override_settings(
            ROOT_SCOPE_PERMISSIONS="",
            TENANT_SCOPE_PERMISSIONS="rbac:*:*",
            DEFAULT_SCOPE_PERMISSIONS="rbac:role_binding:*",
        ):
            service = ConfiguredImplicitResourceService.from_settings()

            self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("rbac:role_binding:read"))
            self.assertEqual({Scope.TENANT}, service.all_scopes_for_permission("rbac:group:read"))

    def test_wildcard(self):
        """Test that wildcards are correctly parsed in settings."""
        with override_settings(
            ROOT_SCOPE_PERMISSIONS="root_app:*:*",
            TENANT_SCOPE_PERMISSIONS="tenant_app:*:*",
        ):
            service = ConfiguredImplicitResourceService.from_settings()

            self.assertEqual(
                {Scope.ROOT},
                service.all_scopes_for_permission("root_app:resource:verb"),
            )

            self.assertEqual(
                {Scope.TENANT},
                service.all_scopes_for_permission("tenant_app:resource:verb"),
            )


class RoleTests(TestCase):
    service: ImplicitResourceService

    public_tenant: Tenant
    role: Role

    default_permission: Permission
    root_permission: Permission
    tenant_permission: Permission

    def setUp(self):
        self.service = ConfiguredImplicitResourceService(
            root_scope_permissions=["root:*:*"],
            tenant_scope_permissions=["tenant:*:*"],
        )

        self.public_tenant = Tenant.objects.get(tenant_name="public")

        self.role = Role.objects.create(
            tenant=self.public_tenant,
            name="Test role",
            system=True,
        )

        self.default_permission = get_or_create_test_permission("default:resource:verb")
        self.root_permission = get_or_create_test_permission("root:resource:verb")
        self.tenant_permission = get_or_create_test_permission("tenant:resource:verb")

    def _assert_role_scopes(self, scopes: Iterable[Scope]):
        self.assertCountEqual(scopes, self.service.binding_scopes_for_role(self.role))

    def _create_access(self, permission: Permission, attribute_filter: dict = None):
        access = self.role.access.create(tenant=self.public_tenant, permission=permission)

        if attribute_filter is not None:
            access.resourceDefinitions.create(tenant=self.public_tenant, attributeFilter=attribute_filter)

    def test_empty(self):
        """Test that the correct scope is returned for a role with no permissions."""
        self._assert_role_scopes({Scope.DEFAULT})

    def test_default_scope(self):
        """Test that the correct scope is returned for a role with only a default-scope permissions."""
        self._create_access(self.default_permission)
        self._assert_role_scopes({Scope.DEFAULT})

    def test_root_scope(self):
        """Test that the correct scope is returned for a role with root- and default-scope permissions."""
        self._create_access(self.default_permission)
        self._create_access(self.root_permission)
        self._assert_role_scopes({Scope.ROOT})

    def test_tenant_default_scope(self):
        """Test that the correct scopes are returned for a role with tenant-scope and default-scope permissions."""
        self._create_access(self.default_permission)
        self._create_access(self.tenant_permission)
        self._assert_role_scopes({Scope.TENANT, Scope.DEFAULT})

    def test_tenant_root_scope(self):
        """Test that the correct scopes are returned for a role with tenant-scope and root-scope permissions."""
        self._create_access(self.default_permission)
        self._create_access(self.root_permission)
        self._create_access(self.tenant_permission)
        self._assert_role_scopes({Scope.TENANT, Scope.ROOT})

    def test_resource_definition(self):
        """Test that resource definitions do not affect the scope of a role."""
        self._create_access(
            self.root_permission, attribute_filter={"key": "service", "operation": "equal", "value": "something"}
        )

        self._assert_role_scopes({Scope.ROOT})


class ExplicitlyScopedTest(TestCase):
    """Tests for ImplicitResourceService.is_explicitly_scoped."""

    def test_root_permission_is_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["root_app:*:*"],
            tenant_scope_permissions=[],
        )
        self.assertTrue(service.is_explicitly_scoped("root_app:resource:verb"))

    def test_tenant_permission_is_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=["tenant_app:*:*"],
        )
        self.assertTrue(service.is_explicitly_scoped("tenant_app:resource:verb"))

    def test_default_permission_is_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=["rbac:*:*"],
            default_scope_permissions=["rbac:role_binding:*"],
        )
        self.assertTrue(service.is_explicitly_scoped("rbac:role_binding:read"))

    def test_fallback_default_is_not_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["root_app:*:*"],
            tenant_scope_permissions=[],
        )
        self.assertFalse(service.is_explicitly_scoped("unrelated:resource:verb"))

    def test_exact_match_is_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["app:resource:verb"],
            tenant_scope_permissions=[],
        )
        self.assertTrue(service.is_explicitly_scoped("app:resource:verb"))
        self.assertFalse(service.is_explicitly_scoped("app:resource:other"))
        self.assertFalse(service.is_explicitly_scoped("app:other:verb"))

    def test_wildcard_match_is_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["app:resource:*"],
            tenant_scope_permissions=[],
        )
        self.assertTrue(service.is_explicitly_scoped("app:resource:read"))
        self.assertTrue(service.is_explicitly_scoped("app:resource:write"))
        self.assertFalse(service.is_explicitly_scoped("app:other:read"))

    def test_empty_service_nothing_is_explicitly_scoped(self):
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
        )
        self.assertFalse(service.is_explicitly_scoped("any:resource:verb"))

    def test_invalid_permission_raises_value_error(self):
        service = ConfiguredImplicitResourceService(root_scope_permissions=[], tenant_scope_permissions=[])
        for permission in INVALID_PERMISSIONS_V1:
            with self.subTest(permission=permission):
                self.assertRaises(ValueError, service.is_explicitly_scoped, permission)


class PermissionScopeCacheExplicitDefaultTest(TestCase):
    """Tests for PermissionScopeCache.explicit_default_ids."""

    def setUp(self):
        self.public_tenant = Tenant.objects.get(tenant_name="public")

    def test_explicit_default_ids_with_default_scope_permissions(self):
        """Permissions matching DEFAULT_SCOPE_PERMISSIONS should be in explicit_default_ids."""
        with self.settings(DEFAULT_SCOPE_PERMISSIONS="rbac:role_binding:*", TENANT_SCOPE_PERMISSIONS="rbac:*:*"):
            perm_rb = get_or_create_test_permission("rbac:role_binding:read")
            perm_ws = get_or_create_test_permission("other:resource:read")

        cache = PermissionScopeCache(DatabaseImplicitResourceService())
        explicit_default_ids = cache.explicit_default_ids()

        self.assertIn(perm_rb.id, explicit_default_ids)
        self.assertNotIn(perm_ws.id, explicit_default_ids)

    def test_explicit_default_ids_empty_when_no_default_scope_permissions(self):
        """With no default_scope_permissions, explicit_default_ids should be empty."""
        with self.settings(DEFAULT_SCOPE_PERMISSIONS="rbac:role_binding:*", TENANT_SCOPE_PERMISSIONS="rbac:*:*"):
            get_or_create_test_permission("app:resource:read")

        cache = PermissionScopeCache(DatabaseImplicitResourceService())

        self.assertEqual(cache.explicit_default_ids(), frozenset())

    def test_explicit_default_ids_excludes_root_and_tenant(self):
        """ROOT and TENANT permissions should not appear in explicit_default_ids."""
        with self.settings(ROOT_SCOPE_PERMISSIONS="root_app:*:*", TENANT_SCOPE_PERMISSIONS="tenant_app:*:*"):
            root_perm = get_or_create_test_permission("root_app:resource:read")
            tenant_perm = get_or_create_test_permission("tenant_app:resource:read")

        cache = PermissionScopeCache(DatabaseImplicitResourceService())
        explicit_default_ids = cache.explicit_default_ids()

        self.assertNotIn(root_perm.id, explicit_default_ids)
        self.assertNotIn(tenant_perm.id, explicit_default_ids)


class ResourceTypeMappingTest(TestCase):
    """Tests for scopes_for_resource_type helper."""

    def test_scopes_for_tenant_resource_type(self):
        self.assertEqual(scopes_for_resource_type("tenant"), {Scope.TENANT})

    def test_scopes_for_workspace_resource_type(self):
        self.assertEqual(scopes_for_resource_type("workspace"), {Scope.ROOT, Scope.DEFAULT})

    def test_scopes_for_unknown_resource_type(self):
        self.assertEqual(scopes_for_resource_type("unknown"), set())


class SplitPermissionsTest(TestCase):
    """Tests for split_permissions_by_binding_scope and binding_scopes_for_permissions."""

    def setUp(self):
        self.service = ConfiguredImplicitResourceService(
            root_scope_permissions=["advisor:*:*", "patch:*:*"],
            tenant_scope_permissions=["rbac:*:*", "subscriptions:*:*"],
            default_scope_permissions=["subscriptions:reports:*", "subscriptions:manifests:*"],
        )

    def test_single_scope_default(self):
        """All DEFAULT permissions → single DEFAULT scope."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(["inventory:hosts:read", "compliance:policy:read"], self.service)
        self.assertEqual(set(result.keys()), {Scope.DEFAULT})
        self.assertCountEqual(result[Scope.DEFAULT], ["inventory:hosts:read", "compliance:policy:read"])

    def test_single_scope_root(self):
        """All ROOT permissions → single ROOT scope."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["advisor:recommendation:read", "patch:system:write"], self.service
        )
        self.assertEqual(set(result.keys()), {Scope.ROOT})
        self.assertCountEqual(result[Scope.ROOT], ["advisor:recommendation:read", "patch:system:write"])

    def test_single_scope_tenant(self):
        """All TENANT permissions → single TENANT scope."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["rbac:role:read", "subscriptions:organization:read"], self.service
        )
        self.assertEqual(set(result.keys()), {Scope.TENANT})
        self.assertCountEqual(result[Scope.TENANT], ["rbac:role:read", "subscriptions:organization:read"])

    def test_root_default_not_split(self):
        """ROOT+DEFAULT mixed → collapsed to single ROOT (workspace parent inheritance)."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["advisor:recommendation:read", "inventory:hosts:read"], self.service
        )
        self.assertEqual(set(result.keys()), {Scope.ROOT})
        self.assertCountEqual(result[Scope.ROOT], ["advisor:recommendation:read", "inventory:hosts:read"])

    def test_tenant_default_split(self):
        """TENANT+DEFAULT → two groups."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["subscriptions:organization:read", "inventory:hosts:read", "compliance:policy:read"],
            self.service,
        )
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.DEFAULT})
        self.assertEqual(result[Scope.TENANT], ["subscriptions:organization:read"])
        self.assertCountEqual(result[Scope.DEFAULT], ["inventory:hosts:read", "compliance:policy:read"])

    def test_tenant_root_default_split(self):
        """TENANT+ROOT+DEFAULT → TENANT split out, ROOT+DEFAULT merge to ROOT."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            [
                "subscriptions:organization:read",
                "advisor:recommendation:read",
                "inventory:hosts:read",
            ],
            self.service,
        )
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.ROOT})
        self.assertEqual(result[Scope.TENANT], ["subscriptions:organization:read"])
        self.assertCountEqual(result[Scope.ROOT], ["advisor:recommendation:read", "inventory:hosts:read"])

    def test_subscriptions_wildcard_spans_tenant_and_default(self):
        """subscriptions:*:* subsumes DEFAULT patterns → duplicated to both scopes."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(["subscriptions:*:*"], self.service)
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.DEFAULT})
        self.assertIn("subscriptions:*:*", result[Scope.TENANT])
        self.assertIn("subscriptions:*:*", result[Scope.DEFAULT])

    def test_rbac_wildcard_spans_tenant_and_default(self):
        """rbac:*:* subsumes rbac:role_binding:* in DEFAULT → duplicated to both scopes."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        svc = ConfiguredImplicitResourceService(
            root_scope_permissions=["advisor:*:*"],
            tenant_scope_permissions=["rbac:*:*", "subscriptions:*:*"],
            default_scope_permissions=["rbac:role_binding:*", "subscriptions:reports:*"],
        )
        result = split_permissions_by_binding_scope(["rbac:*:*"], svc)
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.DEFAULT})
        self.assertIn("rbac:*:*", result[Scope.TENANT])
        self.assertIn("rbac:*:*", result[Scope.DEFAULT])

    def test_default_scope_override_respected(self):
        """subscriptions:reports:read matches DEFAULT override, not TENANT wildcard."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["subscriptions:reports:read", "subscriptions:organization:read"], self.service
        )
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.DEFAULT})
        self.assertEqual(result[Scope.TENANT], ["subscriptions:organization:read"])
        self.assertEqual(result[Scope.DEFAULT], ["subscriptions:reports:read"])

    def test_empty_permissions(self):
        """Empty permissions → empty dict."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope([], self.service)
        self.assertEqual(result, {})

    def test_binding_scopes_single(self):
        """binding_scopes_for_permissions with single scope returns one entry."""
        from management.permission.scope_service import binding_scopes_for_permissions

        result = binding_scopes_for_permissions(["inventory:hosts:read"], self.service)
        self.assertEqual(result, [Scope.DEFAULT])

    def test_binding_scopes_mixed_tenant(self):
        """binding_scopes_for_permissions with TENANT mix returns both."""
        from management.permission.scope_service import binding_scopes_for_permissions

        result = binding_scopes_for_permissions(
            ["subscriptions:organization:read", "advisor:recommendation:read", "inventory:hosts:read"],
            self.service,
        )
        self.assertEqual(sorted(result), sorted([Scope.TENANT, Scope.ROOT]))

    def test_wildcard_tenant_perm_spanning_default_scope_is_mixed(self):
        """subscriptions:*:* alone is mixed because DEFAULT_SCOPE has subscriptions:reports:* etc."""
        from management.permission.scope_service import (
            binding_scopes_for_permissions,
            split_permissions_by_binding_scope,
        )

        result = binding_scopes_for_permissions(["subscriptions:*:*"], self.service)
        self.assertEqual(sorted(result), sorted([Scope.TENANT, Scope.DEFAULT]))

    def test_wildcard_tenant_perm_split_duplicates_to_both_scopes(self):
        """subscriptions:*:* is placed in both TENANT and workspace groups."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(["subscriptions:*:*"], self.service)
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.DEFAULT})
        self.assertIn("subscriptions:*:*", result[Scope.TENANT])
        self.assertIn("subscriptions:*:*", result[Scope.DEFAULT])

    def test_wildcard_tenant_perm_with_other_perms_split_correctly(self):
        """subscriptions:*:* + inventory:hosts:read → both groups, wildcard duplicated."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(["subscriptions:*:*", "inventory:hosts:read"], self.service)
        self.assertEqual(set(result.keys()), {Scope.TENANT, Scope.DEFAULT})
        self.assertIn("subscriptions:*:*", result[Scope.TENANT])
        self.assertIn("subscriptions:*:*", result[Scope.DEFAULT])
        self.assertIn("inventory:hosts:read", result[Scope.DEFAULT])

    def test_rbac_wildcard_no_default_patterns_stays_tenant(self):
        """rbac:*:* with no rbac:... entries in DEFAULT_SCOPE → single TENANT (no overlap)."""
        from management.permission.scope_service import binding_scopes_for_permissions

        result = binding_scopes_for_permissions(["rbac:*:*"], self.service)
        self.assertEqual(result, [Scope.TENANT])

    def test_rbac_wildcard_with_default_pattern_spans_both(self):
        """rbac:*:* spans TENANT+DEFAULT when rbac:role_binding:* is in DEFAULT_SCOPE."""
        from management.permission.scope_service import binding_scopes_for_permissions

        svc = ConfiguredImplicitResourceService(
            root_scope_permissions=["advisor:*:*"],
            tenant_scope_permissions=["rbac:*:*", "subscriptions:*:*"],
            default_scope_permissions=["rbac:role_binding:*", "subscriptions:reports:*"],
        )
        result = binding_scopes_for_permissions(["rbac:*:*"], svc)
        self.assertEqual(sorted(result), sorted([Scope.TENANT, Scope.DEFAULT]))

    def test_non_wildcard_tenant_perm_not_spanning(self):
        """subscriptions:organization:read is concrete, not a wildcard → TENANT only."""
        from management.permission.scope_service import binding_scopes_for_permissions

        result = binding_scopes_for_permissions(["subscriptions:organization:read"], self.service)
        self.assertEqual(result, [Scope.TENANT])


class AllScopeTest(TestCase):
    """Tests for the ALL scope classification."""

    def test_all_scope_permission_resolves(self):
        """Permissions in ALL scope resolve to Scope.ALL."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            all_scope_permissions=["rbac:role_binding:*"],
        )
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("rbac:role_binding:read"))
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("rbac:role_binding:write"))
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("rbac:role_binding:*"))

    def test_all_scope_with_other_scopes(self):
        """ALL scope permissions coexist with other scope classifications."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["advisor:*:*"],
            tenant_scope_permissions=["rbac:*:*"],
            all_scope_permissions=["rbac:role_binding:*"],
        )
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("rbac:role_binding:read"))
        self.assertEqual({Scope.TENANT}, service.all_scopes_for_permission("rbac:group:read"))
        self.assertEqual({Scope.ROOT}, service.all_scopes_for_permission("advisor:recommendation:read"))
        self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("inventory:hosts:read"))

    def test_all_scope_wildcard(self):
        """ALL scope supports wildcard patterns."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            all_scope_permissions=["myapp:*:*"],
        )
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("myapp:resource:verb"))
        self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("myapp:other:read"))

    def test_all_scope_is_explicitly_scoped(self):
        """Permissions matching ALL scope entries are explicitly scoped."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            all_scope_permissions=["rbac:role_binding:*"],
        )
        self.assertTrue(service.is_explicitly_scoped("rbac:role_binding:read"))
        self.assertFalse(service.is_explicitly_scoped("rbac:group:read"))

    def test_all_scope_empty_list(self):
        """Empty all_scope_permissions has no effect."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=["root:*:*"],
            tenant_scope_permissions=["tenant:*:*"],
            all_scope_permissions=[],
        )
        self.assertEqual({Scope.ROOT}, service.all_scopes_for_permission("root:resource:verb"))
        self.assertEqual({Scope.TENANT}, service.all_scopes_for_permission("tenant:resource:verb"))
        self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("other:resource:verb"))

    def test_all_scope_none_parameter(self):
        """Omitting all_scope_permissions (None default) works like empty."""
        service = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
        )
        self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("any:resource:verb"))


class AllScopeSplitTest(TestCase):
    """Tests for split_permissions_by_binding_scope and binding_scopes_for_permissions with ALL scope."""

    def setUp(self):
        self.service = ConfiguredImplicitResourceService(
            root_scope_permissions=["advisor:*:*"],
            tenant_scope_permissions=["rbac:*:*"],
            all_scope_permissions=["rbac:role_binding:*"],
        )

    def test_all_only_defaults_to_default_scope(self):
        """ALL-only permissions fall back to DEFAULT binding scope.

        Verifies the 'or [Scope.DEFAULT]' branch in split_permissions_by_binding_scope:
        after popping Scope.ALL, permissions_by_scope becomes {}, so the fallback
        distributes ALL permissions to Scope.DEFAULT.
        """
        from management.permission.scope_service import split_permissions_by_binding_scope

        svc = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            all_scope_permissions=["rbac:role_binding:*"],
        )
        result = split_permissions_by_binding_scope(["rbac:role_binding:read"], svc)
        self.assertEqual(set(result.keys()), {Scope.DEFAULT})
        self.assertIn("rbac:role_binding:read", result[Scope.DEFAULT])

    def test_all_distributed_to_tenant(self):
        """ALL permissions distributed to TENANT when TENANT-scoped perms exist."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(["rbac:group:read", "rbac:role_binding:read"], self.service)
        self.assertIn(Scope.TENANT, result)
        self.assertIn("rbac:role_binding:read", result[Scope.TENANT])
        self.assertIn("rbac:group:read", result[Scope.TENANT])

    def test_all_distributed_to_root(self):
        """ALL permissions distributed to ROOT when ROOT-scoped perms exist."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["advisor:recommendation:read", "rbac:role_binding:read"], self.service
        )
        self.assertIn(Scope.ROOT, result)
        self.assertIn("rbac:role_binding:read", result[Scope.ROOT])

    def test_all_distributed_to_multiple_scopes(self):
        """ALL permissions duplicated to all concrete scopes present."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(
            ["rbac:group:read", "inventory:hosts:read", "rbac:role_binding:read"], self.service
        )
        self.assertIn(Scope.TENANT, result)
        self.assertIn("rbac:role_binding:read", result[Scope.TENANT])
        workspace_key = Scope.ROOT if Scope.ROOT in result else Scope.DEFAULT
        self.assertIn("rbac:role_binding:read", result[workspace_key])

    def test_all_binding_scopes_with_tenant(self):
        """binding_scopes_for_permissions includes TENANT when mixed with ALL."""
        from management.permission.scope_service import binding_scopes_for_permissions

        result = binding_scopes_for_permissions(["rbac:group:read", "rbac:role_binding:read"], self.service)
        self.assertIn(Scope.TENANT, result)

    def test_all_binding_scopes_only_all(self):
        """binding_scopes_for_permissions with ALL-only perms returns DEFAULT."""
        from management.permission.scope_service import binding_scopes_for_permissions

        svc = ConfiguredImplicitResourceService(
            root_scope_permissions=[],
            tenant_scope_permissions=[],
            all_scope_permissions=["rbac:role_binding:*"],
        )
        result = binding_scopes_for_permissions(["rbac:role_binding:read"], svc)
        self.assertEqual(result, [Scope.DEFAULT])

    def test_all_scope_not_in_split_keys(self):
        """Scope.ALL never appears as a key in split result."""
        from management.permission.scope_service import split_permissions_by_binding_scope

        result = split_permissions_by_binding_scope(["rbac:role_binding:read", "rbac:group:read"], self.service)
        self.assertNotIn(Scope.ALL, result)


class AllScopeSettingsTest(TestCase):
    """Tests for ALL_SCOPE_PERMISSIONS Django setting."""

    def test_all_scope_from_settings(self):
        """ALL_SCOPE_PERMISSIONS is parsed from settings."""
        with override_settings(
            ROOT_SCOPE_PERMISSIONS="",
            TENANT_SCOPE_PERMISSIONS="rbac:*:*",
            DEFAULT_SCOPE_PERMISSIONS="",
            ALL_SCOPE_PERMISSIONS="rbac:role_binding:*",
        ):
            service = ConfiguredImplicitResourceService.from_settings()
            self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("rbac:role_binding:read"))
            self.assertEqual({Scope.TENANT}, service.all_scopes_for_permission("rbac:group:read"))

    def test_all_scope_empty_setting(self):
        """Empty ALL_SCOPE_PERMISSIONS results in no ALL-scoped permissions."""
        empty_settings = ["", " ", "\t", "\n"]
        for setting in empty_settings:
            with self.subTest(setting=repr(setting)):
                with override_settings(
                    ROOT_SCOPE_PERMISSIONS="",
                    TENANT_SCOPE_PERMISSIONS="",
                    DEFAULT_SCOPE_PERMISSIONS="",
                    ALL_SCOPE_PERMISSIONS=setting,
                ):
                    service = ConfiguredImplicitResourceService.from_settings()
                    self.assertEqual({Scope.DEFAULT}, service.all_scopes_for_permission("any:resource:verb"))

    def test_all_scope_whitespace_trimmed(self):
        """Whitespace is trimmed from ALL_SCOPE_PERMISSIONS entries."""
        with override_settings(
            ROOT_SCOPE_PERMISSIONS="",
            TENANT_SCOPE_PERMISSIONS="",
            DEFAULT_SCOPE_PERMISSIONS="",
            ALL_SCOPE_PERMISSIONS="  rbac:role_binding:* , app:resource:verb  ",
        ):
            service = ConfiguredImplicitResourceService.from_settings()
            self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("rbac:role_binding:read"))
            self.assertEqual({Scope.ALL}, service.all_scopes_for_permission("app:resource:verb"))

    def test_all_scope_invalid_setting(self):
        """Invalid permission strings in ALL_SCOPE_PERMISSIONS raise ValueError."""
        invalid_settings = set(INVALID_PERMISSIONS_V1) - {""}
        for setting in invalid_settings:
            with self.subTest(setting=setting):
                with override_settings(ALL_SCOPE_PERMISSIONS=setting):
                    self.assertRaises(ValueError, ConfiguredImplicitResourceService.from_settings)


class DatabaseServiceTest(TestCase):
    _permissions = [
        "rbac:*:*",
        "rbac:resource:*",
        "rbac:*:verb",
        "rbac:resource:verb",
        "inventory:*:*",
        "inventory:resource:*",
        "inventory:*:verb",
        "inventory:resource:verb",
        "another_app:resource:verb",
    ]

    def setUp(self):
        super().setUp()
        self._public_tenant = Tenant.objects.get(tenant_name="public")

    @transaction.atomic
    def _sync_permissions(self, canonical_service: ImplicitResourceService):
        new_version = GlobalScopeState.get_latest_version(for_update=True) + 1

        for permission_str in self._permissions:
            parsed = PermissionValue.parse_v1(permission_str)

            permission, _ = Permission.objects.get_or_create(
                tenant=self._public_tenant,
                permission=parsed.v1_string(),
            )

            update_permission_scope_state(
                permission=permission,
                new_scope_version=new_version,
                resource_service=canonical_service,
            )

        GlobalScopeState.set_latest_version(new_version)

    def test_sync(self):
        """Test that DatabaseImplicitResourceService is consistent with ConfiguredImplicitResourceService."""
        database_service = DatabaseImplicitResourceService()

        for tenant_permission in self._permissions:
            for root_permission in self._permissions:
                for default_permission in self._permissions:
                    if len({tenant_permission, root_permission, default_permission}) < 3:
                        # Can't pass overlapping permissions to ConfiguredImplicitResourceService.
                        continue

                    with self.subTest(
                        tenant_permission=tenant_permission,
                        root_permission=root_permission,
                        default_permission=default_permission,
                    ):
                        canonical_service = ConfiguredImplicitResourceService(
                            tenant_scope_permissions=[tenant_permission],
                            root_scope_permissions=[root_permission],
                            default_scope_permissions=[default_permission],
                        )

                        self._sync_permissions(canonical_service)

                        for permission in self._permissions:
                            self.assertEqual(
                                database_service.all_scopes_for_permission(permission),
                                canonical_service.all_scopes_for_permission(permission),
                            )

                            self.assertEqual(
                                database_service.is_explicitly_scoped(permission),
                                canonical_service.is_explicitly_scoped(permission),
                            )

                        # Cursorily check bulk lookup.
                        self.assertEqual(
                            database_service.all_scopes_for_permissions([self._permissions[0], self._permissions[1]]),
                            canonical_service.all_scopes_for_permissions([self._permissions[0], self._permissions[1]]),
                        )

    def test_missing_permission(self):
        with self.assertRaises(PermissionsNotFoundError) as context:
            DatabaseImplicitResourceService().all_scopes_for_permissions(["missing:*:*", "missing:foo:bar"])

        self.assertCountEqual(context.exception.missing_permissions, ["missing:*:*", "missing:foo:bar"])

    def test_missing_state(self):
        get_or_create_test_permission("test:*:*")
        PermissionScopeState.objects.filter(permission__permission="test:*:*").delete()

        with self.assertRaises(RuntimeError) as context:
            DatabaseImplicitResourceService().all_scopes_for_permission("test:*:*")

        self.assertIn("test:*:*", str(context.exception))
