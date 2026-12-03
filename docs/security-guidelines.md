# Security Guidelines

Security conventions and patterns for insights-rbac. Rules here are specific to this codebase; generic web security advice is out of scope.

## Authentication Layers

### 1. x-rh-identity Header (primary)

All public API requests are authenticated via a base64-encoded `x-rh-identity` header injected by the API gateway (3scale). The `IdentityHeaderMiddleware` in `rbac/rbac/middleware.py` decodes and validates it.

Rules:
- Never trust raw user input for identity. Always read from the decoded header via `extract_header()` (`rbac/api/serializers.py`).
- If Base64 decoding fails, log one static warning before retrying with padding. Never log the encoded or decoded identity header or decoder exception details; use the existing request-ID logging context for correlation.
- `org_id` is mandatory. Middleware returns 400 if absent.
- Service accounts must provide a non-blank `client_id`. Middleware returns 400 otherwise.
- Cross-account requests require both `user.internal == True` and an `@redhat.com` email. Middleware returns 401 if either check fails.

### 2. Pre-Shared Key (S2S via PSK)

Internal service-to-service callers authenticate via `X-RH-RBAC-PSK`, `X-RH-RBAC-ORG-ID`, and `X-RH-RBAC-CLIENT-ID` headers. Validated in `build_user_from_psk()` (`rbac/management/utils.py`).

Rules:
- PSK validation checks both primary and alt-secret from `SERVICE_PSKS` JSON config.
- PSK-authenticated users are set as `system=True, admin=True`. If you add a new PSK client that should not be admin, you must change this default.
- All three headers (PSK, org_id, client_id) must be present, or the auth attempt is skipped entirely.

### 3. ITSSO JWT Token (S2S via Bearer)

Service accounts authenticate via `Authorization: Bearer <token>`. Validated in `ITSSOTokenValidator` (`rbac/management/authorization/token_validator.py`).

Rules:
- Token validation checks issuer, expiry, and optional scope claims against ITSSO JWKS.
- The `user_id` from the token must exist in `SYSTEM_USERS` setting, or auth fails.
- `allow_any_org` in the system user config controls whether the caller can set arbitrary org_id via headers. Token org_id and header org_id must match when `allow_any_org` is False.
- **Organization ID claim precedence**: `validate_token_and_org_id()` reads the top-level `org_id` claim first (the shape produced by Red Hat SSO for user tokens), falling back to the nested `organization.id` claim, and finally to the top-level `rh-org-id` claim (the shape Red Hat SSO produces for service account tokens). A blank value at any step falls through to the next claim. When no claim carries a value, `None` is returned and the token is treated as untrusted (fails closed). The `_parse_claims()` path (used by `get_user_from_bearer_token` for S2S system users) reads only the nested `organization.id` claim.
- `IT_BYPASS_TOKEN_VALIDATION` returns a mocked user. Never enable in production.

### 4. Internal API Auth

Requests to `/_private/` use `InternalIdentityHeaderMiddleware` (`rbac/internal/middleware.py`).

Rules:
- `/_private/_s2s/` paths use PSK or JWT token auth (same as above), returning 403 on failure.
- Other `/_private/` paths require `x-rh-identity` with identity type `Associate` or `X509`. All other types are rejected.
- A2S paths (`/_private/_a2s/`) are an exception: they route through public `IdentityHeaderMiddleware` auth, not internal auth.

## Authorization Patterns

### Two-layer v2 access control

Every v2 endpoint must have a permission class. Whether it also needs a filter backend depends on whether the resource is object-scoped, tenant-wide or resource-scoped:

1. **Permission class** (`*AccessPermission`): coarse-grained 403 checks. Defined in `permission_classes` on the viewset. Required on every v2 endpoint.
2. **Filter backend** (`*AccessFilterBackend`): queryset-level filtering for list operations. Defined in `filter_backends` on the viewset. Required on **object-scoped** viewsets, where different objects in the same list can be visible to different callers (e.g. workspaces).

Rules:
- Permission classes check if the user can call the endpoint at all.
- Filter backends narrow the queryset to only authorized objects. For detail views, this produces 404 (not 403) for inaccessible objects, preventing existence leakage.
- Always list the access filter backend first in `filter_backends` so access filtering happens before other filters.
- On object-scoped viewsets, every action that reads objects must go through the filtered queryset (`self.get_object()` or `self.filter_queryset(self.get_queryset())`), except for secondary objects that the permission class explicitly authorizes. A custom `@action` that loads unauthorized objects directly (`Model.objects.get(...)`, a service call by ID) bypasses the filter backend and its 404 behavior.
- **Tenant-wide** viewsets (access is all-or-nothing for the entire tenant, so there is no per-object visibility to filter) omit the filter backend. Instead, the viewset's class docstring documents the relation(s) or permission checks that gate access, so the "no filter backend" choice is visible and auditable rather than silent. `AuditLogV2ViewSet`, `PermissionV2ViewSet`, `RoleV2ViewSet`, `GroupV2ViewSet`, and `PrincipalV2ViewSet` follow this pattern.
- **Resource-scoped** viewsets check access against a caller-supplied resource (workspace or tenant) rather than filtering a queryset of heterogeneously-visible objects. The permission class checks the required relation on the specific resource identified in query params or request body, and the service query must be scoped to that same resource. `RoleBindingViewSet` follows this pattern: `RoleBindingKesselAccessPermission` checks the relation on the caller-supplied resource, falling back to a tenant-level check for unscoped read requests when no resource is specified. For tenant-scoped checks (both explicit and fallback), the authorization strategy depends on the `KESSEL_TENANT_AUTH_ENABLED` feature flag: when the flag is **off**, only org admins (`request.user.admin`) are allowed; when the flag is **on**, the check is delegated to Kessel (see `_check_single_resource` in `role_binding_access.py`). This is an exception to the general tenant-level rule below. These viewsets omit the filter backend but document the per-resource permission check in the class docstring.

### Mixed-method routes (one `@action` serving GET/POST/DELETE on the same path)

DRF automatically routes `HEAD` to the `GET` handler whenever a route accepts `GET` (`'head' not in actions` -> `actions['head'] = actions['get']`, see `rest_framework/viewsets.py`). A mixed-method `@action(detail=True, methods=["get", "post", "delete"])` therefore also receives `HEAD`, `OPTIONS`, and any other method DRF's router does not explicitly reject.

Two failure modes compound if you don't guard against this:

1. **View dispatch that falls through to a default branch** (`if GET: ... ; if POST: ...; return <write action>`) routes `HEAD` into whatever the final `else`/fallthrough does -- e.g. a bulk-delete. Always dispatch with an explicit branch per accepted method and return 405 for anything else (see `GroupViewSet.principals` in `rbac/management/group/view.py` for the safe v1 pattern: `if/elif/elif` + explicit 405, not `if/if/else`).
2. **A permission class that special-cases mixed-method actions by an allowlist of write methods** (e.g. `MIXED_METHOD_WRITE_ACTIONS = {"principals": {"POST", "DELETE"}}`) fails **open** for any method not in that set, including `HEAD` -- granting the read-level relation to a request that, per (1), may still perform a write. Prefer allowlisting the *read* methods (`{"GET", "HEAD", "OPTIONS"}`) and treating every other method as requiring the write relation, so an unanticipated method fails closed instead of open.

This combination shipped to production once (`GroupV2ViewSet.principals`, PR #3438 / RHCLOUD-51545, fixed in RHCLOUD-51640): a caller holding only the read relation could send `HEAD` with removal query params and bulk-remove group members. Write a permission-relation test that iterates every HTTP method (not just the ones you expect), and a request test asserting `HEAD` never mutates state, for any new mixed-method route.

### v1 permission pattern

v1 endpoints use `request.user.access` (preloaded in middleware) to check read/write permissions:
```python
if request.user.admin:
    return True
if request.method in permissions.SAFE_METHODS:
    return bool(request.user.access.get("role", {}).get("read", []))
return bool(request.user.access.get("role", {}).get("write", []))
```

### Kessel integration (v2)

v2 uses Kessel Inventory API for fine-grained checks:
- `CheckForUpdate`: single-resource permission check (detail/create/move operations).
- `StreamedListObjects`: returns all resources a principal can access (list operations).

Rules:
- When Kessel is unreachable, `_call_inventory()` returns a safe default (False for checks, empty set for lookups). Never default to granting access.
- Resource type allowlists are enforced. `RoleBindingKesselAccessPermission.ALLOWED_RESOURCE_TYPES` only allows `{"workspace", "tenant"}`. Unknown types are denied.
- Tenant-level authorization generally uses `request.user.admin` (org-admin check), not Kessel. This is intentional for the current milestone. **Exception**: `RoleBindingKesselAccessPermission` uses the `KESSEL_TENANT_AUTH_ENABLED` feature flag to select the strategy — org-admin when the flag is off, Kessel when it is on (see the resource-scoped viewset rule above).
- Audit log v2 access uses `AuditLogV2KesselAccessPermission`, which checks the `rbac_audit_log_view` relation on the tenant resource. Unlike v1, there is no org-admin bypass — access is decided solely by Kessel. Org admins receive the relation through the platform admin default role binding.
- Group V2 list access uses `GroupV2KesselAccessPermission`, which grants a narrow self-access exception: callers without `rbac_groups_read` can still list groups when the query is `scope=principal` or an exact (case-sensitive) match of `username` to their own username (V1 parity). The queryset is restricted to the requester's own memberships via `request.group_self_access_only`. The service layer uses a case-sensitive (`username=`) DB filter for self-access, not the `username__iexact` used by the general `scope=principal` codepath, to prevent leaking groups belonging to a legacy case-distinct principal (e.g. `"Alice"` vs `"alice"`). Does not apply to retrieve/create/update/destroy/principals.

### System user access

System users (S2S) follow a unified decision tree in `check_system_user_access()` (`rbac/management/permissions/system_user_utils.py`):
- Non-system user: continue with normal checks.
- System user without admin: denied.
- System admin: allowed (except move, which requires target validation).

Rules:
- Always use `check_system_user_access()` for system user checks. Do not inline `user.system and user.admin` checks, which creates behavior drift.
- System users bypass Kessel checks entirely. Access is determined solely by the `admin` attribute.

### Feature flag gating

Rules:
- v2 routes only register when `V2_APIS_ENABLED=True` (`rbac/rbac/urls.py`).
- v2 writes require the org to have workspaces enabled (`V2WriteRequiresWorkspacesEnabled`). v1 writes are blocked for orgs with workspaces enabled (`V1WriteBlockedWhenWorkspacesEnabled`).
- `ALLOW_ANY` env var bypasses all permission checks. It must never be set in production.

## Multi-Tenant Isolation

### TenantAwareModel

All business models inherit `TenantAwareModel`, which adds a `ForeignKey(Tenant)`.

Rules:
- `BaseV2ViewSet.get_queryset()` automatically filters by `request.tenant`. If you override `get_queryset()`, either call `super()` or explicitly filter by tenant (e.g., `RoleV2.objects.for_tenant(self.request.tenant)`).
- When querying models outside of a viewset (services, management commands), always filter by tenant explicitly. Never return cross-tenant data.
- Target workspace existence checks in permission classes must include `tenant=request.tenant` (see `WorkspaceAccessPermission._check_move_target_exists_v1`).

### Tenant resolution

- Tenant is resolved from `request.user.org_id` via cache (`TenantCache`) or DB lookup.
- System users without a tenant get 404 (no lazy bootstrap for system users).
- `request.tenant` is set by middleware and available to all views.

## Input Validation

### Query parameter sanitization

Use `clean_query_param()` (`rbac/management/utils.py`) for all user-supplied query parameters:
```python
value = clean_query_param(request.query_params.get("name"), "name")
```
This strips whitespace-only values and rejects NUL characters (`\x00`).

Rules:
- NUL bytes in query params can cause PostgreSQL errors or bypass string matching. Always sanitize.
- Role binding access checks strip `\x00` from `resource_id` and `resource_type` inline (see `_parse_query_resource`). Prefer using `clean_query_param` for consistency.

### UUID validation

- Use `validate_uuid()` or `is_valid_uuid()` from `rbac/management/utils.py` before passing user-supplied UUIDs to queries.
- Use `UUIDStringField` (in `rbac/management/utils.py`) in serializers for strict UUID format validation (hyphenated hex only).

### Serializer field constraints

- Always set `max_length` on `CharField` fields. Workspace name and description are capped at 255.
- Use `read_only=True` on fields that should never be set by the client (id, created, modified, type).

### Reserved names

`validate_group_name()` rejects "Custom Default Access" and "Default Access" as group names.

## Secrets and Configuration

Rules:
- `DJANGO_SECRET_KEY` has a hardcoded fallback for development. In production, it must be set via environment variable.
- `SERVICE_PSKS` and `SYSTEM_USERS` are JSON environment variables. Never log their contents.
- Never commit `.env`, `.envrc`, or credential files. The `.gitignore` should exclude them.
- gRPC channels use `grpc.insecure_channel()` in development/Clowder but `grpc.ssl_channel_credentials()` in production. The switch is in `create_client_channel()` and `create_client_channel_inventory()` functions.

## Development-Only Features

These features are guarded by environment variables and must never be enabled in production:

| Setting | Effect | Guard |
|---|---|---|
| `DEVELOPMENT=True` | Injects mock identity header via `DevelopmentIdentityHeaderMiddleware` | Only added to middleware stack when True |
| `IT_BYPASS_TOKEN_VALIDATION=True` | Skips JWT validation, returns mocked user | Returns hardcoded mock values |
| `ALLOW_ANY=True` | All permission classes return True | Checked in each permission class |
| `IT_BYPASS_IT_CALLS=True` | Skips calls to IT service for principal validation | Skips BOP verification |
| `DEBUG=True` | Django debug mode | Should always be False in production |

## Middleware Order

The middleware stack in `settings.py` includes several security-critical components. The key security middleware are (in their relative order):
1. `DisableCSRF` -- CSRF is disabled because the API gateway handles authentication via identity headers, not cookies.
2. `IdentityHeaderMiddleware` -- parses identity for public API paths.
3. `InternalIdentityHeaderMiddleware` -- parses identity for `/_private/` paths.
4. `ReadOnlyApiMiddleware` -- blocks writes when read-only mode is enabled (except internal endpoints).

`DevelopmentIdentityHeaderMiddleware` is inserted before `IdentityHeaderMiddleware` only when `DEVELOPMENT=True`.

## Existence Leakage Prevention

Rules:
- v2 detail endpoints must return 404 (not 403) for objects the user cannot access. This prevents attackers from discovering valid resource IDs.
- `WorkspaceObjectAccessMixin` ensures `get_object()` returns 404 when the object is filtered out by the access filter backend.
- The `WorkspaceAccessFilterBackend` filters the queryset before DRF's `get_object()` runs, so inaccessible objects appear as "not found."

## Cross-Account Requests

- Only internal Red Hat users (`is_internal=True`, `@redhat.com` email) can create cross-account requests.
- Cross-account principals are scoped to system roles only (`system=True`).
- The username for cross-account sessions is formatted as `{org_id}-{user_id}` to prevent collision with regular usernames.
