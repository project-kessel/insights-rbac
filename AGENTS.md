# AI Agent Guidance for insights-rbac

This file provides cross-cutting guidance for any AI agent (Claude Code, Cursor, CodeRabbit, etc.) working in this repository. Domain-specific rules live in the guideline files indexed below -- this file links to them and covers conventions that span multiple domains.

insights-rbac is a Django REST Framework microservice providing Role-Based Access Control for console.redhat.com. Python 3.12, PostgreSQL 16, Redis, Celery.

## Domain Guidelines Index

| File | Scope |
|------|-------|
| [`docs/security-guidelines.md`](docs/security-guidelines.md) | Authentication layers (identity header, PSK, JWT, internal), authorization patterns (v1/v2), tenant isolation, input validation, secrets |
| [`docs/performance-guidelines.md`](docs/performance-guidelines.md) | Redis caching hierarchy, query optimization (eager loading, N+1 prevention, annotations), transaction management (SERIALIZABLE isolation), pagination strategies, Celery tasks |
| [`docs/error-handling-guidelines.md`](docs/error-handling-guidelines.md) | Global exception handler, v1 vs v2 error formats (RFC 7807), custom exception classes, where to raise what (service vs serializer vs view), logging conventions |
| [`docs/api-contracts-guidelines.md`](docs/api-contracts-guidelines.md) | Dual API versions (v1/v2), URL routing, ViewSet patterns, pagination, serializer conventions (input/output split), field selection, OpenAPI/TypeSpec |
| [`docs/database-guidelines.md`](docs/database-guidelines.md) | Multi-tenancy (TenantAwareModel), UUID conventions (v7 for new models), model patterns, constraints/indexes, workspace hierarchy (recursive SQL), Debezium outbox, migrations |
| [`docs/testing-guidelines.md`](docs/testing-guidelines.md) | Test runner (dotted paths), base classes (IdentityRequest), v2 test setup (feature flag, URL reload, Kessel mocks), relation replication testing, mocking patterns, coverage |
| [`docs/integration-guidelines.md`](docs/integration-guidelines.md) | Kessel Inventory API (gRPC: replication and access checks), Kafka producer/consumer, Debezium CDC, BOP, IT Service, notifications, feature flags, Prometheus metrics |
| [`docs/MCP.md`](docs/MCP.md) | MCP endpoint developer guide: protocol (JSON-RPC 2.0 / StreamableHTTP), all 54 tools with parameters, `@register_tool` decorator, write confirmation flow, API version gating, adding new tools |
| [`docs/MCP-operator-guide.md`](docs/MCP-operator-guide.md) | MCP endpoint operator guide: deployment, configuration (env vars), authentication (A2S routing), security considerations, Prometheus metrics, troubleshooting |
| [`docs/mcp-scenario-validation.md`](docs/mcp-scenario-validation.md) | MCP scenario validation test plan: 10 end-to-end scenarios for validating MCP tool behavior with real orgs (V1 and V2) |

## Context Index

| File | Purpose |
|------|---------|
| `README.md` | Project overview, quick start, environment variables |
| `CLAUDE.md` | Claude Code-specific behavioral preferences (imports this file via `@AGENTS.md`) |
| `CONTRIBUTING.md` | Contribution workflow, code style, PR format |
| `docs/ARCHITECTURE.md` | High-level system design, component relationships, data flow |
| [`docs/role_bindings.md`](docs/role_bindings.md) | Role bindings architecture, default bindings, bootstrapping lifecycle invariants, backfill |
| `docs/source/specs/v2/openapi.yaml` | V2 API specification (generated) |
| `docs/source/specs/typespec/main.tsp` | TypeSpec source -- the contract for v2 API changes |
| `docs/MCP.md` | MCP endpoint developer guide (protocol, tools, adding new tools) |
| `docs/MCP-operator-guide.md` | MCP endpoint operator guide (deployment, config, security, metrics) |
| [`docs/v2-org-determination.md`](docs/v2-org-determination.md) | How the `/access` endpoint determines V2 org status (two-layer check, strict vs general flags, transition states) |
| `Makefile` | Build, test, migration, and Docker commands |
| `tox.ini` | Test environments, linting config, env vars for tests |
| `.pre-commit-config.yaml` | Pre-commit hooks: flake8, black, trailing whitespace, django-upgrade, openapi-spec-validator |

## Common Commands

### Testing

Django's test runner requires **dotted module paths**, not file paths. Use `tox -r` to match CI (Tekton pipeline).

```bash
# Run all environments (lint + tests + mypy), same as CI
tox -r

# Run all tests with coverage
tox -r -e py312

# Run all tests without coverage (faster)
tox -r -e py312-fast

# Run a specific test module
tox -r -e py312-fast -- tests.management.workspace.test_view

# Run a specific test class
tox -r -e py312-fast -- tests.management.workspace.test_view.WorkspaceTestsList

# Run a single test method
tox -r -e py312-fast -- tests.management.workspace.test_view.WorkspaceTestsList.test_workspace_list_unfiltered
```

### Linting and Formatting

```bash
tox -r -e lint                                     # flake8 + black --check
black -t py312 -l 119 rbac tests                   # auto-format
```

### Local Development

```bash
# Docker (starts app on port 9080 + postgres + redis + celery)
make docker-up
make docker-logs
make docker-down

# Local Python (app on port 8000, needs Docker for DB)
make start-db           # Postgres container on port 15432
make run-migrations
make serve
```

### Database

```bash
make make-migrations     # Generate new migration files
make run-migrations      # Apply migrations
make reinitdb            # Drop + recreate + migrate
psql postgres -U postgres -h localhost -p 15432  # Direct DB access
```

### OpenAPI Spec

```bash
make generate_v2_spec    # Regenerate v2 spec from TypeSpec (requires TypeSpec installed in docs/source/specs/typespec/)
```

### Pre-commit Hooks

The `.pre-commit-config.yaml` enforces:
- flake8 (line length 120)
- black (line length 119, target py312, check mode)
- trailing-whitespace, end-of-file-fixer, debug-statements
- django-upgrade (target 5.2)
- openapi-spec-validator

Run manually: `pre-commit run --all-files`

## Key Conventions

### Code Patterns

- **Multi-tenancy**: All business models inherit `TenantAwareModel` (ForeignKey to Tenant). Always filter queries by `request.tenant`. Never return cross-tenant data. See `docs/database-guidelines.md` and `docs/security-guidelines.md` for full rules.
- **Service layer**: Business logic goes in `service.py` files, not views or serializers. Services raise domain exceptions (plain Python, not DRF). Serializers catch domain exceptions and convert to `serializers.ValidationError`.
- **V2 base class**: All v2 views must extend `BaseV2ViewSet` from `rbac/management/base_viewsets.py`. Write operations must also use `AtomicOperationsMixin` -- override `perform_atomic_create`/`perform_atomic_update`/`perform_atomic_destroy`, never override `create`/`update`/`destroy` directly.
- **Error format**: V2 APIs use RFC 7807 Problem JSON via `ProblemJSONRenderer`. Build error responses with `problem_response()`. V1 uses flat `errors` arrays.
- **Two-layer access control (v2)**: Every v2 endpoint needs a `*AccessPermission` class (endpoint-level 403). Object-scoped viewsets (resources that vary per-object, e.g. workspaces) additionally need a `*AccessFilterBackend` (queryset-level filtering); detail views return 404 for inaccessible objects to prevent existence leakage. Tenant-wide viewsets (access is all-or-nothing for the whole tenant, e.g. `RoleV2ViewSet`, `GroupV2ViewSet`, `PrincipalV2ViewSet`) have no per-object distinction to filter, so instead of a filter backend they document the relation(s)/permission checks enforced in a class docstring paragraph. Resource-scoped viewsets (e.g. `RoleBindingViewSet`) check access against a caller-supplied resource and scope the service query to match; they also omit the filter backend but document the per-resource permission check in the class docstring.
- **Feature flag gating**: V2 routes only register when `V2_APIS_ENABLED=True`. Never register v2 routes unconditionally. V2 writes additionally require `V2WriteRequiresWorkspacesEnabled`.
- **V2 endpoint metrics**: Prometheus metrics (`rbac_v2_api_requests_total` counter, `rbac_v2_api_request_duration_seconds` histogram) are auto-recorded by `IdentityHeaderMiddleware` for all V2 requests. The `endpoint` label is the Django URL `url_name` (e.g. `workspace-list`, `roles-detail`). When adding new V2 endpoints, verify: (1) the new `url_name` appears in metric labels automatically, (2) Grafana dashboards in `dashboards/` include the new endpoint in any endpoint-filtered panels, (3) PrometheusRule alerts in app-interface are updated if the new endpoint has different latency/error-rate expectations. See `docs/integration-guidelines.md` §12 and `rbac/rbac/middleware.py` (`_V2_APP_NAMES`).

### Bootstrapping Lifecycle

- **Bootstrapping vs opt-in**: Tenant bootstrap creates Kessel tuples and platform-role seeds but does NOT create local `RoleBinding` rows or set the opt-in timestamp. Opt-in creates local binding rows in an atomic transaction.
- **Pre-opt-in read invariant**: Reads (role-binding list and by-subject GETs) must include default grants from tenant bootstrap even when local `RoleBinding` rows are absent. Never silently omit grants for bootstrapped tenants just because they have not yet transitioned to V2. If some default bindings are already stored, reads use those rows and supply only missing grants from bootstrap.
- **Cross-reference**: See [`docs/role_bindings.md`](docs/role_bindings.md) section on [Default Role Bindings](docs/role_bindings.md#default-role-bindings) for the full specification, prerequisite handling, and backfill details.

### Testing

- **Base classes**: Use `IdentityRequest` from `tests/identity_request.py` (provides tenant, identity headers, request context). Use `TransactionalIdentityRequest` for tests involving `pgtransaction.atomic(retry=...)` or `select_for_update`.
- **V2 test setup**: Apply `@override_settings(V2_APIS_ENABLED=True)`, reload URLs with `reload(urls)` + `clear_url_caches()` in setUp, bootstrap tenant with `bootstrap_tenant_for_v2_test()`, mock Kessel permission checks.
- **Parallel execution**: Tests run with `--parallel` and `--failfast`. Clean up created objects in `tearDown` since tests share the database.
- **Mocking**: Always mock Kafka (`MOCK_KAFKA=True` is set in tox.ini), Kessel Inventory, and outbox replicator. Never mock Django ORM queries, serializer validation, or URL routing.

### Code Style

- **Black**: line length 119, target py312.
- **Flake8**: max line length 120, ignores D106/W503/C901, excludes migrations.
- **Import order**: PyCharm style (`flake8-import-order`), application imports are `rbac` and `api`.

### Commit Messages

Conventional commits format: `type(scope): short description in lowercase`. Types: `fix`, `feat`, `test`, `refactor`, `style`, `docs`, `chore`. Scopes are optional (e.g., `roles`, `permissions`, `deps`). Do NOT include `Co-Authored-By` lines.

### Documentation and Pull Requests

When a PR changes behavior, features, interfaces, architecture, or integrations, update the relevant documentation in the same PR. Update existing canonical docs or add a focused page under `docs/` when needed. Start with the [documentation index by audience](README.md#documentation-index) to find the affected guides.

Examples of documentation to review:

- **API contracts**: For v2 API changes, update the [TypeSpec source](docs/source/specs/typespec/main.tsp) and regenerate the [OpenAPI specification](docs/source/specs/v2/openapi.yaml) with `make generate_v2_spec`. Check the [API contracts guidelines](docs/api-contracts-guidelines.md) and relevant consumer guides too. V1 contracts are in [OpenAPI JSON](docs/source/specs/openapi.json).
- **Architecture and models**: Update [architecture](docs/ARCHITECTURE.md), [role bindings](docs/role_bindings.md), or [database guidelines](docs/database-guidelines.md) when their design or model descriptions change.
- **Guidelines and patterns**: Update the affected domain guidance, such as [security](docs/security-guidelines.md), [testing](docs/testing-guidelines.md), or [integrations](docs/integration-guidelines.md), when conventions or integration behavior change.

PR author checklist:

- [ ] Identify affected audiences and review the relevant docs and API contracts.
- [ ] Update affected docs and generated specifications in the same PR; add new pages to the documentation index when appropriate.
- [ ] Check examples and links for accuracy, and describe the documentation updates in the PR. If no documentation changes are needed, explain why in the PR summary.

### What NOT to Do

- Do not modify v1 API behavior -- it is stable and widely consumed.
- Do not add v2 routes without checking the `V2_APIS_ENABLED` flag.
- Do not put business logic in serializers or views -- use the service layer.
- Do not skip pre-commit hooks or bypass formatting.
- Do not raise DRF exceptions from services -- raise domain exceptions instead.
- Do not override `create`/`update`/`destroy` on v2 viewsets using `AtomicOperationsMixin` -- override `perform_atomic_*` methods.
- Do not expose integer primary keys in APIs -- use UUIDs.
- Do not perform outbox writes or external calls outside a transaction boundary.
- Do not return 403 for inaccessible v2 detail resources -- return 404 to prevent existence leakage.
- Do not omit default grants from role-binding reads for bootstrapped pre-opt-in tenants -- reads must include bootstrap grants even when local binding rows are absent.

### Database Migrations

- Migrations are excluded from linting and coverage.
- Always test migrations against real PostgreSQL -- SQLite is not used.
- New models should use UUID v7 as primary key (`uuid_utils.compat.uuid7`).
