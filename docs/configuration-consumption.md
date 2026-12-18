# RBAC configuration consumption and seeding

This is the service-side contract for consuming role and permission configuration.
The deployed definitions are maintained in [rbac-config](https://github.com/project-kessel/rbac-config);
this page describes what insights-rbac reads and does, not that repository's
publishing process.

## Inputs and mounts

In [the ClowdApp template](../deploy/rbac-clowdapp.yml), the service, worker,
and `seed-roles-perms-groups` job mount two ConfigMaps:

| Parameter (default ConfigMap) | Container directory | Consumer |
| --- | --- | --- |
| `CONFIG_MAP_NAME` (`rbac-config`) | `/opt/rbac/rbac/management/role/definitions` | Role seeding reads each `.json` file's `roles` list. |
| `MODEL_ACCESS_PERMISSIONS` (`model-access-permissions`) | `/opt/rbac/rbac/management/role/permissions` | Permission seeding reads each `.json` file, using its basename as the application name. |

The files in these directories are runtime inputs, not a live database view:
updating a ConfigMap alone does not invoke seeding. The checked-in
[definitions](../rbac/management/role/definitions/) and
[permissions](../rbac/management/role/permissions/) provide local inputs when
not replaced by mounts. Group seeding creates or updates the public default and
admin groups from seeded roles' `platform_default` and `admin_default` flags.

## When seeds run

[The init script](../deploy/init-container-setup.sh) checks
`MIGRATE_AND_SEED_ON_INIT` case-insensitively. When true it waits for the DB,
applies migrations, then runs `manage.py seeds` without force flags. In an
ephemeral environment with relation replication enabled it first waits up to
120 seconds for Debezium; on timeout it warns and continues, so outbox events
may be lost. When false, it waits for DB and schema readiness instead. The
template defaults service init to true and worker init to false; deployment
parameters can override them.

Separately, application startup seeding in
[`ManagementConfig.ready()`](../rbac/management/apps.py) is controlled by
`PERMISSION_SEEDING_ENABLED`, `ROLE_SEEDING_ENABLED`, and
`GROUP_SEEDING_ENABLED` (settings default to true). The ClowdApp service and
worker set these to false; this does not disable the explicit init command.
Management commands other than `runserver` skip this startup path.

For manual use, run `pipenv run python rbac/manage.py seeds` in a configured
environment. It seeds permissions, roles, then groups; `--permissions`,
`--roles`, and `--groups` select only the specified types. These selectors and
the explicit command are independent of the startup flags. The seed wrapper
logs exceptions per seed type, so inspect logs rather than relying only on the
command's exit status to establish success.

## Role changes and relationship replication

Role seeding first writes the six V2 platform roles in one transaction. If this
step fails, it rolls back all six role writes. A successful rerun fills any gaps
left by an earlier, partially committed seed.

Roles are matched by name in the public tenant. A new role is created; an
existing role is updated when its configured `version` differs from the stored
version (the default is `1`). Change the version when changing a role's
attributes or access: an unchanged version normally leaves the V1 role and its
access unchanged, even if the JSON changed. V2 role seeding still runs for an
unchanged V1 role. Roles missing from the input are eligible for deletion, but
deletion requires the destructive-seeding allowance; the same allowance gates
removal of permissions missing from the permission inputs.

With `REPLICATION_TO_RELATION_ENABLED=True`, role creation emits a create
event and role updates emit an update event with old and new relationships via
the outbox. Allowed role deletion emits removal events including cascading
binding relations. With replication disabled the handler is a no-op; updating
the database alone does not backfill relations. The downstream path is
outbox WAL → Debezium → Kafka consumer → Kessel Inventory; see
[integration guidelines](integration-guidelines.md#2-debezium-cdc--outbox-pattern).
An emitted event is not proof that downstream replication completed.

### Optional relationship repair

The following are **explicit operator actions**, not flags automatically added
to normal init or application startup. Check replication and downstream
health before and after use. These examples select role seeding only:

```bash
pipenv run python rbac/manage.py seeds --roles --force-create-relationships
pipenv run python rbac/manage.py seeds --roles --force-update-relationships
```

Use one, not both: the command rejects their combination. For an unchanged
existing role, force-create emits a create event for its current relationships
without rewriting its V1 access. A version-changed role still follows the
normal update path. Force-update instead updates existing roles even when their
versions match, rebuilding V1 access from the input and emitting an update
event with old and new relationships. Both depend on relation replication being
enabled, and normal deletion safeguards still apply. The separately invoked
ClowdApp `seed-roles-perms-groups` job is configured with `--roles
--force-create-relationships`; its existence does not mean normal init runs it.

The Makefile's `seeds-force-update` uses `--force-update-relations`, an
unambiguous argparse abbreviation of `--force-update-relationships` in the
current command. Prefer the full option in operational instructions.

## Integrated local stack

The [local setup and source selection](../README.md#source-selection) uses
`make docker-local-full-up rbac=local rbac-config=<source>`. The default
`rbac-config=upstream` selects the upstream master stage ConfigMap and schema;
`local` uses a checkout (default `../rbac-config`) and builds its stage schema;
a commit SHA selects the stage ConfigMap and schema at that revision. A
project-kessel/rbac-config PR URL is also supported. Local selection requires
the stage ConfigMap at `_private/configmaps/stage/rbac-config.yml`.

The local preparation script extracts the ConfigMap's `objects[0].data`
entries as role definition files for the full-Kessel Compose stack and prepares
the selected schema. The local migration script runs migrations and plain
`seeds`; the Compose override disables repeated startup seeding in the server,
worker, and scheduler. Local selection should not be confused with changing
the deployed ConfigMaps or automatically running either repair flag.

## Source and tests

See [the seed command](../rbac/management/management/commands/seeds.py),
[seed wrapper](../rbac/management/seeds.py),
[role definer](../rbac/management/role/definer.py), and
[role seeding tests](../tests/management/role/test_definer.py) for the
implementation and version/replication cases.
