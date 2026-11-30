# Integration Guidelines

### Ephemeral Inventory credential bootstrap

When ephemeral Inventory credentials are missing, each process attempts Keycloak
client bootstrap on the first Inventory call. Successful credentials are cached
in that process. After a failed attempt, callers in that process fail fast for
30 seconds before another attempt is allowed; this prevents waiting threads from
serially retrying a slow failure. The cooldown and cache are not shared across
processes. A first attempt can still wait for the individual HTTP timeouts.

## External Services Overview

RBAC integrates with five external services: the Kessel Inventory API (gRPC, used for both relation replication and access checks), Kafka (producer + consumer), BOP (HTTP), IT Service (HTTP), and Redis (Celery broker + cache). All connections are configured via environment variables with local-dev bypass modes.

## 1. Kessel Inventory API (gRPC) -- Relation Replication

### Replicator Selection

Controlled by `get_replicator(write_relationships)` in `rbac/internal/utils.py`:

- `"true"` / `"outbox"` -- `OutboxReplicator` (production: writes to outbox table for Debezium CDC)
- `"logging"` -- `LoggingReplicator` (logs tuples without writing)
- `"false"` -- `NoopReplicator` (no-op)

Always use the replicator abstraction. Never call the Kessel API directly from service code -- go through `InventoryReplicator.replicate(event)` (`management/inventory_replicator/`).

### Building Replication Events

```python
event = ReplicationEvent(
    event_type=ReplicationEventType.CREATE_CUSTOM_ROLE,
    partition_key=PartitionKey.byEnvironment(),
    add=[relation_tuple],       # RelationTuple or common_pb2.Relationship
    remove=[],
    info={"org_id": org_id, "role_id": str(role.uuid)},
)
replicator.replicate(event)
```

Rules:
- Always include `org_id` in `info` dict -- it is required for `resource_context()`.
- For `CREATE_WORKSPACE` events, also include `workspace_id` in `info`.
- `PartitionKey.byEnvironment()` is the only partition key currently used. All events are globally ordered per environment.
- Never produce duplicate tuples in `add` -- `OutboxReplicator` raises `ValueError` on duplicates.
- Empty events (no adds or removes) are silently skipped with a warning log.

### RelationTuple Domain Type

Use `RelationTuple` from `management/inventory_replicator/types.py` instead of raw protobuf messages. It validates fields on construction (non-empty strings, valid patterns, no `*` for resource IDs). Convert to protobuf with `.as_message()` or to dict with `.to_dict()`.

### gRPC Channel Creation

Channel factories in `management/utils.py`:
- `create_client_channel_inventory(addr)` -- Inventory API (OAuth2 credentials). Used by the replicator, the inventory checkers and the permission classes.
- `create_client_channel_relation(addr)` and `create_client_channel(addr)` -- legacy Relations API factories; no callers since the replicator moved to the Inventory API.

All use insecure channels when `DEVELOPMENT=True` or `CLOWDER_ENABLED=true`, TLS otherwise. Always use as context managers.

### Auth for Inventory API

Auth uses a `kessel.auth.OAuth2ClientCredentials` instance (`inventory_auth_credentials` in `management/utils.py`), which fetches/caches/refreshes OAuth2 tokens in-process (thread-safe, no Redis involved). Build gRPC metadata for a call via `get_inventory_auth_metadata()`, which returns `[("authorization", f"Bearer {token}")]` or `[]` if `INVENTORY_API_CLIENT_ID`/`INVENTORY_API_CLIENT_SECRET` aren't configured (e.g. local/ephemeral). Metadata is attached per-call (`stub.SomeMethod(request, metadata=metadata)`) rather than at the channel level, since `create_client_channel_inventory` uses a plaintext channel under Clowder, which can't carry gRPC channel-level call credentials.

Key env vars: `INVENTORY_API_SERVER` (default `localhost:9000`), `INVENTORY_API_CLIENT_ID`, `INVENTORY_API_CLIENT_SECRET`, `INVENTORY_API_TOKEN_URL`.

## 2. Debezium CDC / Outbox Pattern

The outbox pattern is the production replication path:

1. Service code calls `OutboxReplicator.replicate(event)`.
2. `OutboxWAL.log()` inserts into `management_outbox` then immediately deletes -- Debezium reads from PostgreSQL WAL, not the table.
3. Debezium publishes the change event to a Kafka topic.
4. `RBACKafkaConsumer` reads the topic and calls `InventoryApiReplicator` to write/delete tuples via gRPC.

The Outbox model (`management/debezium/model.py`) follows the Debezium outbox event router schema: `aggregatetype`, `aggregateid`, `event_type` (column `type`), `payload` (JSON).

### Testing the Outbox

Use `InMemoryLog` instead of `OutboxWAL` in tests:

```python
log = InMemoryLog()
replicator = OutboxReplicator(log=log)
# ... trigger operation ...
assert len(log) == 1
assert log.first().payload["relations_to_add"][0]["resource"]["id"] == expected_id
```

## 3. Kafka

### Producer (`core/kafka.py`)

`RBACProducer` is a singleton-ish class. In development/test (`DEVELOPMENT=True`, `MOCK_KAFKA=True`, or `KAFKA_ENABLED=False`), it returns `FakeKafkaProducer` (no-op). Production uses `kafka-python`'s `KafkaProducer` with up to 5 retries on initialization.

Only used for notifications. To send: `producer.send_kafka_message(topic, message_dict, headers)`.

### Consumer (`core/kafka_consumer.py`)

`RBACKafkaConsumer` is a standalone process (not part of the Django web server). Key behaviors:

- Manual offset commits (at-least-once delivery), committed every N messages (`CommitConfig.commit_modulo`, default 10).
- Fencing via Kessel lock tokens -- acquired on partition assignment, validated on every write.
- Exponential backoff retry (`RetryConfig`) with jitter. `ValidationError` and `ParseError` are non-retryable.
- Health checks via file-based probes: `/tmp/kubernetes-liveness`, `/tmp/kubernetes-readiness`.
- On max retries exceeded, consumer stops without committing -- Kubernetes restarts the pod.

Env vars: `RBAC_KAFKA_CONSUMER_TOPIC`, `RBAC_KAFKA_CONSUMER_GROUP_ID` (default `rbac-consumer-group`), `RBAC_KAFKA_CUSTOM_CONSUMER_BROKER`.

### Kafka Auth

Configured by Clowder (`KAFKA_AUTH` dict with SASL/SSL settings). Falls back to plain `bootstrap_servers` locally. The consumer filters out producer-only configs (`retries`, `acks`, etc.) from shared `KAFKA_AUTH`.

## 4. Kessel Inventory API (gRPC) -- Access Checks

Two access check patterns in `management/permissions/workspace_inventory_access.py`:

- **CheckForUpdate**: Point check -- "does principal X have relation Y on resource Z?" Used in permission classes (403 decisions). Uses strongly consistent reads.
- **StreamedListObjects**: List check -- "which workspaces does principal X have relation Y on?" Used in filter backends for list operations. Paginated with continuation tokens (page size 1000, max 10,000 pages).

Both methods fall back gracefully on connectivity errors (return `False` / empty set), not exceptions.

Key env vars: `INVENTORY_API_SERVER`, `INVENTORY_API_CLIENT_ID`, `INVENTORY_API_CLIENT_SECRET`.

## 5. BOP (Back Office Proxy) -- Principal Management

`PrincipalProxy` in `management/principal/proxy.py` calls BOP to verify and list user principals.

- Endpoints: `/v3/accounts/{org_id}/users`, `/v3/accounts/{org_id}/usersBy`, `/v1/users`
- Auth: `x-rh-insights-env`, `x-rh-clientid`, `x-rh-apitoken` headers
- TLS: Clowder CA or local cert at `management/principal/certs/client.pem`
- Bypass: `BYPASS_BOP_VERIFICATION=True` returns principals from local DB without calling BOP

Env vars: `PRINCIPAL_PROXY_SERVICE_PROTOCOL`, `_HOST`, `_PORT`, `_PATH`, `PRINCIPAL_PROXY_CLIENT_ID`, `PRINCIPAL_PROXY_API_TOKEN`, `OUTBOUND_HTTP_TIMEOUT` (default 10 seconds; applies to BOP requests).

Metrics: `rbac_proxy_request_processing_seconds` (histogram), `bop_request_status_total` (counter by method+status).

## 6. IT Service -- Service Accounts

`ITService` in `management/principal/it_service.py` is a singleton that fetches service accounts from IT SSO.

- Endpoint: `{protocol}://{host}:{port}{base_path}/service_accounts/v1`
- Auth: Bearer token from the requesting user (`user.bearer_token`)
- Pagination: IT returns pages of 100; client loops until response length < limit
- Bypass: `IT_BYPASS_IT_CALLS=True` returns mock service accounts from local DB

Env vars: `IT_SERVICE_HOST`, `IT_SERVICE_PORT`, `IT_SERVICE_BASE_PATH`, `IT_SERVICE_PROTOCOL_SCHEME`, `IT_SERVICE_TIMEOUT_SECONDS` (default 10 seconds; applies to IT service, OIDC configuration, and JWKS requests).

## 7. Principal Lifecycle Events (Kafka)

Principal create/update/disable events are consumed from Kafka in `management/principal/cleaner.py`. UMB (STOMP) was the original transport; it has been fully decommissioned. Kafka is now the sole message bus.

- Runs in a dedicated Kafka consumer.
- XML messages bridged from the former UMB path are still supported (`retrieve_user_info_xml`)
- `dry_run=True` mode is available for manual validation of the Kafka consumer without side effects

## 8. Notifications Service

Notifications are sent via Kafka to the `NOTIFICATIONS_TOPIC`. The producer (`core/kafka.py`) sends JSON messages matching the template in `management/notifications/message_template.json` (bundle: `console`, application: `rbac`).

Event types: `custom-role-created`, `custom-role-deleted`, `custom-role-updated`, `group-created`, `group-deleted`, `group-updated`, `rh-new-role-available`, `rh-platform-default-role-updated`, `rh-new-tam-request-created`, etc.

Guards:
- `NOTIFICATIONS_ENABLED` controls custom resource notifications and is also required for Red Hat system notifications
- `NOTIFICATIONS_RH_ENABLED` additionally enables Red Hat system role/group notifications; both flags must be true for queueing and delivery
- `skip_rh_notifications` context var suppresses during seeding
- `KAFKA_ENABLED=False` disables all notifications

Red Hat system notifications are not sent by the seeding run. The handlers call `queue_rh_notification()`, which saves an `RhNotificationEvent` row in the same transaction as the role or group change, so an event exists exactly when its change commits, even if seeding fails later. The `send_rh_notifications_in_worker` beat task runs every minute (registered when `NOTIFICATIONS_RH_ENABLED=True`) and sends them:

- Once no event was queued for 5 minutes, the queued events are bundled into one `RhNotificationDelivery`, so a seeding run goes out as one delivery. Events queued while a delivery is active wait for the next one.
- Each run sends every event of the active delivery to the next batch of ready tenants, in tenant id order, and commits the tenant cursor. Runs are at least 55 seconds apart, and no run sends during the UTC quiet window. The window is re-checked before each tenant, so the tenant being sent when it starts still receives all of its events.
- A transaction-level Postgres advisory lock (`pg_try_advisory_xact_lock(44)`) admits one run at a time. It is released when the transaction ends or its connection drops, so a dead worker never leaves it held.
- Delivery is at least once up to Kafka broker acknowledgment (`acks=all`); it does not guarantee processing by the Notifications consumer. The worker flushes the producer, checks every send future, and commits the cursor only through tenants whose every event was acknowledged. A failed future, flush timeout, or interrupted worker leaves an earlier cursor for retry. A retry can duplicate messages that Kafka already accepted.
- A failed run leaves the delivery `active` and retries on later beat ticks with exponential backoff from 1 minute to 15 minutes. Five consecutive failures and every later failure emit an error log with the delivery id, failure count, and tenant cursor. Successful progress resets the failure count. Only `done` deliveries are deleted with their events after 7 days; older `failed` deliveries from a previous worker version are resumed instead of deleted.

`NOTIFICATIONS_RH_SUMMARY_ENABLED` defaults to `False`. When disabled, delivery sends the same five legacy RH event
types and payloads. When enabled, `build_rh_summary(events)` in `notification_handlers.py` builds one
`rh-roles-updated-summary` message per ready non-public tenant per delivery; the five legacy messages are not sent.
The existing delivery boundary after the settle window defines the summary. If an active delivery has zero queued
events, the worker marks it done immediately and sends no messages.

The summary payload contains `username: "Red Hat"`, six always-present lists (`roles_created`, `roles_updated`,
`roles_added_to_default_access`, `roles_removed_from_default_access`, `roles_added_to_default_admin_access`,
`roles_removed_from_default_admin_access`), and booleans `default_access_changed` and `default_admin_access_changed`.
Every role entry contains `name`, `uuid`, `platform_default` and `admin_default`. Creation events populate
`roles_created`, and either update event populates `roles_updated`; a role created anywhere in the delivery is omitted
from updates. Membership additions and removals populate the corresponding lists according to the group's two default
flags, evaluated independently. Each list deduplicates by UUID in first-occurrence order, keeping additions and
removals separate. The Default access indicator is true when either of its membership lists is nonempty or an emitted
updated role has `platform_default=True`; the Default admin access indicator follows the same rule for `admin_default`.
Creation alone does not set either indicator, and both may be false. See
[kafka-outbound-events.md](kafka-outbound-events.md#red-hat-system-role--group-events) for the JSON payload and full mapping.

Handlers store role flags and, for membership changes, group flags under `rh_context` in a copy of the event's
JSON payload. They capture the flags in the change transaction in both delivery modes. Summaries use these snapshots.
For events without snapshots, the worker looks up public roles and groups in bulk at the start of each summary batch.
If seeding changes a public record between batches, later tenants can receive different flags for that event.
Each batch preserves event-provided names and UUIDs and treats missing records' flags as false.
A delivery may mix both event formats.
Legacy sends strip `rh_context` from a copy of the payload. Summary sends select the public fields explicitly.
Both preserve stored snapshots for retries and mode changes. Deleted system roles still do not generate notifications.
The existing enablement and `skip_rh_notifications` guards still apply.

For rollout, first deploy a reader-only release that strips `rh_context` from legacy sends and still queues the old
payload format. Drain all workers that forward payloads verbatim before deploying producers that write snapshots.
Keep the reader-only release as the rollback target while any snapshot-bearing events await delivery or retry.

The worker reads the mode at each batch boundary. Summary mode selects up to `max(1, NOTIFICATIONS_RH_RATE_PER_MINUTE)`
eligible tenants. Sending can stop earlier at the quiet window or on a send failure. A mode switch changes the next
batch's format and size. The worker resumes strictly after the committed tenant cursor and skips tenants at or below
it. If Kafka accepted one legacy event for the next tenant before another failed, a retry in summary mode can send
that tenant a summary as well. Kafka can then contain both formats for the same tenant and delivery.

Both modes use the same settle window, advisory lock, broker acknowledgments, retries and retention. In legacy mode,
the worker sends whole tenants, so one tenant's events can exceed the configured rate. The Notifications team owns
the email template and subscription migration. RBAC continues to support the legacy event types.

**Team decision for Libor/JayZ:** Confirm the indefinite retry policy (15-minute backoff cap, error logs starting at five consecutive failures), whether it needs a Prometheus alert for active deliveries stalled at the same cursor, and whether the five-minute settle delay fits seeding duration. Until then the worker keeps retrying; no manual requeue is needed after a temporary Kafka outage.

## 9. Celery Tasks and Beat Schedule

Broker: Redis (`CELERY_BROKER_URL`). Config namespace: `CELERY_`.

Scheduled tasks in `rbac/rbac/celery.py`:
- `cross_account_cleanup` -- daily at midnight
- `run_redis_cache_health` -- every 30 seconds
- `send_rh_notifications_in_worker` -- every 60 seconds (when `NOTIFICATIONS_RH_ENABLED=True`), see section 8

Worker starts a Prometheus metrics server on Clowder's `metricsPort` (default 9000). Failure to start metrics server exits the process.

## 10. Read-Your-Writes (Workspace Creation)

After the Kafka consumer successfully replicates a `create_workspace` event, it sends a PostgreSQL `NOTIFY` on the `READ_YOUR_WRITES_CHANNEL`. The Django request handler `LISTEN`s on this channel to block until the workspace is confirmed replicated. Best-effort -- NOTIFY failure does not fail the replication.

Env vars: `READ_YOUR_WRITES_WORKSPACE_ENABLED`, `READ_YOUR_WRITES_CHANNEL`, `READ_YOUR_WRITES_TIMEOUT_SECONDS` (default 10).

## 11. Feature Flags Summary

| Flag | Default | Effect |
|------|---------|--------|
| `V2_APIS_ENABLED` | `False` | Registers v2 URL routes |
| `KAFKA_ENABLED` | `False` | Enables Kafka producer/consumer |
| `NOTIFICATIONS_ENABLED` | `False` | Enables custom resource notifications |
| `NOTIFICATIONS_RH_ENABLED` | `False` | Enables RH system notifications |
| `NOTIFICATIONS_RH_SUMMARY_ENABLED` | `False` | Sends one summary per organization per delivery instead of individual RH events |
| `NOTIFICATIONS_RH_RATE_PER_MINUTE` | `3000` | Target RH notification messages per batch; not a hard per-minute limit |
| `NOTIFICATIONS_RH_QUIET_START` / `NOTIFICATIONS_RH_QUIET_END` | `23:30` / `00:30` | UTC quiet window (HH:MM) with no RH notification sending |
| `BYPASS_BOP_VERIFICATION` | `False` | Skips BOP calls, uses local DB |
| `IT_BYPASS_IT_CALLS` | `False` | Mocks IT service responses |
| `MOCK_KAFKA` | `False` | Uses FakeKafkaProducer |
| `KAFKA_PRINCIPAL_CLEANUP_BOP_BATCH_SIZE` | `100` | Max Kafka messages per BOP lookup (user_ids deduped within each batch; each message still applies DB) |
| `READ_YOUR_WRITES_WORKSPACE_ENABLED` | `False` | Enables workspace create blocking |

### OCM integration reads

`/_private/api/v1/integrations/tenant/?modified_only=true` includes tenants with at least
one non-system group or custom V2 role. Seeded and platform V2 roles are excluded from
the role check.

`/_private/api/v1/integrations/tenant/{org_id}/groups/{uuid}/roles/` reads V2 role
bindings and returns the existing paginated integration response, including `accessCount`.
Built-in default groups expose the seeded children of platform roles. Roles with a
`v1_source` use the linked role's legacy name, display name, and external metadata.
V2-native roles return their name as both `name` and `display_name`, with null external metadata.
Name filtering and ordering use the name returned by the integration. The
principal-specific group roles endpoint continues to read V1 assignments.

After deploying [RHCLOUD-47382](https://redhat.atlassian.net/browse/RHCLOUD-47382),
retire the `rbac.ocm-v2.enabled` Unleash flag in stage and production.

## 12. Prometheus Metrics Conventions

All external service calls are instrumented. Follow these patterns:
- Histograms for request duration (suffix `_seconds` or `_processing_seconds`)
- Counters for request status (labels: `method`, `status`)
- Counters for errors (label: `error` or `error_type`)
- Kafka consumer: `rbac_kafka_consumer_*` prefix for all consumer metrics
- Replication latency: `rbac_replication_event_latency_seconds` (histogram with event_type label)
- V2 API usage: `rbac_v2_api_requests_total` (counter with endpoint, method, status labels), `rbac_v2_api_request_duration_seconds` (histogram with endpoint, method labels)
- API migration tracking: `rbac_api_migration_requests_total` (counter with api_version, client_id, user_agent, method labels)
- JWKS retrieval retries: `rbac_jwks_request_retries_total` (counter; incremented for each transient failure retried while fetching OIDC configuration or JWKS). The Operations Grafana dashboard shows its five-minute retry rate in the IT Service row.
