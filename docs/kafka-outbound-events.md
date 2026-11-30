# Kafka Outbound Events

RBAC produces Kafka messages on three topics to notify external services about RBAC state changes. Each topic serves a different audience and uses a different message format. All production is gated by the `KAFKA_ENABLED` setting; when disabled (or `MOCK_KAFKA=True`), a no-op `FakeKafkaProducer` is used.

**Producer implementation:** `rbac/core/kafka.py` (`RBACProducer` singleton, up to 5 retries on send failure).

---

## Topic 1: Notifications (`NOTIFICATIONS_TOPIC`)

**Purpose:** User-facing notifications delivered through the console.redhat.com Notifications service.

**Handler module:** `rbac/management/notifications/notification_handlers.py`

**Feature flags:**
- `NOTIFICATIONS_ENABLED` — gates all custom resource notifications
- `NOTIFICATIONS_RH_ENABLED` — gates Red Hat system role/group notifications
- `NOTIFICATIONS_RH_SUMMARY_ENABLED` — sends one RH summary per delivery and organization (default `False`)
- `skip_rh_notifications` context variable — suppresses RH notifications during seeding

### Message Envelope

Template: `rbac/management/notifications/message_template.json`

```json
{
  "bundle": "console",
  "application": "rbac",
  "event_type": "<event_type>",
  "timestamp": "<ISO-8601>",
  "org_id": "<org_id>",
  "events": [
    {
      "metadata": {},
      "payload": { }
    }
  ]
}
```

Headers: `rh-message-id` (random UUID, UTF-8 encoded).

### Event Types

#### Custom Role Events (V1 API)

Sent when a tenant user creates, updates, or deletes a custom role through the V1 API.

| Event Type | Occasion | Payload |
|---|---|---|
| `custom-role-created` | `RoleViewSet.create()` succeeds | `{username, name, uuid}` |
| `custom-role-updated` | `RoleViewSet.update()` succeeds | `{username, name, uuid}` |
| `custom-role-deleted` | `RoleViewSet.destroy()` succeeds | `{username, name, uuid}` |

**Trigger location:** `rbac/management/role/view.py` (lines 526, 544, 577)

#### Custom Role Events (V2 API)

Sent when a tenant user creates, updates, or deletes a custom role through the V2 API.

| Event Type | Occasion | Payload |
|---|---|---|
| `custom-v2-role-created` | `RoleV2ViewSet.perform_atomic_create()` succeeds | `{username, name, uuid}` |
| `custom-v2-role-updated` | `RoleV2ViewSet.perform_atomic_update()` succeeds | `{username, name, uuid}` |
| `custom-v2-role-deleted` | `RoleV2ViewSet.perform_atomic_destroy()` succeeds | `{username, name, uuid}` |

**Trigger location:** `rbac/management/role/v2_view.py` (lines 137, 158, 206)

#### Group Events

Sent when a tenant user modifies groups or their membership.

| Event Type | Occasion | Payload |
|---|---|---|
| `group-created` | Non-system group is created (via serializer) | `{username, name, uuid}` |
| `group-updated` | Group name is updated, or a role/principal is added to or removed from a non-platform-default group | `{username, name, uuid}` with optional `{operation, role/principal}` |
| `group-deleted` | Non-system group is deleted via `GroupViewSet.destroy()` | `{username, name, uuid}` |
| `custom-default-access-updated` | A role is added to or removed from a tenant-customized platform default group | `{username, name, uuid, operation, role: {name, uuid}}` |
| `platform-default-group-turned-into-custom` | The `platform_default` flag on a group is toggled off (customized by tenant admin) | `{username, name, uuid}` |

**Trigger locations:**
- `rbac/management/group/view.py` — delete, add/remove principals
- `rbac/management/group/serializer.py` — create, update
- `rbac/management/group/definer.py` — flag change, role add/remove on default group

#### Red Hat System Role & Group Events

Sent during system role seeding when Red Hat updates built-in roles. These are broadcast to **all ready tenants**. Each event is saved in the database with the change it reports and sent by the `send_rh_notifications_in_worker` beat task, once a minute in batches of about `NOTIFICATIONS_RH_RATE_PER_MINUTE` messages (whole tenants, at least one tenant per batch), pausing during the UTC quiet window (`NOTIFICATIONS_RH_QUIET_START` to `NOTIFICATIONS_RH_QUIET_END`, default 23:30 to 00:30). Delivery is at least once through Kafka broker acknowledgment: only tenants whose every event was acknowledged advance the cursor. Failed acknowledgments, flush timeouts, and worker interruption are retried, with possible duplicate messages. Repeated failures back off up to 15 minutes and remain visible in logs and the active delivery row. This does not guarantee processing by the Notifications consumer. See `docs/integration-guidelines.md` section 8 for the queueing and retry rules. Username is always `"Red Hat"`.

| Event Type | Occasion | Payload |
|---|---|---|
| `rh-new-role-available` | A brand-new system role is seeded for the first time | `{username: "Red Hat", name, uuid}` |
| `rh-platform-default-role-updated` | An existing platform-default system role's permissions change during seeding | `{username: "Red Hat", name, uuid}` |
| `rh-non-platform-default-role-updated` | An existing non-default system role's permissions change during seeding | `{username: "Red Hat", name, uuid}` |
| `rh-new-role-added-to-default-access` | A system role is added to the platform default group during seeding | `{username: "Red Hat", name, uuid, role: {name, uuid}}` |
| `rh-role-removed-from-default-access` | A system role is removed from the platform default group during seeding | `{username: "Red Hat", name, uuid, role: {name, uuid}}` |

When `NOTIFICATIONS_RH_SUMMARY_ENABLED=True` (default `False`), each delivery containing events sends one
`rh-roles-updated-summary` notification per ready non-public tenant, built by `build_rh_summary()` in
`notification_handlers.py`. None of the five legacy events above are sent in this mode. The message uses the same
envelope and this payload (all six lists are always present):

```json
{
  "username": "Red Hat",
  "roles_created": [],
  "roles_updated": [
    {"name": "Example role", "uuid": "00000000-0000-0000-0000-000000000001", "platform_default": true, "admin_default": false}
  ],
  "roles_added_to_default_access": [],
  "roles_removed_from_default_access": [],
  "roles_added_to_default_admin_access": [],
  "roles_removed_from_default_admin_access": [],
  "default_access_changed": true,
  "default_admin_access_changed": false
}
```

Each list entry contains the role's `name`, `uuid`, `platform_default`, and `admin_default`. Mapping rules:

- `rh-new-role-available` contributes to `roles_created`; either role update event contributes to `roles_updated`.
  A role created anywhere in the delivery is excluded from `roles_updated`, regardless of event order.
- Membership events contribute to `roles_added_to_default_access` / `roles_removed_from_default_access` when the
  group's `platform_default` flag is true, and to `roles_added_to_default_admin_access` /
  `roles_removed_from_default_admin_access` when its `admin_default` flag is true. A group with both flags contributes
  to both sections; a group with neither contributes to neither. Membership entries describe the nested role,
  rather than the group.
- Each list deduplicates independently by role UUID, preserving the first occurrence's order, name and flags.
  Repeated additions and removals remain in their respective lists; no final-state reconciliation takes place.
- The summary ignores event types outside the five listed above.
- `default_access_changed` is true if either Default access membership list is nonempty or an emitted `roles_updated`
  entry has `platform_default=true`. The equivalent rule applies to `default_admin_access_changed` and
  `admin_default`. Role creation alone sets neither indicator; both indicators may be false.

The queue stores role flags and, for membership events, group flags under `rh_context` in the existing JSON payload.
Later changes or deletions do not reinterpret these snapshots. For events queued without a snapshot, the summary
reads the current public-tenant flags once per batch. If seeding changes those flags between batches, organizations
in the same delivery can receive different flags for that event. Missing roles or groups have false flags, and
names and UUIDs always come from the event. Legacy and snapshot events may coexist in a delivery. The worker strips
`rh_context` from a copy for legacy sends and builds summaries from public fields. Stored events retain their snapshots.
Deploy readers that strip the key and drain older workers before rolling out snapshot writers. Keep a reader that
strips the key as the rollback target while events with snapshots await delivery or retry.

Summary batches select up to `max(1, NOTIFICATIONS_RH_RATE_PER_MINUTE)` eligible tenants and send one logical
notification per tenant per delivery. Sending can stop earlier at the quiet window or on a send failure.
The worker reads the mode at each batch boundary and resumes after the committed tenant cursor, skipping tenants at
or below it. If Kafka accepted some legacy events for a tenant beyond that cursor, a retry after a switch to summary
mode can give that tenant both legacy events and a summary for the same delivery. The settle delay,
quiet window, advisory lock, acknowledgment checks, retries and retention remain the same. With the setting off, the
five original event types and payloads remain unchanged. No notifications are added for deleted system roles.
The Notifications team owns the email template and subscription migration; the legacy event types remain supported.

**Trigger locations:**
- `rbac/management/role/definer.py` — role creation and update during seeding
- `rbac/management/group/definer.py` — default access group role changes during seeding

#### Cross-Account Access Events

| Event Type | Occasion | Payload |
|---|---|---|
| `rh-new-tam-request-created` | A cross-account (TAM) access request is submitted via `CrossAccountRequestSerializer.create()` | `{username, request_id}` |

**Trigger location:** `rbac/api/cross_access/serializer.py` (line 147)

---

## Topic 2: External Sync (`EXTERNAL_SYNC_TOPIC`)

**Purpose:** Notifies external services (e.g., BOP, IT Service) about RBAC state changes so they can synchronize their own access data.

**Handler module:** `rbac/internal/integration/sync_handlers.py`

**Trigger mechanism:** Django model signals (`post_save`, `pre_delete`, `m2m_changed`) — connected only when `KAFKA_ENABLED=True`.

### Message Envelope

Template: `rbac/internal/integration/message_template.json`

```json
{
  "event_type": "<event_type>",
  "timestamp": "<ISO-8601>",
  "account_id": "",
  "events": [
    {
      "metadata": {},
      "payload": { }
    }
  ]
}
```

No additional headers.

### Event Types

#### Group Lifecycle

| Event Type | Occasion (Django Signal) | Payload |
|---|---|---|
| `group_created` | `post_save` on `Group` model (when `created=True`) | `{group: {name, uuid}}` |
| `group_deleted` | `pre_delete` on `Group` model | `{group: {name, uuid}}` |

**Signal handler location:** `rbac/management/group/model.py` (lines 165–178)

#### Group Membership

| Event Type | Occasion (Django Signal) | Payload |
|---|---|---|
| `group_membership_changed` | `m2m_changed` on `Group.principals` through table — fires on `post_add`, `pre_remove`, `pre_clear` actions | `{group: {name, uuid}, action: "add" \| "remove" \| "clear"}` |

**Signal handler location:** `rbac/management/group/model.py` (lines 181–208)

#### Policy / Role Binding Changes

| Event Type | Occasion (Django Signal) | Payload |
|---|---|---|
| `platform_default_group_changed` | `post_save` or `pre_delete` on `Policy` model when the policy's group is `platform_default`; also on `m2m_changed` (`post_add`, `pre_remove`, `pre_clear`) on `Policy.roles` | `{group: {name, uuid}}` |
| `non_default_group_relations_changed` | Same as above but when the policy's group is **not** `platform_default` | `{group: {name, uuid}}` |
| `role_modified` | `m2m_changed` on `Policy.roles` when the changed instance is a `Role` (not a `Policy`); also `pre_delete` on `Access` or `ResourceDefinition` models | `{role: {name, uuid}}` |

**Signal handler locations:**
- `rbac/management/policy/model.py` (lines 109–168) — policy and policy-role changes
- `rbac/management/role/model.py` (lines 321–330) — role-related object changes (Access, ResourceDefinition)

---

## Topic 3: Chrome Invalidation (`EXTERNAL_CHROME_TOPIC`)

**Purpose:** Tells the console.redhat.com Chrome UI to invalidate cached RBAC data (currently groups only) so the frontend reflects changes immediately.

**Handler module:** `rbac/internal/integration/chrome_handlers.py`

**Trigger mechanism:** Django model signals on `Group` — connected only when `KAFKA_ENABLED=True`.

### Message Envelope

Template: `rbac/internal/integration/chrome_message_template.json`

CloudEvents 1.0.2 format:

```json
{
  "specversion": "1.0.2",
  "type": "data.invalidation",
  "source": "/rbac/v1/status/",
  "id": "<random-uuid>",
  "time": "<ISO-8601>",
  "datacontenttype": "application/json",
  "data": {
    "broadcast": false,
    "organizations": ["<org_id>"],
    "payload": {
      "entityType": "rbac.group",
      "entityId": "<group_uuid>",
      "eventType": "<create|update|delete>"
    }
  }
}
```

No additional headers.

### Event Types

| Event Type | Occasion (Django Signal) |
|---|---|
| `create` | `post_save` on `Group` model when `created=True` |
| `update` | `post_save` on `Group` model when `created=False` |
| `delete` | `pre_delete` on `Group` model |

**Signal handler location:** `rbac/management/group/model.py` (lines 147–162)

---

## Summary

| Topic | # Events | Audience | Trigger Mechanism |
|---|---|---|---|
| Notifications | 17 | End users (console.redhat.com) | Explicit calls from views, serializers, and seeding code |
| External Sync | 6 | External services (BOP, IT) | Django model signals (automatic) |
| Chrome | 3 | Console UI frontend | Django model signals (automatic) |
| **Total** | **26** | | |

### Configuration Reference

| Setting | Default | Purpose |
|---|---|---|
| `KAFKA_ENABLED` | `False` | Master switch for all Kafka production |
| `MOCK_KAFKA` | `False` | Use `FakeKafkaProducer` (no-op) for dev/test |
| `NOTIFICATIONS_ENABLED` | `False` | Enable custom resource notifications |
| `NOTIFICATIONS_RH_ENABLED` | `False` | Enable Red Hat system notifications |
| `NOTIFICATIONS_RH_SUMMARY_ENABLED` | `False` | Send one `rh-roles-updated-summary` per organization per delivery instead of the five legacy event types |
| `NOTIFICATIONS_RH_RATE_PER_MINUTE` | `3000` | Target Red Hat notification messages per batch; not a hard per-minute limit |
| `NOTIFICATIONS_RH_QUIET_START` / `NOTIFICATIONS_RH_QUIET_END` | `23:30` / `00:30` | UTC window (HH:MM, may cross midnight) in which Red Hat notifications are not sent |
| `NOTIFICATIONS_TOPIC` | (env) | Kafka topic for user-facing notifications |
| `EXTERNAL_SYNC_TOPIC` | (env) | Kafka topic for external service sync |
| `EXTERNAL_CHROME_TOPIC` | (env) | Kafka topic for Chrome UI invalidation |
| `KAFKA_SERVERS` | (env) | Kafka bootstrap servers |
