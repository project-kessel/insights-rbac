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

"""Notification handlers of object change."""

import json
import logging
import os
from contextvars import ContextVar
from datetime import datetime
from uuid import uuid4

from core.kafka import RBACProducer
from django.conf import settings
from management.group.model import Group
from management.notifications.model import RhNotificationEvent
from management.role.model import Role
from management.role.v2_model import RoleV2

EVENT_TYPE_RH_TAM_REQUEST_CREATED = "rh-new-tam-request-created"

# When set to True, suppresses RH system notifications (e.g. during seeding runs).
skip_rh_notifications: ContextVar[bool] = ContextVar("skip_rh_notifications", default=False)

logger = logging.getLogger(__name__)  # pylint: disable=invalid-name
noto_producer = RBACProducer()
noto_topic = settings.NOTIFICATIONS_TOPIC
with open(os.path.join(settings.BASE_DIR, "management", "notifications", "message_template.json")) as template:
    message_template = json.load(template)


def build_notifications_message(event_type, payload, org_id=None):
    """Create message based on template."""
    message = message_template
    message["org_id"] = org_id
    message["event_type"] = event_type
    message["timestamp"] = datetime.now().isoformat()
    message["events"][0]["payload"] = payload
    return message


def notify(event_type, payload, org_id=None):
    """Actually send notifications message. Returns True if the message was handed to the producer."""
    noto_message = build_notifications_message(event_type, payload, org_id)
    noto_headers = [("rh-message-id", str(uuid4()).encode("utf-8"))]
    return noto_producer.send_kafka_message(noto_topic, noto_message, noto_headers)


def notify_with_future(event_type, payload, org_id):
    """Enqueue an RH notification and return its Kafka future for acknowledgment checking."""
    noto_message = build_notifications_message(event_type, payload, org_id)
    noto_headers = [("rh-message-id", str(uuid4()).encode("utf-8"))]
    return noto_producer.send_kafka_message_future(noto_topic, noto_message, noto_headers)


def queue_rh_notification(event_type, payload, *, rh_context=None):
    """
    Queue an RH system notification for every ready tenant.

    The event is saved in the caller's transaction, so it is kept exactly when the change it reports commits, and is
    sent later by the rate-limited send_rh_notifications_in_worker beat task.
    """
    if rh_context is not None:
        payload = {**payload, "rh_context": rh_context}
    RhNotificationEvent.objects.create(event_type=event_type, payload=payload)


def _rh_default_flags(obj):
    """Snapshot the independent default-access flags of a role or group."""
    return {"platform_default": obj.platform_default, "admin_default": obj.admin_default}


def build_rh_summary(events):
    """Summarize one delivery, preserving queue order and using public-only bulk lookups for legacy events."""
    membership_operations = {
        "rh-new-role-added-to-default-access": "added_to",
        "rh-role-removed-from-default-access": "removed_from",
    }
    update_types = {"rh-platform-default-role-updated", "rh-non-platform-default-role-updated"}
    supported_types = {"rh-new-role-available", *update_types, *membership_operations}
    events = [event for event in events if event["event_type"] in supported_types]
    created_ids = {event["payload"].get("uuid") for event in events if event["event_type"] == "rh-new-role-available"}
    legacy_events = [event for event in events if event["payload"].get("rh_context") is None]
    role_ids = {event["payload"].get("role", event["payload"]).get("uuid") for event in legacy_events} - {None}
    group_ids = {
        event["payload"].get("uuid") for event in legacy_events if event["event_type"] in membership_operations
    } - {None}
    roles = (
        {
            str(role.uuid): _rh_default_flags(role)
            for role in Role.objects.filter(tenant__tenant_name="public", uuid__in=role_ids).only(
                "uuid", "platform_default", "admin_default"
            )
        }
        if role_ids
        else {}
    )
    groups = (
        {
            str(group.uuid): _rh_default_flags(group)
            for group in Group.objects.filter(tenant__tenant_name="public", uuid__in=group_ids).only(
                "uuid", "platform_default", "admin_default"
            )
        }
        if group_ids
        else {}
    )
    summary = {
        "username": "Red Hat",
        "roles_created": [],
        "roles_updated": [],
        "roles_added_to_default_access": [],
        "roles_removed_from_default_access": [],
        "roles_added_to_default_admin_access": [],
        "roles_removed_from_default_admin_access": [],
    }
    seen = {key: set() for key in summary if key != "username"}
    for event in events:
        event_type, payload = event["event_type"], event["payload"]
        role = payload.get("role", payload)
        role_uuid = role.get("uuid")
        context = payload.get("rh_context")
        if context is not None:
            role_flags = context.get("role", {})
            group_flags = context.get("group", {})
        else:
            role_flags = roles.get(role_uuid, {})
            group_flags = groups.get(payload.get("uuid"), {})
        lists = []
        if event_type == "rh-new-role-available":
            lists.append("roles_created")
        elif event_type in update_types and role_uuid not in created_ids:
            lists.append("roles_updated")
        elif event_type in membership_operations:
            operation = membership_operations[event_type]
            if group_flags.get("platform_default", False):
                lists.append(f"roles_{operation}_default_access")
            if group_flags.get("admin_default", False):
                lists.append(f"roles_{operation}_default_admin_access")
        for key in lists:
            if role_uuid not in seen[key]:
                summary[key].append(
                    {
                        "name": role.get("name"),
                        "uuid": role_uuid,
                        "platform_default": role_flags.get("platform_default", False),
                        "admin_default": role_flags.get("admin_default", False),
                    }
                )
                seen[key].add(role_uuid)
    for section, flag in (("default_access", "platform_default"), ("default_admin_access", "admin_default")):
        summary[f"{section}_changed"] = bool(
            summary[f"roles_added_to_{section}"]
            or summary[f"roles_removed_from_{section}"]
            or any(role[flag] for role in summary["roles_updated"])
        )
    return summary


def _rh_notifications_suppressed() -> bool:
    """Return True if RH system notifications should not be sent."""
    return not settings.NOTIFICATIONS_RH_ENABLED or skip_rh_notifications.get()


def handle_system_role_change_notification(role_obj, operation):
    """Signal handler for sending notification message when system Role object changes."""
    if _rh_notifications_suppressed():
        return

    payload = payload_builder("Red Hat", role_obj)
    # Role created
    if operation == "created":
        event_type = "rh-new-role-available"
    # Role updated (including access/resourceDefinition update)
    elif operation == "updated":
        if role_obj.platform_default:
            event_type = "rh-platform-default-role-updated"
        else:
            event_type = "rh-non-platform-default-role-updated"
    else:
        raise Exception("Not recognized operation for updating Red Hat managed group.")

    queue_rh_notification(event_type, payload, rh_context={"role": _rh_default_flags(role_obj)})


def role_obj_change_notification_handler(role_obj, operation, user=None):
    """Signal handler for sending notification message when Role object changes."""
    if not settings.NOTIFICATIONS_ENABLED:
        return

    if role_obj.system:
        handle_system_role_change_notification(role_obj, operation)
        return

    org_id = user.org_id
    payload = payload_builder(user.username, role_obj)
    # Role created
    if operation == "created":
        event_type = "custom-role-created"
    # Role deleted
    elif operation == "deleted":
        event_type = "custom-role-deleted"
    # Role updated (including access/resourceDefinition update)
    elif operation == "updated":
        event_type = "custom-role-updated"

    notify(event_type, payload, org_id)


def custom_v2_role_obj_change_notification_handler(role_obj: RoleV2, operation: str, user):
    """Signal handler for setting notification message when RoleV2 object changes."""
    if not settings.NOTIFICATIONS_ENABLED:
        return

    if role_obj.type != RoleV2.Types.CUSTOM:
        raise ValueError("Notifications are supported only for custom V2 roles")

    org_id = user.org_id
    payload = payload_builder(user.username, role_obj)

    event_type = {
        "created": "custom-v2-role-created",
        "deleted": "custom-v2-role-deleted",
        "updated": "custom-v2-role-updated",
    }.get(operation)

    if event_type is None:
        raise ValueError(f"Invalid operation: {operation!r}")

    notify(event_type, payload, org_id)


def group_obj_change_notification_handler(user, group_obj, operation):
    """Signal handler for sending notification message when Group object changes."""
    if not settings.NOTIFICATIONS_ENABLED:
        return
    org_id = user.org_id
    payload = payload_builder(user.username, group_obj)
    # Group created
    if operation == "created":
        if not group_obj.system:
            event_type = "group-created"
    # Group deleted
    elif operation == "deleted":
        if not group_obj.system:
            event_type = "group-deleted"
    # Group updated
    else:
        event_type = "group-updated"
    notify(event_type, payload, org_id)


def handle_platform_group_role_change_notification(group_obj, role_obj, operation):
    """Signal handler for sending notification message when roles of platform group changes."""
    if _rh_notifications_suppressed():
        return
    payload = payload_builder("Red Hat", group_obj, extra_info=("role", role_obj))

    if operation == "added":
        event_type = "rh-new-role-added-to-default-access"
    elif operation == "removed":
        event_type = "rh-role-removed-from-default-access"
    else:
        raise Exception("Not recognized operation for updating Red Hat managed platform default access group.")

    queue_rh_notification(
        event_type, payload, rh_context={"role": _rh_default_flags(role_obj), "group": _rh_default_flags(group_obj)}
    )


def group_role_change_notification_handler(user, group_obj, role_obj, operation):
    """Signal handler for sending notification message when role of group changes."""
    if not settings.NOTIFICATIONS_ENABLED:
        return

    # Handle Red Hat managed platform group

    if (group_obj.platform_default or group_obj.admin_default) and group_obj.system:
        handle_platform_group_role_change_notification(group_obj, role_obj, operation)
        return

    # Handle custom group
    org_id = user.org_id
    payload = payload_builder(user.username, group_obj, operation, ("role", role_obj))

    if group_obj.platform_default:
        event_type = "custom-default-access-updated"
    else:
        event_type = "group-updated"

    notify(event_type, payload, org_id)


def group_principal_change_notification_handler(user, group_obj, principal, operation):
    """Signal handler for sending notification message when principal of group changes."""
    if not settings.NOTIFICATIONS_ENABLED:
        return

    org_id = user.org_id
    payload = payload_builder(user.username, group_obj, operation, ("principal", principal))

    event_type = "group-updated"
    notify(event_type, payload, org_id)


def group_flag_change_notification_handler(user, group_obj):
    """Signal handler for sending notification message when flag of group changes."""
    if not settings.NOTIFICATIONS_ENABLED:
        return
    org_id = user.org_id
    payload = payload_builder(user.username, group_obj)

    event_type = "platform-default-group-turned-into-custom"

    notify(event_type, payload, org_id)


def payload_builder(username, resource_obj, operation=None, extra_info=None):
    """Payload builder for notifications message."""
    payload = {"username": username, "name": resource_obj.name, "uuid": str(resource_obj.uuid)}
    if operation:
        payload["operation"] = operation

    if extra_info:
        if extra_info[0] == "role":
            payload["role"] = {"name": extra_info[1].name, "uuid": str(extra_info[1].uuid)}
        elif extra_info[0] == "principal":
            payload["principal"] = extra_info[1]
        else:
            raise Exception(f"Unknown extra_info {extra_info[0]}, valid ones are role/principal")

    return payload


def cross_account_access_handler(cross_request, request_user):
    """Signal handler for sending notification message when cross access request created."""
    if not settings.NOTIFICATIONS_ENABLED:
        return

    org_id = cross_request.target_org

    payload = {
        "username": request_user.username,
        "request_id": str(cross_request.request_id),
    }

    notify(EVENT_TYPE_RH_TAM_REQUEST_CREATED, payload, org_id)
