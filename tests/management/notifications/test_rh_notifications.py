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
"""Tests for the queued, rate-limited sending of Red Hat system notifications."""

import datetime
import json
from copy import deepcopy
from unittest.mock import ANY, MagicMock, call, patch
from uuid import uuid4

from django.conf import settings
from django.core.management import call_command
from django.db import connections, transaction
from django.test import SimpleTestCase, override_settings
from django.utils import timezone
from kafka.errors import KafkaError, KafkaTimeoutError
from management.group.model import Group
from management.notifications.model import RhNotificationDelivery, RhNotificationEvent
from management.notifications.notification_handlers import (
    build_rh_summary,
    handle_platform_group_role_change_notification,
    handle_system_role_change_notification,
    queue_rh_notification,
    skip_rh_notifications,
)
from management.role.model import Role
from management.tasks import (
    RH_NOTIFICATIONS_ERROR_LOG_THRESHOLD,
    RH_NOTIFICATIONS_FLUSH_TIMEOUT_SECONDS,
    RH_NOTIFICATIONS_LOCK_ID,
    RH_NOTIFICATIONS_MAX_RETRY_DELAY_SECONDS,
    RH_NOTIFICATIONS_SETTLE_SECONDS,
    _in_rh_notifications_quiet_window,
    _rh_notifications_retry_delay_seconds,
    _try_rh_notifications_lock,
    send_rh_notifications_in_worker,
)
from tests.celery_util import recorded_outcomes
from tests.core.test_kafka import copy_call_args
from tests.identity_request import IdentityRequest
from tests.management.notifications.utils import collected_rh_events

from api.models import Tenant

NOTIFY = "management.notifications.notification_handlers.notify"
NOTIFY_WITH_FUTURE = "management.notifications.notification_handlers.notify_with_future"
PRODUCER = "management.notifications.notification_handlers.noto_producer"
QUIET_WINDOW = "management.tasks._in_rh_notifications_quiet_window"
SEND_TASK = "management.tasks.send_rh_notifications_in_worker"


def utc(hour, minute=0, second=0):
    """Return a UTC datetime on a fixed day at the given time."""
    return datetime.datetime(2026, 11, 4, hour, minute, second, tzinfo=datetime.timezone.utc)


def make_role(name="role", platform_default=False, admin_default=False):
    """Return a stand-in system role object."""
    role = MagicMock()
    role.name = name
    role.uuid = "00000000-0000-0000-0000-000000000001"
    role.platform_default = platform_default
    role.admin_default = admin_default
    role.system = True
    return role


def queue_settled_events(*event_types):
    """Queue events old enough to be bundled into a delivery, in the given order."""
    base = timezone.now() - datetime.timedelta(seconds=RH_NOTIFICATIONS_SETTLE_SECONDS + 60)
    return [
        RhNotificationEvent.objects.create(
            event_type=event_type, payload={"name": event_type}, created=base + datetime.timedelta(microseconds=i)
        )
        for i, event_type in enumerate(event_types)
    ]


def run_next_batch():
    """Run the task as the next beat tick, with the previous batch sent a minute ago."""
    RhNotificationDelivery.objects.exclude(last_batch_at=None).update(
        last_batch_at=timezone.now() - datetime.timedelta(seconds=60)
    )
    send_rh_notifications_in_worker()


@override_settings(NOTIFICATIONS_ENABLED=True, NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_RH_SUMMARY_ENABLED=False)
class RhNotificationQueueTests(IdentityRequest):
    """Test that the RH handlers save events in the caller's transaction instead of sending them."""

    def test_event_is_saved_in_the_callers_transaction(self):
        """The handler stores the event as a row, without sending anything."""
        with patch(NOTIFY) as notify, collected_rh_events() as events:
            with transaction.atomic():
                handle_system_role_change_notification(make_role("new"), "created")

        notify.assert_not_called()
        self.assertEqual(
            events,
            [
                {
                    "event_type": "rh-new-role-available",
                    "payload": {
                        "username": "Red Hat",
                        "name": "new",
                        "uuid": "00000000-0000-0000-0000-000000000001",
                        "rh_context": {"role": {"platform_default": False, "admin_default": False}},
                    },
                }
            ],
        )
        self.assertIsNone(RhNotificationEvent.objects.get().delivery)

    def test_queue_adds_context_only_to_the_stored_payload(self):
        """Queueing a snapshot preserves the caller's payload."""
        payload = {"name": "new", "uuid": str(uuid4())}
        original = deepcopy(payload)
        context = {"role": {"platform_default": False, "admin_default": True}}
        queue_rh_notification("rh-new-role-available", payload, rh_context=context)
        self.assertEqual(payload, original)
        self.assertEqual(RhNotificationEvent.objects.get().payload, {**original, "rh_context": context})

    def test_event_types_are_unchanged(self):
        """The five RH event types are still produced."""
        group = make_role("group")
        with collected_rh_events() as events:
            handle_system_role_change_notification(make_role(platform_default=False), "created")
            handle_system_role_change_notification(make_role(platform_default=True), "updated")
            handle_system_role_change_notification(make_role(platform_default=False), "updated")
            handle_platform_group_role_change_notification(group, make_role(), "added")
            handle_platform_group_role_change_notification(group, make_role(), "removed")

        self.assertEqual(
            [e["event_type"] for e in events],
            [
                "rh-new-role-available",
                "rh-platform-default-role-updated",
                "rh-non-platform-default-role-updated",
                "rh-new-role-added-to-default-access",
                "rh-role-removed-from-default-access",
            ],
        )
        json.dumps(events)

    def test_queue_captures_role_and_group_flags(self):
        """Both flags are captured independently for roles and default groups, even in legacy mode."""
        for platform_default, admin_default in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(platform_default=platform_default, admin_default=admin_default):
                role = make_role(platform_default=platform_default, admin_default=admin_default)
                group = make_role("group", platform_default=admin_default, admin_default=platform_default)
                with collected_rh_events() as events:
                    handle_system_role_change_notification(role, "updated")
                    handle_platform_group_role_change_notification(group, role, "added")
                    handle_platform_group_role_change_notification(group, role, "removed")
                self.assertEqual(len(events), 3)
                role_flags = {"platform_default": platform_default, "admin_default": admin_default}
                self.assertEqual(events[0]["payload"]["rh_context"], {"role": role_flags})
                for event in events[1:]:
                    self.assertEqual(
                        event["payload"]["rh_context"],
                        {
                            "role": role_flags,
                            "group": {"platform_default": admin_default, "admin_default": platform_default},
                        },
                    )

    def test_rolled_back_transaction_queues_nothing(self):
        """An event rolls back with the change it reports."""
        with collected_rh_events() as events:
            try:
                with transaction.atomic():
                    handle_system_role_change_notification(make_role("rolled-back"), "created")
                    raise RuntimeError("rollback")
            except RuntimeError:
                pass
            with transaction.atomic():
                handle_system_role_change_notification(make_role("committed"), "created")

        self.assertEqual([e["payload"]["name"] for e in events], ["committed"])

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True)
    def test_skip_flag_queues_nothing(self):
        """skip_rh_notifications suppresses queueing."""
        skip_token = skip_rh_notifications.set(True)
        try:
            handle_system_role_change_notification(make_role(), "created")
            handle_platform_group_role_change_notification(make_role(), make_role(), "added")
        finally:
            skip_rh_notifications.reset(skip_token)

        self.assertFalse(RhNotificationEvent.objects.exists())

    @override_settings(NOTIFICATIONS_RH_ENABLED=False, NOTIFICATIONS_RH_SUMMARY_ENABLED=True)
    def test_disabled_setting_queues_nothing(self):
        """NOTIFICATIONS_RH_ENABLED=False suppresses queueing."""
        handle_system_role_change_notification(make_role(), "created")
        handle_platform_group_role_change_notification(make_role(), make_role(), "added")

        self.assertFalse(RhNotificationEvent.objects.exists())

    @patch("management.management.commands.seeds.role_seeding")
    def test_seeds_command_keeps_events_of_committed_changes_when_a_later_step_fails(self, role_seeding):
        """A seeding run that dies after a change committed still leaves that change's event queued."""

        def seed_then_fail(**kwargs):
            with transaction.atomic():
                queue_rh_notification("rh-new-role-available", {"name": "a"})
            raise RuntimeError("seeding failed")

        role_seeding.side_effect = seed_then_fail

        with self.assertRaises(RuntimeError):
            call_command("seeds", "--roles")

        self.assertEqual(
            list(RhNotificationEvent.objects.values("event_type", "payload")),
            [{"event_type": "rh-new-role-available", "payload": {"name": "a"}}],
        )


class RhSummaryEventMixin:
    """Construct representative queued events for summary mapping tests."""

    def event(self, event_type, name="role", role_uuid=None, role_flags=(False, False), group_flags=None):
        """Build a queued event with queue-time flags."""
        role = {"name": name, "uuid": str(role_uuid or uuid4())}
        flags = {"platform_default": role_flags[0], "admin_default": role_flags[1]}
        payload = {"username": "Red Hat", **role}
        context = {"role": flags}
        if group_flags is not None:
            payload.update(name="group", uuid=str(uuid4()), role=role)
            context["group"] = {
                "platform_default": group_flags[0],
                "admin_default": group_flags[1],
            }
        payload["rh_context"] = context
        return {"event_type": event_type, "payload": payload}

    def role_item(self, event):
        """Return the public role entry expected in a summary list."""
        payload = event["payload"]
        role = payload.get("role", payload)
        return {"name": role["name"], "uuid": role["uuid"], **payload["rh_context"]["role"]}


class RhSummaryTests(RhSummaryEventMixin, SimpleTestCase):
    """Test snapshot mappings without any database access."""

    def test_empty_summary_has_all_lists_and_false_indicators(self):
        """Empty deliveries still have a complete payload shape."""
        self.assertEqual(
            build_rh_summary([]),
            {
                "username": "Red Hat",
                "roles_created": [],
                "roles_updated": [],
                "roles_added_to_default_access": [],
                "roles_removed_from_default_access": [],
                "roles_added_to_default_admin_access": [],
                "roles_removed_from_default_admin_access": [],
                "default_access_changed": False,
                "default_admin_access_changed": False,
            },
        )

    def test_unknown_event_type_is_ignored(self):
        """An unmapped event contributes no entries or flags and requires no public role lookup."""
        updated = self.event("rh-platform-default-role-updated")
        unknown = self.event("rh-future-event", role_flags=(True, True), group_flags=(True, True))
        legacy_unknown = {"event_type": "rh-future-event", "payload": {"uuid": str(uuid4())}}

        self.assertEqual(build_rh_summary([legacy_unknown, updated, unknown]), build_rh_summary([updated]))

    def test_created_roles_override_updates_in_any_order_and_deduplicate(self):
        """A role created anywhere is emitted only as created; lists retain first occurrence order."""
        created = self.event("rh-new-role-available", "created", role_flags=(True, True))
        updated = self.event("rh-platform-default-role-updated", "updated first", created["payload"]["uuid"])
        other = self.event("rh-new-role-available", "other")
        events = [updated, other, created, created, updated]
        original = deepcopy(events)
        result = build_rh_summary(events)
        self.assertEqual(result["roles_created"], [self.role_item(other), self.role_item(created)])
        self.assertEqual(result["roles_updated"], [])
        self.assertFalse(result["default_access_changed"])
        self.assertFalse(result["default_admin_access_changed"])
        self.assertEqual(events, original)

    def test_updated_flags_set_indicators_independently_of_legacy_event_names(self):
        """Either legacy update type maps to roles_updated and queue-time flags determine indicators."""
        for event_type in ("rh-platform-default-role-updated", "rh-non-platform-default-role-updated"):
            for flags in ((False, False), (True, False), (False, True), (True, True)):
                with self.subTest(event_type=event_type, flags=flags):
                    event = self.event(event_type, role_flags=flags)
                    other = self.event(event_type, "other")
                    result = build_rh_summary([event, other, event])
                    self.assertEqual(result["roles_updated"], [self.role_item(event), self.role_item(other)])
                    self.assertEqual(result["default_access_changed"], flags[0])
                    self.assertEqual(result["default_admin_access_changed"], flags[1])

    def test_membership_flags_and_repeated_additions_and_removals(self):
        """Groups select membership lists independently; additions and removals never cancel each other."""
        for flags in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(flags=flags):
                added = self.event("rh-new-role-added-to-default-access", "added", group_flags=flags)
                removed = deepcopy(added)
                removed["event_type"] = "rh-role-removed-from-default-access"
                removed["payload"]["role"]["name"] = "removed name"
                other = self.event("rh-new-role-added-to-default-access", "other", group_flags=flags)
                result = build_rh_summary([added, other, removed, added, removed])
                for section, enabled in (("default_access", flags[0]), ("default_admin_access", flags[1])):
                    self.assertEqual(
                        result[f"roles_added_to_{section}"],
                        [self.role_item(added), self.role_item(other)] if enabled else [],
                    )
                    self.assertEqual(
                        result[f"roles_removed_from_{section}"], [self.role_item(removed)] if enabled else []
                    )
                    self.assertEqual(result[f"{section}_changed"], enabled)
                self.assertEqual(result["roles_created"], [])
                self.assertEqual(result["roles_updated"], [])

    def test_each_list_retains_its_first_role_snapshot(self):
        """Repeated changes retain independent names and flags in each applicable list."""
        added = self.event(
            "rh-new-role-added-to-default-access", "added name", role_flags=(True, False), group_flags=(True, True)
        )
        role_uuid = added["payload"]["role"]["uuid"]
        updated = self.event("rh-non-platform-default-role-updated", "updated name", role_uuid)
        removed = self.event(
            "rh-role-removed-from-default-access",
            "removed name",
            role_uuid,
            role_flags=(False, True),
            group_flags=(True, True),
        )
        added_again = self.event(
            "rh-new-role-added-to-default-access",
            "later name",
            role_uuid,
            role_flags=(False, True),
            group_flags=(True, True),
        )
        result = build_rh_summary([added, updated, removed, added_again, removed])
        self.assertEqual(result["roles_updated"], [self.role_item(updated)])
        for section in ("default_access", "default_admin_access"):
            self.assertEqual(result[f"roles_added_to_{section}"], [self.role_item(added)])
            self.assertEqual(result[f"roles_removed_from_{section}"], [self.role_item(removed)])
            self.assertTrue(result[f"{section}_changed"])
        for operation in ("added_to", "removed_from"):
            self.assertIsNot(
                result[f"roles_{operation}_default_access"][0], result[f"roles_{operation}_default_admin_access"][0]
            )


class RhSummaryFallbackTests(RhSummaryEventMixin, IdentityRequest):
    """Test public-only bulk fallback and snapshot precedence using real records."""

    def test_legacy_fallback_is_bulk_public_only_and_preserves_event_identity(self):
        """Legacy events use two public-only queries, preserve old names and ignore unavailable flags."""
        public = Tenant.objects.get(tenant_name="public")
        role = Role.objects.create(name="current name", tenant=public, platform_default=True, admin_default=True)
        group = Group.objects.create(name="public group", tenant=public, platform_default=True, admin_default=True)
        private_role = Role.objects.create(
            name="private role", tenant=self.tenant, platform_default=True, admin_default=True
        )
        private_group = Group.objects.create(
            name="private group", tenant=self.tenant, platform_default=True, admin_default=True
        )
        legacy = self.event("rh-platform-default-role-updated", "event name", role.uuid)
        del legacy["payload"]["rh_context"]
        membership = {
            "event_type": "rh-new-role-added-to-default-access",
            "payload": {
                "name": "event group",
                "uuid": str(group.uuid),
                "role": {"name": "event role", "uuid": str(role.uuid)},
            },
        }
        deleted = self.event("rh-platform-default-role-updated", "deleted")
        del deleted["payload"]["rh_context"]
        private = self.event("rh-platform-default-role-updated", "private", private_role.uuid)
        del private["payload"]["rh_context"]
        private_membership = deepcopy(membership)
        private_group_role = Role.objects.create(name="private group's role", tenant=public)
        private_membership["payload"]["uuid"] = str(private_group.uuid)
        private_membership["payload"]["role"]["uuid"] = str(private_group_role.uuid)
        missing_membership = deepcopy(membership)
        missing_group_role = Role.objects.create(name="missing group's role", tenant=public)
        missing_membership["payload"]["uuid"] = str(uuid4())
        missing_membership["payload"]["role"]["uuid"] = str(missing_group_role.uuid)
        snapshot = self.event("rh-platform-default-role-updated", "snapshot", role.uuid)
        events = [legacy, membership, deleted, private, private_membership, missing_membership] * 20
        original = deepcopy(events)
        with self.assertNumQueries(2):
            result = build_rh_summary(events)
        self.assertEqual(
            result["roles_updated"],
            [
                {"name": "event name", "uuid": str(role.uuid), "platform_default": True, "admin_default": True},
                {
                    "name": "deleted",
                    "uuid": deleted["payload"]["uuid"],
                    "platform_default": False,
                    "admin_default": False,
                },
                {"name": "private", "uuid": str(private_role.uuid), "platform_default": False, "admin_default": False},
            ],
        )
        expected = [{"name": "event role", "uuid": str(role.uuid), "platform_default": True, "admin_default": True}]
        self.assertEqual(result["roles_added_to_default_access"], expected)
        self.assertEqual(result["roles_added_to_default_admin_access"], expected)
        self.assertEqual(events, original)
        with self.assertNumQueries(2):
            mixed = build_rh_summary([snapshot, membership, legacy])
        self.assertEqual(mixed["roles_updated"], [self.role_item(snapshot)])
        self.assertFalse(mixed["roles_updated"][0]["platform_default"])

    def test_legacy_fallback_maps_all_five_event_types_and_both_default_flags(self):
        """Compatibility lookup uses current flags for every legacy mapping, including admin-only defaults."""
        public = Tenant.objects.get(tenant_name="public")
        for flags in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(flags=flags):
                role = Role.objects.create(
                    name=f"legacy {flags}", tenant=public, platform_default=flags[0], admin_default=flags[1]
                )
                other_role = Role.objects.create(
                    name=f"other legacy {flags}", tenant=public, platform_default=flags[0], admin_default=flags[1]
                )
                group = Group.objects.create(
                    name=f"legacy group {flags}", tenant=public, platform_default=flags[0], admin_default=flags[1]
                )
                created = self.event("rh-new-role-available", "created", role.uuid)
                updated = self.event("rh-platform-default-role-updated", "updated", role.uuid)
                non_default_update = self.event(
                    "rh-non-platform-default-role-updated", "other updated", other_role.uuid
                )
                added = self.event("rh-new-role-added-to-default-access", "added", role.uuid, group_flags=flags)
                added["payload"]["uuid"] = str(group.uuid)
                removed = deepcopy(added)
                removed["event_type"] = "rh-role-removed-from-default-access"
                for event in (created, updated, non_default_update, added, removed):
                    del event["payload"]["rh_context"]
                with self.assertNumQueries(2):
                    result = build_rh_summary([updated, non_default_update, added, removed])
                expected = {
                    "name": "updated",
                    "uuid": str(role.uuid),
                    "platform_default": flags[0],
                    "admin_default": flags[1],
                }
                self.assertEqual(
                    result["roles_updated"],
                    [expected, {**expected, "name": "other updated", "uuid": str(other_role.uuid)}],
                )
                for section, enabled in (("default_access", flags[0]), ("default_admin_access", flags[1])):
                    self.assertEqual(
                        result[f"roles_added_to_{section}"], [{**expected, "name": "added"}] if enabled else []
                    )
                    self.assertEqual(
                        result[f"roles_removed_from_{section}"], [{**expected, "name": "added"}] if enabled else []
                    )
                    self.assertEqual(result[f"{section}_changed"], enabled)
                with self.assertNumQueries(1):
                    result = build_rh_summary([updated, created])
                self.assertEqual(result["roles_created"], [{**expected, "name": "created"}])
                self.assertEqual(result["roles_updated"], [])
                self.assertFalse(result["default_access_changed"])
                self.assertFalse(result["default_admin_access_changed"])

    def test_deleted_legacy_membership_role_keeps_event_identity_and_false_flags(self):
        """A missing legacy role still appears in membership lists selected by a surviving group."""
        public = Tenant.objects.get(tenant_name="public")
        group = Group.objects.create(name="surviving", tenant=public, platform_default=True, admin_default=True)
        event = self.event("rh-role-removed-from-default-access", "deleted role", group_flags=(False, False))
        event["payload"]["uuid"] = str(group.uuid)
        del event["payload"]["rh_context"]
        with self.assertNumQueries(2):
            result = build_rh_summary([event])
        expected = [{**event["payload"]["role"], "platform_default": False, "admin_default": False}]
        self.assertEqual(result["roles_removed_from_default_access"], expected)
        self.assertEqual(result["roles_removed_from_default_admin_access"], expected)

    def test_snapshots_survive_later_changes_and_deleted_records(self):
        """Summary delivery never reinterprets snapshots using current records."""
        public = Tenant.objects.get(tenant_name="public")
        role = Role.objects.create(name="changed", tenant=public)
        group = Group.objects.create(name="changed group", tenant=public)
        event = self.event(
            "rh-new-role-added-to-default-access",
            "old name",
            role.uuid,
            role_flags=(True, True),
            group_flags=(True, True),
        )
        event["payload"]["uuid"] = str(group.uuid)
        role.delete()
        group.delete()
        with self.assertNumQueries(0):
            result = build_rh_summary([event])
        self.assertEqual(result["roles_added_to_default_access"], [self.role_item(event)])
        self.assertEqual(result["roles_added_to_default_admin_access"], [self.role_item(event)])


class QuietWindowTests(IdentityRequest):
    """Test the quiet window evaluation."""

    def test_defaults_cross_midnight(self):
        """The default 23:30-00:30 window covers late evening and early morning only."""
        self.assertFalse(_in_rh_notifications_quiet_window(utc(12)))
        self.assertFalse(_in_rh_notifications_quiet_window(utc(23, 29, 59)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(23, 30)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(23, 59)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(0, 0)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(0, 29, 59)))

    def test_end_boundary_allows_sending(self):
        """Sending is allowed at exactly the end time."""
        self.assertFalse(_in_rh_notifications_quiet_window(utc(0, 30)))

    def test_window_is_evaluated_in_utc(self):
        """A non-UTC time is converted before the comparison."""
        cet = datetime.timezone(datetime.timedelta(hours=1))
        self.assertTrue(_in_rh_notifications_quiet_window(datetime.datetime(2026, 11, 5, 0, 45, tzinfo=cet)))
        self.assertFalse(_in_rh_notifications_quiet_window(datetime.datetime(2026, 11, 5, 1, 45, tzinfo=cet)))

    @override_settings(NOTIFICATIONS_RH_QUIET_START="01:00", NOTIFICATIONS_RH_QUIET_END="02:00")
    def test_same_day_window(self):
        """A window inside one day covers only start (inclusive) to end (exclusive)."""
        self.assertFalse(_in_rh_notifications_quiet_window(utc(0, 59, 59)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(1, 0)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(1, 59, 59)))
        self.assertFalse(_in_rh_notifications_quiet_window(utc(2, 0)))

    @override_settings(NOTIFICATIONS_RH_QUIET_START="05:00", NOTIFICATIONS_RH_QUIET_END="05:00")
    def test_equal_start_and_end_disables_window(self):
        """Equal start and end times disable the window."""
        self.assertFalse(_in_rh_notifications_quiet_window(utc(5, 0)))
        self.assertFalse(_in_rh_notifications_quiet_window(utc(5, 1)))

    @patch("management.tasks.logger")
    @override_settings(NOTIFICATIONS_RH_QUIET_START="bogus", NOTIFICATIONS_RH_QUIET_END="25:99")
    def test_invalid_values_fall_back_to_defaults(self, logger):
        """Invalid values log a warning and use the 23:30-00:30 defaults."""
        self.assertFalse(_in_rh_notifications_quiet_window(utc(12)))
        self.assertTrue(_in_rh_notifications_quiet_window(utc(23, 45)))
        self.assertEqual(logger.warning.call_count, 4)


@override_settings(
    NOTIFICATIONS_ENABLED=True,
    NOTIFICATIONS_RH_ENABLED=True,
    NOTIFICATIONS_RH_SUMMARY_ENABLED=False,
    NOTIFICATIONS_RH_RATE_PER_MINUTE=6,
)
class SendRhNotificationsTaskTests(IdentityRequest):
    """Test the beat task that sends queued events in rate-limited batches."""

    def setUp(self):
        """Create ready and unready tenants and stub the producer."""
        super().setUp()
        Tenant.objects.exclude(tenant_name="public").delete()
        self.ready = [Tenant.objects.create(tenant_name=f"t{i}", org_id=f"org{i}", ready=True) for i in range(5)]
        Tenant.objects.create(tenant_name="unready", org_id="unready", ready=False)

        quiet = patch(QUIET_WINDOW, return_value=False)
        self.quiet = quiet.start()
        self.addCleanup(quiet.stop)

        notify = patch(NOTIFY_WITH_FUTURE)
        self.notify = notify.start()
        self.addCleanup(notify.stop)

        producer = patch(PRODUCER)
        self.producer = producer.start()
        self.addCleanup(producer.stop)

    def sent_org_ids(self):
        """Return the org ids notified so far, one entry per message."""
        return [c.args[2] for c in self.notify.call_args_list]

    @override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=1)
    def test_empty_delivery_finishes_without_sending(self):
        """A delivery with no events completes in one run, even with ready tenants left at its cursor."""
        for enabled in (True, False):
            with self.subTest(summary_enabled=enabled), override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=enabled):
                cursor = self.ready[0].id
                delivery = RhNotificationDelivery.objects.create(after_tenant_id=cursor, failed_attempts=1)

                send_rh_notifications_in_worker()

                delivery.refresh_from_db()
                self.assertEqual(delivery.status, RhNotificationDelivery.Status.DONE)
                self.assertIsNotNone(delivery.finished_at)
                self.assertEqual(delivery.failed_attempts, 0)
                self.assertEqual(delivery.after_tenant_id, cursor)
                self.notify.assert_not_called()
                self.producer.get_producer.assert_not_called()

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True, NOTIFICATIONS_RH_RATE_PER_MINUTE=1)
    def test_legacy_role_flags_are_read_for_each_batch(self):
        """A public role change between batches affects a queued update without a snapshot."""
        role = Role.objects.create(name="legacy role", tenant=Tenant.objects.get(tenant_name="public"))
        event = queue_settled_events("rh-non-platform-default-role-updated")[0]
        event.payload = {"name": role.name, "uuid": str(role.uuid)}
        event.save(update_fields=["payload"])

        send_rh_notifications_in_worker()
        role.platform_default = True
        role.save(update_fields=["platform_default"])
        run_next_batch()

        self.assertEqual(self.sent_org_ids(), ["org0", "org1"])
        for notification, expected_flag in zip(self.notify.call_args_list, (False, True)):
            summary = notification.args[1]
            self.assertEqual(summary["roles_updated"][0]["platform_default"], expected_flag)
            self.assertEqual(summary["default_access_changed"], expected_flag)

    def test_first_batch_sends_every_event_to_rate_worth_of_tenants(self):
        """A batch holds rate // events tenants, sends each its events in queue order, flushes and saves the cursor."""
        queue_settled_events("a", "b")

        send_rh_notifications_in_worker()

        # 6 messages per minute / 2 events = 3 tenants per batch
        self.assertEqual(
            self.notify.call_args_list,
            [call(event, {"name": event}, f"org{i}") for i in range(3) for event in ("a", "b")],
        )
        self.producer.get_producer.return_value.flush.assert_called_once_with(RH_NOTIFICATIONS_FLUSH_TIMEOUT_SECONDS)
        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)
        self.assertEqual(delivery.after_tenant_id, self.ready[2].id)
        self.assertIsNotNone(delivery.last_batch_at)
        self.assertCountEqual(delivery.events.values_list("event_type", flat=True), ["a", "b"])

    def test_next_run_continues_from_the_cursor_and_finishes(self):
        """The following run sends the remaining tenants and marks the delivery done."""
        queue_settled_events("a", "b")
        send_rh_notifications_in_worker()
        self.notify.reset_mock()

        run_next_batch()

        self.assertEqual(self.sent_org_ids(), ["org3", "org3", "org4", "org4"])
        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.DONE)
        self.assertIsNotNone(delivery.finished_at)

        self.notify.reset_mock()
        run_next_batch()
        self.notify.assert_not_called()

    def test_every_ready_tenant_gets_every_event_exactly_once(self):
        """Public and unready tenants are skipped; every ready tenant gets each event once."""
        queue_settled_events("a", "b")

        for _ in range(5):
            run_next_batch()

        self.assertCountEqual(self.sent_org_ids(), [f"org{i}" for i in range(5) for _ in range(2)])

    @override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=10)
    def test_batch_that_reaches_the_last_tenant_finishes_without_an_empty_batch(self):
        """A batch that covers exactly the remaining tenants marks the delivery done right away."""
        queue_settled_events("a", "b")

        send_rh_notifications_in_worker()

        self.assertEqual(len(self.notify.call_args_list), 10)
        self.assertEqual(RhNotificationDelivery.objects.get().status, RhNotificationDelivery.Status.DONE)

    @override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=1)
    def test_rate_below_event_count_sends_one_tenant_per_batch(self):
        """A tenant's events are never split, even when they exceed the rate."""
        queue_settled_events("a", "b")

        send_rh_notifications_in_worker()

        self.assertEqual(self.sent_org_ids(), ["org0", "org0"])

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True, NOTIFICATIONS_RH_RATE_PER_MINUTE=3)
    def test_summary_sends_one_message_per_tenant_and_uses_rate_as_tenant_count(self):
        """All five legacy event types become one summary for each eligible tenant."""
        events = queue_settled_events(
            "rh-new-role-available",
            "rh-platform-default-role-updated",
            "rh-non-platform-default-role-updated",
            "rh-new-role-added-to-default-access",
            "rh-role-removed-from-default-access",
        )
        for event in events:
            event.payload = {
                "name": "group",
                "uuid": str(uuid4()),
                "role": {"name": "role", "uuid": str(uuid4())},
                "rh_context": {
                    "role": {"platform_default": False, "admin_default": True},
                    "group": {"platform_default": True, "admin_default": True},
                },
            }
            if event.event_type in {
                "rh-new-role-available",
                "rh-platform-default-role-updated",
                "rh-non-platform-default-role-updated",
            }:
                del event.payload["role"]
                del event.payload["rh_context"]["group"]
            event.save(update_fields=["payload"])
        queued = RhNotificationEvent.objects.order_by("created", "id").values("event_type", "payload")
        original = list(queued)
        expected = build_rh_summary(original)
        with patch("management.notifications.notification_handlers.build_rh_summary", wraps=build_rh_summary) as build:
            send_rh_notifications_in_worker()
        build.assert_called_once_with(original)
        self.assertEqual(
            self.notify.call_args_list, [call("rh-roles-updated-summary", expected, f"org{i}") for i in range(3)]
        )
        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, self.ready[2].id)
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)
        self.notify.reset_mock()
        run_next_batch()
        self.assertEqual(
            self.notify.call_args_list, [call("rh-roles-updated-summary", expected, f"org{i}") for i in range(3, 5)]
        )
        delivery.refresh_from_db()
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.DONE)
        self.assertEqual(list(queued.all()), original)
        self.assertNotIn("rh_context", json.dumps(expected))

    @override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=2)
    def test_mode_changes_at_batch_boundaries_keep_cursor_and_context(self):
        """Switching both ways changes only remaining batches and never sends stored metadata."""
        events = queue_settled_events("rh-new-role-available", "rh-non-platform-default-role-updated")
        for event in events:
            event.payload = {
                "username": "Red Hat",
                "name": "role",
                "uuid": str(uuid4()),
                "rh_context": {"role": {"platform_default": True, "admin_default": True}},
            }
            event.save(update_fields=["payload"])
        queued = RhNotificationEvent.objects.order_by("created", "id").values("event_type", "payload")
        original = list(queued)
        send_rh_notifications_in_worker()
        self.assertEqual(self.sent_org_ids(), ["org0", "org0"])
        self.assertEqual([c.args[0] for c in self.notify.call_args_list], [e["event_type"] for e in original])
        self.assertNotIn("rh_context", json.dumps(self.notify.call_args_list[0].args[1]))
        self.notify.reset_mock()
        with override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True):
            run_next_batch()
        self.assertEqual(self.sent_org_ids(), ["org1", "org2"])
        self.assertTrue(all(c.args[0] == "rh-roles-updated-summary" for c in self.notify.call_args_list))
        self.notify.reset_mock()
        run_next_batch()
        self.assertEqual(self.sent_org_ids(), ["org3", "org3"])
        self.assertEqual([c.args[0] for c in self.notify.call_args_list], [e["event_type"] for e in original])
        self.assertEqual(
            [c.args[1] for c in self.notify.call_args_list],
            [{"username": "Red Hat", "name": "role", "uuid": e.payload["uuid"]} for e in events],
        )
        self.assertEqual(list(queued.all()), original)

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True, NOTIFICATIONS_RH_RATE_PER_MINUTE=2)
    def test_mode_switch_during_batch_applies_to_the_next_batch(self):
        """A setting change during sending leaves the active batch's mode and size intact."""
        events = queue_settled_events("rh-new-role-available", "rh-non-platform-default-role-updated")
        for event in events:
            event.payload = {
                "username": "Red Hat",
                "name": "role",
                "uuid": str(uuid4()),
                "rh_context": {"role": {"platform_default": False, "admin_default": True}},
            }
            event.save(update_fields=["payload"])

        def switch_mode(*args):
            settings.NOTIFICATIONS_RH_SUMMARY_ENABLED = True
            return MagicMock()

        with override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=False):
            self.notify.side_effect = switch_mode
            send_rh_notifications_in_worker()
            self.assertEqual(self.sent_org_ids(), ["org0", "org0"])
            self.assertEqual([c.args[0] for c in self.notify.call_args_list], [e.event_type for e in events])

            self.notify.reset_mock()
            self.notify.side_effect = None
            run_next_batch()
            self.assertEqual(self.sent_org_ids(), ["org1", "org2"])
            self.assertTrue(all(c.args[0] == "rh-roles-updated-summary" for c in self.notify.call_args_list))

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True, NOTIFICATIONS_RH_RATE_PER_MINUTE=2)
    def test_summary_failed_acknowledgment_retries_from_confirmed_cursor(self):
        """Summary mode retains acknowledgment-based progress and retry behavior."""
        queue_settled_events("rh-new-role-available")
        futures = [MagicMock(), MagicMock()]
        futures[1].get.side_effect = KafkaError("broker rejected summary")
        self.notify.side_effect = futures
        send_rh_notifications_in_worker()
        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, self.ready[0].id)
        self.assertEqual(delivery.failed_attempts, 1)
        self.notify.reset_mock()
        self.notify.side_effect = None
        run_next_batch()
        self.assertEqual(self.sent_org_ids(), ["org1", "org2"])
        delivery.refresh_from_db()
        self.assertEqual(delivery.failed_attempts, 0)

    def test_runs_less_than_a_minute_apart_send_nothing(self):
        """A run within a minute of the previous batch sends nothing, also when it would start a new delivery."""
        queue_settled_events("a", "b")
        send_rh_notifications_in_worker()
        self.notify.reset_mock()

        send_rh_notifications_in_worker()
        self.notify.assert_not_called()

        with override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=100):
            run_next_batch()
        self.assertEqual(RhNotificationDelivery.objects.get().status, RhNotificationDelivery.Status.DONE)
        queue_settled_events("c")
        self.notify.reset_mock()

        send_rh_notifications_in_worker()

        self.notify.assert_not_called()
        self.assertEqual(RhNotificationDelivery.objects.count(), 1)

    def test_new_delivery_waits_for_queued_events_to_settle(self):
        """Events queued within the settle time are not bundled yet, so a seeding run is sent as one delivery."""
        queue_settled_events("a")
        RhNotificationEvent.objects.create(event_type="b", payload={"name": "b"})

        send_rh_notifications_in_worker()

        self.notify.assert_not_called()
        self.assertFalse(RhNotificationDelivery.objects.exists())

    @override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=3)
    def test_events_queued_during_a_delivery_go_to_the_next_one(self):
        """An active delivery keeps its events; later events wait for the next delivery."""
        queue_settled_events("a")
        send_rh_notifications_in_worker()
        queue_settled_events("b")
        self.notify.reset_mock()

        run_next_batch()

        self.assertEqual(self.sent_org_ids(), ["org3", "org4"])
        self.assertEqual({c.args[0] for c in self.notify.call_args_list}, {"a"})
        first = RhNotificationDelivery.objects.get()
        self.assertEqual(first.status, RhNotificationDelivery.Status.DONE)
        self.assertTrue(RhNotificationEvent.objects.filter(event_type="b", delivery=None).exists())

        self.notify.reset_mock()
        run_next_batch()

        self.assertEqual(self.notify.call_args_list[0], call("b", {"name": "b"}, "org0"))
        second = RhNotificationDelivery.objects.exclude(id=first.id).get()
        self.assertEqual(list(second.events.values_list("event_type", flat=True)), ["b"])

    def test_failed_send_keeps_the_cursor_and_retries_on_the_next_run(self):
        """A failed enqueue keeps the cursor at the last complete tenant and retries the partial tenant."""
        queue_settled_events("a", "b")

        def enqueue(event_type, payload, org_id):
            if org_id == "org1" and event_type == "b":
                raise KafkaError("broker unavailable")
            return MagicMock()

        self.notify.side_effect = enqueue

        send_rh_notifications_in_worker()

        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, self.ready[0].id)
        self.assertEqual(delivery.failed_attempts, 1)
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)

        self.notify.reset_mock()
        self.notify.side_effect = None
        run_next_batch()

        self.assertEqual(self.sent_org_ids(), ["org1", "org1", "org2", "org2", "org3", "org3"])
        delivery.refresh_from_db()
        self.assertEqual(delivery.failed_attempts, 0)

    @patch("management.tasks.logger")
    def test_repeated_failures_back_off_then_recover(self, logger):
        """Five failures remain retryable; backoff caps and a later successful run completes the delivery."""
        queue_settled_events("a")
        self.notify.side_effect = KafkaError("broker unavailable")

        for _ in range(RH_NOTIFICATIONS_ERROR_LOG_THRESHOLD + 2):
            RhNotificationDelivery.objects.exclude(last_batch_at=None).update(
                last_batch_at=timezone.now() - datetime.timedelta(minutes=16)
            )
            send_rh_notifications_in_worker()

        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)
        self.assertEqual(delivery.failed_attempts, RH_NOTIFICATIONS_ERROR_LOG_THRESHOLD + 2)
        self.assertIsNone(delivery.finished_at)
        self.assertEqual(logger.error.call_count, 3)
        self.assertEqual(
            [_rh_notifications_retry_delay_seconds(attempts) for attempts in range(7)],
            [
                55,
                60,
                120,
                240,
                480,
                RH_NOTIFICATIONS_MAX_RETRY_DELAY_SECONDS,
                RH_NOTIFICATIONS_MAX_RETRY_DELAY_SECONDS,
            ],
        )

        self.notify.reset_mock()
        self.notify.side_effect = None
        send_rh_notifications_in_worker()
        self.notify.assert_not_called()  # A retry must wait for the backoff.

        delivery.last_batch_at = timezone.now() - datetime.timedelta(minutes=16)
        delivery.save(update_fields=["last_batch_at"])
        send_rh_notifications_in_worker()
        delivery.refresh_from_db()
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.DONE)
        self.assertEqual(delivery.failed_attempts, 0)
        self.assertEqual(self.sent_org_ids(), [f"org{i}" for i in range(5)])

    def test_unexpected_error_rolls_back_so_the_next_run_resends_the_batch(self):
        """A run that dies mid-batch commits nothing, so the next run resends from the last committed cursor."""
        queue_settled_events("a")
        self.notify.side_effect = [MagicMock(), KeyboardInterrupt("worker lost")]

        with self.assertRaises(KeyboardInterrupt):
            send_rh_notifications_in_worker()

        self.assertFalse(RhNotificationDelivery.objects.exists())
        self.assertTrue(RhNotificationEvent.objects.filter(delivery=None).exists())

        self.notify.reset_mock()
        self.notify.side_effect = None
        send_rh_notifications_in_worker()

        self.assertEqual(self.sent_org_ids(), [f"org{i}" for i in range(5)])

    @override_settings(NOTIFICATIONS_RH_RATE_PER_MINUTE=2)
    def test_interrupted_later_batch_keeps_the_prior_committed_cursor(self):
        """An interruption after a successful batch cannot commit partial progress in the next batch."""
        queue_settled_events("a")
        send_rh_notifications_in_worker()
        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, self.ready[1].id)

        self.notify.reset_mock()
        self.notify.side_effect = [MagicMock(), KeyboardInterrupt("worker lost")]
        with self.assertRaises(KeyboardInterrupt):
            run_next_batch()
        delivery.refresh_from_db()
        self.assertEqual(delivery.after_tenant_id, self.ready[1].id)

        self.notify.reset_mock()
        self.notify.side_effect = None
        run_next_batch()
        self.assertEqual(self.sent_org_ids(), ["org2", "org3"])

    def test_quiet_window_skips_the_run(self):
        """No delivery starts and nothing is sent during the quiet window."""
        queue_settled_events("a")
        self.quiet.return_value = True

        send_rh_notifications_in_worker()

        self.notify.assert_not_called()
        self.assertFalse(RhNotificationDelivery.objects.exists())

    def test_quiet_window_reached_mid_batch_stops_after_the_completed_tenants(self):
        """A batch stops at the window and keeps the delivery active after the last tenant it completed."""
        queue_settled_events("a", "b")
        # The task checks once before the batch, then before each tenant.
        self.quiet.side_effect = [False, False, True]

        send_rh_notifications_in_worker()

        self.assertEqual(self.sent_org_ids(), ["org0", "org0"])
        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, self.ready[0].id)
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)

    def test_quiet_window_before_retry_does_not_reset_failed_attempts(self):
        """A run that sends nothing at the quiet boundary retains its retry history."""
        queue_settled_events("a")
        self.notify.side_effect = KafkaError("broker unavailable")
        send_rh_notifications_in_worker()
        delivery = RhNotificationDelivery.objects.get()

        self.notify.reset_mock()
        self.notify.side_effect = None
        self.quiet.side_effect = [False, True]
        run_next_batch()

        delivery.refresh_from_db()
        self.assertEqual(delivery.failed_attempts, 1)
        self.assertEqual(delivery.after_tenant_id, 0)
        self.notify.assert_not_called()

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True)
    def test_disabled_settings_exit_early(self):
        """Either flag turned off stops sending, and the queued events stay for later."""
        queue_settled_events("a")
        for flags in (
            {"NOTIFICATIONS_ENABLED": False, "NOTIFICATIONS_RH_ENABLED": True},
            {"NOTIFICATIONS_ENABLED": True, "NOTIFICATIONS_RH_ENABLED": False},
            {"KAFKA_ENABLED": False},
        ):
            with self.subTest(**flags), override_settings(**flags):
                send_rh_notifications_in_worker()

        self.notify.assert_not_called()
        self.assertTrue(RhNotificationEvent.objects.filter(delivery=None).exists())

    @patch("management.tasks._try_rh_notifications_lock", return_value=False)
    def test_run_skips_while_another_run_holds_the_lock(self, _lock):
        """A concurrent run neither starts a delivery nor sends."""
        queue_settled_events("a")

        send_rh_notifications_in_worker()

        self.notify.assert_not_called()
        self.assertFalse(RhNotificationDelivery.objects.exists())

    def test_flush_failure_keeps_the_cursor_for_retry(self):
        """A flush timeout leaves the cursor before the batch even if sends were enqueued."""
        queue_settled_events("a", "b")
        self.producer.get_producer.return_value.flush.side_effect = KafkaTimeoutError("flush timed out")

        send_rh_notifications_in_worker()

        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, 0)
        self.assertEqual(delivery.failed_attempts, 1)
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)
        self.notify.return_value.get.assert_not_called()

        self.producer.get_producer.return_value.flush.side_effect = None
        run_next_batch()
        delivery.refresh_from_db()
        self.assertEqual(delivery.after_tenant_id, self.ready[2].id)

    def test_failed_acknowledgment_keeps_only_the_confirmed_tenant_prefix(self):
        """A failed future cannot advance past its tenant even if later sends were enqueued."""
        queue_settled_events("a", "b")
        futures = [MagicMock() for _ in range(6)]
        futures[3].get.side_effect = KafkaError("broker rejected send")
        self.notify.side_effect = futures

        send_rh_notifications_in_worker()

        delivery = RhNotificationDelivery.objects.get()
        self.assertEqual(delivery.after_tenant_id, self.ready[0].id)
        self.assertEqual(delivery.failed_attempts, 1)
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.ACTIVE)
        for future in futures[:4]:
            future.get.assert_called_once_with(timeout=0)
        for future in futures[4:]:
            future.get.assert_not_called()

        self.notify.reset_mock()
        self.notify.side_effect = None
        run_next_batch()
        self.assertEqual(self.sent_org_ids(), ["org1", "org1", "org2", "org2", "org3", "org3"])

    def test_retries_previous_failed_delivery_instead_of_deleting_it(self):
        """A legacy FAILED delivery is reactivated and sent from its saved cursor."""
        event = queue_settled_events("a")[0]
        delivery = RhNotificationDelivery.objects.create(
            status=RhNotificationDelivery.Status.FAILED,
            after_tenant_id=self.ready[2].id,
            failed_attempts=5,
            finished_at=timezone.now() - datetime.timedelta(days=8),
            last_batch_at=timezone.now() - datetime.timedelta(days=8),
        )
        event.delivery = delivery
        event.save(update_fields=["delivery"])

        send_rh_notifications_in_worker()

        delivery.refresh_from_db()
        self.assertEqual(delivery.status, RhNotificationDelivery.Status.DONE)
        self.assertEqual(self.sent_org_ids(), ["org3", "org4"])

    def test_finished_deliveries_are_deleted_after_seven_days(self):
        """Deliveries finished more than seven days ago are deleted with their events; recent ones are kept."""
        now = timezone.now()
        old = RhNotificationDelivery.objects.create(
            status=RhNotificationDelivery.Status.DONE, finished_at=now - datetime.timedelta(days=8)
        )
        RhNotificationEvent.objects.create(event_type="old", payload={}, delivery=old)
        recent = RhNotificationDelivery.objects.create(
            status=RhNotificationDelivery.Status.DONE, finished_at=now - datetime.timedelta(days=6)
        )

        send_rh_notifications_in_worker()

        self.assertEqual(list(RhNotificationDelivery.objects.values_list("id", flat=True)), [recent.id])
        self.assertFalse(RhNotificationEvent.objects.exists())

    def test_metrics_count_a_caught_send_error_as_failed(self):
        """Every way a batch can fail is recorded, although the task keeps its retry state and does not raise."""
        failures = {
            "enqueue": lambda: setattr(self.notify, "side_effect", KafkaError("broker unavailable")),
            "flush": lambda: setattr(
                self.producer.get_producer.return_value.flush, "side_effect", KafkaTimeoutError("flush timed out")
            ),
            "acknowledge": lambda: setattr(self.notify.return_value.get, "side_effect", KafkaError("rejected")),
        }
        for name, fail in failures.items():
            with self.subTest(name):
                RhNotificationDelivery.objects.all().delete()
                self.notify.reset_mock(side_effect=True)
                self.producer.reset_mock(side_effect=True)
                queue_settled_events("a")
                fail()

                self.assertEqual(recorded_outcomes(SEND_TASK), {"failed": 1})
                self.assertEqual(RhNotificationDelivery.objects.get().failed_attempts, 1)

    def test_metrics_do_not_count_the_retry_delay_as_success(self):
        """Runs that wait for the next retry are skipped, so they cannot hide a delivery that keeps failing."""
        queue_settled_events("a")
        self.notify.side_effect = KafkaError("broker unavailable")
        self.assertEqual(recorded_outcomes(SEND_TASK), {"failed": 1})
        self.assertEqual(recorded_outcomes(SEND_TASK), {"skipped": 1})

    def test_metrics_count_runs_without_work_as_skipped(self):
        """Runs stopped by a flag, the quiet window or the lock are not successes."""
        with self.subTest("disabled"), override_settings(NOTIFICATIONS_RH_ENABLED=False):
            self.assertEqual(recorded_outcomes(SEND_TASK), {"skipped": 1})
        with self.subTest("quiet window"), patch(QUIET_WINDOW, return_value=True):
            self.assertEqual(recorded_outcomes(SEND_TASK), {"skipped": 1})
        with self.subTest("lock held"), patch("management.tasks._try_rh_notifications_lock", return_value=False):
            self.assertEqual(recorded_outcomes(SEND_TASK), {"skipped": 1})
        with self.subTest("quiet window starts before the first send"):
            queue_settled_events("a")
            self.quiet.side_effect = [False, True]
            self.assertEqual(recorded_outcomes(SEND_TASK), {"skipped": 1})

    def test_metrics_count_idle_and_sending_runs_as_success(self):
        """An empty queue is healthy, and so is a sent batch."""
        self.assertEqual(recorded_outcomes(SEND_TASK), {"success": 1})
        queue_settled_events("a")
        self.assertEqual(recorded_outcomes(SEND_TASK), {"success": 1})
        self.assertEqual(len(self.sent_org_ids()), 5)


class RhNotificationsLockTests(IdentityRequest):
    """Test the advisory lock against a second database session."""

    def test_lock_excludes_other_sessions_until_the_transaction_ends(self):
        """While one transaction holds the lock, another session cannot take it."""
        default = connections["default"]
        other = type(default)(default.settings_dict.copy(), alias="default")
        try:
            with transaction.atomic():
                self.assertTrue(_try_rh_notifications_lock())
                with other.cursor() as cursor:
                    cursor.execute("SELECT pg_try_advisory_xact_lock(%s);", [RH_NOTIFICATIONS_LOCK_ID])
                    self.assertFalse(cursor.fetchone()[0])
        finally:
            other.close()


@override_settings(NOTIFICATIONS_ENABLED=True, NOTIFICATIONS_RH_ENABLED=True, NOTIFICATIONS_RH_SUMMARY_ENABLED=False)
class SendRhNotificationsKafkaMessageTests(IdentityRequest):
    """Test the Kafka messages the task produces, without mocking notify()."""

    def setUp(self):
        """Create one ready and one unready tenant."""
        super().setUp()
        Tenant.objects.exclude(tenant_name="public").delete()
        Tenant.objects.create(tenant_name="ready", org_id="ready", ready=True)
        Tenant.objects.create(tenant_name="unready", org_id="unready", ready=False)

        quiet = patch(QUIET_WINDOW, return_value=False)
        quiet.start()
        self.addCleanup(quiet.stop)

    @patch("core.kafka.RBACProducer.send_kafka_message_future")
    def test_ready_tenants_receive_the_full_message(self, send_kafka_message_future):
        """Each ready tenant gets the unchanged message envelope; public and unready tenants get nothing."""
        kafka_mock = copy_call_args(send_kafka_message_future)
        payload = {"username": "Red Hat", "name": "role", "uuid": "00000000-0000-0000-0000-000000000001"}
        RhNotificationEvent.objects.create(
            event_type="rh-new-role-available",
            payload={**payload, "rh_context": {"role": {"platform_default": True, "admin_default": True}}},
            created=timezone.now() - datetime.timedelta(seconds=RH_NOTIFICATIONS_SETTLE_SECONDS + 60),
        )

        send_rh_notifications_in_worker()

        kafka_mock.assert_called_once_with(
            settings.NOTIFICATIONS_TOPIC,
            {
                "bundle": "console",
                "application": "rbac",
                "event_type": "rh-new-role-available",
                "timestamp": ANY,
                "events": [{"metadata": {}, "payload": payload}],
                "org_id": "ready",
            },
            ANY,
        )

    @override_settings(NOTIFICATIONS_RH_SUMMARY_ENABLED=True)
    @patch("core.kafka.RBACProducer.send_kafka_message_future")
    def test_summary_kafka_payload_has_no_internal_context(self, send_kafka_message_future):
        """Summary Kafka envelopes contain only explicitly constructed public fields."""
        kafka_mock = copy_call_args(send_kafka_message_future)
        role = make_role("new", platform_default=True, admin_default=True)
        handle_system_role_change_notification(role, "created")
        RhNotificationEvent.objects.update(
            created=timezone.now() - datetime.timedelta(seconds=RH_NOTIFICATIONS_SETTLE_SECONDS + 60)
        )
        expected = build_rh_summary(list(RhNotificationEvent.objects.values("event_type", "payload")))
        self.assertTrue(expected["roles_created"][0]["admin_default"])
        send_rh_notifications_in_worker()
        kafka_mock.assert_called_once_with(
            settings.NOTIFICATIONS_TOPIC,
            {
                "bundle": "console",
                "application": "rbac",
                "event_type": "rh-roles-updated-summary",
                "timestamp": ANY,
                "events": [{"metadata": {}, "payload": expected}],
                "org_id": "ready",
            },
            ANY,
        )
        self.assertNotIn("rh_context", json.dumps(kafka_mock.call_args.args[1]))
        self.assertEqual(
            RhNotificationEvent.objects.get().payload["rh_context"],
            {"role": {"platform_default": True, "admin_default": True}},
        )

    @patch("core.kafka.RBACProducer.send_kafka_message_future")
    def test_all_legacy_wire_payloads_remain_unchanged_with_summary_disabled(self, send_kafka_message_future):
        """Legacy Kafka messages omit the stored role and group flags for all five event types."""
        kafka_mock = copy_call_args(send_kafka_message_future)
        role = make_role("role")
        group = make_role("group", platform_default=True, admin_default=True)
        group.uuid = str(uuid4())
        handle_system_role_change_notification(role, "created")
        handle_system_role_change_notification(make_role("platform", platform_default=True), "updated")
        handle_system_role_change_notification(make_role("admin", admin_default=True), "updated")
        handle_platform_group_role_change_notification(group, role, "added")
        handle_platform_group_role_change_notification(group, role, "removed")
        RhNotificationEvent.objects.update(
            created=timezone.now() - datetime.timedelta(seconds=RH_NOTIFICATIONS_SETTLE_SECONDS + 60)
        )
        send_rh_notifications_in_worker()
        role_payload = {"username": "Red Hat", "name": role.name, "uuid": str(role.uuid)}
        membership_payload = {
            "username": "Red Hat",
            "name": group.name,
            "uuid": str(group.uuid),
            "role": {"name": role.name, "uuid": str(role.uuid)},
        }
        self.assertCountEqual(
            [(c.args[1]["event_type"], c.args[1]["events"][0]["payload"]) for c in kafka_mock.call_args_list],
            [
                ("rh-new-role-available", role_payload),
                ("rh-platform-default-role-updated", {**role_payload, "name": "platform"}),
                ("rh-non-platform-default-role-updated", {**role_payload, "name": "admin"}),
                ("rh-new-role-added-to-default-access", membership_payload),
                ("rh-role-removed-from-default-access", membership_payload),
            ],
        )
        for kafka_call in kafka_mock.call_args_list:
            self.assertNotIn("rh_context", json.dumps(kafka_call.args[1]))
