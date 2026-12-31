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
"""Test the Prometheus metrics of Celery task runs."""

from unittest.mock import patch

from billiard.exceptions import WorkerLostError
from celery import shared_task
from celery.signals import task_failure
from django.test import SimpleTestCase
from prometheus_client import REGISTRY
from tests.celery_util import recorded_outcomes, runs_by_outcome

from rbac.celery import app, start_metrics_server
from rbac.celery_metrics import (
    TaskOutcome,
    celery_task_duration_seconds,
    celery_task_last_success_timestamp_seconds,
    celery_task_runs_total,
    report_task_outcome,
)

TASK = "tests.metrics_probe"


@shared_task(name=TASK)
def metrics_probe(outcome=None, error=None):
    """Finish in the requested way."""
    if outcome:
        report_task_outcome(outcome)
    if error:
        raise ValueError(error)


class CeleryTaskMetricsTests(SimpleTestCase):
    """Test what each way of finishing a task records."""

    def last_success(self):
        """Return the recorded time of the last successful run."""
        return REGISTRY.get_sample_value("rbac_celery_task_last_success_timestamp_seconds", {"task": TASK})

    def test_success_updates_the_last_success_time(self):
        """A task that returns normally counts as one success."""
        celery_task_last_success_timestamp_seconds.labels(task=TASK).set(1)

        with patch("prometheus_client.metrics.time.time", return_value=1234.5):
            self.assertEqual(recorded_outcomes(TASK), {"success": 1})

        self.assertEqual(self.last_success(), 1234.5)

    def test_other_outcomes_keep_the_last_success_time(self):
        """Failed and skipped runs count once and do not look like a success."""
        cases = {
            "raised error": ({"error": "boom"}, {"failed": 1}),
            "caught error": ({"outcome": TaskOutcome.FAILED}, {"failed": 1}),
            "caught error, then raised error": ({"outcome": TaskOutcome.FAILED, "error": "boom"}, {"failed": 1}),
            "skipped": ({"outcome": TaskOutcome.SKIPPED}, {"skipped": 1}),
            "skipped, then raised error": ({"outcome": TaskOutcome.SKIPPED, "error": "boom"}, {"failed": 1}),
        }
        for name, (kwargs, expected) in cases.items():
            with self.subTest(name):
                celery_task_last_success_timestamp_seconds.labels(task=TASK).set(1)
                self.assertEqual(recorded_outcomes(TASK, **kwargs), expected)
                self.assertEqual(self.last_success(), 1)

    def test_outcome_does_not_carry_over_to_the_next_run(self):
        """A reported outcome belongs to one run only."""
        self.assertEqual(recorded_outcomes(TASK, outcome=TaskOutcome.FAILED), {"failed": 1})
        self.assertEqual(recorded_outcomes(TASK), {"success": 1})

    def test_duration_is_recorded_for_every_run(self):
        """Successful and failed runs both add a duration."""

        def count():
            return REGISTRY.get_sample_value("rbac_celery_task_duration_seconds_count", {"task": TASK}) or 0

        before = count()
        recorded_outcomes(TASK)
        recorded_outcomes(TASK, error="boom")
        self.assertEqual(count() - before, 2)

    def test_lost_worker_process_counts_as_failed(self):
        """The main worker process reports the failure when a child process dies during a task."""
        before = runs_by_outcome(TASK)
        task_failure.send(sender=app.tasks[TASK], task_id="1", exception=WorkerLostError())
        self.assertEqual(runs_by_outcome(TASK)["failed"] - before["failed"], 1)

    def test_reporting_outside_a_task_does_nothing(self):
        """Code shared with a task can also run without one."""
        report_task_outcome(TaskOutcome.FAILED)
        self.assertEqual(recorded_outcomes(TASK), {"success": 1})


class StartMetricsServerTests(SimpleTestCase):
    """Test the metrics that exist before any task has run."""

    @patch("rbac.celery.start_http_server")
    @patch("rbac.celery.multiprocess.MultiProcessCollector")
    def test_every_task_starts_at_zero(self, _collector, start_http_server):
        """Every task has all its series, so its first run after a restart is a visible increase."""
        celery_task_runs_total.clear()
        celery_task_duration_seconds.clear()

        start_metrics_server()

        start_http_server.assert_called_once()
        for task in (
            "api.tasks.cross_account_cleanup",  # scheduled
            "management.tasks.run_disaster_recovery_reconcile",  # started by hand
        ):
            with self.subTest(task=task, metric="duration"):
                self.assertEqual(
                    REGISTRY.get_sample_value("rbac_celery_task_duration_seconds_count", {"task": task}), 0
                )
            for outcome in ("success", "failed", "skipped"):
                with self.subTest(task=task, outcome=outcome):
                    self.assertEqual(
                        REGISTRY.get_sample_value("rbac_celery_task_runs_total", {"task": task, "status": outcome}), 0
                    )
