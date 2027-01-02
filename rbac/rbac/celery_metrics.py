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
"""Prometheus metrics for Celery task runs."""

import enum
import time
from collections.abc import Iterable

from celery import current_task, states
from celery.signals import task_failure, task_postrun, task_prerun
from prometheus_client import Counter, Gauge, Histogram


class TaskOutcome(enum.StrEnum):
    """How a task run ended."""

    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"


celery_task_runs_total = Counter(
    "rbac_celery_task_runs_total",
    "Total number of finished Celery task runs",
    ["task", "status"],
)

celery_task_duration_seconds = Histogram(
    "rbac_celery_task_duration_seconds",
    "Time spent running a Celery task",
    ["task"],
    buckets=(0.1, 0.5, 1, 5, 10, 30, 60, 300, 900, 3600),
)

celery_task_last_success_timestamp_seconds = Gauge(
    "rbac_celery_task_last_success_timestamp_seconds",
    "Unix timestamp of the last successful run of a Celery task",
    ["task"],
    # The worker's child processes each keep their own value; the newest one is the right one.
    multiprocess_mode="max",
)


def report_task_outcome(outcome: TaskOutcome) -> None:
    """
    Set how the current task run is counted when it returns normally.

    Tasks that catch their own errors must call this, because Celery only sees that they returned. A raised exception
    always counts as failed. Outside a task this does nothing.
    """
    if current_task:
        current_task.request.rbac_outcome = outcome


def init_task_metrics(task_names: Iterable[str]) -> None:
    """Create the series at zero, so that the first run after a restart shows up as an increase."""
    for task_name in task_names:
        celery_task_duration_seconds.labels(task=task_name)
        for outcome in TaskOutcome:
            celery_task_runs_total.labels(task=task_name, status=outcome)


@task_prerun.connect
def _start_timer(task, **kwargs):
    task.request.rbac_started_at = time.monotonic()


@task_postrun.connect
def _record_finished_run(task, state, **kwargs):
    celery_task_duration_seconds.labels(task=task.name).observe(time.monotonic() - task.request.rbac_started_at)
    if state != states.SUCCESS:
        return  # _record_failed_run counts raised exceptions.

    outcome = getattr(task.request, "rbac_outcome", TaskOutcome.SUCCESS)
    celery_task_runs_total.labels(task=task.name, status=outcome).inc()
    if outcome == TaskOutcome.SUCCESS:
        celery_task_last_success_timestamp_seconds.labels(task=task.name).set_to_current_time()


@task_failure.connect
def _record_failed_run(sender, **kwargs):
    # Celery also sends this from the main worker process when a child process dies during a task.
    celery_task_runs_total.labels(task=sender.name, status=TaskOutcome.FAILED).inc()
