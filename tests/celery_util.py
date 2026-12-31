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
"""Helpers for testing the outcome that a Celery task records in its metrics."""

from celery import current_app
from prometheus_client import REGISTRY

from rbac.celery_metrics import TaskOutcome


def runs_by_outcome(task_name):
    """Return the recorded number of runs of a task for every outcome."""
    return {
        outcome.value: REGISTRY.get_sample_value(
            "rbac_celery_task_runs_total", {"task": task_name, "status": outcome.value}
        )
        or 0
        for outcome in TaskOutcome
    }


def recorded_outcomes(task_name, *args, **kwargs):
    """
    Run a registered task in this process and return the outcomes it added to the metrics.

    Unlike a direct function call, apply() also sends the task signals that the metrics rely on.
    """
    before = runs_by_outcome(task_name)
    current_app.tasks[task_name].apply(args=args, kwargs=kwargs)
    after = runs_by_outcome(task_name)
    return {outcome: after[outcome] - before[outcome] for outcome in after if after[outcome] != before[outcome]}
