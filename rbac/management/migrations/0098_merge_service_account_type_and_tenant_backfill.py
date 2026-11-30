from django.db import migrations


class Migration(migrations.Migration):
    """Join the two 0097 migrations into a single leaf.

    0097_principal_service_account_type (this branch) and 0097_tenant_backfill_progress (master) were
    written independently against 0096_rh_notification_queue, leaving the management graph with two leaf
    nodes, which Django refuses to migrate.

    No operations: both schema changes already live in their own migrations and are untouched. This only
    reconnects the history.
    """

    dependencies = [
        ("management", "0097_principal_service_account_type"),
        ("management", "0097_tenant_backfill_progress"),
    ]

    operations = []
