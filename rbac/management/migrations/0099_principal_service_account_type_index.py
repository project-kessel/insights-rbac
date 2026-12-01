from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models
from django.db.models import Q


class Migration(migrations.Migration):
    # Non-atomic so AddIndexConcurrently can run outside a transaction: a plain CREATE INDEX inside one
    # would hold a lock on management_principal, which lives on the request path.
    atomic = False

    dependencies = [
        ("management", "0098_merge_service_account_type_and_tenant_backfill"),
    ]

    operations = [
        # Partial on purpose: only service access token rows are non-NULL, so the index stays the size of
        # the SAT population rather than the principal population. Serves the V2 service_account_type
        # filters, whose pagination COUNT otherwise falls back to a scan of the tenant's principals
        # (~15ms measured on a 200k-principal tenant).
        AddIndexConcurrently(
            model_name="principal",
            index=models.Index(
                condition=Q(service_account_type__isnull=False),
                fields=["tenant", "service_account_type"],
                name="principal_sat_type_partial_idx",
            ),
        ),
    ]
