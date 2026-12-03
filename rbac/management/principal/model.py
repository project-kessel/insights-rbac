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

"""Model for principal management."""

from typing import Optional
from uuid import uuid4

from django.conf import settings
from django.db import models
from django.db.models import Q

from api.models import TenantAwareModel

SERVICE_ACCOUNT_USERNAME_FORMAT = "service-account-{clientId}"


class Principal(TenantAwareModel):
    """A principal."""

    class Types(models.TextChoices):
        USER = "user", "User"
        SERVICE_ACCOUNT = "service-account", "Service Account"

    @staticmethod
    def user_id_to_principal_resource_id(user_id: str) -> str:
        """Convert a user ID to a principal resource ID suitable for use in the Kessel access graph."""
        domain = settings.PRINCIPAL_USER_DOMAIN
        return f"{domain}/{user_id}"

    uuid = models.UUIDField(default=uuid4, editable=False, unique=True, null=False)
    username = models.CharField(max_length=150)
    cross_account = models.BooleanField(default=False)
    type = models.CharField(null=False, default=Types.USER, choices=Types.choices, max_length=20, db_index=True)
    service_account_id = models.CharField(max_length=255, null=True, db_index=True)
    user_id = models.CharField(max_length=256, null=True, db_index=True)
    # Sub-kind of a service account, as reported by IT's "type" attribute: "service_access_token", or NULL.
    # A separate flag rather than a new Types value, following the cross_account precedent, so that
    # type="service-account" keeps matching every service account and no existing filter changes meaning.
    #
    # NULL means "not learned from IT yet", which is NOT the same as "IT says this is an ordinary service
    # account" -- per CIAM-ADR-00090 an ordinary organization service account "has neither attribute", and
    # get, list and search "omit them for an ordinary service account", so that case is also NULL here. The
    # two are indistinguishable in this column by design: a principal can be created from a username alone
    # (management.utils.get_principal) with no IT payload to read, so nulls keep appearing and are
    # reconciled out of band.
    #
    # Stored verbatim rather than as choices. CIAM-12576 calls "service_access_token" the *current* set of
    # values, so an unrecognised value must round-trip rather than fail a write. CIAM-ADR-00094 does define
    # a closed set, but for CRA's /v1/authentication principal type -- a different API that RBAC does not
    # consume -- so it is not a reason to tighten this column to choices.
    #
    # Indexed for the V2 list filters by a *partial* index (see Meta.indexes): only service access token rows
    # are non-NULL, so the index stays the size of the SAT population rather than the principal population,
    # and a plain b-tree over one value or NULL would be a poor fit. Measured on a 200k-principal tenant: the
    # data pages ride the (username, tenant) unique index either way, but the pagination COUNT cannot -- it
    # fell back to a ~15ms scan of the tenant's principals, which the partial index takes to ~0.1ms. Built
    # with AddIndexConcurrently in its own non-atomic migration so no lock is held on this request-path
    # table.
    service_account_type = models.CharField(max_length=64, null=True)

    def principal_resource_id(self) -> Optional[str]:
        """Return the principal resource ID suitable for use in the Kessel access graph."""
        if self.user_id is None:
            return None
        return Principal.user_id_to_principal_resource_id(self.user_id)

    def save(self, *args, **kwargs):
        """Override save to only store lower case username."""
        self.username = self.username.lower()
        super(Principal, self).save(*args, **kwargs)

    class Meta:
        ordering = ["username"]
        constraints = [
            models.UniqueConstraint(fields=["username", "tenant"], name="unique principal username per tenant"),
            models.UniqueConstraint(fields=["user_id"], name="management_principal_user_id_key"),
        ]
        indexes = [
            # Partial by design: only service access token rows are non-NULL, so this stays the size of the
            # SAT population instead of the principal population.
            models.Index(
                fields=["tenant", "service_account_type"],
                name="principal_sat_type_partial_idx",
                condition=Q(service_account_type__isnull=False),
            ),
        ]
