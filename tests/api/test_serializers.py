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
"""Test the API serializers module."""

import binascii
import json
import logging
from base64 import b64encode
from unittest.mock import Mock

from django.test import SimpleTestCase

from api.serializers import extract_header
from rbac.logging_filters import RequestContextFilter
from rbac.request_context import request_id_var
from tests.logging_util import enable_logging


class SerializersTest(SimpleTestCase):
    """Tests against the serializer functions."""

    def setUp(self):
        """Prepare synthetic identity data and enable captured warnings."""
        super().setUp()
        self.identity = {
            "identity": {
                "org_id": "synthetic-org-53359",
                "user": {
                    "username": "synthetic-user-53359",
                    "email": "synthetic-email-53359@example.test",
                    "token": "synthetic-token-53359",
                },
            }
        }
        self.request = Mock()
        self.request.META = {}
        self.enterContext(enable_logging())
        request_token = request_id_var.set("decode-request-53359")
        self.addCleanup(request_id_var.reset, request_token)
        logger = logging.getLogger("api.serializers")
        context_filter = RequestContextFilter()
        logger.addFilter(context_filter)
        self.addCleanup(logger.removeFilter, context_filter)

    def _assert_safe_warning(self, captured, original_header):
        self.assertEqual(len(captured.records), 1)
        record = captured.records[0]
        self.assertEqual(record.levelno, logging.WARNING)
        self.assertEqual(record.getMessage(), "Could not decode identity header; retrying with Base64 padding.")
        self.assertEqual(record.args, ())
        self.assertIsNone(record.exc_info)
        self.assertEqual(record.request_id, "decode-request-53359")
        logged = "\n".join(captured.output)
        for sensitive_value in (
            original_header,
            original_header + "=" * (-len(original_header) % 4),
            json.dumps(self.identity),
            self.identity["identity"]["org_id"],
            *self.identity["identity"]["user"].values(),
            "syntheticInvalidHeader53359",
            "synthetic-invalid-json-53359",
        ):
            self.assertNotIn(sensitive_value, logged)

    def test_extract_valid_header(self):
        """Decode a valid header without warnings or changes to the encoding."""
        encoded = b64encode(json.dumps(self.identity).encode()).decode()
        self.request.META = {"header1": encoded}
        with self.assertNoLogs("api.serializers", level="WARNING"):
            self.assertEqual(extract_header(self.request, "header1"), (encoded, self.identity))

    def test_handle_bad_padding(self):
        """Recover missing padding without logging identity data."""
        for whitespace in (" ", "  "):
            with self.subTest(whitespace=whitespace):
                encoded = b64encode((json.dumps(self.identity) + whitespace).encode()).decode()
                self.assertTrue(encoded.endswith("="))
                original_header = encoded.rstrip("=")
                self.request.META = {"header1": original_header}
                with self.assertLogs("api.serializers", level="WARNING") as captured:
                    result = extract_header(self.request, "header1")
                self.assertEqual(result, (encoded, self.identity))
                self._assert_safe_warning(captured, original_header)

    def test_invalid_base64_still_raises(self):
        """Preserve decode failure after the retry and keep the warning static."""
        original_header = "syntheticInvalidHeader53359XX"
        self.request.META = {"header1": original_header}
        with self.assertLogs("api.serializers", level="WARNING") as captured:
            with self.assertRaises(binascii.Error):
                extract_header(self.request, "header1")
        self._assert_safe_warning(captured, original_header)

    def test_invalid_json_still_raises(self):
        """Preserve invalid JSON errors with and without a padding retry."""
        encoded = b64encode(b"synthetic-invalid-json-53359").decode()
        for original_header in (encoded, encoded.rstrip("=")):
            with self.subTest(header=original_header):
                self.request.META = {"header1": original_header}
                if original_header == encoded:
                    with self.assertNoLogs("api.serializers", level="WARNING"):
                        with self.assertRaises(json.JSONDecodeError):
                            extract_header(self.request, "header1")
                else:
                    with self.assertLogs("api.serializers", level="WARNING") as captured:
                        with self.assertRaises(json.JSONDecodeError):
                            extract_header(self.request, "header1")
                    self._assert_safe_warning(captured, original_header)

    def test_missing_header_still_raises(self):
        """Preserve the missing header error without a decode warning."""
        with self.assertNoLogs("api.serializers", level="WARNING"):
            with self.assertRaises(KeyError):
                extract_header(self.request, "header1")
