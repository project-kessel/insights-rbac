"""Shared Sentry SDK configuration for GlitchTip."""

import logging

import sentry_sdk
from sentry_sdk.integrations.logging import LoggingIntegration

from .sentry_kafka_filter import _filter_kafka_benign_events

_NETWORK_PII_TERMS = ["forwarded", "-ip", "remote-", "via", "-user"]

# Sensitive field names carried over from the SDK 2.x scrubber.
_SENSITIVE_EVENT_KEYS = {
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "auth",
    "credentials",
    "mysql_pwd",
    "privatekey",
    "private_key",
    "token",
    "session",
    "csrftoken",
    "sessionid",
    "x_csrftoken",
    "set_cookie",
    "cookie",
    "authorization",
    "proxy-authorization",
    "x_api_key",
    "aiohttp_session",
    "connect.sid",
    "csrf_token",
    "csrf",
    "_csrf",
    "_csrf_token",
    "phpsessid",
    "_session",
    "symfony",
    "user_session",
    "_xsrf",
    "xsrf-token",
    "x_forwarded_for",
    "x_real_ip",
    "ip_address",
    "remote_addr",
}


def _normalize_key(key):
    return key.lower().replace("-", "_")


_NORMALIZED_SENSITIVE_KEYS = {_normalize_key(key) for key in _SENSITIVE_EVENT_KEYS}


def _container_repr(value):
    # At the SDK depth limit, repr would turn nested keys into text that the event scrubber can't inspect.
    if isinstance(value, (dict, list, tuple)):
        return "[Filtered]"
    return None


def _scrub_event_fields(fields):
    if isinstance(fields, dict):
        for key, value in fields.items():
            if isinstance(key, str) and _normalize_key(key) in _NORMALIZED_SENSITIVE_KEYS:
                fields[key] = "[Filtered]"
            else:
                _scrub_event_fields(value)
    elif isinstance(fields, list):
        for value in fields:
            _scrub_event_fields(value)


def _before_send(event, hint):
    """Keep the v2 structured-data scrubbing and Kafka noise filter."""
    _scrub_event_fields(event.get("extra"))
    for breadcrumb in event.get("breadcrumbs", {}).get("values", []):
        _scrub_event_fields(breadcrumb.get("data"))
    user = event.get("user")
    if isinstance(user, dict):
        user.pop("ip_address", None)
        _scrub_event_fields(user)
    return _filter_kafka_benign_events(event, hint)


def initialize_glitchtip(dsn, *, integrations=(), environment=None, release=None):
    """Initialize GlitchTip with RBAC's logging and data collection settings."""
    sentry_sdk.init(
        dsn=dsn,
        integrations=[
            *integrations,
            LoggingIntegration(breadcrumb_level=logging.INFO, event_level=logging.ERROR, level=None),
        ],
        environment=environment,
        release=release,
        attach_stacktrace=False,
        custom_repr=_container_repr,
        data_collection={
            "user_info": False,
            "http_bodies": [],
            "cookies": {"mode": "off"},
            "http_headers": {"request": {"mode": "denylist", "terms": _NETWORK_PII_TERMS}},
            "url_query_params": {"mode": "denylist", "terms": _NETWORK_PII_TERMS},
            "graphql": {"document": False, "variables": False},
            "gen_ai": {"inputs": False, "outputs": False},
            "mcp": {"inputs": False, "outputs": False},
            "database_query_data": False,
            "queues": False,
            "stack_frame_variables": {
                "mode": "denylist",
                "terms": sorted(_SENSITIVE_EVENT_KEYS),
            },
        },
        before_send=_before_send,
    )
