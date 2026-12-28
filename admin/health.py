"""Asks the public site how it is.  One request, and nothing in the answer is trusted."""

from __future__ import annotations

import http.client
import json
import time
from typing import Any, Optional
from urllib.parse import urlsplit

from backend.utils.logger import describe_exception, get_logger
from config.settings import settings

log = get_logger(__name__)

TIMEOUT_SECONDS = 2.0
MAX_BYTES = 10_000
MAX_VERSION = 40
STATUSES = ("ok", "degraded", "error")

_UNKNOWN = {"reachable": False, "status": None, "database": False, "link_model_version": None,
            "link_model_fallback": False, "link_rules_version": None, "link_rules_failed": False}


def _ask() -> Optional[bytes]:
    """
    http.client follows no redirect and knows no proxy from the environment.  An answer that
    comes in drops is given up as well.
    """
    parts = urlsplit(settings.site_origin)
    kind = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    until = time.monotonic() + TIMEOUT_SECONDS
    connection = kind(parts.hostname, parts.port, timeout=TIMEOUT_SECONDS)
    try:
        connection.request("GET", "/api/v1/health", headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status not in (200, 503):
            return None
        data = b""
        while part := response.read1(MAX_BYTES):
            data += part
            if len(data) > MAX_BYTES or time.monotonic() > until:
                return None
        return data
    finally:
        connection.close()


def _version(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not 0 < len(value) <= MAX_VERSION:
        raise ValueError("Not a version.")
    return value


def _flag(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("Not true or false.")
    return value


def read_health() -> dict[str, Any]:
    try:
        data = _ask()
        if data is None:
            return dict(_UNKNOWN)
        answer = json.loads(data)
        if answer["status"] not in STATUSES:
            return dict(_UNKNOWN)
        return {"reachable": True, "status": answer["status"], "database": _flag(answer["database"]),
                "link_model_version": _version(answer["link_model_version"]),
                "link_model_fallback": _flag(answer["link_model_fallback"]),
                "link_rules_version": _version(answer["link_rules_version"]),
                "link_rules_failed": _flag(answer["link_rules_failed"])}
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, RecursionError) as exc:
        log.warning("The public site gave no usable answer: %s", describe_exception(exc))
        return dict(_UNKNOWN)
