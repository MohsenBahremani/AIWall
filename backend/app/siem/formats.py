# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Render one audit event in the shape each SIEM expects."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any


def audit_line(event: dict[str, Any]) -> str:
    return json.dumps(event, separators=(",", ":"), sort_keys=True)


def _loki_ns(event: dict[str, Any]) -> str:
    raw = event.get("timestamp")
    if isinstance(raw, str) and raw:
        text = raw.replace("Z", "+00:00")
        try:
            when = datetime.fromisoformat(text)
        except ValueError:
            when = datetime.now(UTC)
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
    else:
        when = datetime.now(UTC)
    return str(int(when.timestamp() * 1_000_000_000))


def render_sink(kind: str, event: dict[str, Any]) -> tuple[dict[str, str], bytes]:
    """Return HTTP headers and the body for this sink. Syslog uses the body only."""
    line = audit_line(event)
    if kind == "loki":
        payload = {
            "streams": [
                {
                    "stream": {"job": "aiwall", "source": "aiwall"},
                    "values": [[_loki_ns(event), line]],
                }
            ]
        }
        return {"Content-Type": "application/json"}, _dumps(payload)
    if kind == "splunk":
        payload = {"sourcetype": "aiwall:audit", "event": event}
        return {"Content-Type": "application/json"}, _dumps(payload)
    if kind == "sentinel":
        return {"Content-Type": "application/json", "Log-Type": "AIWall"}, _dumps([event])
    if kind == "syslog":
        stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        message = f"<134>1 {stamp} aiwall aiwall - - - {line}"
        return {}, message.encode()
    # elastic and generic http both take the audit object itself
    return {"Content-Type": "application/json"}, line.encode()


def _dumps(payload: object) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
