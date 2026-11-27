# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""SIEM sinks receive the audit event in that product's format."""

from __future__ import annotations

import json
import socket

import httpx
import pytest

from app.config import AIWallConfig
from app.siem.formats import render_sink
from app.siem.forward import forward_audit_event

_EVENT = {
    "schema": "aiwall.audit.v1",
    "timestamp": "2026-11-27T14:00:00+00:00",
    "request_id": "req-siem-1",
    "decision": "block",
    "reason": "secret-detected",
    "provider": "openai",
    "model": "gpt-4o-mini",
}


def test_each_sink_uses_its_own_shape() -> None:
    _, loki = render_sink("loki", _EVENT)
    streams = json.loads(loki)["streams"]
    assert streams[0]["stream"]["job"] == "aiwall"
    assert json.loads(streams[0]["values"][0][1])["reason"] == "secret-detected"

    _, splunk = render_sink("splunk", _EVENT)
    assert json.loads(splunk)["sourcetype"] == "aiwall:audit"
    assert json.loads(splunk)["event"]["request_id"] == "req-siem-1"

    _, sentinel = render_sink("sentinel", _EVENT)
    assert json.loads(sentinel)[0]["schema"] == "aiwall.audit.v1"

    _, elastic = render_sink("elastic", _EVENT)
    assert json.loads(elastic)["decision"] == "block"

    _, syslog = render_sink("syslog", _EVENT)
    assert syslog.startswith(b"<134>1 ")
    assert b"secret-detected" in syslog


@pytest.mark.asyncio
async def test_http_sink_posts_the_rendered_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "hec-secret")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    config = AIWallConfig.model_validate(
        {
            "siem": [
                {
                    "name": "hec",
                    "type": "splunk",
                    "url": "https://splunk.example/services/collector",
                    "token_env": "SPLUNK_HEC_TOKEN",
                }
            ]
        }
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    sent = await forward_audit_event(config, _EVENT, client)
    await client.aclose()
    assert sent == 1
    assert seen[0].headers["authorization"] == "Splunk hec-secret"
    assert json.loads(seen[0].content)["sourcetype"] == "aiwall:audit"


@pytest.mark.asyncio
async def test_syslog_sink_delivers_a_datagram() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2.0)
    port = sock.getsockname()[1]
    config = AIWallConfig.model_validate(
        {"siem": [{"name": "local", "type": "syslog", "host": "127.0.0.1", "port": port}]}
    )
    try:
        sent = await forward_audit_event(config, _EVENT)
        packet, _addr = sock.recvfrom(65535)
    finally:
        sock.close()
    assert sent == 1
    assert b"req-siem-1" in packet
