# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""A signed audit export fails verification after one changed byte."""

from __future__ import annotations

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.audit.writer import AuditEvent
from app.main import create_app
from app.reports.signature import sign_export, verify_export
from tests.conftest import write_test_config


def test_a_changed_byte_breaks_the_signature() -> None:
    body = b'{"schema":"aiwall.audit.v1","decision":"block"}\n'
    signature = sign_export(body, "export-secret")
    assert verify_export(body, signature, "export-secret") is True
    flipped = bytearray(body)
    flipped[0] = flipped[0] ^ 0x01
    assert verify_export(bytes(flipped), signature, "export-secret") is False
    assert verify_export(body, signature, "other-secret") is False


@pytest.mark.asyncio
async def test_export_sig_matches_the_jsonl_body(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_SKIP_DOTENV", "1")
    monkeypatch.setenv("AIWALL_EXPORT_SECRET", "export-secret")
    config_path = write_test_config(tmp_path)
    http_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200))
    )
    app = create_app(config_path=config_path, http_client=http_client, plugins=[])
    app.state.audit_writer.record(
        AuditEvent(
            request_id="sig-1",
            provider="openai",
            model="gpt-4o-mini",
            decision="block",
            reason="secret-detected",
            input_length=3,
            output_length=0,
            latency_ms=1.0,
        )
    )
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        exported = await client.get("/events/export.jsonl")
        signed = await client.get("/events/export.sig")
    await http_client.aclose()
    assert exported.status_code == 200
    assert signed.status_code == 200
    assert verify_export(exported.content, signed.content, "export-secret") is True
