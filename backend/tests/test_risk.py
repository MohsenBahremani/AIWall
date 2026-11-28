# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Risk scores add up by user, app, provider, and model."""

from __future__ import annotations

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.audit.writer import AuditEvent
from app.main import create_app
from app.risk.score import score_groups
from tests.conftest import write_test_config


class _Event:
    def __init__(self, **fields: object) -> None:
        self.decision = fields["decision"]
        self.reason = fields["reason"]
        self.user_id = fields.get("user_id")


def test_a_secret_block_scores_higher_than_an_allow() -> None:
    events = [
        _Event(decision="block", reason="secret-detected", user_id="ada"),
        _Event(decision="allow", reason="proxied", user_id="ada"),
        _Event(decision="allow", reason="proxied", user_id="bob"),
    ]
    rows = score_groups(events, lambda event: event.user_id)
    assert rows[0].key == "ada"
    assert rows[0].score == 33
    assert rows[1].key == "bob"
    assert rows[1].score == 0


@pytest.mark.asyncio
async def test_risk_page_shows_the_user_score(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_SKIP_DOTENV", "1")
    config_path = write_test_config(tmp_path)
    http_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200))
    )
    app = create_app(config_path=config_path, http_client=http_client, plugins=[])
    app.state.audit_writer.record(
        AuditEvent(
            request_id="risk-1",
            user_id="ada",
            provider="openai",
            model="gpt-4o-mini",
            decision="block",
            reason="secret-detected",
            input_length=4,
            output_length=0,
            latency_ms=1.0,
        )
    )
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/risk")
    await http_client.aclose()
    assert response.status_code == 200
    assert "ada" in response.text
    assert ">33<" in response.text
