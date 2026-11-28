# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""A DLP rule blocks the sensitive value it names."""

from __future__ import annotations

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from app.config import AIWallConfig
from app.dlp.scan import scan_dlp
from app.main import create_app
from tests.conftest import write_test_config


def test_builtins_match_only_their_own_shape() -> None:
    rules = AIWallConfig.model_validate(
        {
            "dlp": {
                "rules": [
                    {"name": "mail", "builtin": "email"},
                    {"name": "ssn", "builtin": "us-ssn"},
                    {"name": "cards", "builtin": "credit-card"},
                ]
            }
        }
    ).dlp.rules
    body = b'{"messages":[{"role":"user","content":"reach me at ada@acme.test"}]}'
    assert [hit.name for hit in scan_dlp(body, rules)] == ["mail"]
    ssn = b'{"messages":[{"role":"user","content":"ssn 123-45-6789"}]}'
    assert [hit.name for hit in scan_dlp(ssn, rules)] == ["ssn"]
    assert scan_dlp(b'{"messages":[{"role":"user","content":"000-12-3456"}]}', rules) == ()
    card = b'{"messages":[{"role":"user","content":"card 4242424242424242"}]}'
    assert [hit.name for hit in scan_dlp(card, rules)] == ["cards"]


def test_a_rule_needs_one_matcher() -> None:
    with pytest.raises(ValidationError):
        AIWallConfig.model_validate(
            {"dlp": {"rules": [{"name": "both", "builtin": "email", "pattern": "x"}]}}
        )


@pytest.mark.asyncio
async def test_email_rule_blocks_the_request(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_SKIP_DOTENV", "1")
    config_path = write_test_config(
        tmp_path,
        extra_yaml="""
dlp:
  rules:
    - name: emails
      builtin: email
      action: block
""",
    )
    http_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": True}))
    )
    app = create_app(config_path=config_path, http_client=http_client, plugins=[])
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "mail ada@acme.test"}],
            },
        )
    await http_client.aclose()
    assert response.status_code == 403
    assert response.json()["error"]["policy"] == "emails"
    rows = app.state.audit_writer.list_recent(limit=1)
    assert rows[0].reason == "dlp-detected"
