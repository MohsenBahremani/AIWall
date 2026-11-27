# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""The compliance page reports a control only when the config turns it on."""

from __future__ import annotations

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.compliance.matrix import coverage
from app.config import AIWallConfig
from app.main import create_app
from tests.conftest import write_test_config


def test_secret_control_follows_the_secret_policy() -> None:
    idle = coverage(AIWallConfig())
    secrets = next(row for row in idle if row.control_id == "secrets")
    assert secrets.active is False
    assert secrets.frameworks["OWASP LLM"] == "LLM06"

    armed = coverage(
        AIWallConfig.model_validate(
            {
                "policies": [
                    {"name": "block-secrets", "when": "input.contains_secret", "action": "block"}
                ]
            }
        )
    )
    secrets = next(row for row in armed if row.control_id == "secrets")
    assert secrets.active is True
    assert next(row for row in armed if row.control_id == "audit").active is True


@pytest.mark.asyncio
async def test_compliance_page_lists_the_frameworks(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_SKIP_DOTENV", "1")
    config_path = write_test_config(
        tmp_path,
        """  - name: block-secrets
    when: input.contains_secret
    action: block""",
    )
    http_client = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200)))
    app = create_app(config_path=config_path, http_client=http_client, plugins=[])
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/compliance")
    await http_client.aclose()
    assert response.status_code == 200
    assert "OWASP LLM" in response.text
    assert "ISO 27001" in response.text
    assert "In place" in response.text
    assert "LLM06" in response.text
