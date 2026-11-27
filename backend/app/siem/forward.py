# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Deliver a rendered audit event. Failures stay off the request result."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
from typing import Any

import httpx

from app.config import AIWallConfig
from app.siem.formats import render_sink

logger = logging.getLogger(__name__)


def schedule_forward(config: AIWallConfig, event: dict[str, Any]) -> None:
    if not any(sink.enabled for sink in config.siem):
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task = loop.create_task(forward_audit_event(config, event))
    task.add_done_callback(_log_task_error)


async def forward_audit_event(
    config: AIWallConfig,
    event: dict[str, Any],
    client: httpx.AsyncClient | None = None,
) -> int:
    own_client = client is None
    if client is None:
        client = httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=2.0))
    sent = 0
    try:
        for sink in config.siem:
            if not sink.enabled:
                continue
            headers, body = render_sink(sink.type, event)
            if sink.type == "syslog":
                _send_syslog(sink.host, sink.port, body)
                sent += 1
                continue
            if not sink.url:
                continue
            _apply_token(headers, sink.type, sink.token_env)
            response = await client.post(sink.url, content=body, headers=headers)
            response.raise_for_status()
            sent += 1
    finally:
        if own_client:
            await client.aclose()
    return sent


def _apply_token(headers: dict[str, str], kind: str, token_env: str | None) -> None:
    if not token_env:
        return
    token = os.environ.get(token_env, "").strip()
    if not token:
        return
    if kind == "splunk":
        headers["Authorization"] = f"Splunk {token}"
    else:
        headers["Authorization"] = f"Bearer {token}"


def _send_syslog(host: str, port: int, body: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.0)
        sock.sendto(body, (host, port))


def _log_task_error(task: asyncio.Task[int]) -> None:
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        logger.warning("SIEM forward failed: %s", error)
