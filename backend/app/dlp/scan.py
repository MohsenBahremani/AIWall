# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Match configured sensitive-data rules against request text."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from app.config import DlpRuleConfig

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_SSN = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CARD = re.compile(r"(?:\d[ -]?){13,19}")


@dataclass(frozen=True)
class DlpHit:
    name: str
    action: str


def text_for_dlp(body: bytes) -> str:
    if not body:
        return ""
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return body.decode("utf-8", errors="replace")
    messages = payload.get("messages") if isinstance(payload, dict) else None
    if not isinstance(messages, list):
        return body.decode("utf-8", errors="replace")
    parts: list[str] = []
    for message in messages:
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            parts.append(message["content"])
    return "\n".join(parts) if parts else body.decode("utf-8", errors="replace")


def scan_dlp(body: bytes, rules: list[DlpRuleConfig]) -> tuple[DlpHit, ...]:
    text = text_for_dlp(body)
    if not text or not rules:
        return ()
    hits: list[DlpHit] = []
    for rule in rules:
        if _matches(rule, text):
            hits.append(DlpHit(name=rule.name, action=rule.action))
    return tuple(hits)


def _matches(rule: DlpRuleConfig, text: str) -> bool:
    if rule.builtin == "email":
        return _EMAIL.search(text) is not None
    if rule.builtin == "us-ssn":
        return _SSN.search(text) is not None
    if rule.builtin == "credit-card":
        return _has_luhn_card(text)
    if rule.pattern:
        return re.search(rule.pattern, text) is not None
    return False


def _has_luhn_card(text: str) -> bool:
    for match in _CARD.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            return True
    return False


def _luhn(digits: str) -> bool:
    total = 0
    reverse = digits[::-1]
    for index, char in enumerate(reverse):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0 and int(digits) > 0
