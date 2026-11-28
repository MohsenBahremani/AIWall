# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Score recent decisions by user, app, provider, and model.

A block adds 8. A warning adds 3. Secret, key, injection, jailbreak, and
DLP reasons add their own weight. The total is capped at 100.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

_REASON_WEIGHT = {
    "secret-detected": 25,
    "private-key-detected": 25,
    "output-secret-detected": 25,
    "injection-detected": 20,
    "jailbreak-detected": 20,
    "dlp-detected": 20,
    "dangerous-shell-command": 20,
    "extraction-rate": 12,
}
_SHELL_RISK = re.compile(r"^shell risk \d+ \([a-z]+\)$")


class ScoredEvent(Protocol):
    decision: str
    reason: str | None


@dataclass(frozen=True)
class RiskRow:
    key: str
    score: int
    events: int


def event_points(event: ScoredEvent) -> int:
    total = 0
    if event.decision == "block":
        total += 8
    elif event.decision == "warn":
        total += 3
    reason = event.reason or ""
    total += _REASON_WEIGHT.get(reason, 0)
    if _SHELL_RISK.fullmatch(reason):
        total += 15
    return total


def score_groups(
    events: Sequence[ScoredEvent],
    key_of: Callable[[ScoredEvent], str | None],
) -> tuple[RiskRow, ...]:
    totals: dict[str, list[int]] = {}
    for event in events:
        key = (key_of(event) or "").strip() or "(none)"
        bucket = totals.setdefault(key, [0, 0])
        bucket[0] += event_points(event)
        bucket[1] += 1
    rows = [
        RiskRow(key=key, score=min(100, points), events=count)
        for key, (points, count) in totals.items()
    ]
    rows.sort(key=lambda row: (-row.score, row.key))
    return tuple(rows)
