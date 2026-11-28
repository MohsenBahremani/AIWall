# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Load policy documents that live in the repository next to the config."""

from __future__ import annotations

from pathlib import Path

import yaml

from app.config import PolicyConfig


def load_policy_document(path: Path) -> list[PolicyConfig]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if isinstance(raw, dict):
        items = raw.get("policies")
    else:
        items = raw
    if not isinstance(items, list):
        raise ValueError(f"{path.name} must contain a policies list")
    policies = [PolicyConfig.model_validate(item) for item in items]
    names = [policy.name for policy in policies]
    if len(names) != len(set(names)):
        raise ValueError(f"{path.name} repeats a policy name")
    return policies


def resolve_policy_file(config_dir: Path, name: str) -> Path:
    root = config_dir.resolve()
    path = (root / name).resolve()
    if path != root and root not in path.parents:
        raise ValueError(f"policy file {name!r} must stay inside the config directory")
    if not path.is_file():
        raise ValueError(f"policy file not found: {name}")
    return path


def merge_policy_files(
    config_dir: Path,
    names: list[str],
    policies: list[PolicyConfig],
) -> list[PolicyConfig]:
    """File policies override an inline policy of the same name."""
    merged = list(policies)
    index = {policy.name: position for position, policy in enumerate(merged)}
    for name in names:
        for policy in load_policy_document(resolve_policy_file(config_dir, name)):
            if policy.name in index:
                merged[index[policy.name]] = policy
            else:
                index[policy.name] = len(merged)
                merged.append(policy)
    return merged
