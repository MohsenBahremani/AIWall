# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Dev, staging, and prod each load their own overlay."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import load_config
from tests.conftest import write_test_config


def test_dev_overlay_replaces_policies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_ENV", "dev")
    config_path = write_test_config(
        tmp_path,
        """  - name: prod-only
    when: input.length > 10
    action: block""",
    )
    config_path.with_name("aiwall.dev.yaml").write_text(
        "policies:\n  - name: dev-only\n    when: input.length > 1\n    action: block\n",
        encoding="utf-8",
    )
    config = load_config(config_path)
    names = [policy.name for policy in config.policies]
    assert config.environment == "dev"
    assert "dev-only" in names
    assert "prod-only" not in names


def test_staging_without_a_file_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_ENV", "staging")
    config_path = write_test_config(tmp_path)
    with pytest.raises(ValueError, match="aiwall.staging.yaml"):
        load_config(config_path)


def test_unknown_environment_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIWALL_ENV", "lab")
    config_path = write_test_config(tmp_path)
    with pytest.raises(ValueError, match="AIWALL_ENV"):
        load_config(config_path)
