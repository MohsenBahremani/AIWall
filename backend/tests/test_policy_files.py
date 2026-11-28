# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Policy files in the repo must load, and a bad file fails closed."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import load_config
from app.policies.files import load_policy_document
from tests.conftest import write_test_config

_REPO = Path(__file__).resolve().parents[2]


def test_a_policy_file_is_applied(tmp_path: Path) -> None:
    (tmp_path / "extra.yaml").write_text(
        "policies:\n  - name: from-git\n    when: input.length > 5\n    action: block\n",
        encoding="utf-8",
    )
    config_path = write_test_config(tmp_path, extra_yaml="policy_files:\n  - extra.yaml\n")
    config = load_config(config_path)
    assert any(policy.name == "from-git" for policy in config.policies)


def test_a_policy_file_cannot_leave_the_config_directory(tmp_path: Path) -> None:
    config_path = write_test_config(tmp_path, extra_yaml="policy_files:\n  - ../outside.yaml\n")
    with pytest.raises(ValueError, match="inside the config directory"):
        load_config(config_path)


def test_invalid_policy_file_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("policies:\n  - name: missing-when\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_policy_document(bad)


def test_cli_exits_nonzero_on_an_invalid_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("policies:\n  - name: missing-when\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(_REPO / "scripts" / "validate-policies.py"), str(bad)],
        cwd=_REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "missing-when" in result.stderr or "bad.yaml" in result.stderr
