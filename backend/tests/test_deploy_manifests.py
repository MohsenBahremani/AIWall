# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""The Helm chart and Terraform module both run the gateway and probe it."""

from __future__ import annotations

from pathlib import Path

import yaml

_REPO = Path(__file__).resolve().parents[2]


def test_helm_chart_probes_healthz() -> None:
    chart = yaml.safe_load((_REPO / "deploy/helm/aiwall/Chart.yaml").read_text(encoding="utf-8"))
    assert chart["name"] == "aiwall"
    deployment = (_REPO / "deploy/helm/aiwall/templates/deployment.yaml").read_text(encoding="utf-8")
    assert 'path: /healthz' in deployment
    assert "emptyDir" in deployment


def test_terraform_module_creates_the_deployment() -> None:
    main = (_REPO / "deploy/terraform/main.tf").read_text(encoding="utf-8")
    assert 'resource "kubernetes_deployment" "aiwall"' in main
    assert 'path = "/healthz"' in main
    assert 'resource "kubernetes_service" "aiwall"' in main
