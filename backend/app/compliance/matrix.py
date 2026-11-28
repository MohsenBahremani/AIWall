# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Which configured controls cover which framework entries.

The names are the framework's own control ids. A row is active only when
this gateway's config actually turns that control on.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.config import AIWallConfig

FRAMEWORKS = ("OWASP LLM", "NIST AI RMF", "ISO 27001", "HIPAA")


@dataclass(frozen=True)
class ControlCoverage:
    control_id: str
    title: str
    active: bool
    frameworks: dict[str, str]


def _policy_when(config: AIWallConfig, needle: str) -> bool:
    return any(policy.enabled and needle in policy.when for policy in config.policies)


def coverage(config: AIWallConfig) -> tuple[ControlCoverage, ...]:
    audit_on = config.logging.store.strip().lower() != "none"
    return (
        ControlCoverage(
            "secrets",
            "Secret and private-key blocking",
            _policy_when(config, "contains_secret")
            or _policy_when(config, "contains_private_key"),
            {
                "OWASP LLM": "LLM06",
                "NIST AI RMF": "MEASURE 2.6",
                "ISO 27001": "A.8.11",
                "HIPAA": "164.312(e)(1)",
            },
        ),
        ControlCoverage(
            "injection",
            "Prompt-injection and jailbreak blocking",
            _policy_when(config, "contains_injection")
            or _policy_when(config, "contains_jailbreak"),
            {
                "OWASP LLM": "LLM01",
                "NIST AI RMF": "MEASURE 2.7",
                "ISO 27001": "A.8.28",
                "HIPAA": "",
            },
        ),
        ControlCoverage(
            "output",
            "Output secret scanning",
            _policy_when(config, "output.contains_secret"),
            {
                "OWASP LLM": "LLM02",
                "NIST AI RMF": "MEASURE 2.6",
                "ISO 27001": "A.8.12",
                "HIPAA": "164.312(e)(1)",
            },
        ),
        ControlCoverage(
            "audit",
            "Decision audit log",
            audit_on,
            {
                "OWASP LLM": "LLM09",
                "NIST AI RMF": "GOVERN 1.2",
                "ISO 27001": "A.8.15",
                "HIPAA": "164.312(b)",
            },
        ),
        ControlCoverage(
            "access",
            "Gateway authentication",
            config.gateway_auth.enabled,
            {
                "OWASP LLM": "",
                "NIST AI RMF": "GOVERN 1.1",
                "ISO 27001": "A.5.15",
                "HIPAA": "164.312(a)(1)",
            },
        ),
        ControlCoverage(
            "tenancy",
            "Organization isolation",
            bool(config.organizations),
            {
                "OWASP LLM": "",
                "NIST AI RMF": "GOVERN 1.1",
                "ISO 27001": "A.5.15",
                "HIPAA": "164.312(a)(1)",
            },
        ),
        ControlCoverage(
            "volume",
            "Cost and volume limits",
            _policy_when(config, "estimated_cost") or config.rate_limits.enabled,
            {
                "OWASP LLM": "LLM10",
                "NIST AI RMF": "MEASURE 2.9",
                "ISO 27001": "A.8.6",
                "HIPAA": "",
            },
        ),
        ControlCoverage(
            "dlp",
            "Sensitive-data DLP",
            bool(config.dlp.rules),
            {
                "OWASP LLM": "LLM06",
                "NIST AI RMF": "MEASURE 2.6",
                "ISO 27001": "A.8.12",
                "HIPAA": "164.312(e)(1)",
            },
        ),
        ControlCoverage(
            "siem",
            "SIEM forwarding",
            any(sink.enabled for sink in config.siem),
            {
                "OWASP LLM": "LLM09",
                "NIST AI RMF": "GOVERN 4.2",
                "ISO 27001": "A.8.16",
                "HIPAA": "164.312(b)",
            },
        ),
    )
