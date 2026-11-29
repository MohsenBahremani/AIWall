# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Load and validate AIWall configuration from aiwall.yaml."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

DEFAULT_CONFIG_PATH = Path("aiwall.yaml")
CONFIG_ENV_VAR = "AIWALL_CONFIG"


class ServerConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8080


class ProviderConfig(BaseModel):
    name: str
    type: str
    base_url: str
    api_key_env: str | None = None
    models: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    name: str
    when: str
    action: str
    enabled: bool = True
    org: str | None = None

    @field_validator("org", mode="before")
    @classmethod
    def _normalize_policy_org(cls, value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None


class LoggingConfig(BaseModel):
    store: str = "sqlite:///data/aiwall.db"
    log_raw_prompts: bool = False
    retention_days: int = 90
    org: str | None = None

    @field_validator("org", mode="before")
    @classmethod
    def _normalize_org(cls, value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        if len(text) > 64 or any(ch.isspace() or ch in {'"', "'", "\\"} for ch in text):
            raise ValueError(
                "logging.org must be 1-64 characters without spaces, quotes, or backslashes"
            )
        return text


class PricingConfig(BaseModel):
    file: str = "prices.yaml"


class GatewayAuthConfig(BaseModel):
    enabled: bool = False
    api_key_env: str = "AIWALL_API_KEY"


class UpstreamAuthConfig(BaseModel):
    """Which credential wins when both a provider env key and client Authorization exist."""

    prefer_provider_key: bool = True


class AlertChannelConfig(BaseModel):
    """One alert destination. Channel-specific fields are used by later phases."""

    channel: str
    on: list[str] = Field(default_factory=list)
    enabled: bool = True
    bot_token_env: str | None = None
    chat_id: str | None = None
    url: str | None = None
    topic: str | None = None
    server: str | None = None


class HeartbeatConfig(BaseModel):
    """Periodic upstream provider probes (fires ``provider_error`` on outage)."""

    enabled: bool = False
    interval_seconds: int = 60


class ShellGuardrailConfig(BaseModel):
    """Risk-score thresholds for shell agent actions (inclusive)."""

    # Defaults: warn at medium, block at high, require approval at critical.
    warn_above: int = 40
    block_above: int = 70
    require_approval_above: int = 90


class FileGuardrailConfig(BaseModel):
    """Policy action when a sensitive file path is referenced."""

    # block | warn | require_approval
    action: str = "block"


class AgentGuardrailsConfig(BaseModel):
    """Phase 5 agent tool/command guardrails."""

    enabled: bool = False
    shell: ShellGuardrailConfig = Field(default_factory=ShellGuardrailConfig)
    file: FileGuardrailConfig = Field(default_factory=FileGuardrailConfig)
    # How long a require_approval request waits before timing out (seconds).
    approval_timeout_seconds: int = 60


class CorsConfig(BaseModel):
    """Browser CORS for Open WebUI Direct Connections and similar clients."""

    enabled: bool = False
    allow_origins: list[str] = Field(default_factory=list)
    allow_methods: list[str] = Field(
        default_factory=lambda: ["GET", "POST", "OPTIONS"]
    )
    allow_headers: list[str] = Field(
        default_factory=lambda: ["Authorization", "Content-Type", "OpenAI-Organization"]
    )


class EntropyScannerConfig(BaseModel):
    enabled: bool = True
    min_length: int = 20
    threshold: float = 4.5


class DotenvScannerConfig(BaseModel):
    enabled: bool = True
    min_lines: int = 2
    min_value_length: int = 8
    pasted_file_min_lines: int = 5


class RuleScannerConfig(BaseModel):
    enabled: bool = True
    min_length: int | None = None


class ScannerAllowlistConfig(BaseModel):
    literals: list[str] = Field(default_factory=list)
    patterns: list[str] = Field(default_factory=list)


class ScannerConfig(BaseModel):
    entropy: EntropyScannerConfig = Field(default_factory=EntropyScannerConfig)
    dotenv: DotenvScannerConfig = Field(default_factory=DotenvScannerConfig)
    ignore_examples: bool = True
    allowlist: ScannerAllowlistConfig = Field(default_factory=ScannerAllowlistConfig)
    rules: dict[str, RuleScannerConfig] = Field(default_factory=dict)


class RateLimitConfig(BaseModel):
    """Rolling-window caps for model-extraction / high-volume query floods."""

    enabled: bool = False
    window_seconds: int = 300
    max_requests: int | None = None
    max_tokens: int | None = None
    apply_without_profile: bool = True


class TeamConfig(BaseModel):
    slug: str
    name: str


class MemberConfig(BaseModel):
    profile: str
    role: str = "member"
    team: str | None = None

    @field_validator("team", mode="before")
    @classmethod
    def _normalize_team(cls, value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None


class OrganizationConfig(BaseModel):
    slug: str
    name: str
    teams: list[TeamConfig] = Field(default_factory=list)
    members: list[MemberConfig] = Field(default_factory=list)


class OidcConfig(BaseModel):
    enabled: bool = False
    issuer: str = ""
    client_id: str = ""
    client_secret_env: str = "OIDC_CLIENT_SECRET"
    scopes: str = "openid profile email"
    redirect_path: str = "/auth/oidc/callback"


class SamlConfig(BaseModel):
    enabled: bool = False
    idp_entity_id: str = ""
    sso_url: str = ""
    idp_cert: str = ""
    sp_entity_id: str = "aiwall"
    acs_path: str = "/auth/saml/acs"


class SsoConfig(BaseModel):
    oidc: OidcConfig = Field(default_factory=OidcConfig)
    saml: SamlConfig = Field(default_factory=SamlConfig)
    session_secret_env: str = "AIWALL_SESSION_SECRET"


_SIEM_TYPES = frozenset({"loki", "elastic", "splunk", "sentinel", "syslog", "http"})


_DLP_BUILTINS = frozenset({"email", "us-ssn", "credit-card"})
_DLP_ACTIONS = frozenset({"block", "warn"})


class DlpRuleConfig(BaseModel):
    name: str
    builtin: str | None = None
    pattern: str | None = None
    action: str = "block"

    @model_validator(mode="after")
    def _check_rule(self) -> DlpRuleConfig:
        if bool(self.builtin) == bool(self.pattern):
            raise ValueError(f"dlp rule {self.name!r} needs a builtin or a pattern, not both")
        if self.action not in _DLP_ACTIONS:
            raise ValueError(f"dlp action must be one of {sorted(_DLP_ACTIONS)}")
        if self.builtin is not None and self.builtin not in _DLP_BUILTINS:
            raise ValueError(f"dlp builtin must be one of {sorted(_DLP_BUILTINS)}")
        if self.pattern is not None:
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"dlp rule {self.name!r} has an invalid pattern") from exc
        return self


class DlpConfig(BaseModel):
    rules: list[DlpRuleConfig] = Field(default_factory=list)


class SiemSinkConfig(BaseModel):
    name: str
    type: str
    url: str | None = None
    host: str = "127.0.0.1"
    port: int = 514
    token_env: str | None = None
    enabled: bool = True

    @field_validator("type", mode="before")
    @classmethod
    def _normalize_siem_type(cls, value: object) -> str:
        text = str(value).strip().lower()
        if text not in _SIEM_TYPES:
            raise ValueError(f"siem type must be one of {sorted(_SIEM_TYPES)}")
        return text


_ORG_ROLES = frozenset({"owner", "admin", "member", "viewer"})
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class AIWallConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    providers: list[ProviderConfig] = Field(default_factory=list)
    presets: list[str] = Field(default_factory=list)
    policies: list[PolicyConfig] = Field(default_factory=list)
    policy_files: list[str] = Field(default_factory=list)
    organizations: list[OrganizationConfig] = Field(default_factory=list)
    sso: SsoConfig = Field(default_factory=SsoConfig)
    siem: list[SiemSinkConfig] = Field(default_factory=list)
    dlp: DlpConfig = Field(default_factory=DlpConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    pricing: PricingConfig = Field(default_factory=PricingConfig)
    gateway_auth: GatewayAuthConfig = Field(default_factory=GatewayAuthConfig)
    upstream_auth: UpstreamAuthConfig = Field(default_factory=UpstreamAuthConfig)
    alerts: list[AlertChannelConfig] = Field(default_factory=list)
    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    agent_guardrails: AgentGuardrailsConfig = Field(default_factory=AgentGuardrailsConfig)
    cors: CorsConfig = Field(default_factory=CorsConfig)
    scanners: ScannerConfig = Field(default_factory=ScannerConfig)
    rate_limits: RateLimitConfig = Field(default_factory=RateLimitConfig)
    environment: str = "prod"

    @model_validator(mode="after")
    def _check_organizations(self) -> AIWallConfig:
        seen_slugs: set[str] = set()
        seen_profiles: set[str] = set()
        for org in self.organizations:
            if _SLUG.fullmatch(org.slug) is None:
                raise ValueError(
                    f"organization slug {org.slug!r} must be lowercase words and dashes"
                )
            if org.slug in seen_slugs:
                raise ValueError(f"duplicate organization slug {org.slug!r}")
            seen_slugs.add(org.slug)
            team_slugs: set[str] = set()
            for team in org.teams:
                if _SLUG.fullmatch(team.slug) is None:
                    raise ValueError(
                        f"team slug {team.slug!r} must be lowercase words and dashes"
                    )
                if team.slug in team_slugs:
                    raise ValueError(
                        f"duplicate team {team.slug!r} in organization {org.slug!r}"
                    )
                team_slugs.add(team.slug)
            for member in org.members:
                if member.role not in _ORG_ROLES:
                    raise ValueError(
                        f"role {member.role!r} must be one of {sorted(_ORG_ROLES)}"
                    )
                if member.team is not None and member.team not in team_slugs:
                    raise ValueError(
                        f"member {member.profile!r} references unknown team {member.team!r}"
                    )
                if member.profile in seen_profiles:
                    raise ValueError(
                        f"profile {member.profile!r} belongs to more than one organization"
                    )
                seen_profiles.add(member.profile)
        if self.sso.oidc.enabled and (not self.sso.oidc.issuer or not self.sso.oidc.client_id):
            raise ValueError("sso.oidc.issuer and sso.oidc.client_id are required when OIDC is on")
        for sink in self.siem:
            if sink.type != "syslog" and not (sink.url or "").strip():
                raise ValueError(f"siem sink {sink.name!r} needs a url")
        if self.sso.saml.enabled and (
            not self.sso.saml.idp_entity_id
            or not self.sso.saml.sso_url
            or not self.sso.saml.idp_cert.strip()
        ):
            raise ValueError(
                "sso.saml.idp_entity_id, sso.saml.sso_url, and sso.saml.idp_cert "
                "are required when SAML is on"
            )
        for policy in self.policies:
            if policy.org is not None and policy.org not in seen_slugs:
                raise ValueError(
                    f"policy {policy.name!r} references unknown org {policy.org!r}"
                )
        return self


def resolve_config_path(path: Path | str | None = None) -> Path:
    if path is not None:
        return Path(path)
    env_path = os.environ.get(CONFIG_ENV_VAR)
    if env_path:
        return Path(env_path)
    return DEFAULT_CONFIG_PATH


_ENVIRONMENTS = frozenset({"dev", "staging", "prod"})
_ENV_OVERLAY_KEYS = (
    "policies",
    "providers",
    "gateway_auth",
    "dlp",
    "siem",
    "policy_files",
    "organizations",
    "rate_limits",
)


def environment_name() -> str:
    raw = os.environ.get("AIWALL_ENV", "prod").strip().lower() or "prod"
    if raw not in _ENVIRONMENTS:
        raise ValueError(f"AIWALL_ENV must be one of {sorted(_ENVIRONMENTS)}")
    return raw


def load_config(path: Path | str | None = None) -> AIWallConfig:
    config_path = resolve_config_path(path)
    env = environment_name()
    if not config_path.exists():
        return AIWallConfig(environment=env)

    with config_path.open(encoding="utf-8") as config_file:
        raw: Any = yaml.safe_load(config_file) or {}

    _normalize_yaml_alert_keys(raw)
    _normalize_yaml_null_dicts(raw)

    config = AIWallConfig.model_validate(raw)
    from app.presets.selection import load_preset_selection, preset_selection_path

    selection = load_preset_selection(preset_selection_path(config_path))
    if selection:
        merged_names = list(dict.fromkeys([*config.presets, *selection]))
        config = config.model_copy(update={"presets": merged_names})
    if config.presets:
        from app.presets import merge_preset_policies

        merged_policies = merge_preset_policies(
            config.presets,
            config.policies,
            config_dir=config_path.parent,
        )
        config = config.model_copy(update={"policies": merged_policies})

    if config.policy_files:
        from app.policies.files import merge_policy_files

        merged_files = merge_policy_files(
            config_path.parent,
            config.policy_files,
            config.policies,
        )
        config = config.model_copy(update={"policies": merged_files})
        config = AIWallConfig.model_validate(config.model_dump())

    from app.policies.overrides import (
        apply_policy_overrides,
        load_policy_overrides,
        policy_overrides_path,
    )
    from app.settings.overrides import (
        apply_settings_overrides,
        load_settings_overrides,
        settings_overrides_path,
    )

    overrides = load_policy_overrides(policy_overrides_path(config_path))
    if overrides:
        config = config.model_copy(
            update={"policies": apply_policy_overrides(config.policies, overrides)}
        )
    settings_overrides = load_settings_overrides(settings_overrides_path(config_path))
    if settings_overrides:
        config = apply_settings_overrides(config, settings_overrides)
    return _apply_environment(config, config_path, env)


def _apply_environment(config: AIWallConfig, config_path: Path, env: str) -> AIWallConfig:
    overlay_path = config_path.with_name(f"{config_path.stem}.{env}.yaml")
    if not overlay_path.exists():
        if env != "prod":
            raise ValueError(f"missing environment file {overlay_path.name} for AIWALL_ENV={env}")
        return config.model_copy(update={"environment": env})
    with overlay_path.open(encoding="utf-8") as handle:
        raw_overlay: Any = yaml.safe_load(handle) or {}
    if not isinstance(raw_overlay, dict):
        raise ValueError(f"{overlay_path.name} must be a mapping")
    overlay = AIWallConfig.model_validate(raw_overlay)
    updates: dict[str, Any] = {"environment": env}
    for key in _ENV_OVERLAY_KEYS:
        if key in raw_overlay:
            updates[key] = getattr(overlay, key)
    merged = config.model_copy(update=updates)
    if "policies" in raw_overlay or "organizations" in raw_overlay:
        merged = AIWallConfig.model_validate(merged.model_dump())
        merged = merged.model_copy(update={"environment": env})
    return merged


def _normalize_yaml_null_dicts(raw: Any) -> None:
    """PyYAML maps comment-only mappings like ``rules:`` to ``null``."""
    if not isinstance(raw, dict):
        return
    scanners = raw.get("scanners")
    if not isinstance(scanners, dict):
        return
    if scanners.get("rules") is None:
        scanners["rules"] = {}


def _normalize_yaml_alert_keys(raw: Any) -> None:
    """PyYAML maps the unquoted key ``on`` to boolean ``True`` (YAML 1.1)."""
    if not isinstance(raw, dict):
        return
    alerts = raw.get("alerts")
    if not isinstance(alerts, list):
        return
    for entry in alerts:
        if not isinstance(entry, dict):
            continue
        if True in entry and "on" not in entry:
            entry["on"] = entry.pop(True)
        if "triggers" in entry and "on" not in entry:
            entry["on"] = entry.pop("triggers")


def reload_config(app_config_path: Path | str | None) -> AIWallConfig:
    """Reload configuration from disk. Used by future hot-reload paths."""
    return load_config(app_config_path)
