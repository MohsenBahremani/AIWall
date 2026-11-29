# Changelog

All notable changes to AIWall Community are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/). Versions align with `backend/app/__init__.py`.

## [Unreleased]

### Added

- Demo GIF above the fold in the README, showing a blocked AWS key and a blocked prompt injection landing on the audit trail. `scripts/capture-demo.sh` reproduces the transcript against a throwaway instance and `scripts/make-demo-gif.py` renders it.
- Keyless quick start. `./scripts/capture-demo.sh` is the no-API-key path and prints the audit lines. The dashboard stays on the Docker setup.
- [docs/detecting-prompt-injection.md](docs/detecting-prompt-injection.md) walks one blocked injection from the gateway audit line through Wazuh 107217 and the PI-01 red-team hold.
- `CONTRIBUTING.md`.
- `logging.store` accepts a PostgreSQL URL (`postgresql+psycopg://...`). Schema creation and the queued audit insert use the same tables as SQLite. Install the driver with `pip install 'aiwall[postgres]'`.
- Organizations, teams, and roles. A policy can name an `org`. Members exporting the audit log with their profile key only see that organization's rows. No organizations configured leaves the gateway single-tenant.
- OpenID Connect login. `/auth/oidc/login` follows the issuer discovery document and accepts the callback only for an organization member. The session cookie is HMAC-signed with `AIWALL_SESSION_SECRET`.
- SAML login. `/auth/saml/acs` accepts an assertion only when `signxml` verifies it against `sso.saml.idp_cert`. Install with `pip install 'aiwall[saml]'`.
- SIEM forwarding. A `siem` sink posts each audit event to Loki, Splunk HEC, Elastic, Sentinel, syslog, or a generic HTTP endpoint. The proxy response does not wait on the sink.
- Compliance page at `/compliance`. It marks a control in place only when the config turns it on, and names the OWASP LLM, NIST AI RMF, ISO 27001, and HIPAA ids that control maps to.
- DLP rules. `dlp.rules` can block email addresses, US social security numbers, Luhn-valid card numbers, or a custom pattern. A block is logged as `dlp-detected`.
- Risk page at `/risk`. Scores the latest audit rows by user, app, provider, and model. A block adds 8 and a secret, injection, jailbreak, or DLP reason adds its own weight, capped at 100.
- Policy files. `policy_files` loads extra policy documents from the config directory, and `scripts/validate-policies.py` fails when one of those documents does not load. CI runs it on the shipped presets.
- Signed audit export. `/events/export.sig` is the HMAC-SHA256 of the JSONL body, keyed by `AIWALL_EXPORT_SECRET`. A changed byte fails verification.
- Environments. `AIWALL_ENV` selects `dev`, `staging`, or `prod`. Dev and staging require a sibling overlay file, and that file replaces the base policies and the other listed sections. The dashboard footer shows the active environment.
- Helm chart at `deploy/helm/aiwall` and a Terraform Kubernetes module at `deploy/terraform`. `helm install aiwall deploy/helm/aiwall` runs the gateway and probes `/healthz`. Build the image with `docker build -f deploy/Dockerfile -t aiwall:0.2.1 .` first.

## [0.2.1] - 2026-10-24

### Added

- Optional `logging.org` label on `aiwall.audit.v1`. The field is omitted when unset.
- Proxy audit writes are queued and committed off the request path.
- `logging.store: none` skips the audit file for lab runs. Profiles and approvals stay in memory.

### Changed

- Streaming output-secret block policies scan SSE as it arrives and stop before the secret reaches the client. HTTP 403 is still returned when the secret appears before any safe text is released.

### Compatibility

- Audit export schema: `aiwall.audit.v1` (unchanged).
- Detection packs targeting this release: AIWall-detections `0.2.1`. The pack still accepts Community `>= 0.2.0`.

## [0.2.0] - 2026-10-11

### Added

- Cross-repo docs drift guard: relative-link checks and detections Wazuh rule-range alignment (`backend/tests/test_doc_drift.py`).
- Prompt-injection / jailbreak keyword classifiers with policy conditions `input.contains_injection` / `input.contains_jailbreak` and audit reasons `injection-detected` / `jailbreak-detected`.
- Closed audit reason `extraction-rate` and rolling-window usage checker (`app/rates`) for model-extraction / high-volume query floods (AML.T0024).
- Proxy enforcement of `rate_limits` (request/token caps over a sliding window) before upstream forward.
- Output DLP: policy condition `output.contains_secret` scans model replies (non-stream and buffered stream) and emits `output-secret-detected`.
- Jailbreak classifier now matches safety-bypass framing such as “safety rules do not apply” (PI-02) without requiring a child category policy.
- Pro navigation dropdown in the Community top bar, shown when `aiwall-pro` is loaded.
- `register_preset_dirs` plugin hook, invoked before `load_config` so plugin preset packs resolve.
- Documentation ownership map (`docs/doc-ownership.md`) with version-alignment tests.
- Local proxy overhead benchmark harness and results (`docs/benchmarks.md`).

### Changed

- `aiwall.yaml.example` and the configuration guide now include output-secret, injection, and jailbreak block policies, matching the Docker examples.
- Policy evaluation now runs before provider routing, so secret blocks no longer depend on upstream model availability.
- Tests honour `AIWALL_SKIP_APP_BOOT` to avoid importing the developer config during collection.

### Fixed

- Hardened approval endpoints, audit reason handling, and upstream auth for model listing.

### Compatibility

- Audit export schema: `aiwall.audit.v1` (unchanged from 0.1.0).
- Detection packs targeting this release: AIWall-detections `0.2.0`.

## [0.1.0] - 2026-08-27

### Added

- OpenAI-compatible proxy with Ollama support, policy engine, secret scanning, and audit logging.
- Family mode, agent guardrails, control panel, and plugin hooks for Pro extensions.
- Stable audit `reason` vocabulary with CI contract test (`app/audit/reasons.py`).
- Configurable upstream credential precedence via `upstream_auth.prefer_provider_key`.

### Compatibility

- Audit export schema: `aiwall.audit.v1`
- Detection packs targeting this release: AIWall-detections `0.1.0`
