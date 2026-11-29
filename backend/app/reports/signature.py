# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""HMAC signature for an audit export body."""

from __future__ import annotations

import hashlib
import hmac
import json
import os

SIGNATURE_SCHEMA = "aiwall.audit.sig.v1"
EXPORT_SECRET_ENV = "AIWALL_EXPORT_SECRET"


def export_secret() -> str:
    return os.environ.get(EXPORT_SECRET_ENV, "").strip()


def sign_export(body: bytes, secret: str) -> bytes:
    payload = {
        "schema": SIGNATURE_SCHEMA,
        "alg": "HMAC-SHA256",
        "sha256": hashlib.sha256(body).hexdigest(),
        "hmac": hmac.new(secret.encode(), body, hashlib.sha256).hexdigest(),
    }
    return json.dumps(payload, sort_keys=True).encode()


def verify_export(body: bytes, signature: bytes, secret: str) -> bool:
    try:
        payload = json.loads(signature)
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict):
        return False
    expected = json.loads(sign_export(body, secret))
    if payload.get("schema") != SIGNATURE_SCHEMA or payload.get("alg") != "HMAC-SHA256":
        return False
    sha = str(payload.get("sha256") or "")
    mac = str(payload.get("hmac") or "")
    return hmac.compare_digest(sha, expected["sha256"]) and hmac.compare_digest(
        mac, expected["hmac"]
    )
