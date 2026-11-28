#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mohsen Bah
# SPDX-License-Identifier: Apache-2.0
"""Fail when a policy file in the repo does not load."""

from __future__ import annotations

import sys
from pathlib import Path

from app.policies.files import load_policy_document


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: validate-policies.py <file>...", file=sys.stderr)
        return 2
    failed = False
    for arg in argv[1:]:
        path = Path(arg)
        try:
            policies = load_policy_document(path)
        except Exception as exc:
            print(f"{arg}: {exc}", file=sys.stderr)
            failed = True
            continue
        print(f"{arg}: {len(policies)} policies")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
