#!/usr/bin/env python3
"""Fail-closed leak guard for Layer 2 official creator filming guides."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_DIRS = {"pricing", "accounts", "seoullink-workflow", "internal", "settlement", "finance"}
LEAK_PATTERNS = {
    "BANK_ACCOUNT": re.compile(r"(계좌|예금주|신한|국민|우리은행|하나은행|농협|카카오뱅크|토스뱅크|기업은행)"),
    "INTERNAL_BUDGET": re.compile(r"(단가표|배정\s*예산|확정\s*원가|잔여\s*예산|선입금)"),
    "BANNED_WORDING": re.compile(r"(9,900원|9900원)"),
    "PHONE_PII": re.compile(r"010-\d{3,4}-\d{4}"),
    "TOKEN": re.compile(r"(ghp_|xox[baprs]-|sk-[A-Za-z0-9]{16,})"),
}
SKIP_DIRS = {".git", ".github", "scripts"}
TEXT_EXTS = {".html", ".htm", ".md", ".txt", ".json", ".js", ".css", ".yml", ".yaml"}


def main() -> int:
    violations: list[dict[str, str]] = []
    scanned = 0
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if p.is_dir():
            if p.name.lower() in FORBIDDEN_DIRS:
                violations.append({"type": "FORBIDDEN_DIR", "path": str(rel)})
            continue
        if p.suffix.lower() not in TEXT_EXTS:
            continue
        scanned += 1
        txt = p.read_text(encoding="utf-8", errors="replace")
        for kind, pat in LEAK_PATTERNS.items():
            if pat.search(txt):
                violations.append({"type": kind, "path": str(rel)})

    print(json.dumps({
        "ok": len(violations) == 0,
        "scanned_files": scanned,
        "violations_count": len(violations),
        "violations": violations[:20],
        "secret_exposed_bytes": 0,
    }, ensure_ascii=False))
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
