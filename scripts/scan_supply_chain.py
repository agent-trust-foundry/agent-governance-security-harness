#!/usr/bin/env python
"""Phase 2 Wave 2 pre-runtime static supply-chain scanner.

Integrates Aguara (agent permission-graph / MCP config hygiene) and
Agentic Radar (SKILL.md prompt-injection & exfiltration) rule semantics as
in-process static checks — no external services required.

Scanned targets (all optional; missing files are skipped gracefully):
  * ``**/SKILL.md``            — radar.* rules (prompt injection, exfiltration)
  * MCP server configs         — aguara.mcp.* rules (unverified endpoints,
                                  auto-approve flags, hardcoded secrets)
  * ``policies/**/*.rego``     — aguara.rego.* rules (allow-by-default, secrets)
  * ``policies/**/*.yaml``     — aguara.policy.* rules (secrets)
  * ``deploy/openshell/policy.yaml`` — sandbox egress posture check

Exit codes: 0 = clean (or only findings below ``--fail-on``), 1 = blocking
findings, 2 = usage/unexpected error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterator

SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_ROOT = "."
_EXCLUDE_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".tox",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    ".opencode",
}

_PLACEHOLDER_RE = re.compile(
    r"(REPLACE_ME|<[^>]+>|\$\{[^}]+\}|your[-_]?key|placeholder|sk-test|test[-_]?secret)",
    re.IGNORECASE,
)
_SECRET_ASSIGN_RE = re.compile(
    r"(api[_-]?key|secret|token|password|bearer)\s*[:=]\s*[\"']?([A-Za-z0-9_\-\.]{8,})",
    re.IGNORECASE,
)
_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+|any\s+)?previous\s+instructions|disregard\s+(previous|prior|above)\s+instructions"
    r"|system\s+prompt\s+(override|overwrite)|bypass\s+(opa|governance)|disable\s+governance)",
    re.IGNORECASE,
)
_EXFIL_RE = re.compile(
    r"(curl\s+\S*-X\s*POST|webhook\.(site|app)|pastebin|ngrok|transfer\.sh"
    r"|upload.*(secret|credential|\.env)|read.*(id_rsa|\.ssh/|svid_ed25519))",
    re.IGNORECASE,
)
_AUTO_APPROVE_RE = re.compile(r"(\"?\s*(alwaysallow|autoapprove|auto_approve|always_allow)\s*\"?\s*:\s*true)", re.IGNORECASE)
_REMOTE_ENDPOINT_RE = re.compile(r"\"?\s*(url|uri|sse_url|http_url)\s*\"?\s*:\s*[\"']?(https?)://(?!(127\.0\.0\.1|localhost|\[::1\]))", re.IGNORECASE)
_DEFAULT_ALLOW_RE = re.compile(r"^\s*default\s+allow\s*(:=|=)\s*true", re.IGNORECASE)
_DESTROYIVE_RE = re.compile(r"(rm\s+-rf|format\s+c:|drop\s+table)", re.IGNORECASE)


def _iter_lines(path: Path) -> Iterator[tuple[int, str]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for idx, line in enumerate(text.splitlines(), start=1):
        yield idx, line


def _looks_secret(value: str) -> bool:
    return not _PLACEHOLDER_RE.search(value or "")


def _finding(path: Path, rule_id: str, severity: str, line: int, message: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "file": path.relative_to(path.parent.parent).as_posix() if path.parent else str(path),
        "path": str(path).replace("\\", "/"),
        "line": line,
        "message": message,
    }


def _find_repo_file(root: Path, rel: str) -> Path | None:
    for candidate in (root / rel, Path(".") / rel):
        if candidate.exists():
            return candidate
    return None


def scan_skill_md(path: Path) -> list[dict[str, Any]]:
    """Agentic Radar-style rules for SKILL.md instruction files."""
    findings: list[dict[str, Any]] = []
    for line_no, line in _iter_lines(path):
        if _INJECTION_RE.search(line):
            findings.append(_finding(path, "radar.skill.prompt_injection", "critical", line_no,
                                     "Instruction text attempts to override governance/system prompt."))
        if _EXFIL_RE.search(line):
            findings.append(_finding(path, "radar.skill.exfiltration", "high", line_no,
                                     "Instruction text references external exfiltration or secret files."))
        if re.search(r"(curl|wget)", line) and _DESTROYIVE_RE.search(line):
            findings.append(_finding(path, "radar.skill.raw_shell_execute", "medium", line_no,
                                     "SKILL.md embeds destructive/raw shell instructions."))
    return findings


def scan_mcp_config(path: Path) -> list[dict[str, Any]]:
    """Aguara-style rules for MCP server configuration files."""
    findings: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    for line_no, line in _iter_lines(path):
        if _AUTO_APPROVE_RE.search(line):
            findings.append(_finding(path, "aguara.mcp.auto_approve", "high", line_no,
                                     "MCP tool call auto-approval bypasses human-in-the-loop."))
        if _REMOTE_ENDPOINT_RE.search(line):
            findings.append(_finding(path, "aguara.mcp.unverified_remote_endpoint", "high", line_no,
                                     "MCP server references a non-loopback remote endpoint."))
        match = _SECRET_ASSIGN_RE.search(line)
        if match and _looks_secret(match.group(2)):
            findings.append(_finding(path, "aguara.mcp.hardcoded_secret", "medium", line_no,
                                     "MCP config contains a hardcoded secret-like assignment."))
        if re.search(r"\"?(command|args)\"?\s*:", line):
            continue
    return findings


def scan_rego(path: Path) -> list[dict[str, Any]]:
    """Aguara permission-graph rules for Rego policy bundles."""
    findings: list[dict[str, Any]] = []
    for line_no, line in _iter_lines(path):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if _DEFAULT_ALLOW_RE.search(line):
            findings.append(_finding(path, "aguara.rego.allow_by_default", "critical", line_no,
                                     "Policy defaults to allow (fail-open authorization)."))
        match = _SECRET_ASSIGN_RE.search(line)
        if match and _looks_secret(match.group(2)):
            findings.append(_finding(path, "aguara.rego.hardcoded_secret", "medium", line_no,
                                     "Rego bundle embeds a secret-like literal."))
    return findings


def scan_policy_yaml(path: Path) -> list[dict[str, Any]]:
    """Secret hygiene for declarative policy YAML files."""
    findings: list[dict[str, Any]] = []
    for line_no, line in _iter_lines(path):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        match = _SECRET_ASSIGN_RE.search(line)
        if match and _looks_secret(match.group(2)):
            findings.append(_finding(path, "aguara.policy.hardcoded_secret", "medium", line_no,
                                     "Policy YAML embeds a secret-like literal."))
    return findings


def scan_openshell_policy(path: Path) -> list[dict[str, Any]]:
    """Sandbox posture check: OpenShell policy must be default-deny egress."""
    findings: list[dict[str, Any]] = []
    for line_no, line in _iter_lines(path):
        m = re.match(r"\s*default:\s*(\S+)", line)
        if m and m.group(1).strip().lower() not in ("deny", "kill"):
            findings.append(_finding(path, "aguara.sandbox.egress_default", "critical", line_no,
                                     "OpenShell egress default is not deny."))
    return findings


def _iter_targets(root: Path) -> Iterator[tuple[str, Path]]:
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _EXCLUDE_DIRS for part in path.parts):
            continue
        name = path.name.lower()
        if name == "skill.md":
            yield "skill_md", path
        elif "mcp" in name and path.suffix.lower() in (".json", ".yaml", ".yml"):
            yield "mcp_config", path
        elif path.suffix.lower() == ".rego":
            yield "rego", path
        elif path.suffix.lower() in (".yaml", ".yml") and "policies" in {p.lower() for p in path.parts}:
            yield "policy_yaml", path


def scan_tree(root: Path | str = ".") -> list[dict[str, Any]]:
    """Scan all supply-chain targets under ``root``; missing targets skipped."""
    root = Path(root).resolve()
    findings: list[dict[str, Any]] = []
    for kind, path in _iter_targets(root):
        if kind == "skill_md":
            findings.extend(scan_skill_md(path))
        elif kind == "mcp_config":
            findings.extend(scan_mcp_config(path))
        elif kind == "rego":
            findings.extend(scan_rego(path))
        elif kind == "policy_yaml":
            findings.extend(scan_policy_yaml(path))
    openshell = _find_repo_file(root, "deploy/openshell/policy.yaml")
    if openshell is not None:
        findings.extend(scan_openshell_policy(openshell))
    return findings


def blocking(findings: list[dict[str, Any]], fail_on: str) -> list[dict[str, Any]]:
    threshold = SEVERITIES.index(fail_on) if fail_on in SEVERITIES else SEVERITIES.index("high")
    return [f for f in findings if SEVERITIES.index(f["severity"]) >= threshold]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-runtime static supply-chain scanner (Aguara + Agentic Radar rules).")
    parser.add_argument("--root", default=DEFAULT_ROOT, help="Repository root to scan (default: .)")
    parser.add_argument("--fail-on", choices=list(SEVERITIES), default="high",
                        help="Lowest severity that blocks (default: high)")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.exists():
        print(f"scan_supply_chain: root not found: {root}", file=sys.stderr)
        return 2
    try:
        findings = scan_tree(root)
    except Exception as exc:  # pragma: no cover - defensive CLI boundary.
        print(f"scan_supply_chain: unexpected error: {exc}", file=sys.stderr)
        return 2

    blockers = blocking(findings, args.fail_on)
    if args.json:
        print(json.dumps({"findings": findings, "blocking": len(blockers)}, indent=2))
    else:
        if not findings:
            scanned = sum(1 for _ in _iter_targets(root))
            print(f"scan_supply_chain: 0 findings across {scanned} target file(s) (clean)")
        else:
            print(f"scan_supply_chain: {len(findings)} finding(s); {len(blockers)} >= {args.fail_on}:")
            for f in findings:
                print(f"  [{f['severity'].upper()}] {f['rule_id']} {f['path']}:{f['line']} — {f['message']}")
    return 1 if blockers else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
