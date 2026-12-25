"""Phase 1 MVP tools with structured failure dicts (never raise raw exceptions)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
from google.adk.tools import FunctionTool, ToolContext

from app.audit import verify_audit_chain
from app.config import load_settings
from app.policy import ConstitutionEvaluator

_ALLOWED_SUFFIXES = {".yaml", ".yml", ".rego", ".json", ".md", ".toml"}
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,128}\.md$")


def _resolve_allowlisted_path(raw_path: str, allowed_roots: list[Path]) -> Path | None:
    if not raw_path or not raw_path.strip() or "\x00" in raw_path:
        return None
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        for root in allowed_roots:
            trial = (root / candidate).resolve()
            if trial.exists() or any(trial.is_relative_to(r) for r in allowed_roots):
                candidate = trial
                break
        else:
            candidate = (allowed_roots[0] / candidate).resolve()
    else:
        candidate = candidate.resolve()

    if not any(candidate.is_relative_to(root) for root in allowed_roots):
        return None
    if candidate.suffix.lower() not in _ALLOWED_SUFFIXES:
        return None
    return candidate


async def inspect_policy_file(path: str, tool_context: ToolContext | None = None) -> dict[str, Any]:
    """Reads an allowlisted policy or config file for governance auditing."""
    settings = load_settings()
    settings.ensure_dirs()
    allowed_roots = [settings.repo_root.resolve(), settings.data_dir.resolve()]

    if not path or not path.strip():
        return {"status": "error", "code": "INVALID_PATH", "message": "File path must not be empty."}

    resolved = _resolve_allowlisted_path(path, allowed_roots)
    if resolved is None:
        return {
            "status": "error",
            "code": "INVALID_PATH",
            "message": f"Path '{path}' is outside allowlisted roots or uses a disallowed extension.",
        }

    if not resolved.exists():
        return {
            "status": "error",
            "code": "FILE_NOT_FOUND",
            "message": f"Policy file not found: {resolved}",
        }

    try:
        content = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        return {
            "status": "error",
            "code": "IO_UNAVAILABLE",
            "message": f"Unable to read policy file: {exc}",
        }

    if not content.strip():
        return {
            "status": "ok",
            "path": str(resolved),
            "matches": [],
            "content": "",
            "message": "No policy issues matched the requested check.",
        }

    constitution = ConstitutionEvaluator(settings.constitution_path)
    return {
        "status": "ok",
        "path": str(resolved),
        "content": constitution.redact_text(content),
    }


async def query_audit_log(
    session_id: str,
    verdict: str | None = None,
    limit: int = 50,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Queries hash-chained audit.jsonl events for a session and verifies chain integrity."""
    settings = load_settings()
    if not session_id or not session_id.strip() or limit <= 0 or limit > 500:
        return {
            "status": "error",
            "code": "INVALID_QUERY",
            "message": "Provide a non-empty session_id and limit between 1 and 500.",
        }

    audit_path = settings.audit_log_path
    if not audit_path.exists():
        return {
            "status": "error",
            "code": "AUDIT_LOG_MISSING",
            "message": f"Audit log does not exist at {audit_path}.",
        }

    try:
        chain_valid, _, chain_error = verify_audit_chain(audit_path)
        events: list[dict[str, Any]] = []
        with audit_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                record = json.loads(stripped)
                if record.get("session_id") != session_id:
                    continue
                if verdict and record.get("policy_verdict") != verdict:
                    continue
                events.append(record)
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "error",
            "code": "AUDIT_LOG_UNREADABLE",
            "message": f"Failed to read audit log: {exc}",
        }

    events = events[-limit:]
    if not events:
        return {
            "status": "ok",
            "events": [],
            "chain_valid": chain_valid,
            "chain_error": chain_error,
            "message": "No matching audit events found.",
        }

    return {
        "status": "ok",
        "events": events,
        "chain_valid": chain_valid,
        "chain_error": chain_error,
    }


async def get_task_spend_summary(
    session_id: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Aggregates LiteLLM virtual-key spend and HITL review labor for a session."""
    settings = load_settings()
    if not session_id or not session_id.strip():
        return {
            "status": "error",
            "code": "INVALID_SESSION_ID",
            "message": "session_id must be non-empty.",
        }

    headers: dict[str, str] = {}
    if settings.litellm_virtual_key:
        headers["Authorization"] = f"Bearer {settings.litellm_virtual_key}"

    inference_cost_usd = 0.0
    found_remote = False
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(
                f"{settings.litellm_base_url}/spend/logs",
                params={"session_id": session_id},
                headers=headers,
            )
    except httpx.HTTPError as exc:
        return {
            "status": "error",
            "code": "LITELLM_UNREACHABLE",
            "message": f"Could not reach LiteLLM proxy at {settings.litellm_base_url}: {exc}",
        }

    if resp.status_code == 404:
        return {
            "status": "error",
            "code": "SESSION_SPEND_NOT_FOUND",
            "message": f"No spend record found in LiteLLM for session '{session_id}'.",
        }
    if resp.status_code != 200:
        return {
            "status": "error",
            "code": "LITELLM_UNREACHABLE",
            "message": f"LiteLLM returned HTTP {resp.status_code}.",
        }

    try:
        rows = resp.json()
    except ValueError:
        return {
            "status": "error",
            "code": "LITELLM_UNREACHABLE",
            "message": "LiteLLM returned invalid JSON.",
        }

    if isinstance(rows, list) and rows:
        found_remote = True
        inference_cost_usd = sum(float(r.get("spend", 0.0) or 0.0) for r in rows)

    review_labor_usd = 0.0
    if settings.audit_log_path.exists():
        try:
            with settings.audit_log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if record.get("session_id") == session_id:
                        review_labor_usd += float(record.get("review_cost_usd", 0.0) or 0.0)
        except (OSError, json.JSONDecodeError):
            pass

    total_cost_usd = round(inference_cost_usd + review_labor_usd, 6)
    if not found_remote and review_labor_usd == 0.0:
        return {
            "status": "ok",
            "session_id": session_id,
            "inference_cost_usd": 0.0,
            "review_labor_usd": 0.0,
            "total_cost_usd": 0.0,
            "message": "No spend entries recorded for this session.",
        }

    return {
        "status": "ok",
        "session_id": session_id,
        "inference_cost_usd": round(inference_cost_usd, 6),
        "review_labor_usd": round(review_labor_usd, 6),
        "total_cost_usd": total_cost_usd,
    }


async def write_policy_report(
    filename: str,
    content: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Writes a sanitized Markdown audit report under AI_GOV_DATA_DIR/reports/."""
    settings = load_settings()
    if not filename or not _SAFE_FILENAME_RE.match(filename) or ".." in filename:
        return {
            "status": "error",
            "code": "INVALID_FILENAME",
            "message": "filename must be a simple .md basename without path separators.",
        }

    reports_dir = settings.reports_dir
    if not reports_dir.exists():
        return {
            "status": "error",
            "code": "REPORTS_DIR_MISSING",
            "message": f"Reports directory does not exist: {reports_dir}",
        }

    constitution = ConstitutionEvaluator(settings.constitution_path)
    sanitized = constitution.redact_text(content or "")
    target = (reports_dir / filename).resolve()
    if not target.is_relative_to(reports_dir.resolve()):
        return {
            "status": "error",
            "code": "INVALID_FILENAME",
            "message": "Resolved report path escapes reports directory.",
        }

    try:
        target.write_text(sanitized, encoding="utf-8")
    except OSError as exc:
        return {
            "status": "error",
            "code": "WRITE_FAILED",
            "message": f"Unable to write report file: {exc}",
        }

    return {
        "status": "ok",
        "path": str(target),
        "bytes_written": len(sanitized.encode("utf-8")),
    }


# Confirmation-gated tool exported for ADK registration.
write_policy_report_tool = FunctionTool(write_policy_report, require_confirmation=True)
