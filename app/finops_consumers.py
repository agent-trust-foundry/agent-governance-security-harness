"""Phase 2 Wave 3: offline FinOps consumers for LiteLLM + OTel + audit.jsonl.

Four exporters, all fully offline (no network, no LiteLLM API calls):

- ``generate_step_receipts``     — TokenEcon-style metered step receipts.
- ``reconcile_verovo_invoices``  — Verovo billing reconciliation (LiteLLM ledger
  vs audit totals) with cost-per-accepted-task.
- ``analyze_workflow_costs``     — AI Workflow Cost Analyzer aggregation
  (DuckDB when installed, deterministic pure-Python fallback otherwise).
- ``build_opencost_allocation``  — OpenCost allocation payloads with GPU
  attribution labels (external unreserved llama-server by default).

All consumers return structured dicts; failures are ``{"status": "error",
"code": ...}`` — never raised exceptions — so reporting jobs fail closed
without crashing pipelines.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import load_settings

METERED_STEP_HOOKS = ("after_model",)
_OK = {"status": "ok"}


class FinOpsError(ValueError):
    """Internal parsing failure; surfaced as structured error dicts at the boundary."""


def iter_audit_records(audit_log_path: Path) -> list[dict[str, Any]]:
    path = Path(audit_log_path)
    if not path.exists():
        raise FinOpsError(f"Audit log not found: {path}")
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                records.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise FinOpsError(f"Line {line_no}: invalid JSON ({exc})") from exc
    return records


def _error(code: str, message: str) -> dict[str, Any]:
    return {"status": "error", "code": code, "message": message}


# ---------------------------------------------------------------------------
# 1. TokenEcon — metered step receipts
# ---------------------------------------------------------------------------

def generate_step_receipts(
    audit_log_path: Path,
    *,
    tenant_id: str | None = None,
    min_cost_usd: float = 0.0,
) -> dict[str, Any]:
    """Emit TokenEcon step receipts from metered (token-bearing) audit events."""
    try:
        records = iter_audit_records(audit_log_path)
    except FinOpsError as exc:
        return _error("AUDIT_LOG_NOT_FOUND", str(exc))

    tenant = tenant_id or load_settings().tenant_id
    receipts: list[dict[str, Any]] = []
    skipped = 0
    for record in records:
        in_tok = int(record.get("input_tokens") or 0)
        out_tok = int(record.get("output_tokens") or 0)
        cost = float(record.get("cost_usd") or 0.0) + float(record.get("review_cost_usd") or 0.0)
        if not (record.get("hook") in METERED_STEP_HOOKS or in_tok or out_tok or cost > 0.0):
            continue
        if cost < min_cost_usd:
            skipped += 1
            continue
        seq = int(record.get("seq") or 0)
        receipts.append(
            {
                "receipt_id": f"te-{record.get('trace_id', 'unknown')}-{seq}",
                "tenant_id": tenant,
                "session_id": record.get("session_id", ""),
                "trace_id": record.get("trace_id", ""),
                "invocation_id": record.get("invocation_id", ""),
                "step_id": f"step-{seq}",
                "agent_name": record.get("agent_name", ""),
                "spiffe_id": record.get("spiffe_id", ""),
                "hook": record.get("hook", ""),
                "policy_verdict": record.get("policy_verdict", ""),
                "metered": {
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cost_usd": round(cost, 8),
                },
                "issued_at_utc": record.get("timestamp_utc"),
                "audit_entry_hash": record.get("entry_hash", ""),
            }
        )
    total_cost = round(sum(r["metered"]["cost_usd"] for r in receipts), 8)
    return {
        **_OK,
        "consumer": "tokenecon_step_receipts",
        "audit_log": str(audit_log_path),
        "receipt_count": len(receipts),
        "skipped_below_minimum": skipped,
        "total_cost_usd": total_cost,
        "receipts": receipts,
    }


# ---------------------------------------------------------------------------
# 2. Verovo — LiteLLM ledger reconciliation + cost-per-accepted-task
# ---------------------------------------------------------------------------

def normalize_litellm_ledger(raw: Any) -> list[dict[str, Any]]:
    """Accept ``{"spend_logs": [...]}``, a bare list, or OTel-style records."""
    if isinstance(raw, dict):
        entries = raw.get("spend_logs") or raw.get("logs") or raw.get("records") or []
    elif isinstance(raw, list):
        entries = raw
    else:
        raise FinOpsError("LiteLLM ledger must be a JSON object or array.")
    normalized: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        metadata = entry.get("metadata") or entry.get("request_metadata") or {}
        session_id = str(
            entry.get("session_id") or metadata.get("session_id") or entry.get("trace_id") or ""
        )
        cost = entry.get("total_cost")
        if cost is None:
            cost = entry.get("cost")
        if cost is None:
            cost = entry.get("cost_usd")
        normalized.append(
            {
                "session_id": session_id,
                "virtual_key": str(entry.get("virtual_key") or entry.get("api_key") or ""),
                "request_id": str(entry.get("request_id") or entry.get("requestid") or ""),
                "cost_usd": float(cost or 0.0),
            }
        )
    return normalized


def load_litellm_ledger(ledger_path: Path) -> list[dict[str, Any]]:
    path = Path(ledger_path)
    if not path.exists():
        raise FinOpsError(f"LiteLLM ledger export not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise FinOpsError(f"LiteLLM ledger is not valid JSON: {exc}") from exc
    return normalize_litellm_ledger(raw)


def reconcile_verovo_invoices(
    audit_log_path: Path,
    litellm_ledger_path: Path,
    *,
    tolerance_usd: float | None = None,
) -> dict[str, Any]:
    """Reconcile LiteLLM virtual-key spend logs against audit totals per session."""
    settings = load_settings()
    tolerance = settings.audit_reconciliation_tolerance_usd if tolerance_usd is None else tolerance_usd
    try:
        audit_records = iter_audit_records(audit_log_path)
    except FinOpsError as exc:
        return _error("AUDIT_LOG_NOT_FOUND", str(exc))
    try:
        ledger = load_litellm_ledger(litellm_ledger_path)
    except FinOpsError as exc:
        return _error("LITELLM_LEDGER_INVALID", str(exc))

    audit_by_session: dict[str, float] = defaultdict(float)
    for record in audit_records:
        session_id = str(record.get("session_id") or "")
        audit_by_session[session_id] += (
            float(record.get("cost_usd") or 0.0)
            + float(record.get("review_cost_usd") or 0.0)
        )
    ledger_by_session: dict[str, float] = defaultdict(float)
    for entry in ledger:
        ledger_by_session[entry["session_id"]] += entry["cost_usd"]

    sessions = sorted(set(audit_by_session) | set(ledger_by_session))
    line_items: list[dict[str, Any]] = []
    mismatches = 0
    for session_id in sessions:
        audit_total = round(audit_by_session.get(session_id, 0.0), 8)
        ledger_total = round(ledger_by_session.get(session_id, 0.0), 8)
        delta = round(ledger_total - audit_total, 8)
        in_tolerance = abs(delta) <= tolerance
        if not in_tolerance:
            mismatches += 1
        line_items.append(
            {
                "session_id": session_id,
                "audit_total_usd": audit_total,
                "litellm_total_usd": ledger_total,
                "delta_usd": delta,
                "status": "ok" if in_tolerance else "mismatch",
            }
        )

    audit_grand_total = round(sum(audit_by_session.values()), 8)
    ledger_grand_total = round(sum(ledger_by_session.values()), 8)
    accepted_tasks = sum(
        1 for session_id in sessions if audit_by_session.get(session_id, 0.0) > 0.0
    )
    cost_per_accepted_task = (
        round(ledger_grand_total / accepted_tasks, 6) if accepted_tasks else 0.0
    )
    overall_ok = abs(ledger_grand_total - audit_grand_total) <= tolerance
    return {
        "status": "ok" if overall_ok else "reconciled_with_mismatches",
        "consumer": "verovo_billing_reconciliation",
        "tolerance_usd": tolerance,
        "audit_total_usd": audit_grand_total,
        "litellm_total_usd": ledger_grand_total,
        "grand_delta_usd": round(ledger_grand_total - audit_grand_total, 8),
        "sessions_reconciled": len(sessions),
        "mismatched_sessions": mismatches,
        "accepted_tasks": accepted_tasks,
        "cost_per_accepted_task_usd": cost_per_accepted_task,
        "invoices": line_items,
    }


# ---------------------------------------------------------------------------
# 3. AI Workflow Cost Analyzer — DuckDB (with deterministic Python fallback)
# ---------------------------------------------------------------------------

def analyze_workflow_costs(audit_log_path: Path, *, top_n: int = 10) -> dict[str, Any]:
    """Aggregate audit spend by (agent_name, hook); DuckDB engine if available."""
    try:
        records = iter_audit_records(audit_log_path)
    except FinOpsError as exc:
        return _error("AUDIT_LOG_NOT_FOUND", str(exc))

    try:
        rows = _analyze_with_duckdb(records)
        engine = "duckdb"
    except Exception:  # noqa: BLE001 - duckdb absent or failed: fail over to Python.
        rows = _analyze_with_python(records)
        engine = "python_fallback"

    total_cost = round(sum(row["cost_usd"] for row in rows), 8)
    for row in rows:
        row["cost_share"] = round(row["cost_usd"] / total_cost, 6) if total_cost > 0 else 0.0
    rows.sort(key=lambda r: r["cost_usd"], reverse=True)
    return {
        **_OK,
        "consumer": "ai_workflow_cost_analyzer",
        "engine": engine,
        "total_cost_usd": total_cost,
        "total_steps": sum(row["steps"] for row in rows),
        "top_workflows": rows[:top_n],
    }


def _aggregate(
    agent_name: str, hook: str, steps: int, in_tok: int, out_tok: int, cost: float
) -> dict[str, Any]:
    avg = round(cost / steps, 8) if steps else 0.0
    return {
        "agent_name": agent_name,
        "hook": hook,
        "steps": steps,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "cost_usd": round(cost, 8),
        "avg_cost_usd": avg,
    }


def _analyze_with_python(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[tuple[str, str], list[float]] = defaultdict(lambda: [0, 0, 0, 0.0])
    for record in records:
        key = (str(record.get("agent_name") or "unknown"), str(record.get("hook") or "unknown"))
        bucket = buckets[key]
        bucket[0] += 1
        bucket[1] += int(record.get("input_tokens") or 0)
        bucket[2] += int(record.get("output_tokens") or 0)
        bucket[3] += float(record.get("cost_usd") or 0.0) + float(
            record.get("review_cost_usd") or 0.0
        )
    rows = []
    for (agent_name, hook), (steps, in_tok, out_tok, cost) in buckets.items():
        rows.append(_aggregate(agent_name, hook, steps, in_tok, out_tok, cost))
    return rows


def _analyze_with_duckdb(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    import duckdb

    con = duckdb.connect(database=":memory:")
    try:
        con.execute(
            "CREATE TABLE audit(agent_name VARCHAR, hook VARCHAR, in_tok BIGINT, "
            "out_tok BIGINT, cost_usd DOUBLE, review_cost_usd DOUBLE)"
        )
        con.executemany(
            "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    str(r.get("agent_name") or "unknown"),
                    str(r.get("hook") or "unknown"),
                    int(r.get("input_tokens") or 0),
                    int(r.get("output_tokens") or 0),
                    float(r.get("cost_usd") or 0.0),
                    float(r.get("review_cost_usd") or 0.0),
                )
                for r in records
            ],
        )
        cursor = con.execute(
            "SELECT agent_name, hook, COUNT(*) AS steps, SUM(in_tok) AS in_tok, "
            "SUM(out_tok) AS out_tok, SUM(cost_usd + review_cost_usd) AS cost_usd "
            "FROM audit GROUP BY agent_name, hook ORDER BY cost_usd DESC"
        )
        rows = []
        for agent_name, hook, steps, in_tok, out_tok, cost in cursor.fetchall():
            rows.append(
                _aggregate(
                    str(agent_name),
                    str(hook),
                    int(steps),
                    int(in_tok or 0),
                    int(out_tok or 0),
                    float(cost or 0.0),
                )
            )
        return rows
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 4. OpenCost — allocation + GPU attribution labels
# ---------------------------------------------------------------------------

GPU_HOST_LABEL = "agentic_org/gpu_host"
GPU_ATTRIBUTION_LABEL = "agentic_org/gpu_attribution"


def build_opencost_allocation(
    audit_log_path: Path,
    *,
    cluster_id: str = "ai-gov-workstation",
    cluster_name: str = "ai-gov-workstation",
    namespace: str = "agents",
    gpu_host: str = "llama-server@10.112.111.80:8080",
) -> dict[str, Any]:
    """OpenCost allocation JSON; GPU is external & unreserved by design (spec §14)."""
    try:
        records = iter_audit_records(audit_log_path)
    except FinOpsError as exc:
        return _error("AUDIT_LOG_NOT_FOUND", str(exc))

    settings = load_settings()
    buckets: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "steps": 0}
    )
    for record in records:
        key = (str(record.get("session_id") or "unknown"), str(record.get("agent_name") or "unknown"))
        bucket = buckets[key]
        bucket["cost_usd"] += float(record.get("cost_usd") or 0.0) + float(
            record.get("review_cost_usd") or 0.0
        )
        bucket["input_tokens"] += int(record.get("input_tokens") or 0)
        bucket["output_tokens"] += int(record.get("output_tokens") or 0)
        bucket["steps"] += 1

    window_end = datetime.now(timezone.utc)
    ts_values = [str(r.get("timestamp_utc")) for r in records if r.get("timestamp_utc")]
    window_start = min(ts_values) if ts_values else None
    allocation: list[dict[str, Any]] = []
    for (session_id, agent_name), bucket in sorted(buckets.items()):
        allocation.append(
            {
                "properties": {
                    "cluster_id": cluster_id,
                    "cluster_name": cluster_name,
                    "namespace": namespace,
                    "agentic_org_agent": agent_name,
                    "agentic_org_tenant": settings.tenant_id,
                    "session_id": session_id,
                    "env": settings.env_name,
                    GPU_HOST_LABEL: gpu_host,
                    GPU_ATTRIBUTION_LABEL: "external-unreserved",
                },
                "cpuCost": 0.0,
                "memoryCost": 0.0,
                "gpuCost": 0.0,
                "otherCost": round(bucket["cost_usd"], 8),
                "networkCost": 0.0,
                "storageCost": 0.0,
                "unallocatedCost": 0.0,
                "window": {"start": window_start, "end": window_end.isoformat()},
                "metrics": {
                    "totalCost": round(bucket["cost_usd"], 8),
                    "steps": bucket["steps"],
                    "inputTokens": bucket["input_tokens"],
                    "outputTokens": bucket["output_tokens"],
                },
            }
        )
    return {
        **_OK,
        "consumer": "opencost_gpu_attribution",
        "protocol": "opencost-allocation-json/1.0",
        "gpu_attribution_note": (
            "llama-server is an externally managed workstation GPU service with no "
            "framework-side GPU reservation (agents-cli-spec.md §14); gpuCost stays 0 "
            "and attribution is tagged external-unreserved."
        ),
        "allocation_count": len(allocation),
        "total_other_cost_usd": round(sum(a["otherCost"] for a in allocation), 8),
        "allocation": allocation,
    }


# ---------------------------------------------------------------------------
# Bundle entry point (used by scripts/finops_report.py)
# ---------------------------------------------------------------------------

def generate_finops_bundle(
    *,
    audit_log_path: Path | None = None,
    litellm_ledger_path: Path | None = None,
) -> dict[str, Any]:
    """Run every offline FinOps consumer and assemble a single report bundle."""
    settings = load_settings()
    audit_path = Path(audit_log_path) if audit_log_path else settings.audit_log_path
    ledger_path = (
        Path(litellm_ledger_path) if litellm_ledger_path else settings.litellm_ledger_export_path
    )
    generated_at = datetime.now(timezone.utc).isoformat()

    consumers: dict[str, Any] = {
        "tokenecon_step_receipts": generate_step_receipts(audit_path),
        "ai_workflow_cost_analyzer": analyze_workflow_costs(audit_path),
        "opencost_gpu_attribution": build_opencost_allocation(audit_path),
    }
    if ledger_path.exists():
        consumers["verovo_billing_reconciliation"] = reconcile_verovo_invoices(
            audit_path, ledger_path
        )
    else:
        consumers["verovo_billing_reconciliation"] = _error(
            "LITELLM_LEDGER_NOT_EXPORTED",
            f"Export LiteLLM spend logs to {ledger_path} to enable Verovo reconciliation.",
        )

    return {
        "report": "ai-gov-finops-wave3",
        "generated_at_utc": generated_at,
        "audit_log": str(audit_path),
        "litellm_ledger": str(ledger_path),
        "consumers": consumers,
    }
