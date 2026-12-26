#!/usr/bin/env python3
"""Offline FinOps report CLI (Phase 2 Wave 3).

Usage:
    python scripts/finops_report.py [--audit-log PATH] [--ledger PATH]
                                    [--out PATH] [--top-n N]

Runs every offline FinOps consumer (TokenEcon step receipts, Verovo
reconciliation, AI Workflow Cost Analyzer, OpenCost GPU attribution) over
``audit.jsonl`` and the LiteLLM spend-log export, writes the JSON bundle,
and prints a short summary. Exit code 2 when reconciliation is out of
tolerance (fail-closed for CI/cron consumers).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Allow running without an installed package layout (repo root on sys.path).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import load_settings  # noqa: E402
from app.finops_consumers import generate_finops_bundle  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-Gov Wave 3 offline FinOps report")
    parser.add_argument("--audit-log", type=Path, default=None,
                        help="Path to audit.jsonl (default: settings.audit_log_path)")
    parser.add_argument("--ledger", type=Path, default=None,
                        help="LiteLLM spend-log export (default: data/litellm_spend_logs.json)")
    parser.add_argument("--out", type=Path, default=None,
                        help="Output path (default: reports/finops_wave3_<timestamp>.json)")
    args = parser.parse_args(argv)

    settings = load_settings()
    bundle = generate_finops_bundle(
        audit_log_path=args.audit_log,
        litellm_ledger_path=args.ledger,
    )

    out_path = args.out
    if out_path is None:
        stamp = bundle["generated_at_utc"].replace(":", "").replace("-", "")
        out_path = settings.reports_dir / f"finops_wave3_{stamp}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2, default=str), encoding="utf-8")

    consumers = bundle["consumers"]
    print(f"FinOps report written to {out_path}")
    print(f"Audit log        : {bundle['audit_log']}")
    print(f"LiteLLM ledger   : {bundle['litellm_ledger']}")
    print(f"Consumers        : {', '.join(sorted(consumers))}")

    econ = consumers["tokenecon_step_receipts"]
    if econ.get("status") == "ok":
        print(f"TokenEcon        : {econ['receipt_count']} receipts, "
              f"${econ['total_cost_usd']:.6f} metered")
    else:
        print(f"TokenEcon        : ERROR {econ.get('code')}")

    analyzer = consumers["ai_workflow_cost_analyzer"]
    if analyzer.get("status") == "ok":
        print(f"Cost Analyzer    : engine={analyzer['engine']}, "
              f"${analyzer['total_cost_usd']:.6f} across {analyzer['total_steps']} steps")
    else:
        print(f"Cost Analyzer    : ERROR {analyzer.get('code')}")

    verovo = consumers["verovo_billing_reconciliation"]
    if verovo["status"] == "ok":
        print(f"Verovo           : reconciled ({verovo['sessions_reconciled']} sessions), "
              f"cost/accepted-task ${verovo['cost_per_accepted_task_usd']:.6f}")
    elif verovo["status"] == "reconciled_with_mismatches":
        print(f"Verovo           : {verovo['mismatched_sessions']} session(s) out of "
              f"tolerance ${verovo['tolerance_usd']} (grand delta "
              f"${verovo['grand_delta_usd']})")
    else:
        print(f"Verovo           : {verovo.get('code')} — {verovo.get('message')}")

    opencost = consumers["opencost_gpu_attribution"]
    if opencost.get("status") == "ok":
        print(f"OpenCost         : {opencost['allocation_count']} allocation rows "
              f"(GPU: external-unreserved)")
    else:
        print(f"OpenCost         : ERROR {opencost.get('code')}")

    if verovo["status"] == "reconciled_with_mismatches":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
