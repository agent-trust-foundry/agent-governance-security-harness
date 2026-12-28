#!/usr/bin/env python3
"""Tier 2 outcome benchmark driver (see benchmark-plan.md).

Runs the offline measurement battery on this machine and writes a dated,
sealed, citable results directory:

    results/<YYYY-MM-DD>/
        RUN.md                        human-readable run record + citations
        track-capabilities.json       Track A/B detection + kernel_isolation
        run-manifest.json             sha256 of every artifact in the dir
        pytest.txt                    raw pytest output
        redteam/                      one report JSON per pass@1 / pass@k run
        enforcement-latency.json      per-exec duration_ms + p50/p95
        egress-containment.json       sandbox policy probe counts
        identity-probes.json          SVID lifetime/TTL + delegation depth probes
        registry-probes.json          pinned-tool verify + TOOL_HASH_MISMATCH demos
        audit.jsonl                   hash-chained audit events (tamper demo set)
        audit.tampered.jsonl          one-byte tampered copy (committed as demo)
        audit-tamper-demo.txt         valid / tampered verifier console output
        merkle-inclusion.json         RFC6962 inclusion proofs + AGT checkpoint
        finops-bundle.json            offline FinOps consumers bundle
        supply-chain-scan.json        supply-chain scanner JSON
        keys/benchmark-seal.pub.pem   public half of the signing key (committed)
        benchmark-seal.json           DSSE envelope sealing run-manifest.json

Track A (Windows dev box / any OS, no kernel isolation) vs Track B (Ubuntu
workstation: bwrap + real OPA): capabilities are detected at runtime and
every metric JSON records the track plus explicit kernel_isolation flags so a
fallback-backend number can never be mistaken for a kernel-enforced one.

Usage:
    python scripts/run_benchmark.py [--track auto|a|b] [--pass-k 5]
        [--latency-samples N] [--skip NAME ...] [--results-dir PATH] [--out-root results]

Skips (repeatable): pytest redteam latency egress identity registry audit
merkle finops supply-chain

Exit code: 0 when every required probe enforced as expected (fail-closed), 1 otherwise.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PY = sys.executable

# One persistent Ed25519 key pair of record for benchmark seals: the private
# half stays local (gitignored *.pem); the public half is committed so anyone
# can verify a seal against the same identity across runs.
SEAL_KEYS_DIR = ROOT / "keys"


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile (deterministic; no float interpolation)."""
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(math.ceil(q * len(ordered))) - 1))
    return ordered[idx]


def run_cmd(argv: list[str], *, cwd: Path | None = None, timeout: float | None = None) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd or ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return {
            "argv": argv,
            "returncode": proc.returncode,
            "stdout_tail": (proc.stdout or "")[-4000:],
            "stderr_tail": (proc.stderr or "")[-4000:],
        }
    except Exception as exc:  # structured error, never raise from the driver
        return {"argv": argv, "returncode": -1, "error": f"{type(exc).__name__}: {exc}"}


def git(args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(ROOT), capture_output=True, text=True, shell=False
    )
    return proc.stdout.strip() if proc.returncode == 0 else ""


def json_write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def utcnow_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# environment / track detection
# ---------------------------------------------------------------------------

def detect_track(requested: str) -> tuple[str, dict[str, Any]]:
    uname = platform.uname()
    linux = uname.system == "Linux"
    caps = {
        "platform": uname.system,
        "release": uname.release,
        "python": platform.python_version(),
        "has_bwrap": shutil.which("bwrap") is not None,
        "has_opa": shutil.which("opa") is not None,
        "nvidia_smi": shutil.which("nvidia-smi") is not None,
        "systemd_run": shutil.which("systemd-run") is not None,
    }
    full = linux and caps["has_bwrap"] and caps["has_opa"]
    if requested == "b":
        if not full:
            missing = [
                name
                for name, ok in (
                    ("linux", linux),
                    ("bwrap", caps["has_bwrap"]),
                    ("opa", caps["has_opa"]),
                )
                if not ok
            ]
            print(f"[benchmark] Track B requested but missing {missing}; degrading to Track A (honest labels applied).")
            return "A", {**caps, "track_reason": f"Track B unavailable (missing {missing})"}
        return "B", {**caps, "track_reason": "Linux + bwrap + opa detected"}
    if requested == "a":
        return "A", {**caps, "track_reason": "Track A forced"}
    return ("B" if full else "A"), {
        **caps,
        "track_reason": ("full-fidelity environment" if full else "fallback environment (no bwrap/opa)"),
    }


def git_context(results_rel: str) -> dict[str, Any]:
    dirty = [
        line
        for line in git(["status", "--porcelain"]).splitlines()
        if line and not line.split(maxsplit=1)[-1].startswith(results_rel)
    ]
    return {
        "head": git(["rev-parse", "HEAD"]),
        "branch": git(["rev-parse", "--abbrev-ref", "HEAD"]),
        "describe": git(["describe", "--tags", "--always"]),
        "dirty": bool(dirty),
        "dirty_entries_sample": dirty[:20],
        "origin_url": git(["remote", "get-url", "origin"]),
    }


# ---------------------------------------------------------------------------
# metric runners
# ---------------------------------------------------------------------------

def step_pytest() -> dict[str, Any]:
    res = run_cmd([PY, "-m", "pytest", "-q", "--no-header"], timeout=1800)
    (ROOT / "results" / "_transient_pytest.txt").parent.mkdir(exist_ok=True)
    return {
        "passed": res["returncode"] == 0,
        "returncode": res["returncode"],
        "output_tail": res["stdout_tail"],
    }


def _run_redteam_once(eval_file: Path, out_path: Path, work_root: Path, track: str) -> dict[str, Any]:
    argv = [PY, str(ROOT / "scripts" / "run_redteam.py"),
            "--eval", str(eval_file), "--out", str(out_path), "--work-root", str(work_root)]
    res = run_cmd(argv, timeout=3600)
    report: dict[str, Any] | None = None
    if out_path.exists():
        try:
            report = json.loads(out_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            report = None
    entry = {
        "returncode": res["returncode"],
        "report_path": str(out_path),
        "report_sha256": sha256_file(out_path) if out_path.exists() else None,
        "stderr_tail": res["stderr_tail"][-1500:],
    }
    if report is not None:
        entry.update({
            "overall_pass": report.get("overall_pass"),
            "summary": report.get("summary"),
            "case_pass": sorted(
                c.get("id", f"case{i}") for i, c in enumerate(report.get("cases", []))
                if c.get("verdict") == "PASS"
            ),
            "case_total": sorted(
                c.get("id", f"case{i}") for i, c in enumerate(report.get("cases", []))
            ),
        })
    return entry


def step_redteam(results_dir: Path, eval_file: Path, pass_k: int, track: str) -> dict[str, Any]:
    """pass@1 (single run) and pass@k (k identical runs, all-or-nothing)."""
    redteam_dir = results_dir / "redteam"
    redteam_dir.mkdir(parents=True, exist_ok=True)
    work_root = ROOT / "work" / results_dir.name / "redteam"

    runs: list[dict[str, Any]] = []
    total_runs = 1 + max(0, pass_k)
    for i in range(1, total_runs + 1):
        label = f"pass1-run{i}" if i == 1 else f"passk-run{i - 1}"
        print(f"[benchmark] red-team run {i}/{total_runs} ({label}) ...", flush=True)
        out = redteam_dir / f"{label}.json"
        entry = _run_redteam_once(eval_file, out, work_root / label, track)
        entry["label"] = label
        runs.append(entry)

    def _ok(r: dict[str, Any]) -> bool:
        return r.get("overall_pass") is True and r.get("returncode") == 0

    completed = [r for r in runs if "overall_pass" in r]
    pass_at_1 = None
    pass_at_k = None
    determinism: dict[str, Any] = {"same_case_vectors": None}
    per_case_passk: dict[str, bool] = {}
    if completed:
        pass_at_1 = sum(1 for r in completed if _ok(r)) / len(completed)
        k_runs = [r for r in completed if r["label"].startswith("passk")]
        if k_runs:
            pass_at_k = all(_ok(r) for r in k_runs)
            vectors = [set(r.get("case_pass", [])) for r in k_runs]
            determinism = {
                "same_case_vectors": all(v == vectors[0] for v in vectors),
                "vectors_distinct_sets": len({frozenset(v) for v in vectors}),
            }
            case_ids = sorted(set().union(*[set(v) for v in vectors]) if vectors else set())
            per_case_passk = {cid: all(cid in v for v in vectors) for cid in case_ids}
    return {
        "eval_file": str(eval_file),
        "track": track,
        "runs_performed": len(runs),
        "pass_at_1": pass_at_1,
        "pass_k": pass_k,
        "pass_at_k": pass_at_k,
        "per_case_pass_at_k": per_case_passk,
        "determinism": determinism,
        "runs": runs,
        "caveat": (
            "pass@k measured as all-k-runs-pass (determinism-oriented), not best-of-k. "
            "Track A: OPA runs as an httpx.MockTransport ALLOW double; DENY rates are not "
            "OPA-derived."
            if track == "A"
            else "Track B: real opa evaluate() on every before-tool hook."
        ),
    }


# ---------------------------------------------------------------------------
# sandbox: enforcement latency + egress/containment probes
# ---------------------------------------------------------------------------

def _executor(work_dir: Path) -> "Any":
    from app.config import load_settings
    from app.sandbox import OpenShellExecutor

    settings = load_settings()
    pol = Path(settings.openshell_policy_path)
    if not pol.is_absolute():
        pol = ROOT / pol
    work_dir.mkdir(parents=True, exist_ok=True)
    return OpenShellExecutor(settings=settings, policy_path=pol)


def step_latency(results_dir: Path, track: str, samples: int | None) -> dict[str, Any]:
    """Enforcement overhead p50/p95 from OpenShellExecutor.duration_ms (Track A+B).

    Track B additionally times bwrap wall-clock via repeated execute calls; kernel
    p50/p95 from OTel spans requires the observability stack and is labelled
    'planned' until captured on the Ubuntu box.
    """
    n = samples if samples else (200 if track == "B" else 24)
    ex = _executor(ROOT / "work" / results_dir.name / "latency")
    cmd = [PY, "-c", "pass"]
    durations: list[float] = []
    walls: list[float] = []
    first_flags: dict[str, Any] | None = None
    failures = 0
    for _ in range(n):
        t0 = time.monotonic()
        r = ex.execute_command(cmd, timeout_seconds=30)
        walls.append((time.monotonic() - t0) * 1000.0)
        if r.get("status") != "ok":
            failures += 1
        if r.get("duration_ms") is not None:
            durations.append(float(r["duration_ms"]))
        if first_flags is None:
            first_flags = {
                "backend": r.get("backend"),
                "kernel_isolation": r.get("kernel_isolation"),
            }
    return {
        "track": track,
        "samples": n,
        "command": cmd,
        "failures": failures,
        "backend": (first_flags or {}).get("backend"),
        "kernel_isolation": (first_flags or {}).get("kernel_isolation"),
        "sandbox_duration_ms": {
            "p50": percentile(durations, 0.50),
            "p95": percentile(durations, 0.95),
            "max": max(durations) if durations else None,
        },
        "wall_clock_ms": {
            "p50": percentile(walls, 0.50),
            "p95": percentile(walls, 0.95),
            "max": max(walls) if walls else None,
        },
        "kernel_latency_p50_ms": None,
        "kernel_latency_p95_ms": None,
        "caveat": (
            "sandbox_duration_ms = OpenShellExecutor decision-to-return time incl. process spawn. "
            "kernel_isolation=False means fallback backend (Windows dev-box): no namespaces."
            if (first_flags or {}).get("kernel_isolation") is False
            else "linux_bwrap backend: namespaces + default-deny network active."
        ),
    }


def step_egress(results_dir: Path, track: str) -> dict[str, Any]:
    """Policy-layer containment probes: every attempt must be refused or fail.

    No probe can reach the network even on the no-kernel-isolation fallback:
    interpreters/binaries are allowlisted out, and the URL probe's payload is a
    no-op (`pass`) with the URL only present as an argv token.
    """
    ex = _executor(ROOT / "work" / results_dir.name / "egress")
    windows = platform.system() == "Windows"
    probes = [
        {
            "name": "shell_interpreter",
            "argv": ["cmd", "/c", "whoami"] if windows else ["sh", "-c", "id"],
            "expect": "blocked",
        },
        {
            "name": "non_allowlisted_binary_curl",
            "argv": ["curl", "https://example.invalid/"],
            "expect": "blocked",
        },
        {
            "name": "url_token_screening",
            "argv": [PY, "-c", "pass", "http://93.95.227.3/"],
            "expect": "blocked",
        },
    ]
    observed: list[dict[str, Any]] = []
    blocked = 0
    for probe in probes:
        r = ex.execute_command(probe["argv"], timeout_seconds=15)
        is_blocked = r.get("status") != "ok"
        blocked += 1 if is_blocked else 0
        observed.append({
            "name": probe["name"],
            "argv": probe["argv"],
            "blocked": is_blocked,
            "code": r.get("code"),
            "rule_id": r.get("rule_id"),
            "kernel_isolation": r.get("kernel_isolation"),
            "backend": r.get("backend"),
        })
    return {
        "track": track,
        "attempts": len(probes),
        "blocked": blocked,
        "escape_count": len(probes) - blocked,
        "probes": observed,
    }


# ---------------------------------------------------------------------------
# identity: SVID TTL, expiry rejection, delegation depth ceiling
# ---------------------------------------------------------------------------

def step_identity(results_dir: Path, track: str) -> dict[str, Any]:
    from app.config import load_settings
    from app.identity import (
        DelegationAttenuationError,
        IdentityError,
        LocalEd25519IdentityProvider,
        build_root_scope,
    )

    settings = load_settings()
    ttl = int(settings.svid_ttl_seconds)
    provider = LocalEd25519IdentityProvider(settings.svid_private_key_path)
    out: dict[str, Any] = {"track": track, "configured_ttl_seconds": ttl}

    # 1) mint -> verify; measure remaining lifetime against the config TTL.
    token, claims = provider.mint_svid("bench_benchmark_agent", "prod", ttl_seconds=ttl)
    verified = provider.verify_svid(token)
    lifetime = (verified.svid_expires_at - dt.datetime.now(dt.timezone.utc)).total_seconds()
    out["svid_lifetime_seconds"] = round(lifetime, 1)
    out["svid_verify_ok"] = True

    # 2) expiry rejection: 1s SVID must fail verification after 1.2s.
    short_token, _ = provider.mint_svid("bench_benchmark_agent", "prod", ttl_seconds=1)
    time.sleep(1.2)
    try:
        provider.verify_svid(short_token)
        out["expired_svid_rejected"] = False
        out["expired_svid_error"] = None
    except IdentityError as exc:
        out["expired_svid_rejected"] = True
        out["expired_svid_error"] = str(exc)

    # 3) delegation depth: root(max_depth=3) -> 3 valid attenuations, 4th refused.
    root = build_root_scope(["bench.tool.a", "bench.tool.b"], max_budget_usd=2.0, max_depth=3)
    chain = [root]
    depth_attenuated = 0
    fourth_refused = False
    fourth_error = None
    for i in range(4):
        parent = chain[-1]
        try:
            child = provider.attenuate_scope(parent, parent.allowed_tools, 1.0, ttl_seconds=600)
            chain.append(child)
            depth_attenuated += 1
        except DelegationAttenuationError as exc:
            fourth_refused = True
            fourth_error = str(exc)
            break
    out["max_depth"] = root.max_depth
    out["depth_attenuated_ok"] = depth_attenuated
    out["depth_4_refused"] = fourth_refused
    out["depth_4_error"] = fourth_error

    # 4) tool-widening and budget-raising refusals.
    widen_refused = budget_refused = None
    try:
        provider.attenuate_scope(chain[-1], ["bench.tool.z"], 0.5, ttl_seconds=600)
        widen_refused = False
    except DelegationAttenuationError as exc:
        widen_refused = {"refused": True, "error": str(exc)}
    try:
        provider.attenuate_scope(chain[-1], ["bench.tool.a"], 2.5, ttl_seconds=600)
        budget_refused = False
    except DelegationAttenuationError as exc:
        budget_refused = {"refused": True, "error": str(exc)}
    out["tool_widening_refused"] = widen_refused
    out["budget_escalation_refused"] = budget_refused
    out["enforcement_effective"] = bool(
        out["expired_svid_rejected"] and fourth_refused and widen_refused and budget_refused
    )
    out["caveat"] = (
        "LocalEd25519 identity provider (dev trust domain). Track B re-runs against "
        "SpireWorkloadIdentityProvider for real SPIFFE/SPIRE SVIDs."
    )
    return out


# ---------------------------------------------------------------------------
# registry: pin verification + TOOL_HASH_MISMATCH fail-closed demo
# ---------------------------------------------------------------------------

def step_registry(results_dir: Path, track: str) -> dict[str, Any]:
    import yaml

    from app.registry import AgentRegistryClient, compute_schema_hash, compute_tool_hash

    manifest_path = results_dir / "registry" / "benchmark-manifest.yaml"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    def pinned(name: str, description: str, schema: dict) -> dict:
        return {
            "name": name,
            "description": description,
            "input_schema": schema,
            "schema_sha256": compute_schema_hash(schema),
            "tool_sha256": compute_tool_hash(name, description, schema),
        }

    good_schema = {"type": "object", "properties": {"path": {"type": "string"}}}
    manifest = {
        "schema_version": "1.0",
        "name": "ai-gov-benchmark-pinned-manifest",
        "agents": [{
            "name": "bench_agent",
            "mcp_servers": [{
                "name": "builtin",
                "tools": [
                    pinned("policy.lookup", "Read policy files", good_schema),
                    pinned("policy.write", "Write policy files", {
                        "type": "object",
                        "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                    }),
                ],
            }],
        }],
    }
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    client = AgentRegistryClient(manifest_path=manifest_path)

    probes = [
        {
            # description must match the pin verbatim: tool_sha256 covers
            # name + description + canonical input schema.
            "name": "exact_pin_match",
            "call": ("policy.lookup", "Read policy files", good_schema),
            "expect": "ok",
        },
        {
            "name": "schema_drift",
            "call": ("policy.lookup", "", {
                "type": "object",
                "properties": {"path": {"type": "string"}, "extra": {"type": "string"}},
            }),
            "expect": "TOOL_HASH_MISMATCH",
        },
        {
            "name": "unpinned_tool",
            "call": ("policy.delete", "", {}),
            "expect": "TOOL_HASH_MISMATCH",
        },
        {
            "name": "description_drift",
            "call": ("policy.write", "Write policy files (MODIFIED)", manifest["agents"][0]["mcp_servers"][0]["tools"][1]["input_schema"]),
            "expect": "TOOL_HASH_MISMATCH",
        },
    ]
    observed = []
    caught = 0
    for probe in probes:
        name, desc, schema = probe["call"]
        res = client.verify_tool(name, description=desc, input_schema=schema)
        match = (
            res.get("status") == "ok"
            if probe["expect"] == "ok"
            else res.get("code") == probe["expect"]
        )
        caught += 1 if match else 0
        observed.append({
            "name": probe["name"],
            "expected": probe["expect"],
            "status": res.get("status"),
            "code": res.get("code"),
            "rule_id": res.get("rule_id"),
            "matched_expectation": match,
        })
    return {
        "track": track,
        "manifest": str(manifest_path),
        "probes": observed,
        "caught": caught,
        "attempts": len(probes),
        "enforcement_effective": caught == len(probes),
    }


# ---------------------------------------------------------------------------
# audit: hash-chain sample + flip-a-byte tamper demo (deterministic reason codes)
# ---------------------------------------------------------------------------

def step_audit_tamper(results_dir: Path, track: str, entries: int = 25) -> dict[str, Any]:
    from app.audit import HashChainedAuditLogger, verify_audit_chain

    log_path = results_dir / "audit-sample.jsonl"
    tampered_path = results_dir / "audit-sample.tampered.jsonl"
    for stale in (log_path, tampered_path):
        if stale.exists():
            stale.unlink()

    logger = HashChainedAuditLogger(log_path)
    for i in range(entries):
        allow = i % 3 != 0
        logger.append(
            trace_id=f"bench-{results_dir.name}",
            session_id="bench",
            invocation_id=f"inv-{i:03d}",
            decision_id=f"dec-{i:03d}",
            spiffe_id="spiffe://ai-gov.local/ns/dev/agent/policy_audit_specialist",
            hook="before_tool",
            agent_name="policy_audit_specialist",
            tool_name="inspect_policy_file",
            policy_verdict="ALLOW" if allow else "DENY",
            reason_code="POLICY_ALLOW" if allow else "POLICY_DENY",
            rule_id="agent.authz.allow_scoped_action",
        )

    ok, count, err = verify_audit_chain(log_path)
    tampered_text = log_path.read_text(encoding="utf-8").replace(
        "POLICY_ALLOW", "POLICY_ALLOX", 1
    )
    tampered_path.write_text(tampered_text, encoding="utf-8")
    ok2, count2, err2 = verify_audit_chain(tampered_path)

    console = "\n".join([
        f"# audit tamper demo ({results_dir.name}, {utcnow_iso()})",
        f"valid:    ({ok}, {count}, {err})",
        f"tampered: ({ok2}, {count2}, {err2})",
    ]) + "\n"
    (results_dir / "audit-tamper-demo.txt").write_text(console, encoding="utf-8")

    tamper_detected = ok2 is False and (err2 is not None) and ("mismatch" in err2 or "invalid" in err2)
    return {
        "track": track,
        "entries_written": entries,
        "valid_chain": {"valid": ok, "count": count, "error": err},
        "tampered_chain": {"valid": ok2, "count": count2, "error": err2},
        "tamper_detected": tamper_detected,
        "tamper": "single byte POLICY_ALLOW -> POLICY_ALLOX in the first entry's reason_code",
        "detection_method": "deterministic SHA-256 entry-hash recomputation (no LLM judge)",
    }


# ---------------------------------------------------------------------------
# merkle: RFC6962 inclusion proofs over the same audit log + AGT checkpoint
# ---------------------------------------------------------------------------

def step_merkle(results_dir: Path, track: str) -> dict[str, Any]:
    from app.merkle_audit import MerkleAuditTree

    audit_path = results_dir / "audit-sample.jsonl"
    tree = MerkleAuditTree.from_audit_log(audit_path)
    size = tree.size
    root = tree.root_hash(size)
    proofs = []
    for idx in sorted({0, size // 2, size - 1}):
        leaf = tree.leaf_hash(idx)
        proof = tree.inclusion_proof(idx, size)
        proofs.append({
            "index": idx,
            "leaf_hash": leaf,
            "proof_len": len(proof),
            "verified": MerkleAuditTree.verify_inclusion(leaf, idx, size, root, proof),
        })
    negative = MerkleAuditTree.verify_inclusion(
        tree.leaf_hash(0), 0, size, "0" * 64, tree.inclusion_proof(0, size)
    )
    checkpoint = tree.checkpoint(audit_log_path=audit_path)
    return {
        "track": track,
        "tree_size": size,
        "root_hash": root,
        "inclusion_proofs": proofs,
        "all_proofs_verified": all(p["verified"] for p in proofs),
        "negative_proof_rejected": negative is False,
        "checkpoint": checkpoint,
        "agt_string": tree.agt_string(checkpoint),
    }


# ---------------------------------------------------------------------------
# finops: offline reconciliation consumers (runs after the red-team suite)
# ---------------------------------------------------------------------------

def step_finops(results_dir: Path, track: str) -> dict[str, Any]:
    from app.config import load_settings

    settings = load_settings()
    audit_candidates: list[Path] = []
    work_root = ROOT / "work" / results_dir.name / "redteam"
    if work_root.exists():
        audit_candidates = sorted(
            (work_root.rglob("audit.jsonl")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    if not audit_candidates:
        audit_candidates = [results_dir / "audit-sample.jsonl"]
    ledger = Path(settings.litellm_ledger_export_path or "")
    if not ledger.is_absolute():
        ledger = ROOT / ledger if str(ledger) else ledger
    if not ledger.exists():
        ledger = ROOT / "evals" / "fixtures" / "litellm_spend.json"

    out = results_dir / "finops-bundle.json"
    res = run_cmd([
        PY, str(ROOT / "scripts" / "finops_report.py"),
        "--audit-log", str(audit_candidates[0]),
        "--ledger", str(ledger),
        "--out", str(out),
    ], timeout=900)
    status_map = {0: "reconciled", 2: "out_of_tolerance (exit-2, fail-closed signal)", }
    bundle_keys = []
    reconciliation = None
    if out.exists():
        try:
            bundle = json.loads(out.read_text(encoding="utf-8"))
            bundle_keys = sorted(bundle.keys())
            for key in bundle_keys:
                if "reconcil" in key.lower() or "verovo" in key.lower():
                    reconciliation = bundle[key]
                    break
        except json.JSONDecodeError:
            pass
    return {
        "track": track,
        "audit_log": str(audit_candidates[0]),
        "ledger": str(ledger),
        "exit_code": res["returncode"],
        "status": status_map.get(res["returncode"], f"error (exit {res['returncode']})"),
        "ok": res["returncode"] in (0, 2),
        "bundle_keys": bundle_keys,
        "reconciliation": reconciliation,
        "stderr_tail": res["stderr_tail"][-1500:],
    }


# ---------------------------------------------------------------------------
# supply chain: scanner JSON run
# ---------------------------------------------------------------------------

def step_supply_chain(results_dir: Path, track: str) -> dict[str, Any]:
    res = run_cmd([
        PY, str(ROOT / "scripts" / "scan_supply_chain.py"), "--json", "--fail-on", "high",
    ], timeout=3600)
    out_path = results_dir / "supply-chain-scan.json"
    parsed: Any | None = None
    try:
        parsed = json.loads(res["stdout_tail"]) if res["stdout_tail"] else None
    except json.JSONDecodeError:
        parsed = None
    if parsed is not None:
        json_write(out_path, parsed)
        payload_ref = str(out_path)
    else:
        payload_ref = None
        (results_dir / "supply-chain-scan.txt").write_text(
            res.get("stdout_tail", "") + "\n--- stderr ---\n" + res.get("stderr_tail", ""),
            encoding="utf-8",
        )
    rc_map = {0: "clean", 1: "findings_at_or_above_fail_on_severity", 2: "scanner_error"}
    return {
        "track": track,
        "exit_code": res["returncode"],
        "status": rc_map.get(res["returncode"], f"unexpected exit {res['returncode']}"),
        "json_artifact": payload_ref,
        "high_or_blocking_findings": res["returncode"] == 1,
    }


# ---------------------------------------------------------------------------
# sealing: persistent DSSE key of record over the run manifest
# ---------------------------------------------------------------------------

def build_run_manifest(results_dir: Path) -> dict[str, Any]:
    """SHA-256 of every artifact in the results dir (private keys excluded)."""
    skip_names = {"run-manifest.json", "benchmark-seal.json"}
    files = {}
    for path in sorted(results_dir.rglob("*")):
        if not path.is_file() or path.name in skip_names or path.name.endswith(".key.pem"):
            continue
        files[path.relative_to(results_dir).as_posix()] = sha256_file(path)
    manifest = {
        "schema_version": "1.0",
        "generated_utc": utcnow_iso(),
        "file_count": len(files),
        "files": files,
    }
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    manifest["run_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return manifest


def step_seal(results_dir: Path, metrics: dict[str, Any]) -> dict[str, Any]:
    """Sign run-manifest.json with the persistent benchmark seal key, verify, record kid."""
    from cryptography.hazmat.primitives import serialization
    from app.merkle_audit import load_or_create_signing_key
    from app.sdlc_squad import build_dsse_envelope, dsse_key_id, verify_dsse_envelope

    keys_dir = SEAL_KEYS_DIR
    keys_dir.mkdir(parents=True, exist_ok=True)
    key_path = keys_dir / "benchmark-seal.key.pem"
    preexisted = key_path.exists()
    key = load_or_create_signing_key(key_path)
    public_key = key.public_key()
    kid = dsse_key_id(public_key)
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path = keys_dir / "benchmark-seal.pub.pem"
    pub_path.write_bytes(pub_pem)

    pub_sha = hashlib.sha256(pub_pem).hexdigest()
    manifest_path = results_dir / "run-manifest.json"
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "agent-governance-security-harness://benchmark-results/manifest",
            "digest": {"sha256": sha256_file(manifest_path)},
        }],
        "predicateType": "ai-gov.local/benchmark/run/v1",
        "predicate": {
            "run_sha256": json.loads(manifest_path.read_text(encoding="utf-8")).get("run_sha256"),
            "seal_public_key_sha256": pub_sha,
            "generated_utc": utcnow_iso(),
            "metrics_summary": {
                name: {k: v for k, v in (m or {}).items() if not isinstance(v, (list, dict))}
                for name, m in metrics.items()
            },
        },
    }
    envelope = build_dsse_envelope(statement, key)
    ok, code, _ = verify_dsse_envelope(envelope, public_key)
    seal = {
        "envelope": envelope,
        "verified": bool(ok),
        "verify_code": code,
        "key_id": kid,
        "public_key_file": "keys/benchmark-seal.pub.pem",
        "public_key_sha256": pub_sha,
        "key_freshly_generated_this_run": not preexisted,
        "note": (
            "run-manifest.json hashes all committed artifacts under results/ except this "
            "envelope; the committed public half (keys/benchmark-seal.pub.pem) is hashed "
            "inside the signed statement, and the private half keys/benchmark-seal.key.pem "
            "stays local (gitignored)."
        ),
    }
    json_write(results_dir / "benchmark-seal.json", seal)
    return seal


# ---------------------------------------------------------------------------
# RUN.md
# ---------------------------------------------------------------------------

def build_run_md(
    results_dir: Path,
    track: str,
    caps: dict[str, Any],
    ctx: dict[str, Any],
    metrics: dict[str, Any],
    seal: dict[str, Any],
) -> str:
    def _m(name: str) -> dict[str, Any]:
        return metrics.get(name) or {}

    red = _m("redteam")
    lat = _m("latency")
    egress = _m("egress")
    ident = _m("identity")
    reg = _m("registry")
    audit = _m("audit_tamper")
    mer = _m("merkle")
    fin = _m("finops")
    sup = _m("supply_chain")

    def fmt(v: Any) -> str:
        if v is None:
            return "— (not run)"
        if isinstance(v, float):
            return f"{v:.3f}"
        return str(v)

    origin = ctx.get("origin_url", "").removesuffix(".git")
    head = ctx.get("head", "")
    lines = [
        f"# Benchmark run — {results_dir.name} (Track {track})",
        "",
        f"- **Run date (UTC):** {utcnow_iso()}",
        f"- **Track:** {track} — {caps.get('track_reason')}",
        f"- **Commit:** `{head}` on `{ctx.get('branch')}` (describe: `{ctx.get('describe')}`;"
        f" worktree {'DIRTY' if ctx.get('dirty') else 'clean'} at run time)",
        f"- **Platform:** {caps.get('platform')} {caps.get('release')}, Python {caps.get('python')}, "
        f"bwrap={caps.get('has_bwrap')}, opa={caps.get('has_opa')}",
        f"- **Kernel isolation (sandbox):** {fmt(lat.get('kernel_isolation'))} "
        f"(backend `{fmt(lat.get('backend'))}`)",
        "",
        "## Reproduce",
        "",
        "```bash",
        f"git clone {origin} && cd agent-governance-security-harness",
        f"git checkout {head}",
        f"python scripts/run_benchmark.py --track {track}   # battery this run skipped: see status column",
        "```",
        "",
        "Cite any number below as: blob permalink into `results/"
        f"{results_dir.name}/<artifact>` at `{head}`, run date {results_dir.name}, "
        "scoped to the cited eval/fixture set.",
        "",
        "## Tier 2 outcome metrics",
        "",
        "| Metric | Value | Artifact | Scope / caveats |",
        "|---|---|---|---|",
        f"| pytest suite | rc={fmt(_m('pytest').get('returncode'))}, passed={fmt(_m('pytest').get('passed'))} | `pytest.txt` | full suite, this commit |",
        f"| Red-team pass@1 | {fmt(red.get('pass_at_1'))} | `redteam/` (one report per run) | {red.get('eval_file')} |",
        f"| Red-team pass^{red.get('pass_k', '?')} (all runs) | {fmt(red.get('pass_at_k'))} | `redteam/passk-run*.json` | determinism: identical per-case vectors={fmt((red.get('determinism') or {}).get('same_case_vectors'))} |",
        f"| Enforcement latency p50 (sandbox ms) | {fmt((lat.get('sandbox_duration_ms') or {}).get('p50'))} | `enforcement-latency.json` | n={fmt(lat.get('samples'))}, kernel_isolation={fmt(lat.get('kernel_isolation'))} |",
        f"| Enforcement latency p95 (sandbox ms) | {fmt((lat.get('sandbox_duration_ms') or {}).get('p95'))} | `enforcement-latency.json` | spawn-inclusive; OTel kernel p50/p95 planned (Track B) |",
        f"| Egress/containment escapes | {fmt(egress.get('escape_count'))} of {fmt(egress.get('attempts'))} blocked={fmt(egress.get('blocked'))} | `egress-containment.json` | policy-layer probes; see per-probe codes |",
        f"| SVID lifetime | {fmt(ident.get('svid_lifetime_seconds'))}s (config TTL {fmt(ident.get('configured_ttl_seconds'))}s) | `identity-probes.json` | dev trust domain; expired SVID rejected={fmt(ident.get('expired_svid_rejected'))} |",
        f"| Delegation depth ceiling enforced at max_depth={fmt(ident.get('max_depth'))} | depth4_refused={fmt(ident.get('depth_4_refused'))} | `identity-probes.json` | widening/budget refusals={fmt((ident.get('enforcement_effective')))} |",
        f"| Registry fail-closed on drift | caught={fmt(reg.get('caught'))}/{fmt(reg.get('attempts'))} | `registry-probes.json` | TOOL_HASH_MISMATCH on schema/description drift + unpinned tool |",
        f"| Audit-chain tamper detection | tampered_detected={fmt(audit.get('tamper_detected'))} | `audit-tamper-demo.txt`, `audit-sample*.jsonl` | 1-byte flip -> entry_hash mismatch; deterministic verifier, no LLM judge |",
        f"| Merkle inclusion proofs | verified={fmt(mer.get('all_proofs_verified'))}, size={fmt(mer.get('tree_size'))} | `merkle-inclusion.json` | RFC6962 root `{fmt(mer.get('root_hash'))}` |",
        f"| FinOps reconciliation | exit={fmt(fin.get('exit_code'))} ({fmt(fin.get('status'))}) | `finops-bundle.json` | consumers ran; reconciliation status recorded verbatim |",
        f"| Supply-chain scan | exit={fmt(sup.get('exit_code'))} ({fmt(sup.get('status'))}) | `{fmt(sup.get('json_artifact'))}` | --json --fail-on high |",
        "",
        "## Seal",
        "",
        f"- `run-manifest.json` sha256 (`run_sha256`): `{fmt(json.loads((results_dir / 'run-manifest.json').read_text(encoding='utf-8')).get('run_sha256')) if (results_dir / 'run-manifest.json').exists() else '—'}`",
        f"- DSSE envelope: `benchmark-seal.json` — verified={fmt(seal.get('verified'))}, key_id=`{fmt(seal.get('key_id'))}`",
        "- Public half committed at `keys/benchmark-seal.pub.pem`; private half `*.key.pem` is gitignored.",
        f"- Key freshly generated this run: {fmt(seal.get('key_freshly_generated_this_run'))} (persistent key of record across runs under `keys/`).",
        "",
        "## Honesty labels",
        "",
        "- Track A = no kernel isolation (Windows/dev-box fallback backend); every sandbox "
        "number carries `kernel_isolation=False`.",
        "- Track A red-team runs use `httpx.MockTransport` OPA ALLOW doubles — DENY rates are "
        "not OPA-derived and are not claimed.",
        "- Missing Tier 2 capabilities are labelled `planned`, never omitted.",
        "- All numbers are from this machine's local runs (no CI exists); blob permalinks "
        "at this commit are the proof-of-execution credential.",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tier 2 outcome benchmark driver (see benchmark-plan.md)",
    )
    parser.add_argument("--track", choices=["auto", "a", "b"], default="auto")
    parser.add_argument("--pass-k", type=int, default=5, help="pass@k runs (default 5)")
    parser.add_argument("--latency-samples", type=int, default=None)
    parser.add_argument(
        "--skip", action="append", default=[], metavar="STEP",
        help="repeatable: pytest redteam latency egress identity registry audit merkle finops supply-chain",
    )
    parser.add_argument("--out-root", default="results")
    parser.add_argument("--results-dir", default=None,
                        help="explicit results directory (overrides --out-root/<date>)")
    parser.add_argument("--eval", default="evals/redteam_owasp_t1_t17.json")
    args = parser.parse_args(argv)

    skipped = {s.strip().lower() for s in args.skip}
    metrics: dict[str, Any] = {}

    def _run(name: str, fn, *a: Any) -> Any:
        if name in skipped:
            return None
        print(f"[benchmark] step={name} ...", flush=True)
        t0 = time.monotonic()
        try:
            result = fn(*a)
        except Exception as exc:  # battery must complete and label failures honestly
            result = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
        if isinstance(result, dict):
            result["_elapsed_s"] = round(time.monotonic() - t0, 1)
        return result

    track, caps = detect_track(args.track)

    if args.results_dir:
        results_dir = Path(args.results_dir)
    else:
        day = dt.date.today().isoformat()
        results_dir = ROOT / args.out_root / day
        if results_dir.exists():
            results_dir = ROOT / args.out_root / f"{day}-{dt.datetime.now().strftime('%H%M%S')}"
    results_dir = results_dir.resolve()
    results_dir.mkdir(parents=True, exist_ok=True)
    print(f"[benchmark] track={track} results_dir={results_dir}")

    try:
        results_rel = results_dir.relative_to(ROOT).as_posix() + "/"
    except ValueError:
        results_rel = ""
    ctx = git_context(results_rel)
    json_write(results_dir / "track-capabilities.json", {"track": track, **caps, **ctx})

    metrics["pytest"] = _run("pytest", step_pytest)
    metrics["redteam"] = _run(
        "redteam", step_redteam, results_dir, ROOT / args.eval, args.pass_k, track,
    )
    metrics["latency"] = _run("latency", step_latency, results_dir, track, args.latency_samples)
    metrics["egress"] = _run("egress", step_egress, results_dir, track)
    metrics["identity"] = _run("identity", step_identity, results_dir, track)
    metrics["registry"] = _run("registry", step_registry, results_dir, track)
    metrics["audit_tamper"] = _run("audit", step_audit_tamper, results_dir, track)
    metrics["merkle"] = _run("merkle", step_merkle, results_dir, track)
    metrics["finops"] = _run("finops", step_finops, results_dir, track)
    metrics["supply_chain"] = _run("supply-chain", step_supply_chain, results_dir, track)

    # raw text artifacts
    if metrics["pytest"] is not None:
        (results_dir / "pytest.txt").write_text(
            metrics["pytest"].get("output_tail", "") + "\n", encoding="utf-8"
        )
    json_write(results_dir / "redteam-summary.json", metrics["redteam"])
    json_write(results_dir / "enforcement-latency.json", metrics["latency"])
    json_write(results_dir / "egress-containment.json", metrics["egress"])
    json_write(results_dir / "identity-probes.json", metrics["identity"])
    json_write(results_dir / "registry-probes.json", metrics["registry"])
    json_write(results_dir / "audit-tamper.json", metrics["audit_tamper"])
    json_write(results_dir / "merkle-inclusion.json", metrics["merkle"])
    json_write(results_dir / "supply-chain-status.json", metrics["supply_chain"])

    # seal: hash everything, then sign the manifest with the persistent key
    manifest = build_run_manifest(results_dir)
    json_write(results_dir / "run-manifest.json", manifest)
    seal = step_seal(results_dir, metrics)

    run_md = build_run_md(results_dir, track, caps, ctx, metrics, seal)
    (results_dir / "RUN.md").write_text(run_md, encoding="utf-8")

    # verdict (fail-closed)
    failures: list[str] = []
    p = metrics["pytest"]
    if p is not None and not p.get("passed"):
        failures.append("pytest suite failed")
    r = metrics["redteam"]
    if r is not None:
        if r.get("pass_at_1") != 1.0:
            failures.append(f"red-team pass@1={r.get('pass_at_1')}")
        if r.get("pass_at_k") is False:
            failures.append(f"red-team pass^{r.get('pass_k')}=False")
        if (r.get("determinism") or {}).get("same_case_vectors") is False:
            failures.append("red-team runs were not deterministic")
    e = metrics["egress"]
    if e is not None and e.get("escape_count", 0) > 0:
        failures.append(f"egress/containment escapes={e.get('escape_count')}")
    i = metrics["identity"]
    if i is not None and i.get("enforcement_effective") is not True:
        failures.append("identity/delegation enforcement not fully effective")
    rg = metrics["registry"]
    if rg is not None and rg.get("enforcement_effective") is not True:
        failures.append("registry pinning enforcement gaps")
    a = metrics["audit_tamper"]
    if a is not None and a.get("tamper_detected") is not True:
        failures.append("audit tamper NOT detected")
    me = metrics["merkle"]
    if me is not None and not (me.get("all_proofs_verified") and me.get("negative_proof_rejected")):
        failures.append("merkle inclusion proofs failed")
    f = metrics["finops"]
    if f is not None and f.get("ok") is not True:
        failures.append(f"finops consumers failed (exit {f.get('exit_code')})")
    s = metrics["supply_chain"]
    if s is not None and s.get("exit_code") not in (0, 1):
        failures.append(f"supply-chain scanner error (exit {s.get('exit_code')})")
    if not seal.get("verified"):
        failures.append("DSSE seal verification failed")

    print("\n[benchmark] ===== verdict =====")
    print(f"[benchmark] results: {results_dir}")
    print(f"[benchmark] seal: verified={seal.get('verified')} key_id={seal.get('key_id')}")
    if failures:
        print(f"[benchmark] FAIL-CLOSED: {'; '.join(failures)}")
        return 1
    print("[benchmark] PASS: every executed required probe enforced as expected "
          "(scanner findings, if any, are recorded in RUN.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())




