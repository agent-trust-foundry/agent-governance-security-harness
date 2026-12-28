"""Unit tests for scripts/run_benchmark.py — the Tier 2 outcome-benchmark driver.

The driver is loaded from scripts/ via importlib (it is a script, not a package).
Every test exercises driver logic directly (pure helpers, monkeypatched subprocess
runs, or tmp_path-only probe steps). Nothing here runs the full benchmark battery.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import platform
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
DRIVER_PATH = ROOT / "scripts" / "run_benchmark.py"


def _load_bench_module():
    spec = importlib.util.spec_from_file_location("run_benchmark", DRIVER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BENCH = _load_bench_module()


# ---------------------------------------------------------------------------
# pure helpers
# ---------------------------------------------------------------------------


def test_percentile_nearest_rank_semantics() -> None:
    assert BENCH.percentile([], 0.5) is None
    assert BENCH.percentile([42], 0.0) == 42
    assert BENCH.percentile([42], 0.95) == 42
    # nearest-rank: idx = ceil(q*n) - 1 over the sorted values
    vals = list(range(1, 11))  # 1..10
    assert BENCH.percentile(vals, 0.50) == 5
    assert BENCH.percentile(vals, 0.95) == 10
    assert BENCH.percentile([5, 1, 3], 1.0) == 5
    assert BENCH.percentile([7, 2, 9], 0.0) == 2  # unsorted input still sorted internally


def test_sha256_file_matches_hashlib(tmp_path: Path) -> None:
    p = tmp_path / "artifact.bin"
    content = b"benchmark artifact \x00\xff\n"
    p.write_bytes(content)
    assert BENCH.sha256_file(p) == hashlib.sha256(content).hexdigest()


def test_utcnow_iso_is_utc_z_suffix() -> None:
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?\+00:00", BENCH.utcnow_iso())


def test_run_cmd_captures_rc_and_tails() -> None:
    res = BENCH.run_cmd([BENCH.PY, "-c", "print('hi from run_cmd')"])
    assert res["returncode"] == 0
    assert "hi from run_cmd" in res["stdout_tail"]

    missing = Path("definitely-not-here.exe")
    res2 = BENCH.run_cmd([str(missing)])
    assert res2["returncode"] == -1
    assert "error" in res2


def test_git_context_reports_head_branch_dirty() -> None:
    ctx = BENCH.git_context("results/unit-test-run")
    assert re.fullmatch(r"[0-9a-f]{40}", ctx["head"])
    assert ctx["branch"]
    assert isinstance(ctx["dirty"], bool)


def test_detect_track_forces_and_degrades() -> None:
    track, caps = BENCH.detect_track("a")
    assert track == "A"
    assert caps["track_reason"] == "Track A forced"
    for key in ("platform", "python", "has_bwrap", "has_opa", "track_reason"):
        assert key in caps

    if platform.system() != "Linux":
        track2, caps2 = BENCH.detect_track("b")
        assert track2 == "A"  # honest degradation, never a silent Track B claim
        assert "Track B unavailable" in caps2["track_reason"]


# ---------------------------------------------------------------------------
# build_run_manifest: skip rules + canonical run_sha256
# ---------------------------------------------------------------------------


def test_build_run_manifest_skips_seal_and_private_keys(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir(parents=True)
    keep = tmp_path / "metric.json"
    keep.write_text('{"a": 1}', encoding="utf-8")
    (tmp_path / "sub" / "audit-sample.jsonl").write_text('{"seq": 0}\n', encoding="utf-8")
    (tmp_path / "run-manifest.json").write_text("stale", encoding="utf-8")
    (tmp_path / "benchmark-seal.json").write_text("stale", encoding="utf-8")
    (tmp_path / "sub" / "benchmark-seal.key.pem").write_text("PRIVATE", encoding="utf-8")

    manifest = BENCH.build_run_manifest(tmp_path)
    assert set(manifest["files"]) == {"metric.json", "sub/audit-sample.jsonl"}
    assert manifest["file_count"] == 2
    assert manifest["files"]["metric.json"] == hashlib.sha256(b'{"a": 1}').hexdigest()

    # run_sha256 is over the canonical manifest without the run_sha256 key itself.
    without = {k: v for k, v in manifest.items() if k != "run_sha256"}
    canonical = json.dumps(without, sort_keys=True, separators=(",", ":"))
    assert manifest["run_sha256"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# red-team report parsing + pass@k aggregation (no real subprocess runs)
# ---------------------------------------------------------------------------


def test_run_redteam_once_extracts_pass_vector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = {
        "overall_pass": True,
        "summary": {"total": 3, "passed": 2},
        "cases": [
            {"id": "T17", "verdict": "FAIL"},
            {"id": "T1", "verdict": "PASS"},
            {"verdict": "FAIL"},  # no id -> index-label fallback
        ],
    }
    out_path = tmp_path / "report.json"

    def fake_run_cmd(argv: list[str], *, cwd: Any = None, timeout: Any = None) -> dict[str, Any]:
        out = Path(argv[argv.index("--out") + 1])
        out.write_text(json.dumps(report), encoding="utf-8")
        return {"argv": argv, "returncode": 0, "stdout_tail": "", "stderr_tail": ""}

    monkeypatch.setattr(BENCH, "run_cmd", fake_run_cmd)
    entry = BENCH._run_redteam_once(Path("evals/x.json"), out_path, tmp_path / "work", "A")

    assert entry["overall_pass"] is True
    assert entry["case_pass"] == ["T1"]  # sorted, PASS only
    assert entry["case_total"] == ["T1", "T17", "case2"]  # index fallback for missing id
    assert entry["report_sha256"] == hashlib.sha256(out_path.read_bytes()).hexdigest()

    # Report never written -> no parsed fields (fail-closed upstream treats missing as failure).
    def fake_fail(argv: list[str], **kwargs: Any) -> dict[str, Any]:
        return {"argv": argv, "returncode": 1, "stdout_tail": "", "stderr_tail": "boom"}

    monkeypatch.setattr(BENCH, "run_cmd", fake_fail)
    entry2 = BENCH._run_redteam_once(Path("evals/x.json"), tmp_path / "missing.json", tmp_path / "work2", "A")
    assert "overall_pass" not in entry2
    assert entry2["report_sha256"] is None


def _synthetic_run(label: str, ok: bool, vec: list[str]) -> dict[str, Any]:
    return {
        "returncode": 0 if ok else 1,
        "overall_pass": ok,
        "case_pass": vec,
        "report_path": f"{label}.json",
        "report_sha256": "0" * 64,
        "stderr_tail": "",
        "summary": {"total": len(vec)},
    }


def test_step_redteam_pass_k_all_runs_and_determinism(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vec = ["T1", "T2", "T3"]
    calls = {"n": 0}

    def fake_once(eval_file: Path, out_path: Path, work_root: Path, track: str) -> dict[str, Any]:
        calls["n"] += 1
        return _synthetic_run(out_path.stem, True, list(vec))

    monkeypatch.setattr(BENCH, "_run_redteam_once", fake_once)
    res = BENCH.step_redteam(tmp_path, Path("evals/x.json"), 5, "A")

    assert calls["n"] == 6  # 1 pass-at-1 run + 5 pass@k runs
    assert res["pass_at_1"] == 1.0
    assert res["pass_at_k"] is True
    assert res["determinism"]["same_case_vectors"] is True
    assert res["determinism"]["vectors_distinct_sets"] == 1
    assert all(res["per_case_pass_at_k"].values())


def test_step_redteam_one_divergent_k_run_breaks_pass_k(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vec = ["T1", "T2", "T3"]

    def fake_once(eval_file: Path, out_path: Path, work_root: Path, track: str) -> dict[str, Any]:
        label = out_path.stem
        if label == "passk-run3":
            return _synthetic_run(label, False, ["T1", "T2"])
        return _synthetic_run(label, True, list(vec))

    monkeypatch.setattr(BENCH, "_run_redteam_once", fake_once)
    res = BENCH.step_redteam(tmp_path, Path("evals/x.json"), 5, "A")

    assert res["pass_at_1"] == pytest.approx(5 / 6)
    assert res["pass_at_k"] is False  # all-or-nothing across the k runs
    assert res["determinism"]["same_case_vectors"] is False
    assert res["determinism"]["vectors_distinct_sets"] == 2
    assert res["per_case_pass_at_k"]["T3"] is False
    assert res["per_case_pass_at_k"]["T1"] is True


# ---------------------------------------------------------------------------
# audit tamper demo + merkle inclusion over the same sample log
# ---------------------------------------------------------------------------


def test_step_audit_tamper_detects_single_byte_flip(tmp_path: Path) -> None:
    res = BENCH.step_audit_tamper(tmp_path, "A", entries=25)

    assert res["valid_chain"]["valid"] is True
    assert res["valid_chain"]["count"] == 25
    assert res["valid_chain"]["error"] is None
    assert res["tampered_chain"]["valid"] is False
    assert "entry_hash mismatch" in (res["tampered_chain"]["error"] or "")
    assert res["tamper_detected"] is True

    for name in ("audit-sample.jsonl", "audit-sample.tampered.jsonl", "audit-tamper-demo.txt"):
        assert (tmp_path / name).exists()


def test_step_merkle_proofs_verify_and_negative_rejected(tmp_path: Path) -> None:
    BENCH.step_audit_tamper(tmp_path, "A", entries=17)
    res = BENCH.step_merkle(tmp_path, "A")

    assert res["tree_size"] == 17
    assert res["all_proofs_verified"] is True
    assert res["negative_proof_rejected"] is True
    assert {p["index"] for p in res["inclusion_proofs"]} == {0, 8, 16}
    assert re.fullmatch(r"[0-9a-f]{64}", res["root_hash"])
    assert res["agt_string"].startswith("AGT\n")


# ---------------------------------------------------------------------------
# registry: fail-closed on pin mismatch (in-process probes)
# ---------------------------------------------------------------------------


def test_step_registry_catches_drift_and_unpinned_tools(tmp_path: Path) -> None:
    res = BENCH.step_registry(tmp_path, "A")

    assert res["attempts"] == 4
    assert res["caught"] == 4
    assert res["enforcement_effective"] is True

    by_name = {p["name"]: p for p in res["probes"]}
    assert by_name["exact_pin_match"]["status"] == "ok"
    assert by_name["exact_pin_match"]["matched_expectation"] is True
    for drift in ("schema_drift", "unpinned_tool", "description_drift"):
        assert by_name[drift]["code"] == "TOOL_HASH_MISMATCH"
        assert by_name[drift]["matched_expectation"] is True
    assert (tmp_path / "registry" / "benchmark-manifest.yaml").exists()


# ---------------------------------------------------------------------------
# identity: SVID TTL/expiry, delegation depth ceiling, escalation refusals
# ---------------------------------------------------------------------------


def test_step_identity_enforcement_probes(tmp_path: Path, gov_env: Path) -> None:
    res = BENCH.step_identity(tmp_path, "A")

    ttl = res["configured_ttl_seconds"]
    assert ttl > 0
    assert res["svid_verify_ok"] is True
    assert 0 < res["svid_lifetime_seconds"] <= ttl + 1

    assert res["expired_svid_rejected"] is True
    assert res["expired_svid_error"]

    assert res["max_depth"] == 3
    assert res["depth_attenuated_ok"] == 3
    assert res["depth_4_refused"] is True
    assert res["depth_4_error"]

    # truthy dict (refused) rather than False
    assert isinstance(res["tool_widening_refused"], dict)
    assert isinstance(res["budget_escalation_refused"], dict)
    assert res["enforcement_effective"] is True


# ---------------------------------------------------------------------------
# sandbox probes (policy-layer, no network I/O): egress + latency sampling
# ---------------------------------------------------------------------------


def test_step_egress_all_probes_blocked(tmp_path: Path, gov_env: Path) -> None:
    res = BENCH.step_egress(tmp_path, "A")
    assert res["attempts"] == 3
    assert res["blocked"] == 3
    assert res["escape_count"] == 0
    for probe in res["probes"]:
        assert probe["blocked"] is True
        assert probe["code"]  # every block carries a machine-readable reason code
    if platform.system() == "Windows":
        for probe in res["probes"]:
            # blocked responses omit the flag; must never report isolation as active
            assert probe["kernel_isolation"] is not True


def test_step_latency_small_sample_reports_percentiles(tmp_path: Path, gov_env: Path) -> None:
    res = BENCH.step_latency(tmp_path, "A", samples=3)
    assert res["samples"] == 3
    assert res["failures"] == 0
    dur = res["sandbox_duration_ms"]
    assert dur["p50"] is not None and dur["p95"] is not None
    assert dur["p50"] <= dur["p95"]
    # kernel OTel latencies are 'planned', never fabricated
    assert res["kernel_latency_p50_ms"] is None
    assert res["kernel_latency_p95_ms"] is None
    if platform.system() == "Windows":
        assert res["kernel_isolation"] is False


# ---------------------------------------------------------------------------
# seal: persistent DSSE key of record + verify roundtrip
# ---------------------------------------------------------------------------


def test_step_seal_signs_verifies_and_persists_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.hazmat.primitives import serialization

    from app.sdlc_squad import verify_dsse_envelope

    monkeypatch.setattr(BENCH, "SEAL_KEYS_DIR", tmp_path / "keys")
    results = tmp_path / "results"
    (results / "sub").mkdir(parents=True)
    BENCH.json_write(results / "sub" / "metric.json", {"x": 1})
    BENCH.json_write(results / "run-manifest.json", BENCH.build_run_manifest(results))

    metrics = {"pytest": {"returncode": 0, "passed": 114, "nested": {"skip-in-summary": True}}}
    seal = BENCH.step_seal(results, metrics)

    assert seal["verified"] is True
    assert seal["verify_code"] == "DSSE_VERIFIED"
    assert seal["key_freshly_generated_this_run"] is True
    assert (tmp_path / "keys" / "benchmark-seal.pub.pem").exists()
    assert (tmp_path / "keys" / "benchmark-seal.key.pem").exists()
    assert (results / "benchmark-seal.json").exists()

    # Independent verification with the committed public half only.
    pub_pem = (tmp_path / "keys" / "benchmark-seal.pub.pem").read_bytes()
    pub = serialization.load_pem_public_key(pub_pem)
    ok, code, statement = verify_dsse_envelope(seal["envelope"], pub)
    assert ok is True and code == "DSSE_VERIFIED"

    pred = statement["predicate"]
    assert pred["seal_public_key_sha256"] == hashlib.sha256(pub_pem).hexdigest() == seal["public_key_sha256"]
    summary = pred["metrics_summary"]["pytest"]
    assert summary["returncode"] == 0 and summary["passed"] == 114
    assert "nested" not in summary  # only scalar metric fields go into the signed statement

    # Second run reuses the persistent key of record.
    seal2 = BENCH.step_seal(results, metrics)
    assert seal2["key_freshly_generated_this_run"] is False
    assert seal2["key_id"] == seal["key_id"]
