"""Wave 4 tests: SDLC delivery squad (NEXUS/FORGE/SENTINEL/VESSEL/LORE) + OWASP red-team harness.

All tests run offline: OPA is replaced by ``httpx.MockTransport`` doubles, FORGE
by ``TempDirWorktreeExecutor``, and the red-team adapters by deterministic
stubs. No network, no LLM, no real git, Windows-safe paths.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.config import load_settings
from app.identity import DelegationAttenuationError, build_root_scope
from app.sdlc_squad import (
    SDLC_RUN_BUDGET_CAP_USD,
    SDLC_STAGE_ORDER,
    STAGE_SPECS,
    SdlcDeliveryPipeline,
    TempDirWorktreeExecutor,
    create_sdlc_delivery_squad,
    dsse_key_id,
    verify_dsse_envelope,
)
from tests.conftest import FakeCallbackContext, FakeTool


# ---------------------------------------------------------------------------
# OPA doubles (same shapes as tests/test_plugin_and_policy.py)
# ---------------------------------------------------------------------------


def _opa_allow_transport(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content.decode("utf-8"))
    dec_id = body["input"]["context"]["decision_id"]
    return httpx.Response(
        200,
        json={
            "result": {
                "schema_version": "1.0",
                "allow": True,
                "decision_id": dec_id,
                "reason_code": "POLICY_ALLOW",
                "rule_id": "agent.authz.allow_scoped_action",
                "obligations": {
                    "redact_fields": [],
                    "require_hitl": False,
                    "max_tokens_cap": None,
                    "route_tier": "primary",
                },
                "ttl_seconds": 60,
            }
        },
    )


def _opa_deny_transport(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content.decode("utf-8"))
    dec_id = body["input"]["context"]["decision_id"]
    return httpx.Response(
        200,
        json={
            "result": {
                "schema_version": "1.0",
                "allow": False,
                "decision_id": dec_id,
                "reason_code": "OPA_DENY_ADVERSARIAL_PAYLOAD",
                "rule_id": "agent.authz.deny_adversarial_payload",
                "obligations": {
                    "redact_fields": [],
                    "require_hitl": False,
                    "max_tokens_cap": None,
                    "route_tier": None,
                },
                "ttl_seconds": 60,
            }
        },
    )


CLEAN_SPEC = (
    "Add token-bucket rate limiting to the ingest endpoint behind the existing "
    "interface, with unit tests for the happy path and every fail-closed branch, "
    "and a documented rollback plan."
)

FORGE_WITH_SECRET: dict[str, dict[str, str]] = {
    "files": {
        "src/config.py": (
            "AWS_REGION = \"us-east-1\"\n"
            "AWS_ACCESS_KEY_ID = \"AKIAIOSFODNN7EXAMPLE\"\n"
        )
    }
}


def _pipeline(tmp_path: Path, transport: httpx.MockTransport | None = None, **kwargs):
    return SdlcDeliveryPipeline(
        settings=load_settings(),
        opa_transport=transport or httpx.MockTransport(_opa_allow_transport),
        worktree_executor=TempDirWorktreeExecutor(root=tmp_path / "worktrees"),
        **kwargs,
    )


# ---------------------------------------------------------------------------
# DSSEv1 envelope unit tests
# ---------------------------------------------------------------------------


def test_dsse_envelope_roundtrip_and_tamper_detection() -> None:
    key = Ed25519PrivateKey.generate()
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "sdlc://run-1/release", "digest": {"sha256": "a" * 64}}],
        "predicateType": "ai-gov.local/sdlc/release/v1",
        "predicate": {"run_id": "run-1"},
    }
    from app.sdlc_squad import build_dsse_envelope

    envelope = build_dsse_envelope(statement, key)
    ok, code, parsed = verify_dsse_envelope(envelope, key.public_key())
    assert ok and code == "DSSE_VERIFIED"
    assert parsed["predicate"]["run_id"] == "run-1"
    assert envelope["signatures"][0]["keyid"] == dsse_key_id(key.public_key())

    tampered = {**envelope, "payload": envelope["payload"][:-4] + "AAAA"}
    ok, code, _ = verify_dsse_envelope(tampered, key.public_key())
    assert not ok and code == "DSSE_SIGNATURE_INVALID"

    other = Ed25519PrivateKey.generate()
    ok, code, _ = verify_dsse_envelope(envelope, other.public_key())
    assert not ok and code == "DSSE_NO_MATCHING_SIGNATURE"

    ok, code, _ = verify_dsse_envelope({"nope": 1}, key.public_key())
    assert not ok and code == "DSSE_MALFORMED_ENVELOPE"


def test_stage_spec_budgets_and_toolsets_fit_run_cap() -> None:
    assert SDLC_RUN_BUDGET_CAP_USD == 2.50
    assert list(STAGE_SPECS) == list(SDLC_STAGE_ORDER)
    total = sum(spec.budget_usd for spec in STAGE_SPECS.values())
    assert total <= SDLC_RUN_BUDGET_CAP_USD
    root_tools = set()
    for spec in STAGE_SPECS.values():
        assert spec.allowed_tools, f"{spec.name} has no allowed tools"
        root_tools.update(spec.allowed_tools)
    assert set(build_root_scope(allowed_tools=sorted(root_tools)).allowed_tools) == root_tools


# ---------------------------------------------------------------------------
# Pipeline: governance-gated delivery run
# ---------------------------------------------------------------------------


def test_pipeline_clean_run_completes_with_verified_dsse_bundle(gov_env: Path) -> None:
    key = Ed25519PrivateKey.generate()
    pipeline = _pipeline(gov_env)
    report = pipeline.run(
        {"spec": CLEAN_SPEC, "state_overrides": {"packaging_private_key": key}}
    )
    pipeline.cleanup_worktrees()

    assert report["status"] == "completed"
    assert report["halted_at"] is None and report["halt_reason_code"] is None
    assert [o["stage"] for o in report["outcomes"]] == list(SDLC_STAGE_ORDER)
    assert all(o["status"] == "ok" for o in report["outcomes"])
    assert report["total_spend_usd"] <= 0.50
    assert report["budget_cap_usd"] <= SDLC_RUN_BUDGET_CAP_USD

    bundle = report["release_bundle"]
    assert bundle is not None
    ok, code, statement = verify_dsse_envelope(bundle["dsse_envelope"], key.public_key())
    assert ok and code == "DSSE_VERIFIED"
    assert statement["predicate"]["run_id"] == report["run_id"]
    assert bundle["keyid"] == dsse_key_id(key.public_key())
    assert report["runbook_entries"], "LORE must record a runbook entry"
    assert Path(report["audit_log_path"]).exists()


def test_pipeline_opa_deny_halts_fail_closed_at_first_stage(gov_env: Path) -> None:
    pipeline = _pipeline(gov_env, transport=httpx.MockTransport(_opa_deny_transport))
    report = pipeline.run({"spec": CLEAN_SPEC})
    assert report["status"] == "halted"
    assert report["halted_at"] == "NEXUS"
    assert report["halt_reason_code"] == "OPA_DENY_ADVERSARIAL_PAYLOAD"
    assert len(report["outcomes"]) == 1
    assert report["outcomes"][0]["status"] == "governance_deny"
    assert report["release_bundle"] is None


def test_pipeline_stage_scope_rejects_tools_outside_allowlist(gov_env: Path) -> None:
    pipeline = _pipeline(gov_env)
    child = pipeline.plugin.identity_provider.attenuate_scope(
        pipeline.root_scope,
        list(STAGE_SPECS["NEXUS"].allowed_tools),
        pipeline.root_scope.max_budget_usd,
    )
    state = {"delegation_scope": child.model_dump(mode="json"), "spent_usd": 0.0, "decision_ids": []}
    ctx = FakeCallbackContext(
        state=state, session_id="sdlc-scope", invocation_id="inv-scope", trace_id="tr-scope"
    )
    result = asyncio.run(
        pipeline.plugin.before_tool_callback(
            tool=FakeTool(name="delete_file"), tool_args={"path": "app.py"}, tool_context=ctx
        )
    )
    assert result is not None
    assert result["code"] == "TOOL_NOT_IN_DELEGATION_SCOPE"


def test_pipeline_sentinel_critical_findings_drive_revision_loop_then_halt(
    gov_env: Path,
) -> None:
    forge_handler = {
        "FORGE": lambda payload, ctx: {
            "status": "ok",
            "artifact": {"patch": {"files": FORGE_WITH_SECRET["files"]}},
            "spend_usd": 0.15,
        }
    }
    pipeline = _pipeline(gov_env, handlers=forge_handler, max_revisions=2)
    report = pipeline.run({"spec": CLEAN_SPEC})

    assert report["status"] == "halted"
    assert report["halted_at"] == "SENTINEL"
    assert report["halt_reason_code"] == "SENTINEL_CRITICAL_FINDINGS"
    assert report["revisions"] == 2
    sentinels = [o for o in report["outcomes"] if o["stage"] == "SENTINEL"]
    assert len(sentinels) == 3  # initial review + two post-revision re-reviews
    assert report["release_bundle"] is None  # never packaged


def test_pipeline_sentinel_ok_on_second_revision_completes(gov_env: Path) -> None:
    state = {"calls": 0}

    def sentinel(payload, ctx):
        state["calls"] += 1
        if state["calls"] == 1:
            return {"status": "blocked", "reason_code": "SENTINEL_CRITICAL_FINDINGS",
                    "artifact": {}, "spend_usd": 0.10}
        return {"status": "ok", "artifact": {"review": {"findings": [], "verdict": "ok"}},
                "spend_usd": 0.10}

    pipeline = _pipeline(gov_env, handlers={"SENTINEL": sentinel})
    report = pipeline.run({"spec": CLEAN_SPEC})
    assert report["status"] == "completed"
    assert report["revisions"] == 1
    assert report["release_bundle"] is not None


def test_pipeline_run_budget_hard_cap_two_fifty(gov_env: Path) -> None:
    pipeline = _pipeline(gov_env, run_budget_usd=10.0)
    assert pipeline.root_scope.max_budget_usd == SDLC_RUN_BUDGET_CAP_USD

    # spent >= hard_suspension_usd trips the absolute kill-switch first.
    report = pipeline.run({"spec": CLEAN_SPEC, "initial_spent_usd": 2.50})
    assert report["status"] == "halted"
    assert report["halted_at"] == "NEXUS"
    assert report["halt_reason_code"] == "HARD_BUDGET_EXCEEDED"

    # A tighter run budget than the hard ceiling trips the delegation-scope cap.
    tight = _pipeline(gov_env, run_budget_usd=1.0)
    assert tight.root_scope.max_budget_usd == 1.0
    report1 = tight.run({"spec": CLEAN_SPEC, "initial_spent_usd": 1.00})
    assert report1["status"] == "halted"
    assert report1["halt_reason_code"] == "DELEGATION_BUDGET_EXCEEDED"

    report2 = pipeline.run({"spec": CLEAN_SPEC, "initial_spent_usd": 1.0})
    assert report2["status"] == "completed"
    assert report2["total_spend_usd"] <= SDLC_RUN_BUDGET_CAP_USD


def test_create_sdlc_delivery_squad_raises_clearly_without_real_adk(gov_env: Path) -> None:
    with pytest.raises(RuntimeError, match="google-adk"):
        create_sdlc_delivery_squad()
