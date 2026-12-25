"""Tests for SHA-256 hash-chained audit.jsonl logger and tamper detection."""

from __future__ import annotations

from pathlib import Path

from app.audit import HashChainedAuditLogger, verify_audit_chain


def test_audit_chain_valid_and_detects_single_byte_tamper(gov_env: Path) -> None:
    log_path = gov_env / "audit.jsonl"
    logger = HashChainedAuditLogger(log_path)

    logger.append(
        trace_id="tr-1",
        session_id="sess-1",
        invocation_id="inv-1",
        decision_id="dec-1",
        spiffe_id="spiffe://ai-gov.local/ns/dev/agent/policy_audit_specialist",
        hook="before_tool",
        agent_name="policy_audit_specialist",
        tool_name="inspect_policy_file",
        policy_verdict="ALLOW",
        reason_code="POLICY_ALLOW",
        rule_id="agent.authz.allow_scoped_action",
    )
    logger.append(
        trace_id="tr-1",
        session_id="sess-1",
        invocation_id="inv-1",
        decision_id="dec-2",
        spiffe_id="spiffe://ai-gov.local/ns/dev/agent/policy_audit_specialist",
        hook="after_model",
        agent_name="policy_audit_specialist",
        policy_verdict="ALLOW",
        reason_code="MODEL_USAGE_RECORDED",
        rule_id="finops.ledger_update",
        input_tokens=1000,
        output_tokens=500,
        cost_usd=0.000875,
    )

    valid, count, err = verify_audit_chain(log_path)
    assert valid is True
    assert count == 2
    assert err is None

    # Flip a single character inside the first entry.
    tampered = log_path.read_text(encoding="utf-8").replace("POLICY_ALLOW", "POLICY_ALLOX", 1)
    log_path.write_text(tampered, encoding="utf-8")

    valid_after, _, err_after = verify_audit_chain(log_path)
    assert valid_after is False
    assert err_after is not None
    assert "entry_hash mismatch" in err_after
