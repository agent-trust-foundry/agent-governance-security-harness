"""Tests for Ed25519 JWT-SVID mint/verify, monotonic attenuation, and resume refresh."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.identity import (
    DelegationAttenuationError,
    IdentityError,
    LocalEd25519IdentityProvider,
    build_root_scope,
)


def test_svid_mint_verify_roundtrip(gov_env: Path) -> None:
    idp = LocalEd25519IdentityProvider(gov_env / "keys" / "svid_ed25519.pem")
    token, claims = idp.mint_svid("governance_orchestrator", "dev", ttl_seconds=900)
    verified = idp.verify_svid(token)
    assert verified.spiffe_id == "spiffe://ai-gov.local/ns/dev/agent/governance_orchestrator"
    assert verified.svid_jti == claims.svid_jti


def test_expired_svid_rejected_and_refreshed_on_resume(gov_env: Path) -> None:
    idp = LocalEd25519IdentityProvider(gov_env / "keys" / "svid_ed25519.pem")
    expired_token, old_claims = idp.mint_svid("policy_audit_specialist", "dev", ttl_seconds=-10)
    with pytest.raises(IdentityError):
        idp.verify_svid(expired_token)

    valid_scope = build_root_scope(["inspect_policy_file"], max_budget_usd=2.50)
    fresh_token, fresh_claims = idp.refresh_svid_for_resume(
        "policy_audit_specialist",
        "dev",
        delegation=valid_scope,
        parent_claims=old_claims,
        ttl_seconds=900,
    )
    verified = idp.verify_svid(fresh_token)
    assert verified.svid_jti != old_claims.svid_jti
    assert verified.parent_spiffe_id == old_claims.spiffe_id


def test_refresh_rejected_when_delegation_scope_expired(gov_env: Path) -> None:
    idp = LocalEd25519IdentityProvider(gov_env / "keys" / "svid_ed25519.pem")
    scope = build_root_scope(["inspect_policy_file"], max_budget_usd=1.00)
    expired_scope = scope.model_copy(
        update={"expires_at": datetime.now(timezone.utc) - timedelta(seconds=5)}
    )
    with pytest.raises(DelegationAttenuationError):
        idp.refresh_svid_for_resume("policy_audit_specialist", "dev", delegation=expired_scope)


def test_monotonic_delegation_attenuation(gov_env: Path) -> None:
    idp = LocalEd25519IdentityProvider(gov_env / "keys" / "svid_ed25519.pem")
    root = build_root_scope(["inspect_policy_file", "query_audit_log"], max_budget_usd=2.00, max_depth=3)

    # Valid narrowing
    child = idp.attenuate_scope(root, ["inspect_policy_file"], child_budget_usd=1.00)
    assert child.depth == 1
    assert child.allowed_tools == ["inspect_policy_file"]
    assert child.max_budget_usd == 1.00

    # Cannot widen tools
    with pytest.raises(DelegationAttenuationError):
        idp.attenuate_scope(child, ["inspect_policy_file", "query_audit_log"], child_budget_usd=0.50)

    # Cannot raise budget
    with pytest.raises(DelegationAttenuationError):
        idp.attenuate_scope(child, ["inspect_policy_file"], child_budget_usd=1.50)

    # Cannot exceed max_depth=3
    d2 = idp.attenuate_scope(child, ["inspect_policy_file"], child_budget_usd=0.50)
    d3 = idp.attenuate_scope(d2, ["inspect_policy_file"], child_budget_usd=0.25)
    assert d3.depth == 3
    with pytest.raises(DelegationAttenuationError):
        idp.attenuate_scope(d3, ["inspect_policy_file"], child_budget_usd=0.10)
