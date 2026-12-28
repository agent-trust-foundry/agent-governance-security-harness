"""Phase 2 Wave 3 tests: SPIRE identity, Merkle audit tree, DSSE attestations, FinOps.

All Windows-friendly: no real Unix sockets, SPIRE agents, or network calls —
the Workload API is reached through an injected duck-typed client.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from app.audit import HashChainedAuditLogger
from app.config import load_settings
from app.identity import DelegationAttenuationError, IdentityError, IdentityProvider
from app.identity_spire import SpireWorkloadIdentityProvider, verify_x509_svid_chain
from app.merkle_audit import (
    DSSE_PAYLOAD_TYPE,
    MerkleAuditError,
    MerkleAuditTree,
    sign_dsse,
    verify_dsse,
)
from app import finops_consumers

TRUST_DOMAIN = "ai-gov.local"
AUDITED_SPIFFE_ID = f"spiffe://{TRUST_DOMAIN}/ns/dev/agent/finops"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _b64url_uint(n: int) -> str:
    data = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _rsa_key_and_jwks(kid: str = "spire-jwt-1") -> tuple[rsa.RSAPrivateKey, dict]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": _b64url_uint(nums.n),
                "e": _b64url_uint(nums.e),
            }
        ]
    }
    return key, jwks


class FakeWorkloadClient:
    """Duck-typed SPIRE Workload API stand-in for JWT-SVID flows."""

    def __init__(
        self,
        key: rsa.RSAPrivateKey,
        jwks: dict,
        *,
        spiffe_id: str = AUDITED_SPIFFE_ID,
        audience: str = "ai-gov",
        ttl: int = 900,
        expired: bool = False,
    ) -> None:
        self._key = key
        self._jwks = jwks
        self._spiffe_id = spiffe_id
        self._audience = audience
        self._ttl = ttl
        self._expired = expired

    def fetch_jwt_svid(self, audience: str) -> str:
        now = int(time.time())
        exp = now - 60 if self._expired else now + self._ttl
        payload = {
            "sub": self._spiffe_id,
            "aud": self._audience,
            "iat": now,
            "exp": exp,
            "jti": f"svid-{uuid.uuid4().hex[:12]}",
            "tenant_id": "local",
            "scope": "agents:read",
        }
        return jwt.encode(payload, self._key, algorithm="RS256", headers={"kid": "spire-jwt-1"})

    def fetch_jwks(self) -> dict:
        return self._jwks

    def fetch_x509_svid(self) -> tuple[bytes, list[bytes]]:
        raise IdentityError("not needed for JWT tests")

    def fetch_trust_bundle_pem(self) -> bytes:
        raise IdentityError("not needed for JWT tests")


def _make_x509_bundle(spiffe_id: str = AUDITED_SPIFFE_ID):
    """Return (root_key, leaf_key, root_pem, leaf_pem) for chain tests."""
    now = datetime.now(timezone.utc)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SPIRE Test Root")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=10))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "workload")]))
        .issuer_name(root_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(minutes=15))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    pem = lambda cert: cert.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    return root_key, leaf_key, pem(root_cert), pem(leaf_cert)


class FakeX509WorkloadClient:
    def __init__(self, leaf_pem: bytes, root_pem: bytes) -> None:
        self._leaf_pem = leaf_pem
        self._root_pem = root_pem

    def fetch_jwt_svid(self, audience: str) -> str:
        raise IdentityError("not needed for X.509 tests")

    def fetch_jwks(self) -> dict:
        raise IdentityError("not needed for X.509 tests")

    def fetch_x509_svid(self) -> tuple[bytes, list[bytes]]:
        return self._leaf_pem, []

    def fetch_trust_bundle_pem(self) -> bytes:
        return self._root_pem


def _write_audit_log(path: Path, rows: list[dict]) -> None:
    logger = HashChainedAuditLogger(path)
    for row in rows:
        logger.append(
            trace_id=row.get("trace_id", "trace-001"),
            session_id=row["session_id"],
            invocation_id=row.get("invocation_id", "inv-001"),
            decision_id=row.get("decision_id", "dec-001"),
            spiffe_id=row.get("spiffe_id", AUDITED_SPIFFE_ID),
            hook=row["hook"],
            agent_name=row.get("agent_name", "policy_audit_specialist"),
            policy_verdict=row.get("policy_verdict", "ALLOW"),
            reason_code=row.get("reason_code", "policy_ok"),
            rule_id=row.get("rule_id", "R-001"),
            tool_name=row.get("tool_name"),
            input_tokens=row.get("input_tokens", 0),
            output_tokens=row.get("output_tokens", 0),
            cost_usd=row.get("cost_usd", 0.0),
            review_duration_seconds=row.get("review_duration_seconds", 0.0),
            review_cost_usd=row.get("review_cost_usd", 0.0),
            fsync=False,
        )


def _audit_log(gov_env: Path) -> Path:
    return load_settings().audit_log_path


# ---------------------------------------------------------------------------
# SPIRE identity provider
# ---------------------------------------------------------------------------

def test_spire_provider_satisfies_identity_abc() -> None:
    assert issubclass(SpireWorkloadIdentityProvider, IdentityProvider)
    provider = SpireWorkloadIdentityProvider()
    assert isinstance(provider, IdentityProvider)
    # ABC itself must not be instantiable.
    with pytest.raises(TypeError):
        IdentityProvider()  # type: ignore[abstract]


def test_spire_fail_closed_without_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPIFFE_ENDPOINT_SOCKET", "")
    provider = SpireWorkloadIdentityProvider()
    probe = provider.readiness()
    assert probe["status"] == "error"
    assert probe["code"] == "SPIFFE_ENDPOINT_SOCKET_NOT_CONFIGURED"
    with pytest.raises(IdentityError):
        provider.mint_svid("finops", "dev")
    with pytest.raises(IdentityError):
        provider.fetch_x509_identity()


def test_spire_jwt_svid_mint_and_verify_roundtrip() -> None:
    key, jwks = _rsa_key_and_jwks()
    client = FakeWorkloadClient(key, jwks)
    provider = SpireWorkloadIdentityProvider(
        socket="unix:///run/spire/sockets/agent/agent.sock", client=client
    )
    token, claims = provider.mint_svid("finops", "dev")
    assert claims.spiffe_id == AUDITED_SPIFFE_ID
    assert claims.svid_expires_at > datetime.now(timezone.utc)
    assert claims.svid_jti
    reparsed = provider.verify_svid(token)
    assert reparsed.spiffe_id == claims.spiffe_id
    assert reparsed.auth_claims.get("scope") == "agents:read"


def test_spire_rejects_forged_and_expired_svids() -> None:
    key, jwks = _rsa_key_and_jwks()
    other_key, _ = _rsa_key_and_jwks(kid="attacker")
    provider = SpireWorkloadIdentityProvider(client=FakeWorkloadClient(key, jwks))

    forged = jwt.encode(
        {
            "sub": AUDITED_SPIFFE_ID,
            "aud": "ai-gov",
            "iat": int(time.time()),
            "exp": int(time.time()) + 900,
            "jti": "forged-1",
        },
        other_key,
        algorithm="RS256",
        headers={"kid": "spire-jwt-1"},
    )
    with pytest.raises(IdentityError):
        provider.verify_svid(forged)

    expired_client = FakeWorkloadClient(key, jwks, expired=True)
    expired_token = expired_client.fetch_jwt_svid("ai-gov")
    with pytest.raises(IdentityError):
        provider.verify_svid(expired_token)
    with pytest.raises(IdentityError):
        SpireWorkloadIdentityProvider(client=expired_client).mint_svid("finops", "dev")


def test_spire_rejects_audience_and_trust_domain_mismatches() -> None:
    key, jwks = _rsa_key_and_jwks()
    now = int(time.time())
    provider = SpireWorkloadIdentityProvider(client=FakeWorkloadClient(key, jwks))

    wrong_aud = jwt.encode(
        {
            "sub": AUDITED_SPIFFE_ID, "aud": "someone-else", "iat": now,
            "exp": now + 900, "jti": "j-2",
        },
        key,
        algorithm="RS256",
    )
    with pytest.raises(IdentityError):
        provider.verify_svid(wrong_aud)

    foreign_td = jwt.encode(
        {
            "sub": "spiffe://evil.example/ns/dev/agent/finops", "aud": "ai-gov",
            "iat": now, "exp": now + 900, "jti": "j-3",
        },
        key,
        algorithm="RS256",
    )
    with pytest.raises(IdentityError):
        provider.verify_svid(foreign_td)


def test_spire_mint_rejects_identity_mismatch_fail_closed() -> None:
    key, jwks = _rsa_key_and_jwks()
    client = FakeWorkloadClient(
        key, jwks, spiffe_id=f"spiffe://{TRUST_DOMAIN}/ns/dev/agent/impotter"
    )
    provider = SpireWorkloadIdentityProvider(client=client)
    with pytest.raises(IdentityError, match="fail-closed"):
        provider.mint_svid("finops", "dev")


def test_spire_attenuation_rules_match_contract() -> None:
    provider = SpireWorkloadIdentityProvider(client=FakeX509WorkloadClient(b"", b""))
    from app.identity import build_root_scope

    parent = build_root_scope(["read_audit", "write_report", "email_finance"])
    child = provider.attenuate_scope(
        parent, ["read_audit", "write_report"], 1.0, ttl_seconds=600
    )
    assert child.depth == parent.depth + 1
    assert child.parent_scope_id == parent.scope_id
    assert set(child.allowed_tools) == {"read_audit", "write_report"}
    assert child.max_budget_usd == 1.0
    assert child.expires_at <= parent.expires_at

    with pytest.raises(DelegationAttenuationError, match="widen"):
        provider.attenuate_scope(child, ["read_audit", "email_finance"], 0.5)
    with pytest.raises(DelegationAttenuationError, match="exceeds parent"):
        provider.attenuate_scope(child, ["read_audit"], 2.0)
    with pytest.raises(DelegationAttenuationError):
        provider.attenuate_scope(child, ["read_audit"], 0.0)

    deep = child  # depth 1 -> 2 -> 3, then the next attenuation must fail.
    for _ in range(2):
        deep = provider.attenuate_scope(deep, ["read_audit"], deep.max_budget_usd / 2.0)
    assert deep.depth == 3
    with pytest.raises(DelegationAttenuationError, match="max_depth"):
        provider.attenuate_scope(deep, ["read_audit"], 0.01)

    expired_parent = parent.model_copy(
        update={"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)}
    )
    with pytest.raises(DelegationAttenuationError, match="expired"):
        provider.attenuate_scope(expired_parent, ["read_audit"], 0.5)


def test_spire_x509_chain_validation() -> None:
    _root_key, _leaf_key, root_pem, leaf_pem = _make_x509_bundle()
    leaf = verify_x509_svid_chain(leaf_pem, [], root_pem, trust_domain=TRUST_DOMAIN)
    assert leaf.not_valid_after_utc > datetime.now(timezone.utc)

    client = FakeX509WorkloadClient(leaf_pem, root_pem)
    provider = SpireWorkloadIdentityProvider(client=client)
    claims = provider.fetch_x509_identity()
    assert claims.spiffe_id == AUDITED_SPIFFE_ID
    assert claims.auth_claims["svid_type"] == "x509"

    # A different self-signed root must not validate the chain.
    other_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Evil Root")])
    evil_root = (
        x509.CertificateBuilder()
        .subject_name(other_name)
        .issuer_name(other_name)
        .public_key(other_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=10))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(other_key, hashes.SHA256())
    )
    with pytest.raises(IdentityError, match="trusted root"):
        verify_x509_svid_chain(
            leaf_pem, [], evil_root.public_bytes(serialization.Encoding.PEM),
            trust_domain=TRUST_DOMAIN,
        )

    # Wrong trust domain must be rejected.
    with pytest.raises(IdentityError, match="trust domain"):
        verify_x509_svid_chain(leaf_pem, [], root_pem, trust_domain="evil.example")


# ---------------------------------------------------------------------------
# Merkle audit tree + inclusion proofs
# ---------------------------------------------------------------------------

_AUDIT_ROWS = [
    {
        "session_id": "sess-A", "hook": "after_model", "trace_id": "trace-a",
        "input_tokens": 1000, "output_tokens": 250, "cost_usd": 0.0025,
    },
    {
        "session_id": "sess-A", "hook": "before_tool", "trace_id": "trace-a",
        "tool_name": "read_audit",
    },
    {
        "session_id": "sess-A", "hook": "after_model", "trace_id": "trace-a",
        "input_tokens": 1500, "output_tokens": 400, "cost_usd": 0.004,
        "review_cost_usd": 0.001,
    },
    {
        "session_id": "sess-B", "hook": "after_model", "trace_id": "trace-b",
        "input_tokens": 800, "output_tokens": 120, "cost_usd": 0.0012,
    },
    {
        "session_id": "sess-B", "hook": "before_tool", "trace_id": "trace-b",
        "tool_name": "write_report",
    },
    {
        "session_id": "sess-B", "hook": "after_model", "trace_id": "trace-b",
        "input_tokens": 2000, "output_tokens": 600, "cost_usd": 0.006,
    },
    {
        "session_id": "sess-C", "hook": "after_model", "trace_id": "trace-c",
        "input_tokens": 500, "output_tokens": 50, "cost_usd": 0.0005,
    },
]


def _tree_for(gov_env: Path) -> tuple[MerkleAuditTree, Path]:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    return MerkleAuditTree.from_audit_log(audit_path), audit_path


def test_merkle_tree_root_is_deterministic(gov_env: Path) -> None:
    tree, audit_path = _tree_for(gov_env)
    assert tree.size == len(_AUDIT_ROWS)
    root = tree.root_hash()
    assert len(root) == 64 and all(c in "0123456789abcdef" for c in root)
    assert MerkleAuditTree.from_audit_log(audit_path).root_hash() == root


def test_merkle_inclusion_proofs_verify_for_every_leaf(gov_env: Path) -> None:
    tree, _ = _tree_for(gov_env)
    root = tree.root_hash()
    for i in range(tree.size):
        leaf = tree.leaf_hash(i)
        proof = tree.inclusion_proof(i)
        assert MerkleAuditTree.verify_inclusion(leaf, i, tree.size, root, proof)
        # Negative checks.
        wrong_leaf = tree.leaf_hash((i + 1) % tree.size)
        assert not MerkleAuditTree.verify_inclusion(
            wrong_leaf, i, tree.size, root, proof
        )
        assert not MerkleAuditTree.verify_inclusion(leaf, i, tree.size, root, proof[:-1])
    assert not MerkleAuditTree.verify_inclusion(
        tree.leaf_hash(0), 0, tree.size, "a" * 64, tree.inclusion_proof(0)
    )


def test_merkle_subset_checkpoint_sizes(gov_env: Path) -> None:
    tree, _ = _tree_for(gov_env)
    for subset in (1, 3, 5, 7):
        root = tree.root_hash(size=subset)
        for i in range(subset):
            proof = tree.inclusion_proof(i, size=subset)
            assert MerkleAuditTree.verify_inclusion(
                tree.leaf_hash(i), i, subset, root, proof
            )


def test_merkle_detects_tampered_audit_entry(gov_env: Path) -> None:
    tree, audit_path = _tree_for(gov_env)
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[3])
    record["cost_usd"] = 9.99  # silent embezzlement
    lines[3] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(MerkleAuditError, match="entry_hash mismatch"):
        MerkleAuditTree.from_audit_log(audit_path)


def test_merkle_detects_record_removal_chain_break(gov_env: Path) -> None:
    _, audit_path = _tree_for(gov_env)
    lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    del lines[2]  # remove a middle record
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(MerkleAuditError):
        MerkleAuditTree.from_audit_log(audit_path)


# ---------------------------------------------------------------------------
# AGT checkpoints + ai-sdlc DSSE attestations
# ---------------------------------------------------------------------------

def test_dsse_attestation_roundtrip(gov_env: Path) -> None:
    tree, audit_path = _tree_for(gov_env)
    attestation_key = ed25519.Ed25519PrivateKey.generate()
    envelope = tree.attest(
        None, private_key=attestation_key, audit_log_path=audit_path
    )
    assert envelope["payloadType"] == DSSE_PAYLOAD_TYPE
    assert envelope["signatures"] and "keyid" in envelope["signatures"][0]

    payload = verify_dsse(envelope, attestation_key.public_key())
    assert payload["tree_size"] == tree.size
    assert payload["root_hash"] == tree.root_hash()
    assert payload["checkpoint_version"] == "1.0"

    # AGT rendering is canonical/stable.
    agt_a, agt_b = tree.agt_string(payload), tree.agt_string(payload)
    assert agt_a == agt_b and agt_a.startswith("AGT\n")


def test_dsse_rejects_tampering_and_wrong_keys(gov_env: Path) -> None:
    tree, _ = _tree_for(gov_env)
    key = ed25519.Ed25519PrivateKey.generate()
    envelope = tree.attest(None, private_key=key)

    tampered = json.loads(base64.urlsafe_b64decode(envelope["payload"]))
    tampered["tree_size"] = 999
    envelope["payload"] = base64.urlsafe_b64encode(
        json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    with pytest.raises(MerkleAuditError, match="signature did not verify"):
        verify_dsse(envelope, key.public_key())

    other = ed25519.Ed25519PrivateKey.generate()
    fresh = tree.attest(None, private_key=key)
    with pytest.raises(MerkleAuditError):
        verify_dsse(fresh, other.public_key())

    with pytest.raises(MerkleAuditError):
        verify_dsse({"payloadType": "other", "payload": "", "signatures": []}, key.public_key())
    with pytest.raises(MerkleAuditError):
        verify_dsse({"payloadType": DSSE_PAYLOAD_TYPE, "payload": "", "signatures": []},
                    key.public_key())


# ---------------------------------------------------------------------------
# FinOps consumers (offline, over the shared audit fixture)
# ---------------------------------------------------------------------------

# Audit totals per session: A = 0.0025 + (0.004 + 0.001) = 0.0075,
# B = 0.0012 + 0.006 = 0.0072, C = 0.0005; grand total = 0.0152.
AUDIT_GRAND_TOTAL_USD = 0.0152


def _write_ledger(path: Path, mapping: dict[str, float]) -> Path:
    path.write_text(
        json.dumps(
            {
                "spend_logs": [
                    {
                        "session_id": sid,
                        "total_cost": cost,
                        "virtual_key": "sk-test-virtual",
                        "request_id": f"req-{i}",
                    }
                    for i, (sid, cost) in enumerate(mapping.items())
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def test_tokenecon_step_receipts(gov_env: Path) -> None:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    result = finops_consumers.generate_step_receipts(audit_path)
    assert result["status"] == "ok"
    assert result["consumer"] == "tokenecon_step_receipts"
    # Only token/cost-bearing events are metered: the two before_tool rows drop out.
    assert result["receipt_count"] == 5
    assert result["total_cost_usd"] == AUDIT_GRAND_TOTAL_USD
    first = result["receipts"][0]
    assert first["receipt_id"].startswith("te-")
    assert first["metered"]["input_tokens"] == 1000
    assert first["audit_entry_hash"] and len(first["audit_entry_hash"]) == 64


def test_verovo_reconciles_within_tolerance(gov_env: Path) -> None:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    ledger = _write_ledger(
        gov_env / "litellm_spend_logs.json",
        {"sess-A": 0.0075, "sess-B": 0.0072, "sess-C": 0.0005},
    )
    result = finops_consumers.reconcile_verovo_invoices(audit_path, ledger)
    assert result["status"] == "ok"
    assert result["sessions_reconciled"] == 3
    assert result["mismatched_sessions"] == 0
    assert result["grand_delta_usd"] == 0.0
    assert result["accepted_tasks"] == 3
    assert result["cost_per_accepted_task_usd"] == round(
        AUDIT_GRAND_TOTAL_USD / 3, 6
    )


def test_verovo_flags_out_of_tolerance_sessions(gov_env: Path) -> None:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    ledger = _write_ledger(
        gov_env / "litellm_spend_logs.json",
        {"sess-A": 0.0075, "sess-B": 0.0072, "sess-C": 0.05},
    )
    result = finops_consumers.reconcile_verovo_invoices(audit_path, ledger)
    assert result["status"] == "reconciled_with_mismatches"
    assert result["mismatched_sessions"] == 1
    bad = next(inv for inv in result["invoices"] if inv["session_id"] == "sess-C")
    assert bad["status"] == "mismatch"
    assert bad["delta_usd"] == pytest.approx(0.0495)
    # Tighter tolerance should still pass A/B and fail only C.
    tight = finops_consumers.reconcile_verovo_invoices(
        audit_path, ledger, tolerance_usd=0.005
    )
    assert tight["mismatched_sessions"] == 1


def test_workflow_cost_analyzer_aggregation(gov_env: Path) -> None:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    result = finops_consumers.analyze_workflow_costs(audit_path)
    assert result["status"] == "ok"
    assert result["engine"] in {"duckdb", "python_fallback"}
    assert result["total_cost_usd"] == AUDIT_GRAND_TOTAL_USD
    assert result["total_steps"] == len(_AUDIT_ROWS)
    top = result["top_workflows"][0]
    assert top["hook"] == "after_model"
    assert top["cost_usd"] == pytest.approx(AUDIT_GRAND_TOTAL_USD)
    assert top["avg_cost_usd"] > 0.0
    shares = sum(row["cost_share"] for row in result["top_workflows"])
    assert shares == pytest.approx(1.0)


def test_opencost_gpu_attribution_labels(gov_env: Path) -> None:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    result = finops_consumers.build_opencost_allocation(audit_path)
    assert result["status"] == "ok"
    assert result["allocation_count"] == 3
    assert result["total_other_cost_usd"] == pytest.approx(AUDIT_GRAND_TOTAL_USD)
    for row in result["allocation"]:
        props = row["properties"]
        assert props[finops_consumers.GPU_ATTRIBUTION_LABEL] == "external-unreserved"
        assert "llama-server" in props[finops_consumers.GPU_HOST_LABEL]
        assert row["gpuCost"] == 0.0  # external unreserved GPU: no in-cluster reservation
        assert row["window"]["end"]
    sess_a = next(r for r in result["allocation"] if r["properties"]["session_id"] == "sess-A")
    assert sess_a["otherCost"] == pytest.approx(0.0075)


def test_finops_structured_errors_on_missing_inputs(gov_env: Path) -> None:
    missing = gov_env / "nope-audit.jsonl"
    missing_ledger = gov_env / "nope-ledger.json"
    r1 = finops_consumers.generate_step_receipts(missing)
    assert r1["status"] == "error" and r1["code"] == "AUDIT_LOG_NOT_FOUND"
    r2 = finops_consumers.analyze_workflow_costs(missing)
    assert r2["status"] == "error" and r2["code"] == "AUDIT_LOG_NOT_FOUND"
    r3 = finops_consumers.build_opencost_allocation(missing)
    assert r3["status"] == "error" and r3["code"] == "AUDIT_LOG_NOT_FOUND"
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    r4 = finops_consumers.reconcile_verovo_invoices(audit_path, missing_ledger)
    assert r4["status"] == "error" and r4["code"] == "LITELLM_LEDGER_INVALID"


def test_finops_bundle_and_cli(gov_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    audit_path = _audit_log(gov_env)
    _write_audit_log(audit_path, _AUDIT_ROWS)
    ledger = _write_ledger(
        gov_env / "litellm_spend_logs.json",
        {"sess-A": 0.0075, "sess-B": 0.0072, "sess-C": 0.0005},
    )
    bundle = finops_consumers.generate_finops_bundle(
        audit_log_path=audit_path, litellm_ledger_path=ledger
    )
    assert bundle["report"] == "ai-gov-finops-wave3"
    assert set(bundle["consumers"]) == {
        "tokenecon_step_receipts",
        "ai_workflow_cost_analyzer",
        "opencost_gpu_attribution",
        "verovo_billing_reconciliation",
    }
    assert bundle["consumers"]["verovo_billing_reconciliation"]["status"] == "ok"

    spec = importlib.util.spec_from_file_location(
        "finops_report_cli",
        Path(__file__).resolve().parents[1] / "scripts" / "finops_report.py",
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    out = gov_env / "reports" / "wave3.json"
    rc = cli.main(
        ["--audit-log", str(audit_path), "--ledger", str(ledger), "--out", str(out)]
    )
    assert rc == 0
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["consumers"]["tokenecon_step_receipts"]["receipt_count"] == 5
    assert "FinOps report written to" in capsys.readouterr().out


