"""Phase 2 Wave 3: RFC6962-style Merkle audit trees, AGT checkpoints, DSSE attestations.

The tree leaves are the SHA-256 ``entry_hash`` values already present in
``audit.jsonl`` (recomputed and verified on load, fail-closed on tampering).
Checkpoints follow the AGT (Append-only Governance Tree) pattern:
``AGT\\n<canonical-json-checkpoint>``. Checkpoints are published as ``ai-sdlc``
DSSE envelopes (in-toto style) signed with an Ed25519 attestation key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.audit import GENESIS_HASH, compute_entry_hash

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
CHECKPOINT_MAGIC = "AGT"
CHECKPOINT_VERSION = "1.0"
DSSE_PAYLOAD_TYPE = "application/vnd.ai-sdlc.audit.checkpoint+json"
DSSE_PREDICATE_TYPE = "https://ai-sdlc.dev/predicates/audit-checkpoint@v0.1"


class MerkleAuditError(ValueError):
    """Raised on tampered audit material, malformed proofs, or bad attestations."""


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def leaf_digest(record: dict[str, Any]) -> str:
    """SHA-256 hex leaf hash for an audit.jsonl record (verifies stored entry_hash)."""
    stored = record.get("entry_hash")
    recomputed = compute_entry_hash(record)
    if stored is not None and stored != recomputed:
        raise MerkleAuditError(
            f"Audit record seq={record.get('seq')} entry_hash mismatch (tampering detected)."
        )
    return recomputed


class MerkleAuditTree:
    """Append-only binary Merkle tree (SHA-256, 0x00/0x01 domain separation)."""

    def __init__(self, leaves: list[str] | None = None) -> None:
        self._leaves: list[str] = [str(h) for h in (leaves or [])]

    @classmethod
    def from_audit_log(cls, audit_log_path: Path) -> "MerkleAuditTree":
        path = Path(audit_log_path)
        if not path.exists():
            raise MerkleAuditError(f"Audit log not found: {path}")
        tree = cls()
        expected_seq = 0
        expected_prev = GENESIS_HASH
        with path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise MerkleAuditError(f"Line {line_no}: invalid JSON ({exc})") from exc
                if record.get("seq") != expected_seq:
                    raise MerkleAuditError(
                        f"Line {line_no}: expected seq={expected_seq}, "
                        f"got {record.get('seq')} (chain break)."
                    )
                if record.get("prev_hash") != expected_prev:
                    raise MerkleAuditError(f"Line {line_no}: prev_hash link break.")
                digest = leaf_digest(record)
                expected_prev = digest
                expected_seq += 1
                tree._leaves.append(digest)
        return tree

    @property
    def size(self) -> int:
        return len(self._leaves)

    def append(self, record_or_digest: dict[str, Any] | str) -> int:
        if isinstance(record_or_digest, dict):
            digest = leaf_digest(record_or_digest)
        else:
            digest = str(record_or_digest)
        self._leaves.append(digest)
        return self.size - 1

    def leaf_hash(self, index: int) -> str:
        if not 0 <= index < self.size:
            raise MerkleAuditError(f"Leaf index {index} out of range (size={self.size}).")
        return self._leaves[index]

    # ------------------------------------------------------------------
    # Tree construction
    # ------------------------------------------------------------------

    def _levels(self, size: int) -> list[list[str]]:
        if size <= 0:
            raise MerkleAuditError("Merkle tree is empty; no root hash exists.")
        level = [
            _sha256(LEAF_PREFIX + bytes.fromhex(h)).hex() for h in self._leaves[:size]
        ]
        levels = [level]
        while len(level) > 1:
            nxt: list[str] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    nxt.append(
                        _sha256(
                            NODE_PREFIX + bytes.fromhex(level[i]) + bytes.fromhex(level[i + 1])
                        ).hex()
                    )
                else:
                    nxt.append(level[i])  # Odd last node promotes unchanged.
            levels.append(nxt)
            level = nxt
        return levels

    def root_hash(self, size: int | None = None) -> str:
        return self._levels(size if size is not None else self.size)[-1][0]

    def inclusion_proof(self, index: int, size: int | None = None) -> list[str]:
        """Sibling-hash path proving ``leaf[index]`` is included in ``root(size)``."""
        size = size if size is not None else self.size
        if not 0 <= index < size:
            raise MerkleAuditError(f"Leaf index {index} out of range (size={size}).")
        levels = self._levels(size)
        proof: list[str] = []
        pos = index
        for level in levels[:-1]:
            sibling = pos + 1 if pos % 2 == 0 else pos - 1
            if 0 <= sibling < len(level):
                proof.append(level[sibling])
            pos //= 2
        return proof

    @staticmethod
    def verify_inclusion(
        leaf_hash_hex: str,
        index: int,
        tree_size: int,
        root_hash_hex: str,
        proof: list[str],
    ) -> bool:
        """Independent verifier: only needs the leaf hash, index, size, root, proof."""
        if tree_size <= 0 or not 0 <= index < tree_size:
            return False
        try:
            node = _sha256(LEAF_PREFIX + bytes.fromhex(leaf_hash_hex)).hex()
            bytes.fromhex(root_hash_hex)
            for sibling in proof:
                bytes.fromhex(sibling)
        except ValueError:
            return False
        pos = index
        size = tree_size
        it = iter(proof)
        while size > 1:
            if pos % 2 == 1:
                # Odd positions always have a left sibling.
                sibling = next(it, None)
                if sibling is None:
                    return False
                node = _sha256(NODE_PREFIX + bytes.fromhex(sibling) + bytes.fromhex(node)).hex()
            else:
                if pos + 1 < size:
                    sibling = next(it, None)
                    if sibling is None:
                        return False
                    node = _sha256(NODE_PREFIX + bytes.fromhex(node) + bytes.fromhex(sibling)).hex()
                # else: promoted tail node carries upward unchanged.
            pos //= 2
            size = (size + 1) // 2
        if next(it, None) is not None:
            return False  # Verifier consumed the whole proof.
        return node == root_hash_hex

    # ------------------------------------------------------------------
    # AGT checkpoints + ai-sdlc DSSE attestations
    # ------------------------------------------------------------------

    def checkpoint(
        self,
        *,
        timestamp_utc: datetime | None = None,
        audit_log_path: Path | None = None,
        size: int | None = None,
    ) -> dict[str, Any]:
        size = size if size is not None else self.size
        ts = timestamp_utc or datetime.now(timezone.utc)
        checkpoint: dict[str, Any] = {
            "checkpoint_version": CHECKPOINT_VERSION,
            "tree_size": size,
            "root_hash": self.root_hash(size),
            "timestamp_utc": ts.isoformat(),
            "hashing_algorithm": "SHA-256 (RFC6962, 0x00 leaf / 0x01 node prefixes)",
            "predicate_type": DSSE_PREDICATE_TYPE,
        }
        if audit_log_path is not None:
            checkpoint["audit_log"] = str(Path(audit_log_path))
        return checkpoint

    def agt_string(self, checkpoint: dict[str, Any] | None = None) -> str:
        """Render an AGT checkpoint: ``AGT\\n<canonical-json>`` (stable for signing)."""
        return f"{CHECKPOINT_MAGIC}\n{_canonical_json(checkpoint or self.checkpoint()).decode()}"

    def attest(
        self,
        signing_key_path: Path | None = None,
        *,
        private_key: Ed25519PrivateKey | None = None,
        timestamp_utc: datetime | None = None,
        audit_log_path: Path | None = None,
    ) -> dict[str, Any]:
        """Sign the current checkpoint into an ai-sdlc DSSE attestation envelope."""
        key = private_key if private_key is not None else load_or_create_signing_key(
            Path(signing_key_path) if signing_key_path else None
        )
        return sign_dsse(self.checkpoint(timestamp_utc=timestamp_utc,
                                         audit_log_path=audit_log_path), key)


def load_or_create_signing_key(key_path: Path | None = None) -> Ed25519PrivateKey:
    """Load (or first-use-generate) the Ed25519 audit attestation key."""
    if key_path is None:
        key_path = _default_attestation_key_path()
    if key_path.exists():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise MerkleAuditError(f"Expected Ed25519 key at {key_path}")
        return key
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    if os.name != "nt":
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
    return key


def _default_attestation_key_path() -> Path:
    from app.config import load_settings  # Local import avoids cycles at module load.

    return load_settings().audit_attestation_key_path


def public_key_pem(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def key_id(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    return _sha256(public_key_pem(key)).hex()[:16]


def dsse_body(payload_type: str, payload_b64: str) -> bytes:
    """Canonical DSSE sign-over body: ``payloadType + ' ' + base64(payload)``."""
    return f"{payload_type} {payload_b64}".encode("utf-8")


def sign_dsse(
    payload: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    payload_type: str = DSSE_PAYLOAD_TYPE,
) -> dict[str, Any]:
    """Create an in-toto-style DSSE envelope for an ai-sdlc attestation payload."""
    payload_bytes = _canonical_json(payload)
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii")
    body = dsse_body(payload_type, payload_b64)
    signature = base64.urlsafe_b64encode(private_key.sign(body)).decode("ascii")
    return {
        "payloadType": payload_type,
        "payload": payload_b64,
        "signatures": [{"keyid": key_id(private_key), "sig": signature}],
    }


def verify_dsse(envelope: dict[str, Any], public_key: Ed25519PublicKey | bytes) -> dict[str, Any]:
    """Verify a DSSE envelope; raises MerkleAuditError when it fails to verify."""
    payload_b64 = str(envelope.get("payload", ""))
    payload_type = str(envelope.get("payloadType", ""))
    signatures = envelope.get("signatures") or []
    if not isinstance(signatures, list) or not signatures:
        raise MerkleAuditError("DSSE envelope has no signatures.")
    if payload_type != DSSE_PAYLOAD_TYPE:
        raise MerkleAuditError(f"Unsupported DSSE payloadType: {payload_type!r}")
    if isinstance(public_key, bytes):
        public_key = serialization.load_pem_public_key(public_key)
    if not isinstance(public_key, Ed25519PublicKey):
        raise MerkleAuditError("Only Ed25519 audit attestation keys are supported.")
    body = dsse_body(payload_type, payload_b64)
    for entry in signatures:
        sig_b64 = str(entry.get("sig", ""))
        try:
            public_key.verify(base64.urlsafe_b64decode(sig_b64), body)
        except Exception:  # noqa: BLE001 - any signature failure is fail-closed
            continue
        try:
            return json.loads(base64.urlsafe_b64decode(payload_b64))
        except (ValueError, json.JSONDecodeError) as exc:
            raise MerkleAuditError(f"Signed DSSE payload is not valid JSON: {exc}") from exc
    raise MerkleAuditError("DSSE signature did not verify with the provided public key.")


def attest_audit_log(
    audit_log_path: Path,
    attestation_key_path: Path | None = None,
) -> dict[str, Any]:
    """One-shot convenience: build tree from audit.jsonl and emit DSSE checkpoint."""
    tree = MerkleAuditTree.from_audit_log(Path(audit_log_path))
    return tree.attest(
        attestation_key_path,
        timestamp_utc=datetime.now(timezone.utc),
        audit_log_path=audit_log_path,
    )
