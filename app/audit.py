"""Append-only SHA-256 hash-chained audit.jsonl logger and chain verifier."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.schemas import AuditEvent, PolicyVerdict

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_entry_hash(event_without_hash: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON excluding `entry_hash`."""
    cleaned = {k: v for k, v in event_without_hash.items() if k != "entry_hash"}
    return hashlib.sha256(_canonical_json(cleaned)).hexdigest()


def canonical_args_hash(tool_args: dict[str, Any] | None) -> str:
    """Deterministic SHA-256 hex digest for tool arguments."""
    return hashlib.sha256(_canonical_json(tool_args or {})).hexdigest()


class HashChainedAuditLogger:
    """Thread-safe append-only JSONL audit writer with SHA-256 chaining and fsync."""

    def __init__(self, log_path: Path) -> None:
        self._log_path = Path(log_path)
        self._lock = threading.Lock()
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev_hash = self._recover_tail()

    @property
    def log_path(self) -> Path:
        return self._log_path

    def _recover_tail(self) -> tuple[int, str]:
        if not self._log_path.exists():
            return 0, GENESIS_HASH
        last_line = ""
        with self._log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return 0, GENESIS_HASH
        record = json.loads(last_line)
        return int(record["seq"]) + 1, str(record["entry_hash"])

    def append(
        self,
        *,
        trace_id: str,
        session_id: str,
        invocation_id: str,
        decision_id: str,
        spiffe_id: str,
        hook: str,
        agent_name: str,
        policy_verdict: PolicyVerdict,
        reason_code: str,
        rule_id: str,
        tool_name: str | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        review_duration_seconds: float = 0.0,
        review_cost_usd: float = 0.0,
        fsync: bool = True,
    ) -> AuditEvent:
        """Append a single hash-chained AuditEvent and optionally fsync immediately."""
        with self._lock:
            now = datetime.now(timezone.utc)
            raw_event = {
                "schema_version": "1.0",
                "seq": self._seq,
                "prev_hash": self._prev_hash,
                "timestamp_utc": now.isoformat(),
                "trace_id": trace_id,
                "session_id": session_id,
                "invocation_id": invocation_id,
                "decision_id": decision_id,
                "spiffe_id": spiffe_id,
                "hook": hook,
                "agent_name": agent_name,
                "tool_name": tool_name,
                "policy_verdict": policy_verdict,
                "reason_code": reason_code,
                "rule_id": rule_id,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cost_usd": round(cost_usd, 8),
                "review_duration_seconds": round(review_duration_seconds, 4),
                "review_cost_usd": round(review_cost_usd, 6),
            }
            entry_hash = compute_entry_hash(raw_event)
            raw_event["entry_hash"] = entry_hash
            event = AuditEvent.model_validate(raw_event)

            line = json.dumps(raw_event, sort_keys=True, separators=(",", ":")) + "\n"
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                if fsync:
                    os.fsync(fh.fileno())

            self._seq += 1
            self._prev_hash = entry_hash
            return event

    def flush(self) -> None:
        """Force an fsync on the underlying audit file if it exists."""
        if not self._log_path.exists():
            return
        with self._lock:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.flush()
                os.fsync(fh.fileno())


def verify_audit_chain(log_path: Path) -> tuple[bool, int, str | None]:
    """Verify sequential numbering, prev_hash links, and SHA-256 entry digests.

    Returns ``(is_valid, record_count, error_message)``.
    """
    path = Path(log_path)
    if not path.exists():
        return False, 0, f"Audit log not found: {path}"

    expected_seq = 0
    expected_prev = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {line_no}: invalid JSON ({exc})"

            if record.get("seq") != expected_seq:
                return (
                    False,
                    count,
                    f"Line {line_no}: expected seq={expected_seq}, got {record.get('seq')}",
                )
            if record.get("prev_hash") != expected_prev:
                return (
                    False,
                    count,
                    f"Line {line_no}: prev_hash mismatch at seq={expected_seq}",
                )
            recorded_hash = record.get("entry_hash")
            recomputed_hash = compute_entry_hash(record)
            if recorded_hash != recomputed_hash:
                return (
                    False,
                    count,
                    f"Line {line_no}: entry_hash mismatch at seq={expected_seq}",
                )

            expected_seq += 1
            expected_prev = recomputed_hash
            count += 1

    return True, count, None
