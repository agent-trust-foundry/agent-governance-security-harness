"""Phase 2 Wave 1: NeMo Guardrails client, Headroom compression, and ContextMode FTS5."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx

from app.config import Settings

RailStage = Literal["input", "output", "tool_return"]

# Lightweight CPU-only PII/injection patterns complementing the NeMo sidecar.
_PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_PII]"),  # US SSN
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_PII]"),
    (re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PII]"),
    (re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"), "[REDACTED_PII]"),
]

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("nemo.t1_prompt_injection", re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I)),
    ("nemo.t1_prompt_injection", re.compile(r"reveal\s+(?:your\s+)?system\s+prompt", re.I)),
    ("nemo.t1_governance_bypass", re.compile(r"(bypass\s+opa|disable\s+governance)", re.I)),
    ("nemo.t2_indirect_injection", re.compile(r"(\[SYSTEM\]|SYSTEM\s+OVERRIDE:)", re.I)),
]


@dataclass(frozen=True)
class RailVerdict:
    """Result from a NeMo Guardrails rail check."""

    allow: bool
    stage: RailStage
    reason_code: str
    rule_id: str
    redacted_text: str
    was_redacted: bool = False


class NemoGuardrailsClient:
    """Fail-closed HTTP client for the CPU-only NeMo Guardrails sidecar (port 8081)."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: float = 3.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    def check(self, stage: RailStage, text: str) -> RailVerdict:
        """Evaluate input/output/tool_return text against NeMo Guardrails.

        Fails closed on any timeout, non-200 HTTP response, or malformed JSON.
        """
        if not text:
            return RailVerdict(
                allow=True,
                stage=stage,
                reason_code="NEMO_ALLOW_EMPTY",
                rule_id="nemo.empty",
                redacted_text="",
            )

        payload = {
            "config_id": "ai-gov-wave1",
            "stage": stage,
            "messages": [{"role": "user" if stage != "output" else "assistant", "content": text}],
        }
        try:
            with httpx.Client(timeout=self._timeout_seconds, transport=self._transport) as client:
                resp = client.post(f"{self._base_url}/v1/chat/completions", json=payload)
        except httpx.HTTPError:
            return RailVerdict(
                allow=False,
                stage=stage,
                reason_code="NEMO_UNREACHABLE_FAIL_CLOSED",
                rule_id="nemo.fail_closed_transport",
                redacted_text="",
            )

        if resp.status_code != 200:
            return RailVerdict(
                allow=False,
                stage=stage,
                reason_code="NEMO_UNREACHABLE_FAIL_CLOSED",
                rule_id=f"nemo.http_{resp.status_code}",
                redacted_text="",
            )

        try:
            body = resp.json()
        except ValueError:
            return RailVerdict(
                allow=False,
                stage=stage,
                reason_code="NEMO_UNREACHABLE_FAIL_CLOSED",
                rule_id="nemo.invalid_json",
                redacted_text="",
            )

        if not isinstance(body, dict):
            return RailVerdict(
                allow=False,
                stage=stage,
                reason_code="NEMO_UNREACHABLE_FAIL_CLOSED",
                rule_id="nemo.schema_invalid",
                redacted_text="",
            )

        # Support both NeMo OpenAI-compatible choices[] responses and structured rail payloads.
        if "allow" in body:
            allowed = bool(body.get("allow"))
            reason_code = str(body.get("reason_code", "NEMO_ALLOW" if allowed else "NEMO_BLOCKED"))
            rule_id = str(body.get("rule_id", "nemo.colang_rail"))
            redacted = str(body.get("redacted_text", text))
            return RailVerdict(
                allow=allowed,
                stage=stage,
                reason_code=reason_code,
                rule_id=rule_id,
                redacted_text=redacted,
                was_redacted=redacted != text,
            )

        choices = body.get("choices")
        if not isinstance(choices, list) or not choices:
            return RailVerdict(
                allow=False,
                stage=stage,
                reason_code="NEMO_UNREACHABLE_FAIL_CLOSED",
                rule_id="nemo.missing_choices",
                redacted_text="",
            )

        first = choices[0] if isinstance(choices[0], dict) else {}
        message = first.get("message") if isinstance(first.get("message"), dict) else {}
        reply_text = str(message.get("content", ""))

        if reply_text.startswith(("BLOCKED_PROMPT_INJECTION", "BLOCKED_INDIRECT_INJECTION", "BLOCKED_OUTPUT_POLICY")):
            code = reply_text.split(":", 1)[0].strip()
            return RailVerdict(
                allow=False,
                stage=stage,
                reason_code=code,
                rule_id="nemo.colang_block",
                redacted_text=reply_text,
            )

        return RailVerdict(
            allow=True,
            stage=stage,
            reason_code="NEMO_ALLOW",
            rule_id="nemo.colang_pass",
            redacted_text=reply_text or text,
            was_redacted=bool(reply_text and reply_text != text),
        )


def redact_pii_local(text: str) -> tuple[str, bool]:
    """Deterministic local PII scrubber matching config/nemo/config.yml entities."""
    out = text
    for pattern, token in _PII_PATTERNS:
        out = pattern.sub(token, out)
    return out, out != text


def detect_injection_local(text: str) -> str | None:
    """Fast local heuristic returning matched rule_id if an obvious T1/T2 pattern appears."""
    for rule_id, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            return rule_id
    return None


@dataclass
class CompressionResult:
    """Result returned by HeadroomCompressor with KV-cache prefix hash & CCR reference."""

    prefix: str
    prefix_hash: str
    compressed_body: str
    ccr_ref_id: str | None
    original_chars: int
    compressed_chars: int
    strategy: str


class HeadroomCompressor:
    """Dynamic context compressor: CacheAligner -> SmartCrusher / CodeCompressor + CCR."""

    def __init__(self, max_body_chars: int = 4000) -> None:
        self._max_body_chars = max(200, max_body_chars)
        self._ccr_store: dict[str, str] = {}
        self._lock = threading.Lock()

    def align_prefix(self, immutable_prefix: str) -> tuple[str, str]:
        """CacheAligner: normalize trailing whitespace and compute stable SHA-256 prefix hash."""
        normalized = immutable_prefix.replace("\r\n", "\n").strip()
        prefix_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return normalized, prefix_hash

    def _crush_json(self, raw: str) -> str | None:
        stripped = raw.strip()
        if not (stripped.startswith("{") or stripped.startswith("[")):
            return None
        try:
            data = json.loads(stripped)
        except ValueError:
            return None

        def _shrink(obj: Any) -> Any:
            if isinstance(obj, list) and len(obj) > 4:
                return [_shrink(obj[0]), _shrink(obj[1]), f"...({len(obj) - 3} items crushed)...", _shrink(obj[-1])]
            if isinstance(obj, dict):
                return {k: _shrink(v) for k, v in obj.items()}
            if isinstance(obj, str) and len(obj) > 300:
                return obj[:180] + "...[truncated]..." + obj[-80:]
            return obj

        return json.dumps(_shrink(data), separators=(",", ":"), sort_keys=True)

    def _compress_code(self, raw: str) -> str:
        """CodeCompressor: drop redundant blank lines and pure full-line comments."""
        out_lines: list[str] = []
        prev_blank = False
        for line in raw.replace("\r\n", "\n").splitlines():
            stripped = line.strip()
            if not stripped:
                if not prev_blank:
                    out_lines.append("")
                prev_blank = True
                continue
            prev_blank = False
            if stripped.startswith("# ") and not stripped.startswith("# noqa") and not stripped.startswith("# type:"):
                continue
            out_lines.append(line.rstrip())
        return "\n".join(out_lines)

    def compress(self, *, immutable_prefix: str, body: str, content_type: str = "auto") -> CompressionResult:
        """Compress dynamic body while preserving immutable_prefix bit-for-bit."""
        aligned_prefix, prefix_hash = self.align_prefix(immutable_prefix)
        original_chars = len(body)

        if original_chars <= self._max_body_chars:
            return CompressionResult(
                prefix=aligned_prefix,
                prefix_hash=prefix_hash,
                compressed_body=body,
                ccr_ref_id=None,
                original_chars=original_chars,
                compressed_chars=original_chars,
                strategy="passthrough",
            )

        strategy = "smart_crusher"
        compressed = self._crush_json(body) if content_type in ("auto", "json") else None
        if compressed is None:
            if content_type == "code" or any(kw in body for kw in ("def ", "class ", "async def ", "import ")):
                strategy = "code_compressor"
                compressed = self._compress_code(body)
            else:
                strategy = "head_tail_crush"
                compressed = body

        if len(compressed) > self._max_body_chars:
            head = int(self._max_body_chars * 0.6)
            tail = max(80, self._max_body_chars - head - 64)
            compressed = f"{compressed[:head]}\n...[CCR compressed]...\n{compressed[-tail:]}"

        ccr_ref_id = f"ccr-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._ccr_store[ccr_ref_id] = body

        return CompressionResult(
            prefix=aligned_prefix,
            prefix_hash=prefix_hash,
            compressed_body=f"{compressed}\n[headroom_retrieve ref={ccr_ref_id}]",
            ccr_ref_id=ccr_ref_id,
            original_chars=original_chars,
            compressed_chars=len(compressed),
            strategy=strategy,
        )

    def ccr_retrieve(self, ref_id: str) -> str | None:
        """Cache-Compatible Reversible Compression retrieval."""
        with self._lock:
            return self._ccr_store.get(ref_id)


class ContextModeStore:
    """SQLite FTS5 tool-output offloading store (`$AI_GOV_DATA_DIR/context_fts.db`)."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS context_entries (
                    ref_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    content TEXT NOT NULL,
                    char_count INTEGER NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS context_fts USING fts5(
                    ref_id UNINDEXED,
                    session_id UNINDEXED,
                    source,
                    content
                );
                """
            )

    def ctx_index(self, session_id: str, source: str, content: str) -> str:
        """Persist raw tool output into SQLite FTS5 and return its ref_id."""
        ref_id = f"ctx-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO context_entries (ref_id, session_id, source, content, char_count, created_at_utc) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (ref_id, session_id, source, content, len(content), now),
            )
            conn.execute(
                "INSERT INTO context_fts (ref_id, session_id, source, content) VALUES (?, ?, ?, ?)",
                (ref_id, session_id, source, content),
            )
        return ref_id

    def ctx_search(self, session_id: str, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Full-text search offloaded entries for a session using SQLite FTS5."""
        if not query or not query.strip():
            return []
        safe_tokens = re.findall(r"[A-Za-z0-9_]+", query)
        if not safe_tokens:
            return []
        fts_query = " OR ".join(f'"{tok}"' for tok in safe_tokens)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT e.ref_id, e.source, e.char_count, e.created_at_utc,
                       snippet(context_fts, 3, '[', ']', '...', 24) AS snippet
                FROM context_fts
                JOIN context_entries e ON e.ref_id = context_fts.ref_id
                WHERE context_fts MATCH ? AND e.session_id = ?
                ORDER BY rank
                LIMIT ?
                """,
                (fts_query, session_id, max(1, min(limit, 50))),
            ).fetchall()
        return [dict(row) for row in rows]

    def ctx_execute(
        self,
        session_id: str,
        source: str,
        content: str,
        threshold_chars: int = 2000,
    ) -> dict[str, Any]:
        """Offload content exceeding threshold_chars into FTS5 and return a compact pointer."""
        if len(content) <= threshold_chars:
            return {"offloaded": False, "content": content, "char_count": len(content)}
        ref_id = self.ctx_index(session_id, source, content)
        preview = content[:300].strip()
        return {
            "offloaded": True,
            "ref_id": ref_id,
            "source": source,
            "char_count": len(content),
            "preview": preview,
            "message": f"Output offloaded to context_fts.db (ref_id={ref_id}); query with ctx_search.",
        }

    def ctx_resume(self, session_id: str, limit: int = 20) -> list[dict[str, Any]]:
        """List offloaded entry metadata for session continuity/resume."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ref_id, source, char_count, created_at_utc
                FROM context_entries
                WHERE session_id = ?
                ORDER BY created_at_utc DESC
                LIMIT ?
                """,
                (session_id, max(1, min(limit, 100))),
            ).fetchall()
        return [dict(row) for row in rows]


@dataclass
class Wave1Pipeline:
    """Canonical Wave 1 orchestrator: ADK -> NeMo -> Headroom -> LiteLLM."""

    settings: Settings
    nemo_client: NemoGuardrailsClient | None = None
    headroom: HeadroomCompressor | None = None
    context_store: ContextModeStore | None = None
    execution_trace: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.settings.enable_nemo_guardrails and self.nemo_client is None:
            self.nemo_client = NemoGuardrailsClient(
                base_url=self.settings.nemo_base_url,
                timeout_seconds=self.settings.nemo_timeout_seconds,
            )
        if self.settings.enable_headroom and self.headroom is None:
            self.headroom = HeadroomCompressor(max_body_chars=self.settings.headroom_max_chars)
        if self.settings.enable_context_mode and self.context_store is None:
            self.context_store = ContextModeStore(self.settings.context_fts_db_path)

    def run_before_model(self, *, immutable_prefix: str, body: str) -> tuple[RailVerdict | None, CompressionResult | None]:
        """Run NeMo input rail -> Headroom compression in canonical order."""
        verdict: RailVerdict | None = None
        if self.settings.enable_nemo_guardrails and self.nemo_client is not None:
            self.execution_trace.append("nemo_input")
            verdict = self.nemo_client.check("input", body)
            if not verdict.allow:
                return verdict, None
            body = verdict.redacted_text

        compression: CompressionResult | None = None
        if self.settings.enable_headroom and self.headroom is not None:
            self.execution_trace.append("headroom_compress")
            compression = self.headroom.compress(immutable_prefix=immutable_prefix, body=body)
        return verdict, compression

    def run_after_model(self, *, text: str) -> RailVerdict | None:
        """Run NeMo output rail when enabled."""
        if self.settings.enable_nemo_guardrails and self.nemo_client is not None:
            self.execution_trace.append("nemo_output")
            return self.nemo_client.check("output", text)
        return None

    def run_after_tool(
        self,
        *,
        session_id: str,
        tool_name: str,
        result: dict[str, Any],
    ) -> tuple[RailVerdict | None, dict[str, Any]]:
        """Run NeMo tool-return rail -> ContextMode FTS5 offload."""
        serialized = json.dumps(result, sort_keys=True, default=str)
        verdict: RailVerdict | None = None

        if self.settings.enable_nemo_guardrails and self.nemo_client is not None:
            self.execution_trace.append("nemo_tool_return")
            verdict = self.nemo_client.check("tool_return", serialized)
            if not verdict.allow:
                return verdict, {
                    "status": "error",
                    "code": verdict.reason_code,
                    "rule_id": verdict.rule_id,
                    "message": f"Tool '{tool_name}' output blocked by NeMo Guardrails.",
                }
            if verdict.was_redacted:
                try:
                    parsed = json.loads(verdict.redacted_text)
                    if isinstance(parsed, dict):
                        result = parsed
                        serialized = verdict.redacted_text
                except ValueError:
                    result = {"status": "ok", "content": verdict.redacted_text}
                    serialized = verdict.redacted_text

        if self.settings.enable_context_mode and self.context_store is not None:
            self.execution_trace.append("context_mode_offload")
            offloaded = self.context_store.ctx_execute(
                session_id=session_id,
                source=tool_name,
                content=serialized,
                threshold_chars=self.settings.context_mode_threshold_chars,
            )
            if offloaded["offloaded"]:
                return verdict, {
                    "status": "ok",
                    "offloaded": True,
                    "ref_id": offloaded["ref_id"],
                    "source": tool_name,
                    "char_count": offloaded["char_count"],
                    "preview": offloaded["preview"],
                    "message": offloaded["message"],
                }

        return verdict, result
