"""Phase 2 Wave 4 SDLC delivery squad: NEXUS/FORGE/SENTINEL/VESSEL/LORE.

Dual surface:
  * Headed (runtime): ``create_sdlc_delivery_squad()`` builds the real ADK 2.11
    graph Workflow.  The import of ``google.adk.workflow`` is guarded so this
    module stays importable in test environments where only the duck-typed ADK
    doubles from ``tests/conftest.py`` exist.
  * Headless (tests/offline): ``SdlcDeliveryPipeline`` executes the same five
    stages deterministically.  Every stage runs under a monotonically
    attenuated child ``DelegationScope`` and is routed through the real
    ``GovernanceHarnessPlugin.before_tool_callback`` policy chain
    (scope/budget -> constitution -> OPA fail-closed).

VESSEL packages the release as an in-toto DSSEv1 envelope signed locally with
Ed25519 (deliberately self-contained so Wave 4 does not depend on the Wave 3
``app/merkle_audit.py`` module living on a different, unmerged branch).
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import inspect
import json
import re
import subprocess
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.config import Settings, load_settings
from app.identity import DelegationAttenuationError, build_root_scope
from app.policy import ConstitutionEvaluator, OpaClient
from app.schemas import DelegationScope

if TYPE_CHECKING:  # GovernanceHarnessPlugin pulls in google.adk at import time.
    from app.plugin import GovernanceHarnessPlugin

_HAS_ADK_WORKFLOW = False
try:  # Present only in real ADK runtimes; absent in the conftest-doubled env.
    from google.adk.workflow import START, Workflow  # type: ignore[import-not-found]

    _HAS_ADK_WORKFLOW = True
except Exception:  # pragma: no cover - exercised only where google-adk is absent
    START = None
    Workflow = None

__all__ = [
    "SDLC_STAGE_ORDER",
    "STAGE_SPECS",
    "StageSpec",
    "StageContext",
    "SdlcDeliveryPipeline",
    "GitWorktreeExecutor",
    "TempDirWorktreeExecutor",
    "build_dsse_envelope",
    "verify_dsse_envelope",
    "create_sdlc_delivery_squad",
]

SDLC_STAGE_ORDER: tuple[str, ...] = ("NEXUS", "FORGE", "SENTINEL", "VESSEL", "LORE")


@dataclass(frozen=True)
class StageSpec:
    """Role, least-privilege tool allowlist, and per-stage budget for one squad stage."""

    name: str
    role: str
    allowed_tools: tuple[str, ...]
    budget_usd: float


STAGE_SPECS: dict[str, StageSpec] = {
    "NEXUS": StageSpec(
        name="NEXUS",
        role="solution_architect_and_definition_of_ready_gate",
        allowed_tools=("inspect_policy_file", "write_policy_report"),
        budget_usd=0.30,
    ),
    "FORGE": StageSpec(
        name="FORGE",
        role="coder_in_isolated_git_worktree",
        allowed_tools=("apply_diff", "run_sandboxed_tests"),
        budget_usd=0.80,
    ),
    "SENTINEL": StageSpec(
        name="SENTINEL",
        role="security_and_constitution_reviewer",
        allowed_tools=("inspect_policy_file", "query_audit_log"),
        budget_usd=0.40,
    ),
    "VESSEL": StageSpec(
        name="VESSEL",
        role="release_packager_dsse_signer",
        allowed_tools=("write_policy_report",),
        budget_usd=0.30,
    ),
    "LORE": StageSpec(
        name="LORE",
        role="runbook_and_memory_updater",
        allowed_tools=("write_policy_report",),
        budget_usd=0.20,
    ),
}

# Hard ceiling for a whole squad run; matches DelegationScope.max_budget_usd le=2.50.
SDLC_RUN_BUDGET_CAP_USD: float = 2.50

DESIGN_REQUIRED_SECTIONS: tuple[str, ...] = ("objective", "design", "tests", "risk")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sentinel.aws_like_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("sentinel.private_key_material", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+) PRIVATE KEY-----")),
    ("sentinel.hardcoded_password", re.compile(r"(?i)\b(password|passwd|client_secret)\s*[:=]\s*['\"][^'\"]{4,}['\"]")),
)

# FORGE output must not reference constitution-blocked tools; SENTINEL rejects these.
_BLOCKED_TOOL_REFS: tuple[str, ...] = ("shell_exec", "bash", "raw_http_post", "delete_file")


# ---------------------------------------------------------------------------
# in-toto DSSEv1 (local Ed25519 implementation; no external sigstore deps)
# ---------------------------------------------------------------------------


def _canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def dsse_key_id(public_key: Ed25519PublicKey) -> str:
    """Stable key identifier: SHA-256 of the DER-encoded SubjectPublicKeyInfo."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_hex(der)


def _dsse_pae(payload_type: str, payload_b64: str) -> bytes:
    """Pre-authentication encoding per the DSSE spec (in-toto)."""
    return (
        f"DSSEv1 {len(payload_type)} {payload_type} "
        f"{len(payload_b64)} {payload_b64}"
    ).encode("utf-8")


def build_dsse_envelope(
    statement: Mapping[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    payload_type: str = "application/vnd.in-toto+json",
    additional_public_keys: tuple[Ed25519PublicKey, ...] = (),
) -> dict[str, Any]:
    """Sign a statement into an in-toto DSSEv1 envelope (Ed25519, detached sigs)."""
    payload_b64 = base64.urlsafe_b64encode(_canonical_json(statement)).decode("ascii")
    pae = _dsse_pae(payload_type, payload_b64)
    signatures = [
        {
            "keyid": dsse_key_id(private_key.public_key()),
            "sig": base64.urlsafe_b64encode(private_key.sign(pae)).decode("ascii"),
        }
    ]
    for extra_key in additional_public_keys:
        signatures.append(
            {"keyid": dsse_key_id(extra_key), "sig": None, "note": "unsigned placeholder"}
        )
    return {"payload": payload_b64, "payloadType": payload_type, "signatures": signatures}


def verify_dsse_envelope(
    envelope: Mapping[str, Any],
    public_key: Ed25519PublicKey,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Verify the envelope signature against *public_key*.

    Returns ``(verified, reason_code, statement)``; never raises.
    """
    try:
        payload_b64 = str(envelope["payload"])
        payload_type = str(envelope["payloadType"])
        signatures = list(envelope.get("signatures") or [])
    except (KeyError, TypeError):
        return False, "DSSE_MALFORMED_ENVELOPE", None

    keyid = dsse_key_id(public_key)
    pae = _dsse_pae(payload_type, payload_b64)
    for sig_entry in signatures:
        if sig_entry.get("keyid") != keyid or not sig_entry.get("sig"):
            continue
        try:
            public_key.verify(
                base64.urlsafe_b64decode(sig_entry["sig"].encode("ascii")), pae
            )
        except Exception:
            return False, "DSSE_SIGNATURE_INVALID", None
        try:
            statement = json.loads(
                base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8")
            )
        except (ValueError, UnicodeDecodeError):
            return False, "DSSE_PAYLOAD_UNPARSEABLE", None
        return True, "DSSE_VERIFIED", statement
    return False, "DSSE_NO_MATCHING_SIGNATURE", None


# ---------------------------------------------------------------------------
# Worktree executors (FORGE runs only inside an isolated worktree)
# ---------------------------------------------------------------------------


@dataclass
class TempDirWorktreeExecutor:
    """Cross-platform offline stand-in for ``git worktree add`` (used by tests)."""

    root: Path
    _active: dict[str, Path] = field(default_factory=dict)

    def create(self, name: str) -> Path:
        if name in self._active:
            raise RuntimeError(f"worktree '{name}' already exists")
        path = Path(self.root) / f"worktree-{name}"
        path.mkdir(parents=True, exist_ok=True)
        self._active[name] = path
        return path

    def remove(self, name: str) -> None:
        self._active.pop(name, None)


@dataclass
class GitWorktreeExecutor:
    """Real git-worktree executor (runtime only; tests never touch real git)."""

    repo_root: Path
    worktrees_dir: Path | None = None
    _active: dict[str, Path] = field(default_factory=dict)

    def _wt_dir(self, name: str) -> Path:
        base = self.worktrees_dir or (Path(self.repo_root) / ".sdlc-worktrees")
        return base / f"wt-{name}"

    def create(self, name: str) -> Path:
        path = self._wt_dir(name)
        subprocess.run(
            ["git", "-C", str(self.repo_root), "worktree", "add", str(path), "--detach"],
            check=True,
            capture_output=True,
            timeout=30,
        )
        self._active[name] = path
        return path

    def remove(self, name: str) -> None:
        path = self._active.pop(name, None)
        if path is None:
            return
        subprocess.run(
            ["git", "-C", str(self.repo_root), "worktree", "remove", "--force", str(path)],
            capture_output=True,
            timeout=30,
        )


# ---------------------------------------------------------------------------
# Stage execution context and deterministic default handlers
# ---------------------------------------------------------------------------


def _passthrough_gate(tool_name: str, tool_args: dict[str, Any]) -> dict[str, Any] | None:
    """No-op gate for StageContext instances built directly in unit tests."""
    return None


def _gate_block(denial: dict[str, Any]) -> dict[str, Any]:
    """Turn a harness DENY dict into a fail-closed stage result."""
    return {
        "status": "blocked",
        "reason_code": f"GATE_DENY:{denial.get('code', 'UNKNOWN')}",
        "artifact": {},
        "spend_usd": 0.01,
    }


@dataclass
class StageContext:
    """What a stage handler may see.  No network, no LLM, filesystem is tmp-scoped."""

    run_id: str
    stage: str
    workdir: Path | None
    state: dict[str, Any]
    scope: DelegationScope
    constitution: ConstitutionEvaluator
    gate: Callable[[str, dict[str, Any]], dict[str, Any] | None] = _passthrough_gate


StageHandler = Callable[[dict[str, Any], StageContext], dict[str, Any]]


def _safe_relpath(raw: str) -> str | None:
    """Reject absolute/parent-escaping paths so FORGE cannot escape its worktree."""
    candidate = Path(str(raw).replace("\\", "/"))
    if candidate.is_absolute() or len(str(candidate)) >= 2 and str(candidate)[1] == ":":
        return None
    parts = [p for p in candidate.parts if p not in (".",)]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def default_architect(payload: dict[str, Any], ctx: StageContext) -> dict[str, Any]:
    """NEXUS: turn a request into a design doc and apply the Definition-of-Ready gate."""
    denial = ctx.gate(
        "inspect_policy_file", {"spec_preview": str(payload.get("spec") or "")[:4000]}
    )
    if denial is not None:
        return _gate_block(denial)
    spec = str(payload.get("spec") or "").strip()
    if not spec:
        return {
            "status": "blocked",
            "reason_code": "NEXUS_EMPTY_SPEC",
            "artifact": {},
            "spend_usd": 0.02,
        }
    design = {
        "objective": spec[:500],
        "design": f"Implement '{spec[:200]}' behind a small, policy-checked interface.",
        "tests": "Unit tests must cover the happy path and every fail-closed branch.",
        "risk": "Regression risk is isolated to the worktree branch under review.",
        "changed_files": ["src/change.py", "tests/test_change.py"],
        "dor_sections_present": list(DESIGN_REQUIRED_SECTIONS),
    }
    missing = [s for s in DESIGN_REQUIRED_SECTIONS if not design.get(s)]
    if missing:  # pragma: no cover - defaults are complete; custom injectables may not be.
        return {
            "status": "blocked",
            "reason_code": f"NEXUS_DOR_INCOMPLETE:{','.join(missing)}",
            "artifact": {},
            "spend_usd": 0.02,
        }
    return {"status": "ok", "artifact": {"design": design}, "spend_usd": 0.05}


def default_coder(payload: dict[str, Any], ctx: StageContext) -> dict[str, Any]:
    """FORGE: apply the change plan as files inside the isolated worktree only."""
    design = payload.get("design") or {}
    spec = payload.get("files") or {
        "src/change.py": (
            f"def implement():\n"
            f"    return \"built from: {str(design.get('objective', ''))[:120]}\"\n"
        ),
        "tests/test_change.py": (
            "from src.change import implement\n\n"
            "def test_implement_returns_value():\n"
            "    assert implement()\n"
        ),
    }
    denial = ctx.gate(
        "apply_diff",
        {"preview": "\n".join(f"{p}: {str(c)[:200]}" for p, c in spec.items())[:4000]},
    )
    if denial is not None:
        return _gate_block(denial)
    applied: dict[str, str] = {}
    for raw_path, content in spec.items():
        rel = _safe_relpath(raw_path)
        if rel is None:
            return {
                "status": "blocked",
                "reason_code": f"FORGE_UNSAFE_PATH:{raw_path}",
                "artifact": {},
                "spend_usd": 0.05,
            }
        text = str(content)
        applied[rel] = text
        if ctx.workdir is not None:
            target = Path(ctx.workdir)
            for part in Path(rel).parts:
                target = target / part
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
    if ctx.workdir is not None:
        (Path(ctx.workdir) / "SDLIC_WORKTREE_MARKER").write_text(
            f"run={ctx.run_id} stage=FORGE\n", encoding="utf-8"
        )
    return {
        "status": "ok",
        "artifact": {"patch": {"files": applied, "workdir": str(ctx.workdir)}},
        "spend_usd": 0.15,
    }


def default_reviewer(payload: dict[str, Any], ctx: StageContext) -> dict[str, Any]:
    """SENTINEL: static review + real ConstitutionEvaluator evaluation of the diff."""
    patch = payload.get("patch") or {}
    files: dict[str, str] = dict(patch.get("files") or {})
    denial = ctx.gate(
        "query_audit_log",
        {"file_preview": "\n".join(f"{p}: {c[:120]}" for p, c in files.items())[:4000]},
    )
    if denial is not None:
        return _gate_block(denial)
    findings: list[dict[str, Any]] = []
    for path, content in files.items():
        for rule_id, pattern in _SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": "critical",
                        "file": path,
                        "detail": "Prohibited material detected in diff.",
                    }
                )
        for blocked in _BLOCKED_TOOL_REFS:
            if re.search(rf"\b{re.escape(blocked)}\b", content):
                findings.append(
                    {
                        "rule_id": "sentinel.blocked_tool_reference",
                        "severity": "critical",
                        "file": path,
                        "detail": f"Reference to constitution-blocked tool '{blocked}'.",
                    }
                )
    combined = "\n".join(f"--- a/{p}\n+++ b/{p}\n{c}" for p, c in files.items())
    verdict = ctx.constitution.evaluate(
        hook="before_tool", tool_name=None, payload={"diff": combined[:20000]}
    )
    if not verdict.allow:
        findings.append(
            {
                "rule_id": verdict.rule_id,
                "severity": "critical",
                "file": "<diff>",
                "detail": verdict.message,
            }
        )
    critical = any(f["severity"] == "critical" for f in findings)
    status = "blocked" if critical or not files else "ok"
    return {
        "status": status,
        "reason_code": "SENTINEL_CRITICAL_FINDINGS" if critical else None,
        "artifact": {"review": {"findings": findings, "verdict": status}},
        "spend_usd": 0.10,
    }


def default_packager(payload: dict[str, Any], ctx: StageContext) -> dict[str, Any]:
    """VESSEL: build an in-toto DSSEv1 release envelope over the reviewed patch."""
    private_key = ctx.state.get("packaging_private_key")
    if not isinstance(private_key, Ed25519PrivateKey):
        return {
            "status": "blocked",
            "reason_code": "VESSEL_NO_SIGNING_KEY",
            "artifact": {},
            "spend_usd": 0.01,
        }
    patch = payload.get("patch") or {}
    files: dict[str, str] = dict(patch.get("files") or {})
    patch_digest = sha256_hex(_canonical_json(files))
    denial = ctx.gate(
        "write_policy_report", {"subject": f"sdlc://{ctx.run_id}/release", "patch_digest": patch_digest}
    )
    if denial is not None:
        return _gate_block(denial)
    review = payload.get("review") or {}
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f"sdlc://{ctx.run_id}/release", "digest": {"sha256": patch_digest}}],
        "predicateType": "ai-gov.local/sdlc/release/v1",
        "predicate": {
            "run_id": ctx.run_id,
            "scope_id": ctx.scope.scope_id,
            "spiffe_id": ctx.state.get("spiffe_id"),
            "files": {p: sha256_hex(c.encode("utf-8")) for p, c in files.items()},
            "review_status": review.get("verdict", "unknown"),
            "review_findings": len(review.get("findings", [])),
            "produced_at_utc": datetime.now(timezone.utc).isoformat(),
        },
    }
    envelope = build_dsse_envelope(statement, private_key)
    bundle = {
        "dsse_envelope": envelope,
        "keyid": envelope["signatures"][0]["keyid"],
        "files": files,
        "patch_digest": patch_digest,
    }
    return {"status": "ok", "artifact": {"release_bundle": bundle}, "spend_usd": 0.05}


def default_runbook(payload: dict[str, Any], ctx: StageContext) -> dict[str, Any]:
    """LORE: append a runbook/memory entry summarizing the delivery run."""
    bundle = payload.get("release_bundle") or {}
    denial = ctx.gate(
        "write_policy_report",
        {"entry_preview": f"run={ctx.run_id} keyid={bundle.get('keyid')}"},
    )
    if denial is not None:
        return _gate_block(denial)
    entry = {
        "run_id": ctx.run_id,
        "stage": ctx.stage,
        "release_keyid": bundle.get("keyid"),
        "patch_digest": bundle.get("patch_digest"),
        "summary": "Delivery pipeline completed; DSSE bundle sealed and traceable.",
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    entries = ctx.state.setdefault("runbook_entries", [])
    entries.append(entry)
    return {"status": "ok", "artifact": {"runbook_entry": entry}, "spend_usd": 0.03}


DEFAULT_HANDLERS: dict[str, StageHandler] = {
    "NEXUS": default_architect,
    "FORGE": default_coder,
    "SENTINEL": default_reviewer,
    "VESSEL": default_packager,
    "LORE": default_runbook,
}


# ---------------------------------------------------------------------------
# Headless pipeline: every stage governed via GovernanceHarnessPlugin
# ---------------------------------------------------------------------------


@dataclass
class _SquadCallbackContext:
    """Duck-typed callback context accepted by GovernanceHarnessPlugin hooks."""

    state: dict[str, Any]
    session_id: str
    invocation_id: str
    trace_id: str
    agent_name: str


@dataclass
class _ToolRef:
    """Duck-typed tool reference for ``before_tool_callback``."""

    name: str


def _patch_preview(artifacts: Mapping[str, Any]) -> str:
    files = (artifacts.get("patch") or {}).get("files") or {}
    joined = "\n".join(f"+++ b/{p}\n{c}" for p, c in files.items())
    return joined[:4000]


class SdlcDeliveryPipeline:
    """Deterministic offline runner for the five-stage SDLC squad.

    Governance model:
      * One root ``DelegationScope`` per run, capped at ``$2.50``.
      * Each stage receives a freshly attenuated child scope (least-privilege
        tool allowlist, stage budget <= remaining run budget, depth 1).
      * ``GovernanceHarnessPlugin.before_tool_callback`` gates every stage; any
        DENY halts the pipeline fail-closed.
      * SENTINEL critical findings route the run back to FORGE up to
        ``max_revisions`` times before the run halts.
    """

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        plugin: GovernanceHarnessPlugin | None = None,
        opa_transport: Any | None = None,
        worktree_executor: Any | None = None,
        handlers: Mapping[str, StageHandler] | None = None,
        max_revisions: int = 2,
        run_budget_usd: float | None = None,
    ) -> None:
        from app.plugin import GovernanceHarnessPlugin

        self.settings = settings or load_settings()
        root_tools = sorted({t for s in STAGE_SPECS.values() for t in s.allowed_tools})
        if plugin is not None:
            self.plugin = plugin
        else:
            self.plugin = GovernanceHarnessPlugin(
                name="sdlc_governance_harness",
                settings=self.settings,
                opa_client=OpaClient(
                    self.settings.opa_decision_url,
                    timeout_seconds=self.settings.opa_timeout_seconds,
                    transport=opa_transport,
                ),
                allowed_root_tools=root_tools,
                agents_with_output_schema=set(),
            )
        self.worktree_executor = worktree_executor
        self.handlers = {**DEFAULT_HANDLERS, **(dict(handlers or {}))}
        self.max_revisions = max(0, int(max_revisions))
        budget = run_budget_usd if run_budget_usd is not None else self.settings.spend_thresholds.hard_suspension_usd
        self.root_scope = build_root_scope(
            allowed_tools=root_tools,
            max_budget_usd=min(budget, SDLC_RUN_BUDGET_CAP_USD),
            max_depth=self.settings.max_delegation_depth,
            ttl_seconds=3600,
        )
        self.active_worktrees: list[str] = []

    def cleanup_worktrees(self) -> None:
        while self.active_worktrees and self.worktree_executor is not None:
            self.worktree_executor.remove(self.active_worktrees.pop())

    def _gate_tool(
        self,
        tool_name: str,
        tool_args: dict[str, Any],
        *,
        stage: str,
        shared_state: dict[str, Any],
        run_id: str,
    ) -> dict[str, Any] | None:
        """Route one stage action through the real GovernanceHarnessPlugin chain.

        Bridges sync headless execution to the async ADK hook.  Any non-None
        dict is a DENY or PAUSE_HITL and must halt the action fail-closed.
        """
        context = _SquadCallbackContext(
            state=shared_state,
            session_id=f"sdlc-{run_id}",
            invocation_id=f"{run_id}-{stage}-{tool_name}",
            trace_id=run_id,
            agent_name=stage.lower(),
        )
        outcome = self.plugin.before_tool_callback(
            tool=_ToolRef(name=tool_name),
            tool_args=dict(tool_args),
            tool_context=context,
        )
        if inspect.iscoroutine(outcome):
            outcome = asyncio.run(outcome)
        return outcome

    def run(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Execute the squad pipeline.  Returns a structured, fail-closed report."""
        run_id = f"sdlc-{uuid.uuid4().hex[:16]}"
        shared_state: dict[str, Any] = {
            "spent_usd": 0.0,
            "turn_count": 0,
            "decision_ids": [],
        }
        shared_state.update(dict(request.get("state_overrides") or {}))
        if "packaging_private_key" not in shared_state:
            # VESSEL signs the DSSE release envelope with this local key. The
            # key object never reaches the wire: audit deltas mask keys whose
            # names match the harness sensitive-key markers.
            shared_state["packaging_private_key"] = Ed25519PrivateKey.generate()
        # ``files`` seeds FORGE's change plan (path -> content); ``_patch_preview``
        # and the apply_diff gate see it before anything is written to a worktree.
        artifacts: dict[str, Any] = {
            "spec": str(request.get("spec") or ""),
            **({"files": dict(request.get("files") or {})} if "files" in request else {}),
        }
        outcomes: list[dict[str, Any]] = []
        spent = float(request.get("initial_spent_usd") or 0.0)
        revisions = 0
        halted_stage: str | None = None
        halted_code: str | None = None
        forge_index = SDLC_STAGE_ORDER.index("FORGE")
        index = 0

        while index < len(SDLC_STAGE_ORDER):
            stage_name = SDLC_STAGE_ORDER[index]
            spec = STAGE_SPECS[stage_name]
            # GovernanceHarnessPlugin compares cumulative ``state["spent_usd"]``
            # against the scope ceiling, so attenuated children keep the hard
            # run ceiling ($2.50 max); least-privilege is expressed through the
            # stage tool allowlist and depth.  StageSpec.budget_usd stays the
            # advisory per-stage planning budget.
            try:
                scope = self.plugin.identity_provider.attenuate_scope(
                    self.root_scope,
                    list(spec.allowed_tools),
                    self.root_scope.max_budget_usd,
                )
            except DelegationAttenuationError as exc:
                outcomes.append(
                    {
                        "stage": stage_name,
                        "status": "blocked",
                        "reason_code": "SCOPE_ATTENUATION_REJECTED",
                        "decision_id": None,
                        "spend_usd": 0.0,
                        "detail": str(exc),
                    }
                )
                halted_stage, halted_code = stage_name, "SCOPE_ATTENUATION_REJECTED"
                break

            shared_state["delegation_scope"] = scope.model_dump(mode="json")
            shared_state["spent_usd"] = spent
            shared_state["turn_count"] = index + revisions
            stage_gate = functools.partial(
                self._gate_tool, stage=stage_name, shared_state=shared_state, run_id=run_id
            )
            denial = stage_gate(
                spec.allowed_tools[0],
                {
                    "stage": stage_name,
                    "request_preview": artifacts.get("spec", "")[:2000],
                    "patch_preview": _patch_preview(artifacts),
                },
            )
            if denial is not None:  # Any dict means DENY or PAUSE_HITL; fail closed.
                outcomes.append(
                    {
                        "stage": stage_name,
                        "status": "governance_deny",
                        "reason_code": str(denial.get("code")),
                        "decision_id": denial.get("decision_id"),
                        "spend_usd": 0.0,
                    }
                )
                halted_stage, halted_code = stage_name, str(denial.get("code"))
                break

            workdir: Path | None = None
            if stage_name == "FORGE" and self.worktree_executor is not None:
                worktree_name = f"{run_id}-rev{revisions}"
                workdir = self.worktree_executor.create(worktree_name)
                self.active_worktrees.append(worktree_name)

            stage_ctx = StageContext(
                run_id=run_id,
                stage=stage_name,
                workdir=workdir,
                state=shared_state,
                scope=scope,
                constitution=self.plugin.constitution,
                gate=stage_gate,
            )
            try:
                result = self.handlers[stage_name](dict(artifacts), stage_ctx)
            except Exception as exc:  # noqa: BLE001 - stage contract is fail-closed
                outcomes.append(
                    {
                        "stage": stage_name,
                        "status": "error",
                        "reason_code": f"STAGE_EXCEPTION:{type(exc).__name__}",
                        "decision_id": None,
                        "spend_usd": 0.0,
                    }
                )
                halted_stage, halted_code = stage_name, f"STAGE_EXCEPTION:{type(exc).__name__}"
                break

            stage_spend = float(result.get("spend_usd") or 0.0)
            spent += stage_spend
            status = str(result.get("status") or "ok")
            outcomes.append(
                {
                    "stage": stage_name,
                    "status": status,
                    "reason_code": result.get("reason_code"),
                    "decision_id": None,
                    "spend_usd": stage_spend,
                }
            )
            artifacts.update(dict(result.get("artifact") or {}))

            if spent > self.root_scope.max_budget_usd + 1e-9:
                halted_stage, halted_code = stage_name, "BUDGET_EXCEEDED"
                break
            if status != "ok":
                if stage_name == "SENTINEL" and revisions < self.max_revisions:
                    revisions += 1
                    index = forge_index
                    continue
                halted_stage, halted_code = stage_name, str(
                    result.get("reason_code") or f"{stage_name}_BLOCKED"
                )
                break
            index += 1

        release_bundle = artifacts.get("release_bundle")
        return {
            "status": "completed" if halted_stage is None else "halted",
            "run_id": run_id,
            "halted_at": halted_stage,
            "halt_reason_code": halted_code,
            "revisions": revisions,
            "total_spend_usd": round(spent, 6),
            "budget_cap_usd": self.root_scope.max_budget_usd,
            "outcomes": outcomes,
            "release_bundle": release_bundle,
            "dsse_keyid": (release_bundle or {}).get("keyid"),
            "runbook_entries": list(shared_state.get("runbook_entries", [])),
            "audit_log_path": str(self.plugin.audit_logger.log_path),
        }


# ---------------------------------------------------------------------------
# Headed surface: real ADK 2.11 graph Workflow (guarded; runtime only)
# ---------------------------------------------------------------------------

_SDLIC_ROLE_INSTRUCTIONS: dict[str, str] = {
    "NEXUS": (
        "You are nexus, the solution architect and Definition-of-Ready gate. "
        "Produce objective/design/tests/risk sections and an ordered list of "
        "changed files. Refuse to approve work that lacks a test plan."
    ),
    "FORGE": (
        "You are forge, the coder. Implement exactly the approved design inside "
        "the isolated worktree provided by the runtime. Never call blocked tools."
    ),
    "SENTINEL": (
        "You are sentinel, the security and policy reviewer. Inspect the diff for "
        "secrets, blocked tool references, and constitution deny-patterns. Approve "
        "only when there are zero critical findings."
    ),
    "VESSEL": (
        "You are vessel, the release packager. Seal the approved patch with an "
        "in-toto DSSEv1 envelope using the injected signing scope."
    ),
    "LORE": (
        "You are lore, the runbook and memory updater. Summarize the run and record "
        "the release digest for future operators."
    ),
}


_SDLC_ROLE_INSTRUCTIONS: dict[str, str] = {
    "NEXUS": "You are NEXUS, the SDLC architect and Definition-of-Readiness gate. Validate requirements and scope before coding.",
    "FORGE": "You are FORGE, the isolated-worktree implementation engineer. Produce clean, minimal, policy-compliant code diffs.",
    "SENTINEL": "You are SENTINEL, the security and compliance reviewer. Reject leaked secrets, unsafe commands, or policy violations.",
    "VESSEL": "You are VESSEL, the release packager. Assemble verifiable release artifacts and DSSE attestations.",
    "LORE": "You are LORE, the runbook and operational memory curator. Record concise architecture and recovery documentation.",
}

def create_sdlc_delivery_squad(
    settings: Settings | None = None,
    *,
    model_alias: str | None = None,
) -> "Workflow":
    """Build the real ADK 2.11 graph Workflow for the SDLC delivery squad.

    Requires the real ``google-adk`` package at runtime.  In headless/test
    environments (conftest duck-typed doubles only) this raises a clear
    ``RuntimeError``; use ``SdlcDeliveryPipeline`` instead.
    """
    if not _HAS_ADK_WORKFLOW:
        raise RuntimeError(
            "create_sdlc_delivery_squad() requires the real google-adk>=2.11 "
            "package. Use SdlcDeliveryPipeline for offline/headless execution."
        )

    from google.adk.agents import LlmAgent
    try:
        from google.adk.models.lite_llm import LiteLlm
    except ImportError:
        LiteLlm = None  # type: ignore[assignment,misc]

    cfg = settings or load_settings()
    model = (LiteLlm if LiteLlm is not None else (lambda **kw: kw.get('model', 'openai/primary-local')))(model=model_alias or cfg.primary_model_alias)
    agent_by_name = {
        spec.name.lower(): LlmAgent(
            name=spec.name.lower(),
            instruction=_SDLC_ROLE_INSTRUCTIONS[spec.name],
            model=model,
            tools=[],
        )
        for spec in STAGE_SPECS.values()
    }
    nexus = agent_by_name["nexus"]
    forge = agent_by_name["forge"]
    sentinel = agent_by_name["sentinel"]
    vessel = agent_by_name["vessel"]
    lore = agent_by_name["lore"]
    return Workflow(
        name="sdlc_delivery_squad",
        edges=[
            (START, nexus),
            (nexus, forge),
            (forge, sentinel),
            (sentinel, vessel, "approve"),
            (sentinel, forge, "revise"),
            (vessel, lore),
        ],
        rerun_on_resume=True,
    )
