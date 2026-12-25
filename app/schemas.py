"""Versioned v1.0 Pydantic contracts for OPA, Identity, Audit, and Agent output."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION: Literal["1.0"] = "1.0"

SpendTier = Literal[
    "normal",
    "visibility",
    "warning",
    "downshift",
    "hitl_approval",
    "suspended",
]
RiskTier = Literal["low", "medium", "high", "critical"]
PolicyVerdict = Literal["ALLOW", "DENY", "PAUSE_HITL", "TIMEOUT_DENY", "ERROR"]


class IdentityClaims(BaseModel):
    """Workload identity claims carried in an Ed25519 JWT-SVID."""

    spiffe_id: str  # spiffe://<domain>/ns/<env>/agent/<name>
    parent_spiffe_id: str | None = None
    tenant_id: str = "local"
    svid_jti: str
    svid_expires_at: datetime
    auth_claims: dict[str, Any] = Field(default_factory=dict)


class DelegationScope(BaseModel):
    """Monotonically attenuated delegation capability grant."""

    scope_id: str
    parent_scope_id: str | None = None
    allowed_tools: list[str]
    max_budget_usd: float = Field(gt=0.0, le=2.50)
    depth: int = Field(ge=0, le=3)
    max_depth: int = Field(default=3, ge=1, le=3)
    expires_at: datetime


class ActionContext(BaseModel):
    """Normalized action metadata sent to policy evaluation."""

    hook: Literal["before_model", "before_tool"]
    agent_name: str
    tool_name: str | None = None
    args_hash: str | None = None  # SHA-256 hex of canonical JSON tool_args
    redacted_args: dict[str, Any] = Field(default_factory=dict)
    risk_tier: RiskTier = "low"
    target_endpoint: str | None = None


class RuntimeContext(BaseModel):
    """Per-invocation runtime state sent to OPA."""

    session_id: str
    invocation_id: str
    trace_id: str
    decision_id: str
    spent_usd: float = Field(ge=0.0)
    turn_count: int = Field(ge=0)
    spend_tier: SpendTier


class OpaAuthzInput(BaseModel):
    """Canonical request body (`input` wrapper added at HTTP layer)."""

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    identity: IdentityClaims
    delegation: DelegationScope
    action: ActionContext
    context: RuntimeContext


class OpaObligations(BaseModel):
    """Post-decision obligations returned by OPA."""

    redact_fields: list[str] = Field(default_factory=list)
    require_hitl: bool = False
    max_tokens_cap: int | None = None
    route_tier: Literal["primary", "downshift"] | None = None


class OpaAuthzDecision(BaseModel):
    """Canonical OPA decision object parsed from HTTP `result`."""

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    allow: bool
    decision_id: str
    reason_code: str
    rule_id: str
    obligations: OpaObligations = Field(default_factory=OpaObligations)
    ttl_seconds: int = Field(default=60, ge=0, le=900)


class AuditEvent(BaseModel):
    """Append-only SHA-256 hash-chained audit record stored in audit.jsonl."""

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    seq: int = Field(ge=0)
    prev_hash: str
    entry_hash: str
    timestamp_utc: datetime
    trace_id: str
    session_id: str
    invocation_id: str
    decision_id: str
    spiffe_id: str
    hook: str
    agent_name: str
    tool_name: str | None = None
    policy_verdict: PolicyVerdict
    reason_code: str
    rule_id: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    review_duration_seconds: float = 0.0
    review_cost_usd: float = 0.0


class PolicyFinding(BaseModel):
    """Single file or rule check finding inside an AuditReport."""

    target: str
    status: Literal["pass", "warn", "fail"]
    rule_id: str
    summary: str
    recommendation: str = ""


class AuditReport(BaseModel):
    """Structured output schema for policy_audit_specialist (ADK task mode)."""

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    summary: str
    overall_status: Literal["pass", "warn", "fail"]
    files_inspected: list[str] = Field(default_factory=list)
    findings: list[PolicyFinding] = Field(default_factory=list)
    total_cost_usd: float = 0.0
    spend_tier: SpendTier = "normal"
    trace_id: str = ""
