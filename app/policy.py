"""Fail-closed PyYAML constitution evaluator, secret redactor, and OPA REST client."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import ValidationError

from app.config import Settings, SpendThresholds
from app.schemas import OpaAuthzDecision, OpaAuthzInput, RiskTier, SpendTier

_DEFAULT_SECRET_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"sk-[0-9A-Za-z_\-]{16,}"),
    re.compile(r"Bearer\s+[0-9A-Za-z._\-]{16,}", re.IGNORECASE),
)


@dataclass(frozen=True)
class ConstitutionVerdict:
    """Result returned by the native PyYAML constitution evaluator."""

    allow: bool
    reason_code: str
    rule_id: str
    risk_tier: RiskTier = "low"
    message: str = ""


class ConstitutionEvaluator:
    """Lightweight PyYAML-only constitution & risk-pattern evaluator.

    Compatible with AutoHarness declarative YAML rules without pulling its
    `anthropic` transitive dependency into Python 3.14.
    """

    def __init__(self, constitution_path: Path) -> None:
        self._path = Path(constitution_path)
        self._data: dict[str, Any] = self._load()
        self._compiled_deny: list[tuple[str, RiskTier, re.Pattern[str], str]] = []
        self._compiled_redact: list[re.Pattern[str]] = list(_DEFAULT_SECRET_PATTERNS)
        self._blocked_paths: list[str] = [
            str(p).lower() for p in self._data.get("blocked_paths", [])
        ]
        self._blocked_tools: set[str] = {str(t) for t in self._data.get("blocked_tools", [])}
        for rule in self._data.get("deny_patterns", []):
            pattern = re.compile(str(rule["pattern"]), re.IGNORECASE)
            risk = str(rule.get("risk_tier", "high"))
            if risk not in ("low", "medium", "high", "critical"):
                risk = "high"
            self._compiled_deny.append(
                (
                    str(rule.get("id", "constitution.deny_pattern")),
                    risk,  # type: ignore[arg-type]
                    pattern,
                    str(rule.get("message", "Blocked by YAML constitution rule.")),
                )
            )
        for pat in self._data.get("redact_patterns", []):
            self._compiled_redact.append(re.compile(str(pat), re.IGNORECASE))

    def _load(self) -> dict[str, Any]:
        if not self._path.exists():
            # Fail-closed posture: caller can inspect missing constitution explicitly.
            return {"version": "1.0", "deny_patterns": [], "blocked_paths": [], "blocked_tools": []}
        loaded = yaml.safe_load(self._path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Invalid constitution YAML at {self._path}: expected mapping.")
        return loaded

    def redact_text(self, value: str) -> str:
        """Scrub credential/secret-like substrings from text or logs."""
        out = value
        for pattern in self._compiled_redact:
            out = pattern.sub("[REDACTED]", out)
        return out

    def redact_mapping(self, mapping: dict[str, Any]) -> dict[str, Any]:
        """Recursively redact secret-like values in a JSON-compatible dictionary."""
        redacted: dict[str, Any] = {}
        sensitive_keys = {"api_key", "authorization", "password", "secret", "token", "bearer"}
        for key, val in mapping.items():
            if key.lower() in sensitive_keys:
                redacted[key] = "[REDACTED]"
            elif isinstance(val, str):
                redacted[key] = self.redact_text(val)
            elif isinstance(val, dict):
                redacted[key] = self.redact_mapping(val)
            elif isinstance(val, list):
                redacted[key] = [
                    self.redact_mapping(item)
                    if isinstance(item, dict)
                    else self.redact_text(item)
                    if isinstance(item, str)
                    else item
                    for item in val
                ]
            else:
                redacted[key] = val
        return redacted

    def evaluate(
        self,
        *,
        hook: str,
        tool_name: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> ConstitutionVerdict:
        """Evaluate declarative YAML rules against a model or tool action."""
        if not self._path.exists():
            return ConstitutionVerdict(
                allow=False,
                reason_code="CONSTITUTION_MISSING_FAIL_CLOSED",
                rule_id="constitution.missing_file",
                risk_tier="critical",
                message=f"Constitution file not found at {self._path}.",
            )

        if tool_name and tool_name in self._blocked_tools:
            return ConstitutionVerdict(
                allow=False,
                reason_code="TOOL_BLOCKED_BY_CONSTITUTION",
                rule_id="constitution.blocked_tool",
                risk_tier="critical",
                message=f"Tool '{tool_name}' is blocked by constitution policy.",
            )

        serialized = json.dumps(payload or {}, sort_keys=True, default=str)
        lowered = serialized.lower()
        for blocked_path in self._blocked_paths:
            if blocked_path and blocked_path in lowered:
                return ConstitutionVerdict(
                    allow=False,
                    reason_code="SENSITIVE_PATH_BLOCKED",
                    rule_id="constitution.blocked_path",
                    risk_tier="critical",
                    message=f"Access to restricted path '{blocked_path}' is denied.",
                )

        for rule_id, risk_tier, pattern, message in self._compiled_deny:
            if pattern.search(serialized):
                return ConstitutionVerdict(
                    allow=False,
                    reason_code="CONSTITUTION_PATTERN_MATCH",
                    rule_id=rule_id,
                    risk_tier=risk_tier,
                    message=message,
                )

        risk: RiskTier = "medium" if tool_name == "write_policy_report" else "low"
        return ConstitutionVerdict(
            allow=True,
            reason_code="CONSTITUTION_ALLOW",
            rule_id="constitution.default_allow",
            risk_tier=risk,
            message=f"Passed YAML constitution check for hook={hook}.",
        )


class OpaClient:
    """Strict fail-closed OPA REST Policy Decision Point client (2.0s timeout, 0 retries)."""

    def __init__(
        self,
        decision_url: str,
        timeout_seconds: float = 2.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._decision_url = decision_url
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    def evaluate(self, authz_input: OpaAuthzInput) -> OpaAuthzDecision:
        """POST OpaAuthzInput to OPA and fail closed on any error/timeout/invalid schema."""
        decision_id = authz_input.context.decision_id
        try:
            with httpx.Client(
                timeout=self._timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.post(
                    self._decision_url,
                    json={"input": authz_input.model_dump(mode="json")},
                )
        except httpx.HTTPError as exc:
            return OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code="OPA_UNREACHABLE_FAIL_CLOSED",
                rule_id="agent.authz.fail_closed_transport",
                ttl_seconds=0,
            )

        if response.status_code != 200:
            return OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code="OPA_UNREACHABLE_FAIL_CLOSED",
                rule_id=f"agent.authz.http_{response.status_code}",
                ttl_seconds=0,
            )

        try:
            body = response.json()
        except ValueError:
            return OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code="OPA_UNREACHABLE_FAIL_CLOSED",
                rule_id="agent.authz.invalid_json",
                ttl_seconds=0,
            )

        result = body.get("result") if isinstance(body, dict) else None
        if not isinstance(result, dict):
            return OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code="OPA_UNREACHABLE_FAIL_CLOSED",
                rule_id="agent.authz.missing_result",
                ttl_seconds=0,
            )

        try:
            return OpaAuthzDecision.model_validate(result)
        except ValidationError:
            return OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code="OPA_UNREACHABLE_FAIL_CLOSED",
                rule_id="agent.authz.schema_invalid",
                ttl_seconds=0,
            )


def classify_spend_tier(spent_usd: float, thresholds: SpendThresholds) -> SpendTier:
    """Map cumulative task spend (USD) to the ordered progressive spend tier."""
    if spent_usd >= thresholds.hard_suspension_usd:
        return "suspended"
    if spent_usd >= thresholds.hitl_approval_usd:
        return "hitl_approval"
    if spent_usd >= thresholds.downshift_usd:
        return "downshift"
    if spent_usd >= thresholds.warning_usd:
        return "warning"
    if spent_usd >= thresholds.visibility_usd:
        return "visibility"
    return "normal"


def compute_review_labor_cost(duration_seconds: float, hourly_rate_usd: float = 50.00) -> float:
    """Pro-rate human HITL review duration at the configured hourly labor rate."""
    if duration_seconds <= 0.0:
        return 0.0
    return (duration_seconds / 3600.0) * hourly_rate_usd


def compute_token_cost_usd(
    input_tokens: int,
    output_tokens: int,
    settings: Settings,
) -> float:
    """Calculate estimated local inference cost from LiteLLM-aligned amortization rates."""
    in_tok = max(0, input_tokens)
    out_tok = max(0, output_tokens)
    rates = settings.local_token_rates
    return (in_tok * rates.input_per_token_usd) + (out_tok * rates.output_per_token_usd)
