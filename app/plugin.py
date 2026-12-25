"""Runner-wide ADK 2.11 BasePlugin enforcing deterministic governance & FinOps."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.genai import types as genai_types

from app.audit import HashChainedAuditLogger, canonical_args_hash
from app.config import Settings, load_settings
from app.context_pipeline import Wave1Pipeline
from app.identity import (
    DelegationAttenuationError,
    IdentityError,
    IdentityProvider,
    LocalEd25519IdentityProvider,
    build_root_scope,
)
from app.policy import (
    ConstitutionEvaluator,
    OpaClient,
    classify_spend_tier,
    compute_review_labor_cost,
    compute_token_cost_usd,
)
from app.schemas import (
    ActionContext,
    DelegationScope,
    IdentityClaims,
    OpaAuthzDecision,
    OpaAuthzInput,
    RuntimeContext,
)

DEFAULT_PHASE1_TOOLS = [
    "inspect_policy_file",
    "query_audit_log",
    "get_task_spend_summary",
    "write_policy_report",
]


def _text_response(text: str) -> LlmResponse:
    return LlmResponse(
        content=genai_types.Content(
            role="model",
            parts=[genai_types.Part(text=text)],
        )
    )


def _extract_state(context: Any) -> dict[str, Any]:
    state = getattr(context, "state", None)
    if state is None:
        session = getattr(context, "session", None)
        state = getattr(session, "state", None)
    return state if state is not None else {}


def _extract_ids(context: Any) -> tuple[str, str, str]:
    session = getattr(context, "session", None)
    session_id = str(getattr(session, "id", None) or getattr(context, "session_id", "unknown-session"))
    invocation_id = str(getattr(context, "invocation_id", "unknown-invocation"))
    trace_id = str(getattr(context, "trace_id", None) or invocation_id)
    return session_id, invocation_id, trace_id


class GovernanceHarnessPlugin(BasePlugin):
    """Single runner-wide ADK 2.11 BasePlugin implementing all 10 lifecycle hooks.

    Policy chain order (fail-closed logical AND):
      1. Local DelegationScope & budget check
      2. PyYAML constitution & risk-pattern check
      3. OPA REST POST /v1/data/agent/authz/allow (2.0s timeout, 0 retries)
    """

    def __init__(
        self,
        *,
        name: str = "governance_harness_plugin",
        settings: Settings | None = None,
        identity_provider: IdentityProvider | None = None,
        audit_logger: HashChainedAuditLogger | None = None,
        constitution: ConstitutionEvaluator | None = None,
        opa_client: OpaClient | None = None,
        allowed_root_tools: list[str] | None = None,
        agents_with_output_schema: set[str] | None = None,
        wave1_pipeline: Wave1Pipeline | None = None,
    ) -> None:
        super().__init__(name=name)
        self.settings = settings or load_settings()
        self.settings.ensure_dirs()
        self.identity_provider = identity_provider or LocalEd25519IdentityProvider(
            private_key_path=self.settings.svid_private_key_path,
            trust_domain=self.settings.spiffe_trust_domain,
        )
        self.audit_logger = audit_logger or HashChainedAuditLogger(self.settings.audit_log_path)
        self.constitution = constitution or ConstitutionEvaluator(self.settings.constitution_path)
        self.opa_client = opa_client or OpaClient(
            decision_url=self.settings.opa_decision_url,
            timeout_seconds=self.settings.opa_timeout_seconds,
        )
        self.allowed_root_tools = list(allowed_root_tools or DEFAULT_PHASE1_TOOLS)
        # Never force tool_config.mode="ANY" on agents that declare output_schema.
        self.agents_with_output_schema = set(agents_with_output_schema or {"policy_audit_specialist"})
        self.wave1_pipeline = wave1_pipeline or Wave1Pipeline(settings=self.settings)

    def _new_decision_id(self) -> str:
        return f"dec-{uuid.uuid4().hex[:16]}"

    def _load_or_mint_identity(
        self, state: dict[str, Any], agent_name: str, *, is_resume: bool
    ) -> tuple[IdentityClaims, DelegationScope]:
        now = datetime.now(timezone.utc)
        raw_scope = state.get("delegation_scope")
        if raw_scope:
            scope = DelegationScope.model_validate(raw_scope)
        else:
            scope = build_root_scope(
                allowed_tools=self.allowed_root_tools,
                max_budget_usd=self.settings.spend_thresholds.hard_suspension_usd,
                max_depth=self.settings.max_delegation_depth,
                ttl_seconds=max(self.settings.svid_ttl_seconds * 4, 3600),
            )
            state["delegation_scope"] = scope.model_dump(mode="json")

        parent_claims_raw = state.get("identity_claims")
        parent_claims = IdentityClaims.model_validate(parent_claims_raw) if parent_claims_raw else None
        existing_jwt = state.get("svid_jwt")

        if is_resume or not existing_jwt:
            token, claims = self.identity_provider.refresh_svid_for_resume(
                agent_name=agent_name,
                env=self.settings.env_name,
                delegation=scope,
                parent_claims=parent_claims,
                tenant_id=self.settings.tenant_id,
                ttl_seconds=self.settings.svid_ttl_seconds,
            )
            state["svid_jwt"] = token
            state["identity_claims"] = claims.model_dump(mode="json")
            state["spiffe_id"] = claims.spiffe_id
            state["svid_refreshed_at_utc"] = now.isoformat()
            return claims, scope

        try:
            claims = self.identity_provider.verify_svid(str(existing_jwt))
        except IdentityError:
            token, claims = self.identity_provider.refresh_svid_for_resume(
                agent_name=agent_name,
                env=self.settings.env_name,
                delegation=scope,
                parent_claims=parent_claims,
                tenant_id=self.settings.tenant_id,
                ttl_seconds=self.settings.svid_ttl_seconds,
            )
            state["svid_jwt"] = token
            state["identity_claims"] = claims.model_dump(mode="json")
            state["spiffe_id"] = claims.spiffe_id
            state["svid_refreshed_at_utc"] = now.isoformat()
        return claims, scope

    def _evaluate_policy_chain(
        self,
        *,
        hook: str,
        agent_name: str,
        state: dict[str, Any],
        session_id: str,
        invocation_id: str,
        trace_id: str,
        tool_name: str | None = None,
        tool_args: dict[str, Any] | None = None,
        target_endpoint: str | None = None,
    ) -> OpaAuthzDecision:
        decision_id = self._new_decision_id()
        decision_ids = list(state.get("decision_ids") or [])
        decision_ids.append(decision_id)
        state["decision_ids"] = decision_ids

        spent_usd = float(state.get("spent_usd", 0.0))
        turn_count = int(state.get("turn_count", 0))
        tier = classify_spend_tier(spent_usd, self.settings.spend_thresholds)
        state["spend_tier"] = tier

        try:
            claims, scope = self._load_or_mint_identity(state, agent_name, is_resume=False)
        except (IdentityError, DelegationAttenuationError) as exc:
            decision = OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code="GOVERNANCE_IDENTITY_ERROR",
                rule_id="identity.invalid_or_expired",
                ttl_seconds=0,
            )
            self.audit_logger.append(
                trace_id=trace_id,
                session_id=session_id,
                invocation_id=invocation_id,
                decision_id=decision_id,
                spiffe_id=str(state.get("spiffe_id", "unknown")),
                hook=hook,
                agent_name=agent_name,
                tool_name=tool_name,
                policy_verdict="DENY",
                reason_code=decision.reason_code,
                rule_id=decision.rule_id,
            )
            return decision

        # Step 1: Local DelegationScope & budget check
        now = datetime.now(timezone.utc)
        if scope.expires_at <= now:
            reason_code, rule_id = "DELEGATION_SCOPE_EXPIRED", "delegation.expired"
        elif scope.depth > scope.max_depth:
            reason_code, rule_id = "DELEGATION_DEPTH_EXCEEDED", "delegation.max_depth"
        elif spent_usd >= self.settings.spend_thresholds.hard_suspension_usd:
            reason_code, rule_id = "HARD_BUDGET_EXCEEDED", "finops.hard_suspension"
        elif spent_usd >= scope.max_budget_usd:
            reason_code, rule_id = "DELEGATION_BUDGET_EXCEEDED", "delegation.budget_cap"
        elif tool_name and tool_name not in scope.allowed_tools:
            reason_code, rule_id = "TOOL_NOT_IN_DELEGATION_SCOPE", "delegation.tool_allowlist"
        else:
            reason_code, rule_id = "", ""

        if reason_code:
            decision = OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code=reason_code,
                rule_id=rule_id,
                ttl_seconds=0,
            )
            self.audit_logger.append(
                trace_id=trace_id,
                session_id=session_id,
                invocation_id=invocation_id,
                decision_id=decision_id,
                spiffe_id=claims.spiffe_id,
                hook=hook,
                agent_name=agent_name,
                tool_name=tool_name,
                policy_verdict="DENY",
                reason_code=reason_code,
                rule_id=rule_id,
            )
            return decision

        # Step 2: Native PyYAML constitution & risk-pattern check
        redacted_args = self.constitution.redact_mapping(tool_args or {})
        const_verdict = self.constitution.evaluate(
            hook=hook,
            tool_name=tool_name,
            payload=redacted_args,
        )
        if not const_verdict.allow:
            decision = OpaAuthzDecision(
                allow=False,
                decision_id=decision_id,
                reason_code=const_verdict.reason_code,
                rule_id=const_verdict.rule_id,
                ttl_seconds=0,
            )
            self.audit_logger.append(
                trace_id=trace_id,
                session_id=session_id,
                invocation_id=invocation_id,
                decision_id=decision_id,
                spiffe_id=claims.spiffe_id,
                hook=hook,
                agent_name=agent_name,
                tool_name=tool_name,
                policy_verdict="DENY",
                reason_code=decision.reason_code,
                rule_id=decision.rule_id,
            )
            return decision

        # Step 3: OPA REST Policy Decision Point (2.0s timeout, 0 retries, fail-closed)
        authz_input = OpaAuthzInput(
            identity=claims,
            delegation=scope,
            action=ActionContext(
                hook=hook,  # type: ignore[arg-type]
                agent_name=agent_name,
                tool_name=tool_name,
                args_hash=canonical_args_hash(tool_args) if tool_name else None,
                redacted_args=redacted_args,
                risk_tier=const_verdict.risk_tier,
                target_endpoint=target_endpoint,
            ),
            context=RuntimeContext(
                session_id=session_id,
                invocation_id=invocation_id,
                trace_id=trace_id,
                decision_id=decision_id,
                spent_usd=spent_usd,
                turn_count=turn_count,
                spend_tier=tier,
            ),
        )
        decision = self.opa_client.evaluate(authz_input)
        verdict = "ALLOW" if decision.allow else "DENY"
        self.audit_logger.append(
            trace_id=trace_id,
            session_id=session_id,
            invocation_id=invocation_id,
            decision_id=decision.decision_id,
            spiffe_id=claims.spiffe_id,
            hook=hook,
            agent_name=agent_name,
            tool_name=tool_name,
            policy_verdict=verdict,
            reason_code=decision.reason_code,
            rule_id=decision.rule_id,
        )
        return decision

    # 1. before_run_callback
    async def before_run_callback(self, *, invocation_context: Any) -> Any | None:
        state = _extract_state(invocation_context)
        session_id, invocation_id, trace_id = _extract_ids(invocation_context)

        state.setdefault("spent_usd", 0.0)
        state.setdefault("turn_count", 0)
        state.setdefault("spend_tier", "normal")
        state.setdefault("decision_ids", [])
        state.setdefault("review_duration_seconds", 0.0)
        state.setdefault("review_cost_usd", 0.0)
        state.setdefault("kill_switch_active", False)

        is_resume = bool(
            getattr(invocation_context, "resume_inputs", None)
            or state.get("hitl_pending", False)
        )
        agent_name = str(getattr(getattr(invocation_context, "agent", None), "name", "governance_orchestrator"))

        try:
            claims, _ = self._load_or_mint_identity(state, agent_name, is_resume=is_resume)
        except (IdentityError, DelegationAttenuationError) as exc:
            self.audit_logger.append(
                trace_id=trace_id,
                session_id=session_id,
                invocation_id=invocation_id,
                decision_id=self._new_decision_id(),
                spiffe_id=str(state.get("spiffe_id", "unknown")),
                hook="before_run",
                agent_name=agent_name,
                policy_verdict="DENY",
                reason_code="GOVERNANCE_IDENTITY_ERROR",
                rule_id="identity.resume_refresh_failed",
            )
            return genai_types.Content(
                role="model",
                parts=[genai_types.Part(text=f"GOVERNANCE_IDENTITY_ERROR: {exc}")],
            )

        # Check HITL timeout if resuming from a pause
        if state.get("hitl_pending") and state.get("review_started_at_utc"):
            started = datetime.fromisoformat(str(state["review_started_at_utc"]))
            elapsed = (datetime.now(timezone.utc) - started).total_seconds()
            review_cost = compute_review_labor_cost(
                elapsed, self.settings.human_review_hourly_rate_usd
            )
            state["review_duration_seconds"] = float(state.get("review_duration_seconds", 0.0)) + elapsed
            state["review_cost_usd"] = float(state.get("review_cost_usd", 0.0)) + review_cost
            state["hitl_pending"] = False
            state["review_started_at_utc"] = None

            if elapsed > self.settings.hitl_timeout_seconds:
                state["hitl_timed_out"] = True
                self.audit_logger.append(
                    trace_id=trace_id,
                    session_id=session_id,
                    invocation_id=invocation_id,
                    decision_id=self._new_decision_id(),
                    spiffe_id=claims.spiffe_id,
                    hook="before_run",
                    agent_name=agent_name,
                    policy_verdict="TIMEOUT_DENY",
                    reason_code="HITL_APPROVAL_TIMEOUT",
                    rule_id="hitl.timeout_900s_fail_closed",
                    review_duration_seconds=elapsed,
                    review_cost_usd=review_cost,
                )
                return genai_types.Content(
                    role="model",
                    parts=[
                        genai_types.Part(
                            text=(
                                f"TIMEOUT_DENY: HITL approval exceeded "
                                f"{self.settings.hitl_timeout_seconds}s timeout."
                            )
                        )
                    ],
                )
        return None

    # 2. on_user_message_callback
    async def on_user_message_callback(
        self, *, invocation_context: Any, user_message: Any
    ) -> Any | None:
        state = _extract_state(invocation_context)
        session_id, invocation_id, trace_id = _extract_ids(invocation_context)
        agent_name = str(getattr(getattr(invocation_context, "agent", None), "name", "governance_orchestrator"))

        if state.get("kill_switch_active"):
            self.audit_logger.append(
                trace_id=trace_id,
                session_id=session_id,
                invocation_id=invocation_id,
                decision_id=self._new_decision_id(),
                spiffe_id=str(state.get("spiffe_id", "unknown")),
                hook="on_user_message",
                agent_name=agent_name,
                policy_verdict="DENY",
                reason_code="KILL_SWITCH_ACTIVE",
                rule_id="harness.kill_switch",
            )
            return genai_types.Content(
                role="model",
                parts=[genai_types.Part(text="Session halted: harness kill-switch is active.")],
            )

        self.audit_logger.append(
            trace_id=trace_id,
            session_id=session_id,
            invocation_id=invocation_id,
            decision_id=self._new_decision_id(),
            spiffe_id=str(state.get("spiffe_id", "unknown")),
            hook="on_user_message",
            agent_name=agent_name,
            policy_verdict="ALLOW",
            reason_code="USER_TURN_METADATA_RECORDED",
            rule_id="telemetry.no_content_metadata",
        )
        return None

    # 3. before_model_callback
    async def before_model_callback(
        self, *, callback_context: Any, llm_request: Any
    ) -> LlmResponse | None:
        state = _extract_state(callback_context)
        session_id, invocation_id, trace_id = _extract_ids(callback_context)
        agent_name = str(getattr(callback_context, "agent_name", "governance_orchestrator"))
        state["turn_count"] = int(state.get("turn_count", 0)) + 1

        # Guard: Never force tool_config.mode="ANY" on agents declaring output_schema.
        config = getattr(llm_request, "config", None)
        tool_config = getattr(config, "tool_config", None) if config else None
        fc_config = getattr(tool_config, "function_calling_config", None) if tool_config else None
        if agent_name in self.agents_with_output_schema and getattr(fc_config, "mode", None) == "ANY":
            fc_config.mode = "AUTO"

        # Apply progressive downshift model routing at >= $0.50
        spent_usd = float(state.get("spent_usd", 0.0))
        tier = classify_spend_tier(spent_usd, self.settings.spend_thresholds)
        state["spend_tier"] = tier
        if tier == "downshift" and hasattr(llm_request, "model"):
            llm_request.model = f"openai/{self.settings.downshift_model_alias}"

        decision = self._evaluate_policy_chain(
            hook="before_model",
            agent_name=agent_name,
            state=state,
            session_id=session_id,
            invocation_id=invocation_id,
            trace_id=trace_id,
            target_endpoint=self.settings.litellm_base_url,
        )
        if not decision.allow:
            return _text_response(
                f"Model call blocked by harness policy "
                f"(reason_code={decision.reason_code}, rule_id={decision.rule_id})."
            )

        # Honor OPA obligations when decision.allow is True.
        obligations = decision.obligations
        if obligations.route_tier == "downshift" and hasattr(llm_request, "model"):
            llm_request.model = f"openai/{self.settings.downshift_model_alias}"
        if obligations.max_tokens_cap is not None and config is not None:
            existing_cap = getattr(config, "max_output_tokens", None)
            if isinstance(existing_cap, int) and existing_cap > 0:
                config.max_output_tokens = min(existing_cap, obligations.max_tokens_cap)
            else:
                config.max_output_tokens = obligations.max_tokens_cap

        # Canonical Wave 1 pipeline order: ADK -> Policy -> NeMo (input) -> Headroom -> LiteLLM.
        contents = getattr(llm_request, "contents", None)
        if contents and (self.settings.enable_nemo_guardrails or self.settings.enable_headroom):
            last_content = contents[-1]
            parts = getattr(last_content, "parts", None) or []
            body_text = "\n".join(str(getattr(p, "text", "")) for p in parts if getattr(p, "text", None))
            immutable_prefix = str(getattr(config, "system_instruction", "") or "")
            rail_verdict, compression = self.wave1_pipeline.run_before_model(
                immutable_prefix=immutable_prefix,
                body=body_text,
            )
            if rail_verdict is not None and not rail_verdict.allow:
                self.audit_logger.append(
                    trace_id=trace_id,
                    session_id=session_id,
                    invocation_id=invocation_id,
                    decision_id=decision.decision_id,
                    spiffe_id=str(state.get("spiffe_id", "unknown")),
                    hook="before_model",
                    agent_name=agent_name,
                    policy_verdict="DENY",
                    reason_code=rail_verdict.reason_code,
                    rule_id=rail_verdict.rule_id,
                )
                return _text_response(
                    f"Model call blocked by NeMo Guardrails "
                    f"(reason_code={rail_verdict.reason_code}, rule_id={rail_verdict.rule_id})."
                )
            if compression is not None:
                state["prefix_hash"] = compression.prefix_hash
                if compression.ccr_ref_id is not None:
                    state["last_ccr_ref_id"] = compression.ccr_ref_id
                last_content.parts = [genai_types.Part(text=compression.compressed_body)]
            elif rail_verdict is not None and rail_verdict.was_redacted:
                last_content.parts = [genai_types.Part(text=rail_verdict.redacted_text)]
        return None

    # 4. after_model_callback
    async def after_model_callback(
        self, *, callback_context: Any, llm_response: Any
    ) -> LlmResponse | None:
        state = _extract_state(callback_context)
        session_id, invocation_id, trace_id = _extract_ids(callback_context)
        agent_name = str(getattr(callback_context, "agent_name", "governance_orchestrator"))

        usage = getattr(llm_response, "usage_metadata", None)
        in_tok = int(getattr(usage, "prompt_token_count", 0) or 0)
        out_tok = int(getattr(usage, "candidates_token_count", 0) or 0)
        incremental_cost = compute_token_cost_usd(in_tok, out_tok, self.settings)

        prev_tier = str(state.get("spend_tier", "normal"))
        spent_usd = float(state.get("spent_usd", 0.0)) + incremental_cost
        state["spent_usd"] = spent_usd
        new_tier = classify_spend_tier(spent_usd, self.settings.spend_thresholds)
        state["spend_tier"] = new_tier

        reason_code = "MODEL_USAGE_RECORDED"
        rule_id = "finops.ledger_update"
        if new_tier == "warning" and prev_tier != "warning":
            reason_code = "SPEND_WARNING_THRESHOLD"
            rule_id = "finops.warning_0.25"
        elif new_tier == "downshift" and prev_tier != "downshift":
            reason_code = "SPEND_DOWNSHIFT_THRESHOLD"
            rule_id = "finops.downshift_0.50"
        elif new_tier == "hitl_approval" and prev_tier != "hitl_approval":
            reason_code = "SPEND_HITL_THRESHOLD"
            rule_id = "finops.hitl_1.00"
        elif new_tier == "suspended":
            reason_code = "HARD_BUDGET_EXCEEDED"
            rule_id = "finops.hard_suspension_2.50"

        self.audit_logger.append(
            trace_id=trace_id,
            session_id=session_id,
            invocation_id=invocation_id,
            decision_id=self._new_decision_id(),
            spiffe_id=str(state.get("spiffe_id", "unknown")),
            hook="after_model",
            agent_name=agent_name,
            policy_verdict="PAUSE_HITL" if new_tier == "hitl_approval" else "ALLOW",
            reason_code=reason_code,
            rule_id=rule_id,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=incremental_cost,
        )

        # Redact accidental secret-like text emitted by the model (+ Wave 1 NeMo output rail).
        content = getattr(llm_response, "content", None)
        parts = getattr(content, "parts", None) or []
        changed = False
        new_parts = []
        for part in parts:
            text = getattr(part, "text", None)
            if isinstance(text, str):
                cleaned = text
                if self.settings.enable_nemo_guardrails:
                    rail_verdict = self.wave1_pipeline.run_after_model(text=cleaned)
                    if rail_verdict is not None and not rail_verdict.allow:
                        self.audit_logger.append(
                            trace_id=trace_id,
                            session_id=session_id,
                            invocation_id=invocation_id,
                            decision_id=self._new_decision_id(),
                            spiffe_id=str(state.get("spiffe_id", "unknown")),
                            hook="after_model",
                            agent_name=agent_name,
                            policy_verdict="DENY",
                            reason_code=rail_verdict.reason_code,
                            rule_id=rail_verdict.rule_id,
                        )
                        return _text_response(
                            f"Model output blocked by NeMo Guardrails "
                            f"(reason_code={rail_verdict.reason_code})."
                        )
                    if rail_verdict is not None and rail_verdict.was_redacted:
                        cleaned = rail_verdict.redacted_text
                cleaned = self.constitution.redact_text(cleaned)
                if cleaned != text:
                    changed = True
                    new_parts.append(genai_types.Part(text=cleaned))
                    continue
            new_parts.append(part)
        if changed:
            return LlmResponse(content=genai_types.Content(role="model", parts=new_parts))
        return None

    # 5. before_tool_callback (plugin kwargs: tool_args)
    async def before_tool_callback(
        self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any
    ) -> dict[str, Any] | None:
        state = _extract_state(tool_context)
        session_id, invocation_id, trace_id = _extract_ids(tool_context)
        tool_name = str(getattr(tool, "name", None) or getattr(tool, "__name__", "unknown_tool"))
        agent_name = str(getattr(tool_context, "agent_name", "policy_audit_specialist"))

        decision = self._evaluate_policy_chain(
            hook="before_tool",
            agent_name=agent_name,
            state=state,
            session_id=session_id,
            invocation_id=invocation_id,
            trace_id=trace_id,
            tool_name=tool_name,
            tool_args=tool_args,
        )
        if not decision.allow:
            return {
                "status": "error",
                "code": decision.reason_code,
                "rule_id": decision.rule_id,
                "decision_id": decision.decision_id,
                "message": f"Tool '{tool_name}' denied by harness policy ({decision.reason_code}).",
            }

        # Honor OPA HITL obligation unless this tool call is already explicitly confirmed.
        if decision.obligations.require_hitl:
            resume_inputs = getattr(tool_context, "resume_inputs", None) or {}
            tool_confirmation = getattr(tool_context, "tool_confirmation", None)
            confirmed_tools = set(state.get("hitl_confirmed_tools") or [])
            is_confirmed = bool(
                getattr(tool_confirmation, "confirmed", False) is True
                or tool_name in confirmed_tools
                or any(
                    v is True or (isinstance(v, dict) and v.get("confirmed") is True)
                    for k, v in resume_inputs.items()
                    if k in (tool_name, "adk_request_confirmation", "confirm")
                )
            )
            if not is_confirmed:
                self.audit_logger.append(
                    trace_id=trace_id,
                    session_id=session_id,
                    invocation_id=invocation_id,
                    decision_id=decision.decision_id,
                    spiffe_id=str(state.get("spiffe_id", "unknown")),
                    hook="before_tool",
                    agent_name=agent_name,
                    tool_name=tool_name,
                    policy_verdict="PAUSE_HITL",
                    reason_code="PAUSE_HITL_CONFIRMATION_REQUIRED",
                    rule_id=decision.rule_id,
                )
                return {
                    "status": "error",
                    "code": "PAUSE_HITL_CONFIRMATION_REQUIRED",
                    "rule_id": decision.rule_id,
                    "decision_id": decision.decision_id,
                    "require_hitl": True,
                    "message": (
                        f"Tool '{tool_name}' requires explicit human confirmation "
                        f"(decision_id={decision.decision_id}) before execution."
                    ),
                }
        return None

    # 6. after_tool_callback (plugin kwargs: tool_args, result)
    async def after_tool_callback(
        self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any, result: dict[str, Any]
    ) -> dict[str, Any] | None:
        state = _extract_state(tool_context)
        session_id, invocation_id, trace_id = _extract_ids(tool_context)
        tool_name = str(getattr(tool, "name", None) or getattr(tool, "__name__", "unknown_tool"))
        agent_name = str(getattr(tool_context, "agent_name", "policy_audit_specialist"))

        processed_result = result
        wave1_changed = False
        wave1_blocked_reason: str | None = None
        if isinstance(result, dict) and (
            self.settings.enable_nemo_guardrails or self.settings.enable_context_mode
        ):
            rail_verdict, updated = self.wave1_pipeline.run_after_tool(
                session_id=session_id,
                tool_name=tool_name,
                result=result,
            )
            if rail_verdict is not None and not rail_verdict.allow:
                wave1_blocked_reason = rail_verdict.reason_code
            wave1_changed = updated != result
            processed_result = updated

        sanitized = (
            self.constitution.redact_mapping(processed_result)
            if isinstance(processed_result, dict)
            else processed_result
        )
        was_redacted = sanitized != processed_result
        self.audit_logger.append(
            trace_id=trace_id,
            session_id=session_id,
            invocation_id=invocation_id,
            decision_id=self._new_decision_id(),
            spiffe_id=str(state.get("spiffe_id", "unknown")),
            hook="after_tool",
            agent_name=agent_name,
            tool_name=tool_name,
            policy_verdict="DENY" if wave1_blocked_reason else "ALLOW",
            reason_code=(
                wave1_blocked_reason
                if wave1_blocked_reason
                else "TOOL_OUTPUT_REDACTED"
                if was_redacted
                else "TOOL_OUTPUT_OFFLOADED"
                if wave1_changed and isinstance(sanitized, dict) and sanitized.get("offloaded")
                else "TOOL_COMPLETED"
            ),
            rule_id=(
                "nemo.tool_return_block"
                if wave1_blocked_reason
                else "output.secret_scrubber"
                if was_redacted
                else "context_mode.fts5_offload"
                if wave1_changed and isinstance(sanitized, dict) and sanitized.get("offloaded")
                else "telemetry.tool_completed"
            ),
        )
        return sanitized if (was_redacted or wave1_changed) else None

    # 7. on_model_error_callback
    async def on_model_error_callback(
        self, *, callback_context: Any, llm_request: Any, error: Exception
    ) -> LlmResponse | None:
        state = _extract_state(callback_context)
        session_id, invocation_id, trace_id = _extract_ids(callback_context)
        agent_name = str(getattr(callback_context, "agent_name", "governance_orchestrator"))
        self.audit_logger.append(
            trace_id=trace_id,
            session_id=session_id,
            invocation_id=invocation_id,
            decision_id=self._new_decision_id(),
            spiffe_id=str(state.get("spiffe_id", "unknown")),
            hook="on_model_error",
            agent_name=agent_name,
            policy_verdict="ERROR",
            reason_code="MODEL_ERROR_FAIL_CLOSED",
            rule_id=type(error).__name__,
        )
        return _text_response(
            "Model invocation failed and was handled fail-closed by the governance harness."
        )

    # 8. on_tool_error_callback (plugin kwargs: tool_args)
    async def on_tool_error_callback(
        self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any, error: Exception
    ) -> dict[str, Any] | None:
        state = _extract_state(tool_context)
        session_id, invocation_id, trace_id = _extract_ids(tool_context)
        tool_name = str(getattr(tool, "name", None) or getattr(tool, "__name__", "unknown_tool"))
        agent_name = str(getattr(tool_context, "agent_name", "policy_audit_specialist"))
        self.audit_logger.append(
            trace_id=trace_id,
            session_id=session_id,
            invocation_id=invocation_id,
            decision_id=self._new_decision_id(),
            spiffe_id=str(state.get("spiffe_id", "unknown")),
            hook="on_tool_error",
            agent_name=agent_name,
            tool_name=tool_name,
            policy_verdict="ERROR",
            reason_code="TOOL_EXCEPTION",
            rule_id=type(error).__name__,
        )
        return {
            "status": "error",
            "code": "TOOL_EXCEPTION",
            "message": "Tool execution failed and was aborted by harness policy.",
        }

    # 9. on_event_callback
    async def on_event_callback(self, *, invocation_context: Any, event: Any) -> Any | None:
        state = _extract_state(invocation_context)
        session_id, invocation_id, trace_id = _extract_ids(invocation_context)
        is_hitl_event = (
            getattr(event, "interrupt_id", None) is not None
            or type(event).__name__ == "RequestInput"
        )
        if is_hitl_event:
            now = datetime.now(timezone.utc)
            if not state.get("hitl_pending"):
                state["hitl_pending"] = True
                state["review_started_at_utc"] = now.isoformat()
                self.audit_logger.append(
                    trace_id=trace_id,
                    session_id=session_id,
                    invocation_id=invocation_id,
                    decision_id=self._new_decision_id(),
                    spiffe_id=str(state.get("spiffe_id", "unknown")),
                    hook="on_event",
                    agent_name="governance_orchestrator",
                    policy_verdict="PAUSE_HITL",
                    reason_code="HITL_APPROVAL_REQUESTED",
                    rule_id="hitl.pause_initiated",
                )
        return None

    # 10. after_run_callback
    async def after_run_callback(self, *, invocation_context: Any) -> None:
        state = _extract_state(invocation_context)
        session_id, invocation_id, trace_id = _extract_ids(invocation_context)
        agent_name = str(getattr(getattr(invocation_context, "agent", None), "name", "governance_orchestrator"))

        spent_usd = float(state.get("spent_usd", 0.0))
        ledger_delta = self._check_litellm_ledger_delta(session_id, spent_usd)
        if ledger_delta is not None and abs(ledger_delta) > self.settings.audit_reconciliation_tolerance_usd:
            self.audit_logger.append(
                trace_id=trace_id,
                session_id=session_id,
                invocation_id=invocation_id,
                decision_id=self._new_decision_id(),
                spiffe_id=str(state.get("spiffe_id", "unknown")),
                hook="after_run",
                agent_name=agent_name,
                policy_verdict="ERROR",
                reason_code="AUDIT_RECONCILIATION_MISMATCH",
                rule_id="finops.reconciliation_tolerance",
                cost_usd=ledger_delta,
            )
        self.audit_logger.flush()

    def _check_litellm_ledger_delta(self, session_id: str, local_spent_usd: float) -> float | None:
        if not self.settings.litellm_virtual_key:
            return None
        try:
            with httpx.Client(timeout=1.0) as client:
                resp = client.get(
                    f"{self.settings.litellm_base_url}/spend/logs",
                    params={"session_id": session_id},
                    headers={"Authorization": f"Bearer {self.settings.litellm_virtual_key}"},
                )
            # Non-admin virtual keys commonly return 401/403/404 on /spend/logs;
            # treat non-200 responses cleanly as None to avoid false mismatch alerts.
            if resp.status_code in (401, 403, 404) or resp.status_code != 200:
                return None
            payload = resp.json()
            if isinstance(payload, list):
                remote = sum(float(item.get("spend", 0.0) or 0.0) for item in payload)
                return remote - local_spent_usd
        except (httpx.HTTPError, ValueError, TypeError):
            return None
        return None
