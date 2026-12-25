"""Phase 1 root ADK 2.11 Workflow (governance_orchestrator) and App export."""

from __future__ import annotations

from typing import Any

from google.adk.agents import LlmAgent
from google.adk.agents.context import Context
from google.adk.apps import App, ResumabilityConfig
from google.adk.events.event import Event
from google.adk.events.request_input import RequestInput
from google.adk.models.lite_llm import LiteLlm
from google.adk.workflow import START, Workflow

from app.config import Settings, load_settings
from app.policy import classify_spend_tier
from app.plugin import GovernanceHarnessPlugin
from app.schemas import AuditReport
from app.tools import (
    get_task_spend_summary,
    inspect_policy_file,
    query_audit_log,
    write_policy_report_tool,
)

STATIC_GOVERNANCE_RULES = """You are policy_audit_specialist, a fail-closed AI governance auditor.
Rules:
1. Only read allowlisted files via inspect_policy_file. Never fabricate file contents.
2. Explain any policy DENY, OPA_UNREACHABLE_FAIL_CLOSED, or budget cap plainly with its rule_id.
3. Never request, print, or store raw API keys, bearer tokens, or credentials.
4. Ground every finding in tool results returned during this run.
5. Return your final answer strictly matching the AuditReport schema.
"""


def _build_litellm_model(settings: Settings, alias: str | None = None) -> LiteLlm:
    model_alias = alias or settings.primary_model_alias
    return LiteLlm(
        model=f"openai/{model_alias}",
        api_base=f"{settings.litellm_base_url}/v1",
        api_key=settings.litellm_virtual_key or "sk-local-dev",
    )


def create_policy_audit_specialist(settings: Settings | None = None) -> LlmAgent:
    """Factory for the read-only task-mode specialist (one parent per ADK instance)."""
    cfg = settings or load_settings()
    return LlmAgent(
        name="policy_audit_specialist",
        model=_build_litellm_model(cfg),
        mode="task",
        output_schema=AuditReport,
        output_key="audit_report",
        description="Audits policy/config files, hash-chained audit logs, and task spend.",
        static_instruction=STATIC_GOVERNANCE_RULES,
        instruction=(
            "Runtime context — SPIFFE ID: {spiffe_id?}, "
            "Cumulative spend (USD): {spent_usd?}, Spend tier: {spend_tier?}. "
            "Inspect the requested artifacts and produce a grounded AuditReport."
        ),
        tools=[
            inspect_policy_file,
            query_audit_log,
            get_task_spend_summary,
            write_policy_report_tool,
        ],
    )


def ingest_and_validate(ctx: Context, node_input: Any):
    """Initialize required workflow state keys prior to specialist execution."""
    text = str(node_input) if node_input is not None else ""
    if not text.strip():
        return Event(
            output="Request was empty; please specify policy artifacts or audit questions.",
            route="done",
            state={"spent_usd": float(ctx.state.get("spent_usd", 0.0))},
        )
    return Event(
        output=node_input,
        route="audit",
        state={
            "spent_usd": float(ctx.state.get("spent_usd", 0.0)),
            "turn_count": int(ctx.state.get("turn_count", 0)),
            "spend_tier": str(ctx.state.get("spend_tier", "normal")),
        },
    )


def spend_gate(ctx: Context, node_input: Any):
    """Enforce ordered progressive spend ladder with HITL pause at >= $1.00."""
    cfg = load_settings()
    spent_usd = float(ctx.state.get("spent_usd", 0.0))
    tier = classify_spend_tier(spent_usd, cfg.spend_thresholds)

    if tier == "suspended":
        yield Event(
            message=f"Task hard-suspended: spend ${spent_usd:.4f} >= ${cfg.spend_thresholds.hard_suspension_usd:.2f}.",
            route="done",
            state={"spend_tier": tier},
        )
        yield Event(output=node_input, route="done", state={"spend_tier": tier})
        return

    if tier == "hitl_approval":
        interrupt_id = f"spend_hitl_{ctx.run_id}"
        if interrupt_id not in ctx.resume_inputs:
            yield RequestInput(
                interrupt_id=interrupt_id,
                message=(
                    f"Spend ${spent_usd:.4f} reached HITL Approval threshold "
                    f"(${cfg.spend_thresholds.hitl_approval_usd:.2f}). Approve continuation "
                    f"within {cfg.hitl_timeout_seconds}s or task will auto-deny."
                ),
            )
            return
        reply = ctx.resume_inputs.get(interrupt_id)
        approved = bool(reply is True or (isinstance(reply, dict) and reply.get("confirmed") is True))
        if not approved:
            yield Event(message="HITL spend approval denied; aborting task.")
            yield Event(output={"status": "denied", "spend_tier": tier}, route="done")
            return

    yield Event(output=node_input, route="report", state={"spend_tier": tier})


def format_final_report(ctx: Context, node_input: Any):
    """Yield both user-facing message and structured output for ADK web/API."""
    report = ctx.state.get("audit_report") or node_input
    if isinstance(report, dict) and "summary" in report:
        message = f"[{report.get('overall_status', 'unknown').upper()}] {report['summary']}"
    else:
        message = str(report)
    yield Event(message=message)
    yield Event(output=report)


def create_governance_orchestrator(settings: Settings | None = None) -> Workflow:
    """Build top-level ADK 2.11 graph Workflow (replaces deprecated Sequential/LoopAgent)."""
    specialist = create_policy_audit_specialist(settings)
    return Workflow(
        name="governance_orchestrator",
        edges=[
            (START, ingest_and_validate),
            (ingest_and_validate, specialist, "audit"),
            (ingest_and_validate, format_final_report, "done"),
            (specialist, spend_gate),
            (spend_gate, format_final_report, "report"),
            (spend_gate, format_final_report, "done"),
        ],
        rerun_on_resume=True,
    )


_settings = load_settings()
root_agent = create_governance_orchestrator(_settings)
app = App(
    name="app",  # MUST equal the agent directory basename for agents-cli eval/run.
    root_agent=root_agent,
    resumability_config=ResumabilityConfig(is_resumable=True),
    plugins=[GovernanceHarnessPlugin(settings=_settings)],
)
