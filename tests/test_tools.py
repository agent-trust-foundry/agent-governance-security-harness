"""Tests for all 4 Phase 1 tools and their structured failure classes."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from app.audit import HashChainedAuditLogger
from app.tools import (
    get_task_spend_summary,
    inspect_policy_file,
    query_audit_log,
    write_policy_report,
    write_policy_report_tool,
)


def test_inspect_policy_file_success_and_errors(gov_env: Path) -> None:
    async def _run() -> None:
        ok = await inspect_policy_file("policies/constitution.yaml")
        assert ok["status"] == "ok"
        assert "deny_patterns" in ok["content"]

        bad_empty = await inspect_policy_file("")
        assert bad_empty["code"] == "INVALID_PATH"

        bad_escape = await inspect_policy_file("/etc/shadow")
        assert bad_escape["code"] == "INVALID_PATH"

        missing = await inspect_policy_file("policies/does_not_exist.yaml")
        assert missing["code"] == "FILE_NOT_FOUND"

        empty_file = gov_env / "empty.yaml"
        empty_file.write_text("   \n", encoding="utf-8")
        no_match = await inspect_policy_file(str(empty_file))
        assert no_match["status"] == "ok"
        assert no_match["matches"] == []

    asyncio.run(_run())


def test_query_audit_log_success_and_errors(gov_env: Path) -> None:
    async def _run() -> None:
        bad = await query_audit_log("", limit=0)
        assert bad["code"] == "INVALID_QUERY"

        missing = await query_audit_log("sess-1")
        assert missing["code"] == "AUDIT_LOG_MISSING"

        logger = HashChainedAuditLogger(gov_env / "audit.jsonl")
        logger.append(
            trace_id="t1",
            session_id="sess-1",
            invocation_id="i1",
            decision_id="d1",
            spiffe_id="spiffe://ai-gov.local/ns/dev/agent/a",
            hook="before_tool",
            agent_name="a",
            policy_verdict="ALLOW",
            reason_code="POLICY_ALLOW",
            rule_id="r1",
        )

        ok = await query_audit_log("sess-1", verdict="ALLOW")
        assert ok["status"] == "ok"
        assert ok["chain_valid"] is True
        assert len(ok["events"]) == 1

        no_match = await query_audit_log("sess-nonexistent")
        assert no_match["status"] == "ok"
        assert no_match["events"] == []

    asyncio.run(_run())


def test_get_task_spend_summary_branches(gov_env: Path, monkeypatch) -> None:
    async def _run() -> None:
        bad = await get_task_spend_summary("")
        assert bad["code"] == "INVALID_SESSION_ID"

        # Unreachable LiteLLM
        monkeypatch.setenv("LITELLM_BASE_URL", "http://127.0.0.1:1")
        unreachable = await get_task_spend_summary("sess-1")
        assert unreachable["code"] == "LITELLM_UNREACHABLE"

        # Mocked LiteLLM responses
        def _make_client(status_code: int, payload):
            class _Client:
                def __init__(self, *args, **kwargs):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def get(self, *args, **kwargs):
                    return httpx.Response(status_code, json=payload)

            return _Client

        monkeypatch.setenv("LITELLM_BASE_URL", "http://127.0.0.1:4000")
        monkeypatch.setattr(httpx, "Client", _make_client(404, {}))
        assert (await get_task_spend_summary("sess-404"))["code"] == "SESSION_SPEND_NOT_FOUND"

        monkeypatch.setattr(httpx, "Client", _make_client(200, []))
        no_match = await get_task_spend_summary("sess-empty")
        assert no_match["status"] == "ok" and no_match["total_cost_usd"] == 0.0

        # Combine remote spend + local audit review labor
        logger = HashChainedAuditLogger(gov_env / "audit.jsonl")
        logger.append(
            trace_id="t1",
            session_id="sess-paid",
            invocation_id="i1",
            decision_id="d1",
            spiffe_id="spiffe://ai-gov.local/ns/dev/agent/a",
            hook="before_run",
            agent_name="a",
            policy_verdict="ALLOW",
            reason_code="HITL_DONE",
            rule_id="hitl",
            review_cost_usd=1.25,
        )
        monkeypatch.setattr(httpx, "Client", _make_client(200, [{"spend": 0.75}]))
        summary = await get_task_spend_summary("sess-paid")
        assert summary["status"] == "ok"
        assert summary["total_cost_usd"] == 2.00

    asyncio.run(_run())


def test_write_policy_report_and_confirmation_wrapper(gov_env: Path) -> None:
    async def _run() -> None:
        assert getattr(write_policy_report_tool, "_require_confirmation", getattr(write_policy_report_tool, "require_confirmation", False)) is True

        bad = await write_policy_report("../escape.md", "hi")
        assert bad["code"] == "INVALID_FILENAME"

        reports_dir = gov_env / "reports"
        missing_dir = await write_policy_report("weekly.md", "hi")
        assert missing_dir["code"] == "REPORTS_DIR_MISSING"

        reports_dir.mkdir(parents=True, exist_ok=True)
        ok = await write_policy_report("weekly.md", "Secret AIzaSyA123456789012345678901234")
        assert ok["status"] == "ok"
        written = (reports_dir / "weekly.md").read_text(encoding="utf-8")
        assert "[REDACTED]" in written

    asyncio.run(_run())
