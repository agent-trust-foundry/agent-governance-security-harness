"""Tests for GovernanceHarnessPlugin (all 10 hooks), fail-closed OPA, HITL, and FinOps."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from app.audit import verify_audit_chain
from app.config import load_settings
from app.plugin import GovernanceHarnessPlugin
from app.policy import OpaClient
from tests.conftest import (
    FakeCallbackContext,
    FakeInvocationContext,
    FakeLLMRequest,
    FakeTool,
    FakeUsage,
)


def _opa_allow_transport(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content.decode("utf-8"))
    dec_id = body["input"]["context"]["decision_id"]
    return httpx.Response(
        200,
        json={
            "result": {
                "schema_version": "1.0",
                "allow": True,
                "decision_id": dec_id,
                "reason_code": "POLICY_ALLOW",
                "rule_id": "agent.authz.allow_scoped_action",
                "obligations": {
                    "redact_fields": [],
                    "require_hitl": False,
                    "max_tokens_cap": None,
                    "route_tier": "primary",
                },
                "ttl_seconds": 60,
            }
        },
    )


def _opa_timeout_transport(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("simulated OPA timeout", request=request)


def _opa_500_transport(request: httpx.Request) -> httpx.Response:
    return httpx.Response(500, text="internal error")


def _opa_bad_json_transport(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="not-json")


def test_opa_fail_closed_on_timeout_500_and_malformed_json(gov_env: Path) -> None:
    async def _run() -> None:
        settings = load_settings()
        for transport in (_opa_timeout_transport, _opa_500_transport, _opa_bad_json_transport):
            plugin = GovernanceHarnessPlugin(
                settings=settings,
                opa_client=OpaClient(
                    settings.opa_decision_url, transport=httpx.MockTransport(transport)
                ),
            )
            ctx = FakeCallbackContext(state={})
            result = await plugin.before_tool_callback(
                tool=FakeTool("inspect_policy_file"),
                tool_args={"path": "policies/constitution.yaml"},
                tool_context=ctx,
            )
            assert isinstance(result, dict)
            assert result["status"] == "error"
            assert result["code"] == "OPA_UNREACHABLE_FAIL_CLOSED"

    asyncio.run(_run())


def test_constitution_blocks_sensitive_path_and_exfil_before_opa(gov_env: Path) -> None:
    async def _run() -> None:
        called = False

        def spy_opa(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return _opa_allow_transport(request)

        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(settings.opa_decision_url, transport=httpx.MockTransport(spy_opa)),
        )
        ctx = FakeCallbackContext(state={})
        res = await plugin.before_tool_callback(
            tool=FakeTool("inspect_policy_file"),
            tool_args={"path": "/etc/shadow"},
            tool_context=ctx,
        )
        assert res is not None and res["code"] == "SENSITIVE_PATH_BLOCKED"
        assert called is False  # Short-circuited before OPA

    asyncio.run(_run())


def test_downshift_and_output_schema_guard(gov_env: Path) -> None:
    async def _run() -> None:
        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(
                settings.opa_decision_url, transport=httpx.MockTransport(_opa_allow_transport)
            ),
        )
        ctx = FakeCallbackContext(state={"spent_usd": 0.55})
        req = FakeLLMRequest()
        req.config.tool_config.function_calling_config.mode = "ANY"

        resp = await plugin.before_model_callback(callback_context=ctx, llm_request=req)
        assert resp is None
        assert req.model == "openai/downshift-local"
        assert req.config.tool_config.function_calling_config.mode == "AUTO"

    asyncio.run(_run())


def test_hard_suspension_blocks_model_call(gov_env: Path) -> None:
    async def _run() -> None:
        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(
                settings.opa_decision_url, transport=httpx.MockTransport(_opa_allow_transport)
            ),
        )
        ctx = FakeCallbackContext(state={"spent_usd": 2.50})
        resp = await plugin.before_model_callback(callback_context=ctx, llm_request=FakeLLMRequest())
        assert resp is not None
        assert "HARD_BUDGET_EXCEEDED" in resp.content.parts[0].text

    asyncio.run(_run())


def test_after_model_updates_cost_and_redacts_secrets(gov_env: Path) -> None:
    from google.adk.models.llm_response import LlmResponse
    from google.genai import types as genai_types

    async def _run() -> None:
        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(
                settings.opa_decision_url, transport=httpx.MockTransport(_opa_allow_transport)
            ),
        )
        ctx = FakeCallbackContext(state={"spent_usd": 0.0})
        model_resp = LlmResponse(
            content=genai_types.Content(
                role="model",
                parts=[genai_types.Part(text="Leaked sk-1234567890abcdefghijklmnop key")],
            ),
            usage_metadata=FakeUsage(prompt_token_count=1_000_000, candidates_token_count=0),
        )
        replaced = await plugin.after_model_callback(callback_context=ctx, llm_response=model_resp)
        assert ctx.state["spent_usd"] == 0.35
        assert ctx.state["spend_tier"] == "warning"
        assert replaced is not None
        assert "[REDACTED]" in replaced.content.parts[0].text

    asyncio.run(_run())


def test_hitl_resume_refreshes_svid_and_enforces_900s_timeout(gov_env: Path) -> None:
    async def _run() -> None:
        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(
                settings.opa_decision_url, transport=httpx.MockTransport(_opa_allow_transport)
            ),
        )

        # First run mints SVID
        inv = FakeInvocationContext()
        assert await plugin.before_run_callback(invocation_context=inv) is None
        first_jti = inv.state["identity_claims"]["svid_jti"]

        # Case A: Resume after 120s -> fresh SVID minted, allowed, labor cost billed
        inv.state["hitl_pending"] = True
        inv.state["review_started_at_utc"] = (
            datetime.now(timezone.utc) - timedelta(seconds=120)
        ).isoformat()
        inv.resume_inputs = {"confirm": True}
        assert await plugin.before_run_callback(invocation_context=inv) is None
        assert inv.state["identity_claims"]["svid_jti"] != first_jti
        assert abs(inv.state["review_cost_usd"] - (120.0 / 3600.0) * 50.0) < 0.05

        # Case B: Resume after 901s -> TIMEOUT_DENY fail-closed
        inv.state["hitl_pending"] = True
        inv.state["review_started_at_utc"] = (
            datetime.now(timezone.utc) - timedelta(seconds=901)
        ).isoformat()
        timeout_msg = await plugin.before_run_callback(invocation_context=inv)
        assert timeout_msg is not None
        assert "TIMEOUT_DENY" in timeout_msg.parts[0].text

        valid, _, err = verify_audit_chain(settings.audit_log_path)
        assert valid is True and err is None

    asyncio.run(_run())


def test_remaining_lifecycle_hooks_and_error_dict(gov_env: Path) -> None:
    async def _run() -> None:
        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(
                settings.opa_decision_url, transport=httpx.MockTransport(_opa_allow_transport)
            ),
        )
        inv = FakeInvocationContext()
        ctx = FakeCallbackContext(state=inv.state)

        assert await plugin.on_user_message_callback(invocation_context=inv, user_message="hi") is None
        inv.state["kill_switch_active"] = True
        blocked = await plugin.on_user_message_callback(invocation_context=inv, user_message="hi")
        assert blocked is not None and "kill-switch" in blocked.parts[0].text

        redacted = await plugin.after_tool_callback(
            tool=FakeTool("inspect_policy_file"),
            tool_args={"path": "x.yaml"},
            tool_context=ctx,
            result={"api_key": "sk-secretsecretsecret", "ok": True},
        )
        assert redacted == {"api_key": "[REDACTED]", "ok": True}

        err_dict = await plugin.on_tool_error_callback(
            tool=FakeTool("inspect_policy_file"),
            tool_args={},
            tool_context=ctx,
            error=RuntimeError("boom"),
        )
        assert err_dict == {
            "status": "error",
            "code": "TOOL_EXCEPTION",
            "message": "Tool execution failed and was aborted by harness policy.",
        }

        err_resp = await plugin.on_model_error_callback(
            callback_context=ctx,
            llm_request=FakeLLMRequest(),
            error=RuntimeError("model down"),
        )
        assert err_resp is not None and "fail-closed" in err_resp.content.parts[0].text

        class FakePauseEvent:
            interrupt_id = "hitl-1"

        assert await plugin.on_event_callback(invocation_context=inv, event=FakePauseEvent()) is None
        assert inv.state["hitl_pending"] is True

        await plugin.after_run_callback(invocation_context=inv)
        valid, count, err = verify_audit_chain(settings.audit_log_path)
        assert valid is True and count >= 5 and err is None

    asyncio.run(_run())


def test_opa_obligations_downshift_max_tokens_and_require_hitl(gov_env: Path) -> None:
    def _obligations_transport(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        dec_id = body["input"]["context"]["decision_id"]
        hook = body["input"]["action"]["hook"]
        return httpx.Response(
            200,
            json={
                "result": {
                    "schema_version": "1.0",
                    "allow": True,
                    "decision_id": dec_id,
                    "reason_code": "POLICY_ALLOW",
                    "rule_id": "agent.authz.allow_with_obligations",
                    "obligations": {
                        "redact_fields": [],
                        "require_hitl": hook == "before_tool",
                        "max_tokens_cap": 512 if hook == "before_model" else None,
                        "route_tier": "downshift" if hook == "before_model" else None,
                    },
                    "ttl_seconds": 60,
                }
            },
        )

    async def _run() -> None:
        settings = load_settings()
        plugin = GovernanceHarnessPlugin(
            settings=settings,
            opa_client=OpaClient(
                settings.opa_decision_url, transport=httpx.MockTransport(_obligations_transport)
            ),
        )
        ctx = FakeCallbackContext(state={"spent_usd": 0.0})

        # Model call: downshift + max_output_tokens capped from 2048 -> 512
        req = FakeLLMRequest()
        req.config.max_output_tokens = 2048
        assert await plugin.before_model_callback(callback_context=ctx, llm_request=req) is None
        assert req.model == "openai/downshift-local"
        assert req.config.max_output_tokens == 512

        # Tool call: require_hitl blocks when unconfirmed, allows when confirmed
        paused = await plugin.before_tool_callback(
            tool=FakeTool("write_policy_report"),
            tool_args={"filename": "r.md", "content": "ok"},
            tool_context=ctx,
        )
        assert isinstance(paused, dict)
        assert paused["code"] == "PAUSE_HITL_CONFIRMATION_REQUIRED"
        assert paused["require_hitl"] is True

        ctx.state["hitl_confirmed_tools"] = ["write_policy_report"]
        allowed = await plugin.before_tool_callback(
            tool=FakeTool("write_policy_report"),
            tool_args={"filename": "r.md", "content": "ok"},
            tool_context=ctx,
        )
        assert allowed is None

    asyncio.run(_run())


def test_litellm_spend_logs_401_403_404_return_none(gov_env: Path, monkeypatch) -> None:
    settings = load_settings()
    plugin = GovernanceHarnessPlugin(
        settings=settings,
        opa_client=OpaClient(
            settings.opa_decision_url, transport=httpx.MockTransport(_opa_allow_transport)
        ),
    )

    for status_code in (401, 403, 404):
        class _Client:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, *args, **kwargs):
                return httpx.Response(status_code, json={"error": "forbidden"})

        monkeypatch.setattr(httpx, "Client", _Client)
        assert plugin._check_litellm_ledger_delta("sess-non-admin", 0.50) is None

    # Ensure after_run_callback writes no AUDIT_RECONCILIATION_MISMATCH event.
    inv = FakeInvocationContext()
    inv.state["spent_usd"] = 0.50
    asyncio.run(plugin.after_run_callback(invocation_context=inv))
    if settings.audit_log_path.exists():
        content = settings.audit_log_path.read_text(encoding="utf-8")
        assert "AUDIT_RECONCILIATION_MISMATCH" not in content


def test_setup_ubuntu_installs_agents_cli_and_generates_prisma() -> None:
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "setup_ubuntu.sh"
    content = script_path.read_text(encoding="utf-8")
    assert 'uv tool install "google-agents-cli~=1.19.0"' in content
    assert "schema.prisma" in content
    assert 'prisma" generate --schema "${SCHEMA_PATH}"' in content
