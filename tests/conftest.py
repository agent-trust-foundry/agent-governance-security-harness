"""Pytest fixtures and minimal duck-typed ADK 2.11 doubles when google-adk is absent."""

from __future__ import annotations

import importlib.util
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest


def _install_adk_test_doubles_if_missing() -> None:
    """Register minimal duck-typed modules only when google-adk isn't installed locally."""
    if importlib.util.find_spec("google.adk") is not None:
        return

    google_mod = sys.modules.setdefault("google", types.ModuleType("google"))
    adk_mod = sys.modules.setdefault("google.adk", types.ModuleType("google.adk"))
    google_mod.adk = adk_mod  # type: ignore[attr-defined]

    # google.genai.types
    genai_mod = sys.modules.setdefault("google.genai", types.ModuleType("google.genai"))
    genai_types_mod = types.ModuleType("google.genai.types")

    @dataclass
    class Part:
        text: str | None = None

    @dataclass
    class Content:
        role: str = "model"
        parts: list[Part] = field(default_factory=list)

    genai_types_mod.Part = Part  # type: ignore[attr-defined]
    genai_types_mod.Content = Content  # type: ignore[attr-defined]
    genai_mod.types = genai_types_mod  # type: ignore[attr-defined]
    google_mod.genai = genai_mod  # type: ignore[attr-defined]
    sys.modules["google.genai.types"] = genai_types_mod

    # google.adk.models.llm_response
    models_mod = sys.modules.setdefault("google.adk.models", types.ModuleType("google.adk.models"))
    llm_resp_mod = types.ModuleType("google.adk.models.llm_response")

    @dataclass
    class LlmResponse:
        content: Any = None
        usage_metadata: Any = None

    llm_resp_mod.LlmResponse = LlmResponse  # type: ignore[attr-defined]
    models_mod.llm_response = llm_resp_mod  # type: ignore[attr-defined]
    sys.modules["google.adk.models.llm_response"] = llm_resp_mod

    # google.adk.plugins.base_plugin
    plugins_mod = sys.modules.setdefault("google.adk.plugins", types.ModuleType("google.adk.plugins"))
    base_plugin_mod = types.ModuleType("google.adk.plugins.base_plugin")

    class BasePlugin:
        def __init__(self, *, name: str = "plugin") -> None:
            self.name = name

    base_plugin_mod.BasePlugin = BasePlugin  # type: ignore[attr-defined]
    plugins_mod.base_plugin = base_plugin_mod  # type: ignore[attr-defined]
    sys.modules["google.adk.plugins.base_plugin"] = base_plugin_mod

    # google.adk.tools
    tools_mod = types.ModuleType("google.adk.tools")

    class ToolContext:
        pass

    class FunctionTool:
        def __init__(self, func: Any, *, require_confirmation: bool = False) -> None:
            self.func = func
            self.name = getattr(func, "__name__", "tool")
            self.require_confirmation = require_confirmation

    tools_mod.ToolContext = ToolContext  # type: ignore[attr-defined]
    tools_mod.FunctionTool = FunctionTool  # type: ignore[attr-defined]
    sys.modules["google.adk.tools"] = tools_mod


_install_adk_test_doubles_if_missing()


@pytest.fixture
def gov_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolated cross-platform AI_GOV_DATA_DIR per test."""
    data_dir = tmp_path / "ai-gov-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AI_GOV_DATA_DIR", str(data_dir))
    monkeypatch.setenv("LITELLM_BASE_URL", "http://127.0.0.1:4000")
    monkeypatch.setenv("OPA_URL", "http://127.0.0.1:8181")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:4318/v1/traces")
    monkeypatch.setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT", "NO_CONTENT")
    monkeypatch.setenv("LITELLM_VIRTUAL_KEY", "sk-test-virtual")
    return data_dir


@dataclass
class FakeSession:
    id: str = "sess-001"
    state: dict[str, Any] = field(default_factory=dict)


@dataclass
class FakeAgent:
    name: str = "policy_audit_specialist"


@dataclass
class FakeInvocationContext:
    session: FakeSession = field(default_factory=FakeSession)
    invocation_id: str = "inv-001"
    trace_id: str = "trace-001"
    agent: FakeAgent = field(default_factory=FakeAgent)
    resume_inputs: dict[str, Any] = field(default_factory=dict)

    @property
    def state(self) -> dict[str, Any]:
        return self.session.state


@dataclass
class FakeCallbackContext:
    state: dict[str, Any] = field(default_factory=dict)
    session_id: str = "sess-001"
    invocation_id: str = "inv-001"
    trace_id: str = "trace-001"
    agent_name: str = "policy_audit_specialist"


@dataclass
class FakeTool:
    name: str


@dataclass
class FakeUsage:
    prompt_token_count: int = 0
    candidates_token_count: int = 0


@dataclass
class FakeFCConfig:
    mode: str = "AUTO"


@dataclass
class FakeToolConfig:
    function_calling_config: FakeFCConfig = field(default_factory=FakeFCConfig)


@dataclass
class FakeLLMConfig:
    tool_config: FakeToolConfig = field(default_factory=FakeToolConfig)
    max_output_tokens: int | None = None


@dataclass
class FakeLLMRequest:
    model: str = "openai/primary-local"
    config: FakeLLMConfig = field(default_factory=FakeLLMConfig)
