"""Tests for cross-platform config loading, Pydantic v1.0 schemas, and telemetry rules."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from app.config import load_settings
from app.policy import classify_spend_tier, compute_review_labor_cost, compute_token_cost_usd


def test_cross_platform_env_vars(gov_env: Path) -> None:
    settings = load_settings()
    assert settings.data_dir == gov_env.resolve()
    assert settings.litellm_base_url == "http://127.0.0.1:4000"
    assert settings.opa_url == "http://127.0.0.1:8181"
    assert settings.opa_decision_url == "http://127.0.0.1:8181/v1/data/agent/authz/allow"
    assert settings.opa_max_retries == 0
    assert settings.otel_capture_content == "NO_CONTENT"
    assert settings.sessions_db_uri.startswith("sqlite+aiosqlite:///")
    assert settings.memory_db_uri.startswith("sqlite:///")


def test_spend_ladder_ordered_transitions(gov_env: Path) -> None:
    t = load_settings().spend_thresholds
    assert classify_spend_tier(0.00, t) == "normal"
    assert classify_spend_tier(0.0499, t) == "normal"
    assert classify_spend_tier(0.05, t) == "visibility"
    assert classify_spend_tier(0.25, t) == "warning"
    assert classify_spend_tier(0.50, t) == "downshift"
    assert classify_spend_tier(0.9999, t) == "downshift"
    assert classify_spend_tier(1.00, t) == "hitl_approval"
    assert classify_spend_tier(2.4999, t) == "hitl_approval"
    assert classify_spend_tier(2.50, t) == "suspended"


def test_local_token_cost_and_review_labor(gov_env: Path) -> None:
    settings = load_settings()
    # 1M input = $0.35, 1M output = $1.05
    cost = compute_token_cost_usd(1_000_000, 1_000_000, settings)
    assert abs(cost - 1.40) < 1e-9
    # 120 seconds at $50.00/hr = $1.666667
    review_cost = compute_review_labor_cost(120.0, settings.human_review_hourly_rate_usd)
    assert abs(review_cost - (120.0 / 3600.0) * 50.0) < 1e-6


def test_duplicate_otel_instrumentor_not_installed() -> None:
    try:
        spec = importlib.util.find_spec("opentelemetry.instrumentation.google_genai")
    except ModuleNotFoundError:
        spec = None
    assert spec is None


def test_systemd_resource_guardrails_present() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    for name in ("ai-gov-opa.service", "ai-gov-litellm.service", "ai-gov-adk.service"):
        content = (repo_root / "deploy" / "systemd" / name).read_text(encoding="utf-8")
        assert 'Environment="CUDA_VISIBLE_DEVICES="' in content
        assert "MemoryHigh=1G" in content
        assert "MemoryMax=2G" in content
    adk_unit = (repo_root / "deploy" / "systemd" / "ai-gov-adk.service").read_text(encoding="utf-8")
    assert "WorkingDirectory=" in adk_unit
