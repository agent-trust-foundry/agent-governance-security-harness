"""Cross-platform environment-driven configuration for Phase 1 runtime."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _default_data_dir() -> Path:
    """Resolve OS-appropriate default data root when AI_GOV_DATA_DIR is unset."""
    env_val = os.getenv("AI_GOV_DATA_DIR")
    if env_val:
        return Path(env_val).expanduser().resolve()
    if os.name == "nt":
        local_app_data = os.getenv("LOCALAPPDATA")
        if local_app_data:
            return (Path(local_app_data) / "ai-gov").resolve()
    return (Path.home() / ".local" / "share" / "ai-gov").resolve()


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class SpendThresholds:
    """Ordered progressive per-task spend thresholds (USD).

    Downshift ($0.50) intentionally precedes HITL Approval ($1.00).
    """

    visibility_usd: float = 0.05
    warning_usd: float = 0.25
    downshift_usd: float = 0.50
    hitl_approval_usd: float = 1.00
    hard_suspension_usd: float = 2.50


@dataclass(frozen=True)
class TokenRates:
    """Local llama-server amortization token rates (USD per 1M tokens)."""

    input_per_1m_usd: float = 0.35
    output_per_1m_usd: float = 1.05

    @property
    def input_per_token_usd(self) -> float:
        return self.input_per_1m_usd / 1_000_000.0

    @property
    def output_per_token_usd(self) -> float:
        return self.output_per_1m_usd / 1_000_000.0


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded purely from environment variables."""

    data_dir: Path = field(default_factory=_default_data_dir)
    repo_root: Path = field(default_factory=_default_repo_root)
    env_name: str = field(default_factory=lambda: os.getenv("AI_GOV_ENV", "dev"))
    tenant_id: str = field(default_factory=lambda: os.getenv("AI_GOV_TENANT_ID", "local"))
    spiffe_trust_domain: str = field(
        default_factory=lambda: os.getenv("AI_GOV_SPIFFE_DOMAIN", "ai-gov.local")
    )

    # Endpoints
    litellm_base_url: str = field(
        default_factory=lambda: os.getenv("LITELLM_BASE_URL", "http://127.0.0.1:4000").rstrip("/")
    )
    litellm_virtual_key: str = field(
        default_factory=lambda: os.getenv("LITELLM_VIRTUAL_KEY", "")
    )
    opa_url: str = field(
        default_factory=lambda: os.getenv("OPA_URL", "http://127.0.0.1:8181").rstrip("/")
    )
    opa_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("OPA_TIMEOUT_SECONDS", "2.0"))
    )
    opa_max_retries: int = 0  # Spec invariant: strict fail-closed, 0 retries.
    otel_traces_endpoint: str = field(
        default_factory=lambda: os.getenv(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:4318/v1/traces"
        )
    )
    otel_capture_content: str = field(
        default_factory=lambda: os.getenv(
            "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT", "NO_CONTENT"
        )
    )

    # SPIRE Workload API (Phase 2 Wave 3 — drop-in, disabled unless ENABLE_SPIRE=1)
    enable_spire: bool = field(
        default_factory=lambda: os.getenv("ENABLE_SPIRE", "0").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    spiffe_endpoint_socket: str = field(
        default_factory=lambda: os.getenv("SPIFFE_ENDPOINT_SOCKET", "").strip()
    )
    spire_jwt_audience: str = field(
        default_factory=lambda: os.getenv("SPIRE_JWT_AUDIENCE", "ai-gov")
    )

    # Identity & governance limits
    svid_ttl_seconds: int = 900  # 15 minutes
    hitl_timeout_seconds: int = 900  # 15 minutes -> fail-closed TIMEOUT_DENY
    max_delegation_depth: int = 3
    audit_reconciliation_tolerance_usd: float = 0.01
    human_review_hourly_rate_usd: float = 50.00

    # Model aliases routed through LiteLLM
    primary_model_alias: str = field(
        default_factory=lambda: os.getenv("AI_GOV_PRIMARY_MODEL", "primary-local")
    )
    downshift_model_alias: str = field(
        default_factory=lambda: os.getenv("AI_GOV_DOWNSHIFT_MODEL", "downshift-local")
    )

    # Phase 2 Wave 1 feature toggles (default False for Windows/Phase 1 parity;
    # set True in Ubuntu Wave 1 profile).
    enable_nemo_guardrails: bool = field(
        default_factory=lambda: _env_bool("ENABLE_NEMO_GUARDRAILS", False)
    )
    enable_headroom: bool = field(default_factory=lambda: _env_bool("ENABLE_HEADROOM", False))
    enable_context_mode: bool = field(
        default_factory=lambda: _env_bool("ENABLE_CONTEXT_MODE", False)
    )
    nemo_base_url: str = field(
        default_factory=lambda: os.getenv("NEMO_BASE_URL", "http://127.0.0.1:8081").rstrip("/")
    )
    nemo_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("NEMO_TIMEOUT_SECONDS", "3.0"))
    )
    headroom_max_chars: int = field(
        default_factory=lambda: int(os.getenv("HEADROOM_MAX_CHARS", "4000"))
    )
    context_mode_threshold_chars: int = field(
        default_factory=lambda: int(os.getenv("CONTEXT_MODE_THRESHOLD_CHARS", "2000"))
    )

    # FinOps policy objects
    spend_thresholds: SpendThresholds = field(default_factory=SpendThresholds)
    local_token_rates: TokenRates = field(default_factory=TokenRates)

    # Phase 2 Wave 2: OpenShell sandbox & BlueField-4 Sentry DPU
    # ENABLE_SENTRY_DPU: "true" forces on, "false" forces off, "auto" (default) enables
    # only when a BlueField-4 DPU is detected. Invalid values degrade safely to "auto".
    enable_sentry_dpu: str = field(
        default_factory=lambda: os.getenv("ENABLE_SENTRY_DPU", "auto").strip().lower()
    )
    openshell_policy_path: str = field(
        default_factory=lambda: os.getenv("OPENSHELL_POLICY_PATH", "deploy/openshell/policy.yaml")
    )
    sandbox_backend: str = field(
        default_factory=lambda: os.getenv("OPENSHELL_BACKEND", "auto").strip().lower()
    )
    sandbox_default_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("SANDBOX_TIMEOUT_SECONDS", "30"))
    )

    # Phase 2 Wave 2: Agent registry pinning (schema/tool SHA-256 verification)
    agent_registry_url: str = field(
        default_factory=lambda: os.getenv("AGENT_REGISTRY_URL", "http://127.0.0.1:8080").rstrip("/")
    )
    agent_registry_manifest_path: str = field(
        default_factory=lambda: os.getenv(
            "AGENT_REGISTRY_MANIFEST_PATH", "deploy/registry/manifest.yaml"
        )
    )
    registry_enforce_hashes: bool = field(
        default_factory=lambda: os.getenv("REGISTRY_ENFORCE_HASHES", "true").strip().lower()
        in ("true", "1", "yes", "on")
    )
    registry_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("REGISTRY_TIMEOUT_SECONDS", "3.0"))
    )

    @property
    def sessions_db_path(self) -> Path:
        return self.data_dir / "sessions.db"

    @property
    def memory_db_path(self) -> Path:
        return self.data_dir / "memory.db"

    @property
    def context_fts_db_path(self) -> Path:
        return self.data_dir / "context_fts.db"

    @property
    def audit_log_path(self) -> Path:
        return self.data_dir / "audit.jsonl"

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def svid_private_key_path(self) -> Path:
        return self.keys_dir / "svid_ed25519.pem"

    @property
    def audit_attestation_key_path(self) -> Path:
        return self.keys_dir / "audit_attestation_ed25519.pem"

    @property
    def litellm_ledger_export_path(self) -> Path:
        return self.data_dir / "litellm_spend_logs.json"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def constitution_path(self) -> Path:
        override = os.getenv("AI_GOV_CONSTITUTION_PATH")
        if override:
            return Path(override).expanduser().resolve()
        return self.repo_root / "policies" / "constitution.yaml"

    @property
    def policies_dir(self) -> Path:
        return self.repo_root / "policies"

    @property
    def sessions_db_uri(self) -> str:
        return f"sqlite+aiosqlite:///{self.sessions_db_path.as_posix()}"

    @property
    def memory_db_uri(self) -> str:
        return f"sqlite:///{self.memory_db_path.as_posix()}"

    @property
    def opa_decision_url(self) -> str:
        return f"{self.opa_url}/v1/data/agent/authz/allow"

    @property
    def sentry_mode(self) -> str:
        """Normalized ENABLE_SENTRY_DPU mode: 'true' | 'false' | 'auto' (safe default)."""
        value = (self.enable_sentry_dpu or "").strip().lower()
        return value if value in ("true", "false", "auto") else "auto"

    @property
    def openshell_policy_full_path(self) -> Path:
        """Absolute path to the OpenShell sandbox policy bundle."""
        candidate = Path(self.openshell_policy_path).expanduser()
        if not candidate.is_absolute():
            candidate = self.repo_root / candidate
        return candidate

    @property
    def registry_manifest_full_path(self) -> Path:
        """Absolute path to the pinned agent/tool registry manifest."""
        candidate = Path(self.agent_registry_manifest_path).expanduser()
        if not candidate.is_absolute():
            candidate = self.repo_root / candidate
        return candidate

    def ensure_dirs(self) -> None:
        """Create required runtime directories under AI_GOV_DATA_DIR."""
        for directory in (self.data_dir, self.keys_dir, self.reports_dir):
            directory.mkdir(parents=True, exist_ok=True)


def load_settings() -> Settings:
    """Build a fresh Settings snapshot from current environment variables."""
    return Settings()
