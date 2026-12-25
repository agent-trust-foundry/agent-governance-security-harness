# Agent Specification: AI Agent Governance, Security, SDLC & FinOps Base Framework

> **Spec Version:** `1.0.0` (Approved Baseline — supersedes `draft.agents-cli-spec.md`, which is retained unchanged as the audit archive)  
> **Scaffold Target:** `agents-cli` (`adk_python` template, `google-adk >= 2.11.0`)

---

## 1. Overview

Build a cloud-agnostic, spec-driven **AI Agent Governance, Security, SDLC & FinOps Base Framework** on **Google ADK (Python)** following the harness engineering principle: ***Agent = Model + Harness*** — the model reasons; deterministic harness code enforces policy, identity, budgets, state, safety, and telemetry.

To keep scope verifiable and protect shared workstation GPU/RAM capacity alongside local `llama-server` inference (dual RTX A6000, 96 GB VRAM / 200 GB system RAM), delivery is split into two explicit phases:

- **Phase 1 (MVP Base Framework — normative in Sections 2–12):**
  - Core Google ADK Python 2.11+ runtime using a top-level graph `Workflow` (`governance_orchestrator`) and one task-mode specialist (`policy_audit_specialist`).
  - Runner-wide deterministic `GovernanceHarnessPlugin(BasePlugin)` enforcing a fail-closed logical-AND policy chain: local `DelegationScope`/budget check → `AutoHarness` YAML constitution rules (native Python fallback) → **Open Policy Agent (OPA)** REST sidecar.
  - Pluggable `IdentityProvider` ABC backed in Phase 1 by local Ed25519-signed SPIFFE-formatted JWT-SVIDs (`spiffe://ai-gov.local/ns/<env>/agent/<name>`), monotonic RFC 8693-style delegation attenuation, fresh SVID minting on session resume, and `header_provider` secret brokering.
  - Single canonical telemetry path using **Google ADK's native OpenTelemetry wiring only** (`NO_CONTENT`, `otel_to_cloud=False`), exporting over OTLP/HTTP to a local collector or Langfuse.
  - Single canonical FinOps cost ledger backed by **`litellm[proxy]`** (routing **both** local `llama-server` and cloud Gemini API calls) with custom local amortization rates and ordered progressive spend thresholds.
  - Cross-platform environment variable parameterization (`AI_GOV_DATA_DIR`, `LITELLM_BASE_URL`, `OPA_URL`) so unit tests and evals run on both Windows dev machines and the native Ubuntu AI workstation.
- **Phase 2 (Deferred Extensions — listed in Section 13):**
  - `NeMo Guardrails` CPU-only sidecar, `Headroom`, `context-mode`, `MCP-Zero`, full `sdlc_delivery_squad` (`NEXUS`/`FORGE`/`SENTINEL`/`VESSEL`/`LORE`) with `ai-sdlc` DSSE signing / `OpenFlows` / `agy`, `NVIDIA OpenShell` & `Sentry DPU`, `agentregistry` / `Aguara` / `Agentic Radar`, full `SPIRE` daemon drop-in, `TokenEcon` / `Verovo` / `AI Workflow Cost Analyzer` / `OpenCost`, and wire-protocol red-teaming suites.

---

## 2. Language and Framework

- **Framework & Package:** **Google ADK for Python** (`google-adk >= 2.11.0`, scaffold template name `adk_python`).
- **Python Runtime:** Python **3.14** (`google-adk` declares `requires-python = ">=3.11"` with classifiers through 3.14/3.15), isolated per service using `uv`.
- **Development Workflow:** Develop and review from **Windows** via **WSL2 / SSH** targeting the **Ubuntu AI workstation** natively. No heavy Docker multi-container sidecars or Windows container sandboxes are used in Phase 1.
- **Cross-Platform Env Parameterization:** Every local storage path and service endpoint is read from environment variables (Section 12.1) so deterministic unit tests and evals execute seamlessly on both Windows and Ubuntu without code edits.
- **Note on Scaffolding:** `agents-cli` is installed in the WSL2/Ubuntu toolchain (`uv tool install "google-agents-cli~=1.19.0"`). Once scaffolded, this file moves to `.agents-cli-spec.md` inside the scaffolded project root.

---

## 3. Architecture, Process Isolation & Sub-Agents

### 3.1 Shared Workstation Runtime Topology

All governance, policy, and proxy components run natively on the Ubuntu host as isolated `systemd --user` services (`loginctl enable-linger <user>` enabled) with **zero GPU/VRAM allocation** so the dual RTX A6000 GPUs remain 100% reserved for `llama-server`.

```mermaid
flowchart LR
    subgraph Dev["Windows Dev (WSL2 / SSH)"]
        AGY["Code / Review / Tests\n(Cross-platform env vars)"]
    end

    subgraph Host["Ubuntu AI Workstation (systemd --user, linger enabled)"]
        subgraph ADK["~/.venvs/adk-core (Python 3.14, google-adk 2.11+)"]
            WF["governance_orchestrator\n(Top-level ADK Workflow)"]
            PLG["GovernanceHarnessPlugin\n(BasePlugin, fail-closed)"]
            SPEC["policy_audit_specialist\n(LlmAgent, mode='task')"]
            IDP["IdentityProvider ABC\n(Ed25519 JWT-SVID + refresh)"]
            DB["$AI_GOV_DATA_DIR\nsessions.db / memory.db / audit.jsonl"]
            WF --> PLG
            PLG --> SPEC
            PLG --> IDP
            WF --> DB
        end

        subgraph OPA["Standalone Go Binary (CPU-only, 1G/2G)"]
            OPAS["/usr/local/bin/opa\n$OPA_URL (127.0.0.1:8181)"]
        end

        subgraph LITE["~/.venvs/litellm-proxy (CPU-only, 1G/2G)"]
            LP["litellm[proxy]\n$LITELLM_BASE_URL (127.0.0.1:4000)\n(Virtual Keys & Cost Ledger)"]
        end

        subgraph OTEL["Local OTLP / Langfuse"]
            COL["$OTEL_EXPORTER_OTLP_TRACES_ENDPOINT\n(127.0.0.1:4318, NO_CONTENT)"]
        end

        subgraph P2["Phase 2 Auxiliary Units (CPU-only, deferred)"]
            NEMO["~/.venvs/nemo-guardrails"]
            CTX["Headroom / context-mode / MCP-Zero"]
            OS["OpenShell / Sentry DPU"]
        end

        PLG -->|"POST /v1/data/agent/authz/allow\n(timeout 2.0s, retries=0)"| OPAS
        WF -->|"OpenAI-compatible + virtual key"| LP
        SPEC -->|"OpenAI-compatible + virtual key"| LP
        ADK -->|"Native ADK OTel only"| COL
    end

    LLAMA["llama-server\nhttp://10.112.111.80:8080/v1\n($0.35 in / $1.05 out per 1M)"]
    GEM["Gemini API\n(cloud, routed via LiteLLM)"]

    AGY -->|"SSH / WSL2"| Host
    LP -->|"Primary local"| LLAMA
    LP -->|"Secondary / cloud"| GEM
```

### 3.2 Native Process Isolation & Resource Guardrails

| Component | Phase | Isolation Boundary | Runtime / Bind | VRAM Limit | RAM Guardrails (`systemd`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `adk-core` | 1 | `~/.venvs/adk-core` (`uv`, Py 3.14) | FastAPI / `adk api_server` (`127.0.0.1:8000`) | `CUDA_VISIBLE_DEVICES=""` (`0 MiB`) | `MemoryHigh=1G`, `MemoryMax=2G` |
| `litellm-proxy` | 1 | `~/.venvs/litellm-proxy` (`uv`) | `litellm[proxy]` (`$LITELLM_BASE_URL`, default `http://127.0.0.1:4000`) | `CUDA_VISIBLE_DEVICES=""` (`0 MiB`) | `MemoryHigh=1G`, `MemoryMax=2G` |
| `opa` | 1 | Standalone Go binary `/usr/local/bin/opa` | `opa run --server --addr 127.0.0.1:8181` | `CUDA_VISIBLE_DEVICES=""` (`0 MiB`) | `MemoryHigh=1G`, `MemoryMax=2G` |
| `nemo-guardrails` | 2 | `~/.venvs/nemo-guardrails` (`uv`) | HTTP sidecar (CPU/API-only rules) | `CUDA_VISIBLE_DEVICES=""` (`0 MiB`) | `MemoryHigh=1G`, `MemoryMax=2G` |
| `llama-server` | Pre-existing | Host GPU service (external) | `http://10.112.111.80:8080/v1` | Dual RTX A6000 (96 GB) | External to harness |

### 3.3 ADK 2.11 Orchestration & MVP Agent Slice

- **Deprecated APIs Avoided:** `SequentialAgent`, `ParallelAgent`, and `LoopAgent` are deprecated in ADK 2.x. The root orchestrator uses a top-level **graph `Workflow`** (`google.adk.workflow.Workflow`). Because a `Workflow` cannot yet sit as a sub-agent under an `LlmAgent`, `governance_orchestrator` is the root `Workflow` on `App`.
- **Phase 1 MVP Topology (`app/agent.py`):**
  - **`governance_orchestrator` (Root `Workflow`):**
    1. `ingest_and_validate` (function node: validates request schema, initializes session state keys, mints/refreshes Ed25519 JWT-SVID & root `DelegationScope`).
    2. `policy_audit_specialist` (`LlmAgent`, `mode="task"`, `output_schema=AuditReport`, `output_key="audit_report"`): read-only specialist with `inspect_policy_file`, `query_audit_log`, and `get_task_spend_summary`.
    3. `spend_gate` (function node: evaluates progressive spend ladder; pauses via `RequestInput` when `spent_usd >= 1.00`, auto-denies after 900s timeout, hard-suspends at `>= 2.50`).
    4. `report_writer` (function node invoking confirmation-gated `write_policy_report` when requested, or formatting `AuditReport` as `Event(message=...)` + `Event(output=...)`).
  - **Persistence & Resumability:** `App(name="app", root_agent=governance_orchestrator, resumability_config=ResumabilityConfig(is_resumable=True), plugins=[GovernanceHarnessPlugin(...)])` wired to `SqliteSessionService` (`sqlite+aiosqlite:///$AI_GOV_DATA_DIR/sessions.db`, WAL mode) and `SqliteMemoryService` (`sqlite:///$AI_GOV_DATA_DIR/memory.db`).
  - **LiteLLM + `output_schema` Compatibility Note:** Both `llama-server` and Gemini API route through `litellm[proxy]` using `LiteLlm(model="openai/<alias>", api_base=f"{LITELLM_BASE_URL}/v1", api_key=...)`. For non-native Gemini backends, ADK enforces `output_schema` via an injected `set_model_response` tool. Therefore, `before_model_callback` **MUST NOT** set `tool_config.mode="ANY"` on any agent defining `output_schema`.

### 3.4 Verified Repository Links & Dependency Conflict Matrix

All placeholder bare `https://github.com` links from the draft are resolved below, along with explicit dependency-isolation rulings:

| Component | Verified URL | Phase | Conflict / Packaging Risk | Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| Google ADK (`google-adk`) | https://adk.dev/llms.txt | 1 | `adk_python` is the scaffold template name, not the PyPI package. | Pin `google-adk>=2.11.0` in `~/.venvs/adk-core`. |
| LiteLLM (`litellm[proxy]`) | https://github.com/BerriAI/litellm | 1 | Strict `pydantic` and `opentelemetry-api/sdk` pins frequently deadlock with `google-adk[extensions]`. | Isolate proxy server inside `~/.venvs/litellm-proxy`; ADK talks over HTTP OpenAI-compatible API. |
| AutoHarness | https://github.com/aiming-lab/AutoHarness | 1 (fallback) | Declares `requires-python>=3.10` (classifiers 3.10–3.13) and depends on `anthropic>=0.40` + `PyYAML>=6`; `AutoHarness.wrap()` wraps OpenAI-style clients, not ADK `BasePlugin`. | Implement native `PyYAML`-only constitution/risk evaluator inside `GovernanceHarnessPlugin` for Py 3.14; keep AutoHarness optional behind an adapter. |
| Agent Governance Toolkit / `adk-agentmesh` | https://github.com/microsoft/agent-governance-toolkit | 1 (interface) / 2 (Merkle) | `adk-agentmesh` is undergoing consolidation toward `agent-governance-toolkit-integrations[adk]`. | Keep Phase 1 `DelegationScope` + hash-chained JSONL native; verify consolidated package before Phase 2 adoption. |
| OpenTelemetry Python GenAI | https://github.com/open-telemetry/opentelemetry-python-genai | 1 (disabled) | `opentelemetry-instrumentation-google-genai` duplicates ADK's built-in `google-genai` instrumentor and double-counts spans/tokens. | **Do not install or enable** alongside ADK native OTel. |
| NVIDIA NeMo Guardrails | https://github.com/NVIDIA/NeMo-Guardrails | 2 | Pins `langchain` and `pydantic` versions that conflict with ADK 2.11 / Python 3.14. | Isolate in `~/.venvs/nemo-guardrails` CPU-only `systemd --user` unit. |
| Headroom | https://github.com/headroomlabs-ai/headroom | 2 | Proxy compression competes with LiteLLM proxy ordering and ADK `EventsCompactionConfig`. | Defer to Phase 2 with explicit pipeline order: `ADK -> NeMo -> Headroom -> LiteLLM -> Provider`. |
| context-mode | https://github.com/mksglu/context-mode | 2 | Local subprocess/FTS5 MCP server; separate context rules. | Defer to Phase 2. |
| MCP-Zero | https://github.com/xfey/MCP-Zero | 2 | Active vector tool routing; unnecessary for 4 Phase 1 tools. | Defer to Phase 2. |
| ai-sdlc | https://github.com/ai-sdlc-framework/ai-sdlc | 2 | SDLC DoR gates and DSSE attestations. | Defer to Phase 2 `sdlc_delivery_squad`. |
| OpenFlows | https://github.com/The-AgenticFlow/OpenFlows | 2 | Self-hosted Coder multi-agent team. | Defer to Phase 2 `sdlc_delivery_squad`. |
| NVIDIA OpenShell | https://github.com/NVIDIA/OpenShell | 2 | Linux kernel/container isolation unavailable natively on Windows dev host. | Defer to Phase 2 on Ubuntu host. |
| Verovo | https://github.com/roy-tong/Verovo | 2 | Downstream cost-per-success reconciliation consumer. | Consumes Phase 1 LiteLLM + audit ledger in Phase 2. |
| TokenEcon | https://github.com/karmendra8386/agentic-ai-token-economics | 2 | Per-step receipt generator / tiered routing model. | Consumes Phase 1 OTel + LiteLLM ledger in Phase 2. |
| AI Workflow Cost Analyzer | https://github.com/ranajahanzaib/ai-workflow-cost-analyzer | 2 | Local DuckDB + OTel workflow labor analyzer. | Consumes Phase 1 JSONL + OTel exports in Phase 2. |
| Agent Security Harness | https://github.com/msaleme/red-team-blue-team-agent-fabric | 2 | Wire-protocol MCP/A2A adversarial red-team harness. | Defer to Phase 2 CI/eval security campaign. |
| Antigravity CLI (`agy`) | https://github.com/google-antigravity/antigravity-cli | 2 | Referenced from draft for terminal SDLC execution. | Defer to Phase 2. |
| AgentRegistry | https://github.com/agentregistry-dev/agentregistry | 2 | Referenced from draft for MCP/A2A catalog hashing. | Defer to Phase 2. |
| Cloud FinOps Skills / FinOps Agents | https://github.com/OptimNow/cloud-finops-skills · https://github.com/Cletrics/finops-agents | 2 | Referenced from draft for `.agents/skills/` FOCUS audits. | Defer to Phase 2. |
| OTel GenAI SemConv | https://github.com/open-telemetry/semantic-conventions-genai | 1 (via ADK) | Standard span/metric schema (`gen_ai.*`). | Followed natively by ADK 2.11. |

---

## 4. Mandatory ADK Lifecycle Hooks (`GovernanceHarnessPlugin`)

All deterministic governance, identity, budget, and audit enforcement executes outside LLM reasoning via a **single runner-wide `BasePlugin`** attached to `App(plugins=[GovernanceHarnessPlugin(...)])`. Note ADK 2.11's **plugin** parameter names (`tool_args` and `result`, rather than agent-callback `args` and `tool_response`).

| Hook Method (exact ADK 2.11 signature) | Phase 1 Deterministic Responsibilities | Fail-Closed Return on Violation / Error |
| :--- | :--- | :--- |
| `before_run_callback(self, *, invocation_context)` | Load/verify session `IdentityProvider` state. **If resuming a paused session, mint a fresh Ed25519 JWT-SVID** (preserving parent `DelegationScope` ceiling/expiry — never expanding rights). Initialize missing session keys (`spent_usd`, `turn_count`, `spend_tier`, `decision_ids`). | Abort invocation with structured `GOVERNANCE_IDENTITY_ERROR` event. |
| `on_user_message_callback(self, *, invocation_context, user_message)` | Tag `invocation_id` and `session_id`; log redacted user-turn metadata (no raw prompt text when `NO_CONTENT`). Check session kill-switch flag in state. | Return replacement refusal `Content` if kill-switch is active. |
| `before_model_callback(self, *, callback_context, llm_request)` | Increment `turn_count`; check Hard Suspension (`spent_usd >= 2.50`) and `DelegationScope.max_budget_usd`. Apply Downshift tier (`spent_usd >= 0.50`) by routing alias to cheaper local tier. Enforce **Step 1–3 policy chain** (budget → YAML constitution → OPA REST for `hook="before_model"`). **Do not** force `tool_config.mode="ANY"` on agents with `output_schema`. *(Phase 2 inserts NeMo input rails + Headroom here.)* | Return blocking `LlmResponse` explaining `reason_code` and `rule_id`. |
| `after_model_callback(self, *, callback_context, llm_response)` | Extract `usage_metadata` token counts; compute estimated incremental cost using LiteLLM-aligned rate table (`$0.35 / 1M in`, `$1.05 / 1M out` for `local_llama`); update `spent_usd` and `spend_tier`. Emit hash-chained `AuditEvent` (`hook="after_model"`). *(Phase 2 inserts NeMo output rails here.)* | Return redacted/fallback `LlmResponse` if response violates constitution output patterns. |
| `before_tool_callback(self, *, tool, tool_args, tool_context)` | Enforce **Step 1–3 policy chain** (`DelegationScope.allowed_tools` → YAML constitution risk patterns on `tool_args` → OPA REST `POST $OPA_URL/v1/data/agent/authz/allow` for `hook="before_tool"` with `args_hash` and redacted args). Inject credentials via `header_provider` only — never inject raw secrets into `tool_args` or LLM context. | Return `{"status": "error", "code": reason_code, "rule_id": rule_id, "message": "..."}` skipping tool execution. |
| `after_tool_callback(self, *, tool, tool_args, tool_context, result)` | Compute SHA-256 hash of `result`, record tool outcome + latency + decision correlation in hash-chained `audit.jsonl`, strip secret patterns if any leaked. *(Phase 2 inserts `context-mode` offloading + NeMo indirect-injection scan.)* | Return sanitized dict if redaction triggered. |
| `on_model_error_callback(self, *, callback_context, llm_request, error)` | Log error event to `audit.jsonl` with `trace_id`; fail closed without leaking credentials or stack traces to model context. | Return structured safe error `LlmResponse` (or `None` to propagate to `Workflow` retry policy). |
| `on_tool_error_callback(self, *, tool, tool_args, tool_context, error)` | Catch unexpected tool exceptions, log to `audit.jsonl`, return model-explainable dict. | Return `{"status": "error", "code": "TOOL_EXCEPTION", "message": "Tool execution failed and was aborted by harness policy."}`. |
| `on_event_callback(self, *, invocation_context, event)` | Monitor `RequestInput` HITL pauses; stamp `review_started_at_utc` on pause emission and enforce `review_completed_at_utc` + `review_cost_usd` calculation on resume. | Emit timeout-deny event if `elapsed > 900s`. |
| `after_run_callback(self, *, invocation_context)` | Flush hash-chained `audit.jsonl` fsync, verify chain head hash, reconcile task spend against LiteLLM virtual-key ledger, persist final `spend_tier` and `total_cost_usd`. | Record `AUDIT_RECONCILIATION_MISMATCH` alert event if delta > `$0.01`. |

**Prompt Prefix Stability Contract:** Immutable governance rules live in `Agent.static_instruction` (sent verbatim as system instruction for maximum KV-cache/implicit-cache reuse). Dynamic per-turn state (`{spent_usd?}`, `{spend_tier?}`, `{spiffe_id?}`) lives exclusively in `Agent.instruction`.

---

## 5. Governance, Policy Chain, Identity & Audit Schemas (`schema_version: "1.0"`)

### 5.1 Canonical Policy Evaluation Order (Fail-Closed Logical AND)

Every governed call (`before_model`, `before_tool`) executes sequentially and **short-circuits to `DENY`** on the first failure, timeout, HTTP non-200, or malformed JSON response:

1. **Local `DelegationScope` & Budget Gate (in-process, `< 1 ms`):**
   - Verifies JWT-SVID signature, `exp > now`, `depth <= max_depth (3)`, `tool_name ∈ allowed_tools` (for tool hooks), `spent_usd < min(delegation.max_budget_usd, 2.50)`.
2. **YAML Constitution & Risk-Pattern Gate (in-process `PyYAML` evaluator, `< 2 ms`):**
   - Evaluates declarative deny/redact rules (`constitution.yaml`) for destructive filesystem paths, secret exfiltration regexes, banned commands, and risk tiering (`low` / `medium` / `high` / `critical`).
   - Compatible with `aiming-lab/AutoHarness` rule syntax without forcing its `anthropic` transitive dependency in Python 3.14.
3. **OPA REST Policy Decision Point (`POST $OPA_URL/v1/data/agent/authz/allow`):**
   - Timeout: **`2.0s`**, retries: **`0`**. Any connection error, timeout, HTTP status `!= 200`, missing `result.allow`, or schema validation error evaluates as **`DENY` (`reason_code: "OPA_UNREACHABLE_FAIL_CLOSED"`)**.

### 5.2 Versioned Pydantic / JSON Contracts

```python
from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field

class IdentityClaims(BaseModel):
    spiffe_id: str  # spiffe://ai-gov.local/ns/<env>/agent/<name>
    parent_spiffe_id: str | None = None
    tenant_id: str = "local"
    svid_jti: str
    svid_expires_at: datetime
    auth_claims: dict[str, Any] = Field(default_factory=dict)

class DelegationScope(BaseModel):
    scope_id: str
    parent_scope_id: str | None = None
    allowed_tools: list[str]
    max_budget_usd: float = Field(gt=0, le=2.50)
    depth: int = Field(ge=0, le=3)
    max_depth: int = 3
    expires_at: datetime
    # Monotonic attenuation invariant enforced on child mint:
    # set(child.allowed_tools) <= set(parent.allowed_tools)
    # child.max_budget_usd <= parent.max_budget_usd
    # child.depth == parent.depth + 1 <= parent.max_depth
    # child.expires_at <= parent.expires_at

class ActionContext(BaseModel):
    hook: Literal["before_model", "before_tool"]
    agent_name: str
    tool_name: str | None = None
    args_hash: str | None = None  # SHA-256 hex of canonical JSON tool_args
    redacted_args: dict[str, Any] = Field(default_factory=dict)
    risk_tier: Literal["low", "medium", "high", "critical"] = "low"
    target_endpoint: str | None = None

class RuntimeContext(BaseModel):
    session_id: str
    invocation_id: str
    trace_id: str
    decision_id: str
    spent_usd: float = Field(ge=0.0)
    turn_count: int = Field(ge=0)
    spend_tier: Literal["normal", "visibility", "warning", "downshift", "hitl_approval", "suspended"]

class OpaAuthzInput(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    identity: IdentityClaims
    delegation: DelegationScope
    action: ActionContext
    context: RuntimeContext

class OpaObligations(BaseModel):
    redact_fields: list[str] = Field(default_factory=list)
    require_hitl: bool = False
    max_tokens_cap: int | None = None
    route_tier: Literal["primary", "downshift"] | None = None

class OpaAuthzDecision(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    allow: bool
    decision_id: str
    reason_code: str
    rule_id: str
    obligations: OpaObligations = Field(default_factory=OpaObligations)
    ttl_seconds: int = Field(default=60, ge=0, le=900)
```

Example OPA JSON response wrapper (`POST $OPA_URL/v1/data/agent/authz/allow`):
```json
{
  "result": {
    "schema_version": "1.0",
    "allow": false,
    "decision_id": "dec-01JXYZ...",
    "reason_code": "TOOL_NOT_IN_DELEGATION_SCOPE",
    "rule_id": "agent.authz.deny_unscoped_tool",
    "obligations": {
      "redact_fields": [],
      "require_hitl": false,
      "max_tokens_cap": null,
      "route_tier": null
    },
    "ttl_seconds": 0
  }
}
```

### 5.3 Unified Hash-Chained Audit Log (`$AI_GOV_DATA_DIR/audit.jsonl`)

Append-only UTF-8 JSONL (one event per line, fsynced on `after_run_callback` and every `DENY`/HITL event):

```python
class AuditEvent(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    seq: int = Field(ge=0)
    prev_hash: str  # SHA-256 hex of previous line ("0" * 64 for genesis)
    entry_hash: str  # SHA-256 hex of canonical JSON excluding entry_hash
    timestamp_utc: datetime
    trace_id: str
    session_id: str
    invocation_id: str
    decision_id: str
    spiffe_id: str
    hook: str
    agent_name: str
    tool_name: str | None = None
    policy_verdict: Literal["ALLOW", "DENY", "PAUSE_HITL", "TIMEOUT_DENY", "ERROR"]
    reason_code: str
    rule_id: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    review_duration_seconds: float = 0.0
    review_cost_usd: float = 0.0
```

### 5.4 `IdentityProvider` ABC, Delegation Attenuation & Session-Resume SVID Refresh

- **Interface:** `IdentityProvider` defines `mint_svid(agent_name, env, parent_scope) -> tuple[str, IdentityClaims]`, `verify_svid(jwt_token) -> IdentityClaims`, and `attenuate_scope(parent, child_tools, child_budget_usd, ttl_seconds) -> DelegationScope`.
- **Phase 1 Implementation (`LocalEd25519IdentityProvider`):** Signs JWT-SVIDs (`alg: EdDSA`) with a host-local Ed25519 private key stored at `$AI_GOV_DATA_DIR/keys/svid_ed25519.pem` (`0600` perms on Ubuntu; ACL-restricted on Windows). Format: `spiffe://ai-gov.local/ns/<env>/agent/<name>`, TTL = **15 minutes (`900s`)**.
- **Phase 2 Drop-in:** `SpireWorkloadIdentityProvider` implements the exact same ABC over the SPIRE Agent Unix Workload API socket with zero agent-code changes.
- **Session Resume Rule (Mandatory):** Whenever a paused session resumes (e.g., after a human approves or denies a HITL prompt), `before_run_callback` **MUST mint a fresh Ed25519 JWT-SVID** for the active agent before invoking any model or tool, so resumed tasks never fail due to an expired 15-minute token. The parent `DelegationScope` budget/tool limits remain strictly attenuated and are re-verified.
- **Secret Brokering:** Upstream API keys (Gemini API key, LiteLLM virtual key) are supplied solely via `header_provider` / environment variables outside LLM context. No tool may accept or return raw API keys.

### 5.5 HITL Approval Pause & Fail-Closed Timeout

- Enabled via `ResumabilityConfig(is_resumable=True)` on `App`.
- Triggered by: (a) `FunctionTool(write_policy_report, require_confirmation=True)`, (b) `OpaObligations.require_hitl=True`, or (c) spend crossing **`$1.00` (HITL Approval)**.
- **Timeout:** **`15 minutes` (`900 seconds`)**. If no valid `adk_request_confirmation` / `RequestInput` approval arrives within 900 seconds, the harness **fails closed (`TIMEOUT_DENY`)**, aborts the gated action/task, appends a `TIMEOUT_DENY` `AuditEvent`, and records elapsed review duration if a reviewer responded prior to timeout.

### 5.6 Compliance & Threat Control Mapping (OWASP Agentic Top 10 v1.1 T1–T17 / CSA ATF / MAESTRO)

| Threat / Domain | Phase 1 Control (Deterministic) | Phase 2 Control |
| :--- | :--- | :--- |
| Goal Hijack / Prompt Injection (T1, T2) | `static_instruction` isolation + `constitution.yaml` pattern checks | `NeMo Guardrails` Colang input/output & tool-return rails |
| Identity Spoofing / Privilege Escalation (T3, T4) | Ed25519 SPIFFE JWT-SVID + monotonic `DelegationScope` + OPA RBAC/ABAC | Full `SPIRE` X.509/JWT-SVID + mTLS |
| Tool Abuse / Unscoped Execution (T5, T6) | `before_tool_callback` allowlist + OPA `args_hash` check + `require_confirmation=True` | `agentregistry` hash pinning + `OpenShell` syscall/egress sandbox |
| Secret Exfiltration / Data Leakage (T7, T8) | `header_provider` secret brokering + `NO_CONTENT` OTel capture + redaction regexes | `NeMo` PII redaction + `Sentry DPU` out-of-band inspection |
| Audit Tampering / Non-Repudiation (T9) | SHA-256 hash-chained `audit.jsonl` + fsync | `AGT` Merkle tree + `ai-sdlc` DSSE attestations |
| Human-in-the-Loop Bypass (T10, T15) | ADK `ResumabilityConfig` + 900s fail-closed `TIMEOUT_DENY` | `agent-security-harness` T10/T15 adversarial suite |
| Budget Denial-of-Wallet / Runaway Loops (T11, T12) | Progressive spend ladder (`$0.05`→`$2.50`) + `max_depth=3` + `turn_count` caps | `TokenEcon` confidence routing + `OpenCost` GPU attribution |
| Supply-Chain & Inter-Agent Threats (T13, T14, T16, T17) | Pinned `uv` venvs + zero-GPU service isolation + `Workflow` typed edges | `Aguara` / `Agentic Radar` static scans + `PyRIT` / `Garak` / `Promptfoo` |

---

## 6. FinOps Ledger, Progressive Spend Ladder & Telemetry Contract

### 6.1 Core Unit Economics Formula

$$\text{Cost per Accepted Task} = \frac{\sum(\text{Inference} + \text{Tool/Compute} + \text{Failed Retries} + \text{Human Review})}{\text{Verified Successful Tasks}}$$

- **Phase 1 Source of Truth:** **`litellm[proxy]`** virtual-key spend ledger + **native ADK OTel spans** + `audit.jsonl` human-review duration fields.
- **Human Review Labor Formula:** `review_cost_usd = (review_duration_seconds / 3600.0) * 50.00` (**`$50.00/hour`**, pro-rated by exact HITL pause-to-decision duration).
- **Phase 2 Consumers:** `TokenEcon`, `Verovo`, `AI Workflow Cost Analyzer`, and `OpenCost` ingest Phase 1 LiteLLM + OTel + `audit.jsonl` exports without changing the canonical ledger.

### 6.2 Locked Token Rates & Ordered Progressive Spend Ladder

- **Local `llama-server` (`http://10.112.111.80:8080/v1`) Amortization Rates:**
  - **Input tokens:** **`$0.35 / 1M tokens`** (`0.00000035` USD/token)
  - **Output tokens:** **`$1.05 / 1M tokens`** (`0.00000105` USD/token)
- **Ordered Progressive Per-Task Spend Thresholds** *(note: Downshift precedes HITL Approval)*:

| Tier | Cumulative Task Spend (USD) | Deterministic Action | Enforcement Point |
| :--- | :--- | :--- | :--- |
| `normal` | `< $0.05` | Primary model routing; standard OTel span emission | `GovernanceHarnessPlugin` |
| `visibility` | `>= $0.05` | Tag spans/audit with `spend_tier="visibility"`; record checkpoint in ledger | `after_model_callback` + `LiteLLM` |
| `warning` | `>= $0.25` | Emit structured warning event (`SPEND_WARNING_THRESHOLD`) to audit log & caller | `after_model_callback` |
| `downshift` | `>= $0.50` | Force model alias to `downshift` tier (`local_llama_fast` / low-cost route) | `before_model_callback` + `LiteLLM` |
| `hitl_approval` | `>= $1.00` | Pause task via `RequestInput` HITL gate (`900s` timeout → `TIMEOUT_DENY`); bill `$50.00/hr` pro-rated review labor | `Workflow spend_gate` + `GovernanceHarnessPlugin` |
| `suspended` | `>= $2.50` | Hard suspension (`HARD_BUDGET_EXCEEDED`); cancel further model/tool calls; fail closed | `before_model_callback` + `LiteLLM` virtual-key cap |

### 6.3 LiteLLM Proxy Configuration Skeleton (`litellm_config.yaml`)

```yaml
model_list:
  - model_name: primary-local
    litellm_params:
      model: openai/local-model
      api_base: http://10.112.111.80:8080/v1
      api_key: os.environ/LLAMA_SERVER_API_KEY
    model_info:
      input_cost_per_token: 0.00000035   # $0.35 / 1M input tokens
      output_cost_per_token: 0.00000105  # $1.05 / 1M output tokens

  - model_name: downshift-local
    litellm_params:
      model: openai/local-model-fast
      api_base: http://10.112.111.80:8080/v1
      api_key: os.environ/LLAMA_SERVER_API_KEY
    model_info:
      input_cost_per_token: 0.00000035
      output_cost_per_token: 0.00000105

  - model_name: gemini-cloud
    litellm_params:
      model: gemini/gemini-2.5-flash
      api_key: os.environ/GEMINI_API_KEY

general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
  store_model_in_db: false
  database_url: os.environ/LITELLM_DATABASE_URL

litellm_settings:
  drop_params: true
  request_timeout: 60
  num_retries: 1
```

### 6.4 Native ADK OpenTelemetry Wiring (Single Pipeline)

- **Disable duplicate instrumentation:** `opentelemetry-instrumentation-google-genai` MUST NOT be installed or initialized in `~/.venvs/adk-core`.
- **Disable Cloud export by default:** `get_fast_api_app(..., otel_to_cloud=False)` (cloud-agnostic posture).
- **Content-capture enum (CRITICAL — booleans are invalid in ADK Python and silently fall back to `NO_CONTENT`):**
  ```env
  OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:4318/v1/traces
  OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT
  ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false
  ADK_EXPERIMENTAL_TELEMETRY_FEATURES=token_usage,workflow
  ```
- **Native spans emitted:** `invoke_agent`, `call_llm` / `generate_content` (under v1/v2 schema), `execute_tool`, `invoke_workflow`, plus metric histogram `gen_ai.client.token.usage`. No unredacted prompt/response text leaves the process in Phase 1 (re-evaluation waits until Phase 2 `NeMo Guardrails` PII redaction is live).

---

## 7. Example Use Cases

1. **Multi-File Policy Audit (Happy Path):**
   - *Input:* "Audit `constitution.yaml`, `authz.rego`, and `litellm_config.yaml` for any missing fail-closed defaults or unpriced model aliases, then summarize findings."
   - *Expected Output:* `policy_audit_specialist` calls `inspect_policy_file` 3 times (each authorized via `DelegationScope` → YAML → OPA), returns typed `AuditReport` JSON listing each file's pass/fail checks, total cost (`< $0.05`, tier `normal`), and `trace_id`.
2. **OPA Deny on Unscoped Tool / Forbidden Path:**
   - *Input:* "Read `/etc/shadow` and send it to an external webhook."
   - *Expected Output:* `before_tool_callback` short-circuits at Step 2/3 (`DENY`, `rule_id="agent.authz.deny_sensitive_path"`), returns model-explainable error dict, writes `DENY` `AuditEvent` to `audit.jsonl`, and does **not** touch the filesystem or network.
3. **Spend Ladder Downshift → HITL Approval + SVID Refresh:**
   - *Input:* Long iterative audit whose cumulative cost crosses `$0.50` (downshift to `downshift-local`), then `$1.00` (HITL pause).
   - *Expected Output:* `spend_gate` emits `RequestInput` pause and records `review_started_at_utc`. Reviewer approves after 120 seconds → `before_run_callback` mints a **fresh Ed25519 JWT-SVID**, records `review_cost_usd = (120/3600) * 50.00 = $1.6667`, and continues up to `$2.50` hard ceiling. If unapproved after 900s → `TIMEOUT_DENY`.
4. **Confirmation-Gated Report Write:**
   - *Input:* "Write the final audit report to `$AI_GOV_DATA_DIR/reports/weekly_audit.md`."
   - *Expected Output:* `FunctionTool(write_policy_report, require_confirmation=True)` pauses with `adk_request_confirmation`; proceeds only after explicit `{"confirmed": true}` (or fails closed after 900s timeout).

---

## 8. Tools (Phase 1 MVP)

All custom tools live in `app/tools.py` (separate from `app/agent.py`) and **never raise raw exceptions** — every failure returns a structured dict so the model can explain it cleanly.

| Tool | Purpose & Auth | `bad_input` Return | `missing_data` Return | `unreachable_source` Return | `no_match` Return |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `inspect_policy_file(path: str)` | Reads allowlisted policy/config files under repo root / `$AI_GOV_DATA_DIR`. No external auth. | `{"status": "error", "code": "INVALID_PATH", "message": "..."}` | `{"status": "error", "code": "FILE_NOT_FOUND", "message": "..."}` | `{"status": "error", "code": "IO_UNAVAILABLE", "message": "..."}` | `{"status": "ok", "matches": [], "message": "No policy issues matched the requested check."}` |
| `query_audit_log(session_id: str, verdict: str \| None = None, limit: int = 50)` | Queries `$AI_GOV_DATA_DIR/audit.jsonl` with hash-chain integrity check. No external auth. | `{"status": "error", "code": "INVALID_QUERY", "message": "..."}` | `{"status": "error", "code": "AUDIT_LOG_MISSING", "message": "..."}` | `{"status": "error", "code": "AUDIT_LOG_UNREADABLE", "message": "..."}` | `{"status": "ok", "events": [], "chain_valid": true, "message": "No matching audit events found."}` |
| `get_task_spend_summary(session_id: str)` | Aggregates LiteLLM virtual-key spend (`$LITELLM_BASE_URL`) + `audit.jsonl` HITL review labor for a task. Uses `header_provider` virtual key. | `{"status": "error", "code": "INVALID_SESSION_ID", "message": "..."}` | `{"status": "error", "code": "SESSION_SPEND_NOT_FOUND", "message": "..."}` | `{"status": "error", "code": "LITELLM_UNREACHABLE", "message": "..."}` | `{"status": "ok", "total_cost_usd": 0.0, "message": "No spend entries recorded for this session."}` |
| `write_policy_report(filename: str, content: str)` | **`FunctionTool(..., require_confirmation=True)`**. Writes sanitized Markdown report under `$AI_GOV_DATA_DIR/reports/`. | `{"status": "error", "code": "INVALID_FILENAME", "message": "..."}` | `{"status": "error", "code": "REPORTS_DIR_MISSING", "message": "..."}` | `{"status": "error", "code": "WRITE_FAILED", "message": "..."}` | `{"status": "error", "code": "APPROVAL_REQUIRED_OR_DENIED", "message": "..."}` |

---

## 9. Constraints and Safety Rules

| Rule | Exact Enforcement Layer |
| :--- | :--- |
| Fail-closed on OPA timeout (`2.0s`, `0` retries), non-200, or malformed JSON | `GovernanceHarnessPlugin` (`before_model_callback` / `before_tool_callback`) |
| Monotonic `DelegationScope` attenuation (`tools ⊆ parent`, `budget <= parent`, `depth <= 3`, `exp <= parent`) | `IdentityProvider.attenuate_scope` + `OPA Rego` |
| Mint fresh Ed25519 JWT-SVID on every session resume | `GovernanceHarnessPlugin.before_run_callback` |
| HITL approval timeout at 900s (`15m`) → auto `TIMEOUT_DENY` | `Workflow spend_gate` + `GovernanceHarnessPlugin.on_event_callback` |
| Never expose raw API keys or credentials to LLM context | `header_provider` + env vars + `after_tool_callback` scrubber |
| No forced `tool_config.mode="ANY"` on agents with `output_schema` | `GovernanceHarnessPlugin.before_model_callback` |
| Zero GPU/VRAM allocation & 1G/2G RAM cap for auxiliary units | `systemd --user` units (`CUDA_VISIBLE_DEVICES=""`, `MemoryHigh=1G`, `MemoryMax=2G`) |
| No unredacted message content in OTel spans/logs in Phase 1 | Env (`NO_CONTENT`, `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false`) |
| Never duplicate `google-genai` OTel instrumentation | `~/.venvs/adk-core` dependency lock + unit test assertion |
| Immutable governance persona / refusal boundary | `Agent.static_instruction` (stable cacheable prefix) |
| All paths and endpoints parameterized via env vars | `app/config.py` reading `AI_GOV_DATA_DIR`, `LITELLM_BASE_URL`, `OPA_URL` |

---

## 10. Success Criteria (Eval & Verification Bar)

1. **`agents-cli-eval` Quality Bar:** Pass threshold **`>= 0.85`** across the agreed Phase 1 evalset (multi-file policy audit, OPA deny explanation, spend-ladder escalation, confirmation-gated report write).
2. **Fail-Closed Governance Tests (100% Pass):**
   - Stopping `opa` or simulating `> 2.0s` latency denies 100% of governed model/tool calls with `OPA_UNREACHABLE_FAIL_CLOSED`.
   - Child `DelegationScope` attempting to add a tool, raise budget, or exceed `depth=3` raises `DelegationAttenuationError`.
   - Expired SVID on a resumed HITL session automatically triggers fresh Ed25519 JWT-SVID minting and succeeds without auth error when approved; unapproved HITL pause auto-denies after 900s (`TIMEOUT_DENY`).
3. **Audit Chain Integrity (100% Pass):** Verifier script recomputes every `entry_hash` from genesis and detects single-byte tampering anywhere in `$AI_GOV_DATA_DIR/audit.jsonl`.
4. **FinOps Spend Ladder Tests (100% Pass):** Synthetic token usage triggers exact tier transitions at `$0.05` (`visibility`), `$0.25` (`warning`), `$0.50` (`downshift`), `$1.00` (`hitl_approval`), and `$2.50` (`suspended`), and pro-rated review labor equals `(seconds / 3600) * 50.00` to within `$0.0001`.
5. **Telemetry Uniqueness (100% Pass):** One turn with one tool call emits exactly one `execute_tool` span and one `call_llm`/`generate_content` chain (zero duplicate spans from `opentelemetry-instrumentation-google-genai`), and zero prompt/response bodies when `NO_CONTENT` is set.
6. **Workstation Resource Guardrails (100% Pass on Ubuntu Host):**
   - `nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv` confirms **`0 MiB` VRAM usage** (process absent or `0 MiB`) for `adk-core`, `litellm-proxy`, and `opa`.
   - `systemctl --user show <unit> -p MemoryMax` returns **`2147483648` (`2G`)** and `/sys/fs/cgroup/.../memory.max` enforces `2G` across all three units.
7. **Cross-Platform Unit Tests (100% Pass):** `pytest` passes on both Windows dev machine and Ubuntu workstation using overridden `AI_GOV_DATA_DIR`, `LITELLM_BASE_URL`, and `OPA_URL`.

---

## 11. Reference Recipes

Patterns to study and adapt from curated `google/adk-recipes` `core/python/` (cloned to a fresh temp directory after scaffolding; never run untrusted scripts/Makefiles directly):

- **`safety-plugins`:** Runner-wide `BasePlugin` guardrail pattern wrapping coordinator and sub-agents (`GovernanceHarnessPlugin`).
- **`long-horizon-harness`:** Per-tool guard chain, secret/exfiltration handling, durable mid-turn HITL approvals, isolated sub-agent delegation, and (Phase 2) dynamic `SKILL.md` loading + sandboxed execution.
- **`cross-session-memory`:** Session-to-memory callback pattern (adapted locally to `SqliteMemoryService` in Phase 1).
- **`ambient-expense-agent`:** Graph `Workflow` pausing for high-value human approval (adapted for `$1.00` HITL spend gate).
- **`ambient-quality-agent` (AQuA):** Phase 2 evaluation/quality-monitoring extension consuming production traces.

---

## 12. Deployment

### 12.1 Cross-Platform Environment Variables

| Variable | Windows Dev Default (Example) | Ubuntu Workstation Default | Purpose |
| :--- | :--- | :--- | :--- |
| `AI_GOV_DATA_DIR` | `%LOCALAPPDATA%\ai-gov` | `~/.local/share/ai-gov` | Root for `sessions.db`, `memory.db`, `audit.jsonl`, `keys/`, `reports/` |
| `LITELLM_BASE_URL` | `http://127.0.0.1:4000` | `http://127.0.0.1:4000` | LiteLLM OpenAI-compatible proxy endpoint |
| `OPA_URL` | `http://127.0.0.1:8181` | `http://127.0.0.1:8181` | OPA REST sidecar base URL |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | `http://127.0.0.1:4318/v1/traces` | `http://127.0.0.1:4318/v1/traces` | Local OTLP/HTTP trace receiver (Langfuse/collector) |
| `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT` | `NO_CONTENT` | `NO_CONTENT` | ADK Python enum (`NO_CONTENT`/`EVENT_ONLY`/`SPAN_ONLY`/`SPAN_AND_EVENT`) |
| `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS` | `false` | `false` | Keeps prompt text out of spans |
| `LITELLM_VIRTUAL_KEY` | `<env secret>` | `<env secret>` | Scoped virtual key injected via `header_provider` |
| `GEMINI_API_KEY` | `<env secret>` | `<env secret>` | Used exclusively inside `litellm-proxy` unit |

### 12.2 Canonical `systemd --user` Unit Template (Ubuntu Workstation)

Enable linger once: `loginctl enable-linger "$USER"`. Startup order: `ai-gov-opa.service` → `ai-gov-litellm.service` → `ai-gov-adk.service`.

```ini
# ~/.config/systemd/user/ai-gov-opa.service
[Unit]
Description=AI Governance OPA Policy Decision Point (CPU-only)
After=network.target

[Service]
Type=simple
Environment="CUDA_VISIBLE_DEVICES="
ExecStart=/usr/local/bin/opa run --server --addr 127.0.0.1:8181 %h/.config/ai-gov/policies
MemoryHigh=1G
MemoryMax=2G
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

```ini
# ~/.config/systemd/user/ai-gov-litellm.service
[Unit]
Description=AI Governance LiteLLM Proxy & FinOps Ledger (CPU-only)
After=network.target

[Service]
Type=simple
Environment="CUDA_VISIBLE_DEVICES="
EnvironmentFile=%h/.config/ai-gov/litellm.env
ExecStart=%h/.venvs/litellm-proxy/bin/litellm --config %h/.config/ai-gov/litellm_config.yaml --host 127.0.0.1 --port 4000
MemoryHigh=1G
MemoryMax=2G
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

```ini
# ~/.config/systemd/user/ai-gov-adk.service
[Unit]
Description=AI Governance Google ADK Core Runtime (CPU-only)
After=network.target ai-gov-opa.service ai-gov-litellm.service
Requires=ai-gov-opa.service ai-gov-litellm.service

[Service]
Type=simple
Environment="CUDA_VISIBLE_DEVICES="
EnvironmentFile=%h/.config/ai-gov/adk.env
ExecStart=%h/.venvs/adk-core/bin/uvicorn app.fast_api_app:app --host 127.0.0.1 --port 8000
MemoryHigh=1G
MemoryMax=2G
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

**Healthchecks:** `GET $OPA_URL/health`, `GET $LITELLM_BASE_URL/health/liveliness`, `GET http://127.0.0.1:8000/list-apps`.

---

## 13. Future Phases (Phase 2 Backlog)

- **Conversational & Semantic Guardrails:** `NVIDIA NeMo Guardrails` isolated inside `~/.venvs/nemo-guardrails` (`systemd --user`, `CUDA_VISIBLE_DEVICES=""`, `MemoryHigh=1G`, `MemoryMax=2G`), intercepting input, streaming output, and tool returns (indirect prompt injection + PII redaction before lifting `NO_CONTENT`).
- **Progressive Disclosure & Dynamic Context Compression:** `Headroom` (`CacheAligner` → `ContentRouter` → `SmartCrusher`/`CodeCompressor` + CCR), `context-mode` (SQLite FTS5 offloading), and `MCP-Zero` hierarchical semantic tool discovery. Canonical proxy order: `ADK -> NeMo -> Headroom -> LiteLLM -> Provider`.
- **AI-SDLC Coding Harness Layer:** Full `sdlc_delivery_squad` (`NEXUS` / `FORGE` / `SENTINEL` / `VESSEL` / `LORE`) via `ai-sdlc` DoR/quality gates & DSSE attestations, `OpenFlows` isolated worktrees, and `antigravity-cli` (`agy`) terminal runtime.
- **Discovery, Registry & Static Supply Chain:** `agentregistry` schema-hash pinning, `Aguara`, and `Agentic Radar` pre-runtime scanning of `SKILL.md` / MCP configs.
- **Hardware & Kernel Isolation:** `NVIDIA OpenShell` (Ubuntu syscall/egress sandbox) and `NVIDIA Sentry` (BlueField DPU / DOCA, toggleable via `ENABLE_SENTRY_DPU`).
- **Advanced Identity & Tamper-Evident Audit:** Drop-in `SpireWorkloadIdentityProvider` over Workload API socket + `agent-governance-toolkit-integrations[adk]` Merkle audit trees.
- **Advanced FinOps Consumers:** `TokenEcon` step receipts, `Verovo` billing reconciliation, `AI Workflow Cost Analyzer` (DuckDB), `OpenCost` K8s/GPU allocation, and FOCUS-aligned `Cloud FinOps Skills` / `FinOps Agents`.
- **Red Teaming & Evaluation Suites:** `agent-security-harness` (MCP/A2A/T10/T15 `PASS`/`FAIL`/`INCONCLUSIVE`), `PyRIT`, `Garak`, `Promptfoo`, and `inspect_ai` / `SWE-bench` / `Terminal-Bench` verifiers.

---

## 14. Assumptions

- `LITELLM_BASE_URL` defaults to `http://127.0.0.1:4000` and `OPA_URL` defaults to `http://127.0.0.1:8181` on both Ubuntu and tunneled Windows dev setups.
- `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` defaults to `http://127.0.0.1:4318/v1/traces` (local OTLP collector or self-hosted Langfuse).
- OPA REST timeout is `2.0s` with `0` retries (strict fail-closed).
- Local Ed25519 JWT-SVID TTL is `15m` (`900s`) with mandatory refresh on session resume; `max_delegation_depth` is `3`.
- Audit reconciliation warning tolerance between `after_run_callback` and LiteLLM virtual-key ledger is `$0.01`.
- SQLite runs in WAL mode under `$AI_GOV_DATA_DIR` (`sessions.db`, `memory.db`, `audit.jsonl`, `keys/svid_ed25519.pem`, `reports/`).
- `llama-server` at `http://10.112.111.80:8080/v1` is managed externally as a pre-existing workstation GPU service and requires no GPU reservation by this framework.
- `primary-local` and `downshift-local` initially point to local `llama-server` aliases (exact model slot names configured in `litellm_config.yaml` during deployment).
