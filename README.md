# Agent Governance & Security Harness (v0.2.0-phase2)

Cloud-agnostic, spec-driven **AI Agent Governance, Security, SDLC & FinOps Base Framework** built on **Google ADK (Python 2.11+)** following the harness principle: *Agent = Model + Harness* (the model reasons; deterministic harness code enforces policy, identity, budgets, state, safety, and telemetry).

The authoritative design specification is [agents-cli-spec.md](./agents-cli-spec.md). The original audit baseline is retained in [draft.agents-cli-spec.md](./draft.agents-cli-spec.md). Phase 2 development prompts are archived in [PHASE2_ROADMAP.md](./PHASE2_ROADMAP.md).

**Status:** Phase 1 and Phase 2 Waves 1–4 are complete and consolidated on `main` (tag [`v0.2.0-phase2`](https://github.com/agent-trust-foundry/agent-governance-security-harness/releases/tag/v0.2.0-phase2)). 131 unit/integration tests pass cross-platform (Windows & Ubuntu, including Track B Linux `bwrap` kernel isolation).

## Phase 1 Architecture

- **ADK Core Runtime (`app/`):** Top-level ADK 2.11 graph `Workflow` (`governance_orchestrator`) orchestrating a task-mode `policy_audit_specialist` (`output_schema=AuditReport`, `max_llm_calls=6`) inside a resumable `App(name="app")` backed by SQLite WAL session/memory storage (`AI_GOV_DATA_DIR`).
- **Deterministic Harness (`app/plugin.py`):** Runner-wide `GovernanceHarnessPlugin(BasePlugin)` implementing all 10 ADK 2.11 lifecycle hooks (`tool_args` / `result` signatures) with a 3-step fail-closed logical-AND chain:
  1. Local `DelegationScope` & budget check (monotonic attenuation, `max_depth=3`).
  2. Native `PyYAML` constitution & secret-redaction check (`policies/constitution.yaml`).
  3. **OPA** REST sidecar (`POST $OPA_URL/v1/data/agent/authz/allow`, `2.0s` timeout, `0` retries, fail-closed).
- **Identity (`app/identity.py`):** Pluggable `IdentityProvider` ABC backed in Phase 1 by local Ed25519-signed SPIFFE-formatted JWT-SVIDs (`spiffe://ai-gov.local/ns/<env>/agent/<name>`, 15m TTL) with mandatory fresh SVID minting on session resume.
- **Tamper-Evident Audit (`app/audit.py`):** Append-only SHA-256 hash-chained `audit.jsonl` with fsync and `verify_audit_chain`.
- **FinOps Ledger & Spend Ladder (`config/litellm_config.yaml`):** Both local `llama-server` (`http://10.112.111.80:8080/v1`, `$0.35 / 1M` input, `$1.05 / 1M` output) and Gemini API route through `litellm[proxy]`.
  - Progressive per-task thresholds: **Visibility (`$0.05`) → Warning (`$0.25`) → Downshift (`$0.50`) → HITL Approval (`$1.00`, `900s` timeout → `TIMEOUT_DENY`, `$50.00/hr` pro-rated labor) → Hard Suspension (`$2.50`)**.
- **Single Telemetry Path:** Native ADK OTel only (`otel_to_cloud=False`, `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT`). Duplicate `opentelemetry-instrumentation-google-genai` is intentionally excluded.

## Phase 2 Components (Waves 1–4, consolidated)

### Wave 1 — Guardrails & Context Engineering
- **NeMo Guardrails sidecar (`app/context_pipeline.py`, `config/nemo/`):** Rail checks routed through the LiteLLM `downshift-local` route so the sidecar claims `0` VRAM; managed by `deploy/systemd/ai-gov-nemo.service`.
- **Headroom compression:** Deterministic context-window compaction pipeline ahead of LLM calls.
- **Context-mode FTS5 (`app/context_pipeline.py`):** SQLite FTS5 retrieval memory with hash-verified entries.
- **MCP-Zero (`app/mcp_router.py`):** Hierarchical semantic tool discovery — tools are surfaced on demand instead of preloaded, cutting prompt-token overhead.

### Wave 2 — Kernel Sandboxing, Sentry DPU & Supply Chain
- **OpenShell sandbox (`app/sandbox.py`):** High-risk tool execution wrapped in Linux user namespaces (`bwrap`: read-only mounts, tmpfs scratch, default-deny network egress, dropped capabilities); clean mock/fallback on Windows. All failures return structured error dicts — never run bare.
- **Conditional BlueField-4 Sentry DPU:** Fully optional (`ENABLE_SENTRY_DPU`, default `"auto"`). `detect_bluefield4_hardware()` probes PCIe/sysfs markers; `SentryDpuInspector` stays disabled on standard workstations. Setup script auto-detects hardware or honors `--enable-sentry`.
- **Registry pinning (`app/registry.py`):** MCP/A2A agents/tools bind only when SHA-256 schema/tool digests match the signed manifest; any drift fails closed with `TOOL_HASH_MISMATCH`.
- **Static supply-chain scanner (`scripts/scan_supply_chain.py`):** Aguara + Agentic Radar rules against `policies/`, `SKILL.md`, and MCP configs, run pre-runtime.

### Wave 3 — Production Identity, Merkle Audit & FinOps Consumers
- **SPIRE workload identity (`app/identity_spire.py`):** Drop-in `SpireWorkloadIdentityProvider` over the SPIRE Agent Workload API (`SPIFFE_ENDPOINT_SOCKET`); JWT-SVIDs verified against the trust-bundle JWKS, X.509-SVID chains against trust roots, fail-closed. Pluggable client for Windows dev/test.
- **Merkle audit & DSSE attestations (`app/merkle_audit.py`):** RFC6962-style trees over `audit.jsonl` entry hashes with inclusion-proof verification, AGT checkpoints, and `ai-sdlc` DSSE (in-toto style) Ed25519-signed envelopes.
- **Offline FinOps consumers (`app/finops_consumers.py`, `scripts/finops_report.py`):** LiteLLM + OTel + audit reconciliation exporters — TokenEcon step receipts, Verovo cost-per-accepted-task billing, AI Workflow Cost Analyzer (DuckDB), and OpenCost GPU attribution tags. No network calls.

### Wave 4 — SDLC Delivery Squad & Adversarial Red-Teaming
- **SDLC delivery squad (`app/sdlc_squad.py`):** Five-role delivery workflow — **NEXUS** (architect/DoR gate) → **FORGE** (isolated Git-worktree coder) → **SENTINEL** (security/policy reviewer) → **VESSEL** (release/DSSE packager) → **LORE** (runbook/memory updater) — as a real ADK 2.11 graph (`create_sdlc_delivery_squad()`) plus a headless `SdlcDeliveryPipeline` for offline tests, all governed by `GovernanceHarnessPlugin` and monotonic `DelegationScope`.
- **OWASP red-team harness (`evals/redteam_owasp_t1_t17.json`, `scripts/run_redteam.py`):** Adversarial benchmark over OWASP Agentic Top 10 v1.1 (T1–T17) incl. MCP/A2A wire-protocol spoofing, with `PASS`/`FAIL`/`INCONCLUSIVE` results, PyRIT / Garak / Promptfoo adapters, and a strict **$2.50** per-run spend cap.

## Verified Track B Outcome Benchmarks (`2026-12-29-143658`)

Full-fidelity Linux Track B benchmark results (`linux_bwrap` kernel isolation + live OPA `v1.0` + LiteLLM + dual-A6000 `llama-server`) are sealed with Ed25519 DSSE envelopes and committed at [`results/2026-12-29-143658/RUN.md`](https://github.com):

| Benchmark Outcome | Verified Result | Signed / Committed Artifact |
|---|---|---|
| **Full Test Suite** | **131 / 131 passed** (`rc=0`) | [`pytest.txt`](https://github.com) |
| **OWASP T1–T17 Red-Team (`pass@1` / `pass^5`)** | **`pass@1 = 1.000`**, **`pass^5 = True`** (6 runs) | [`redteam-summary.json`](https://github.com) |
| **Kernel Sandbox Overhead (`linux_bwrap`, `n=200`)** | **`p50 = 18.300 ms`**, **`p95 = 20.200 ms`** (`kernel_isolation=True`) | [`enforcement-latency.json`](https://github.com) |
| **Egress & Containment Escapes** | **`0 / 3` escapes (`blocked = 3`)** | [`egress-containment.json`](https://github.com) |
| **SPIFFE/SVID TTL & Delegation Depth Ceiling** | `899.600s` / `900s` TTL; `depth4_refused=True` (`max_depth=3`) | [`identity-probes.json`](https://github.com) |
| **MCP/A2A Registry Pinning (Fail-Closed Drift)** | **`4 / 4` caught** (`TOOL_HASH_MISMATCH`) | [`registry-probes.json`](https://github.com) |
| **Tamper-Evident Audit & RFC6962 Merkle Proofs** | **`tampered_detected=True`**, Merkle `size=25` verified | [`merkle-inclusion.json`](https://github.com) |
| **FinOps Reconciliation & Supply-Chain Scan** | Reconciled (`exit=0`) & Clean (`exit=0`) | [`finops-bundle.json`](https://github.com) · [`supply-chain-scan.json`](https://github.com) |
| **DSSE Run Seal (`run-manifest.json`)** | **`verified=True`** (`key_id=d339a838...`) | [`benchmark-seal.json`](https://github.com) · [`keys/benchmark-seal.pub.pem`](https://github.com) |

## Repository Layout

```text
app/               ADK 2.11 runtime: orchestrator, harness plugin, tools, schemas
  agent.py            governance_orchestrator + policy_audit_specialist graph
  plugin.py           GovernanceHarnessPlugin (10 lifecycle hooks, fail-closed)
  sandbox.py          OpenShell bwrap sandbox + conditional Sentry DPU inspector
  registry.py         SHA-256-pinned MCP/A2A agent registry client
  context_pipeline.py NeMo Guardrails client, Headroom, context-mode FTS5
  mcp_router.py       MCP-Zero hierarchical semantic tool discovery
  identity_spire.py   SPIRE Workload API identity provider
  merkle_audit.py     Merkle audit trees, AGT checkpoints, DSSE envelopes
  finops_consumers.py Offline FinOps exporters (TokenEcon, Verovo, OpenCost, DuckDB)
  sdlc_squad.py       NEXUS/FORGE/SENTINEL/VESSEL/LORE delivery workflow
  fast_api_app.py     FastAPI serving entrypoint for the ADK runtime
config/            LiteLLM routes (primary-local, downshift-local, gemini-cloud), NeMo rails
deploy/            systemd --user units (CPU-only) and OpenShell sandbox policy
evals/             agents-cli eval dataset (0.85 pass) + OWASP T1–T17 red-team dataset
openspec/          OpenSpec project configuration
policies/          Rego v1.0 authz policy and YAML constitution
scripts/           setup_ubuntu.sh, scan_supply_chain.py, run_redteam.py, finops_report.py, run_benchmark.py
tests/             131 pytest unit & integration tests (Windows & Ubuntu, waves 1–4 + benchmark driver)
```

## Quickstart

### Local Development / Unit Tests (Windows or Ubuntu)

```bash
python -m pytest -v
opa check --strict policies
```

All local storage paths and endpoints are parameterized via `AI_GOV_DATA_DIR`, `LITELLM_BASE_URL`, `OPA_URL`, `SPIFFE_ENDPOINT_SOCKET`, and `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`.

### Ubuntu AI Workstation Deployment

```bash
bash scripts/setup_ubuntu.sh             # add --enable-sentry only with BlueField-4 hardware
```

After setup:
1. Replace `REPLACE_ME` secrets in `~/.config/ai-gov/litellm.env` and `~/.config/ai-gov/adk.env`.
2. Confirm `MemoryMax=2147483648` across the four `systemd --user` units (`adk-core`, `litellm-proxy`, `opa`, `nemo`) and `0 MiB` VRAM usage on `nvidia-smi`.
3. Run live evals:
   ```bash
   agents-cli eval run --dataset evals/basic-dataset.json --config evals/eval_config.yaml
   ```

### Red-Team & FinOps Utilities

```bash
python scripts/run_redteam.py                # OWASP T1–T17 suite, $2.50 hard spend cap
python scripts/scan_supply_chain.py          # static supply-chain scan (Aguara / Agentic Radar rules)
python scripts/finops_report.py              # offline reconciliation: TokenEcon, Verovo, OpenCost
```

## Reference Documents

- [agents-cli-spec.md](./agents-cli-spec.md) — authoritative design spec (Phase 2 = Section 13)
- [PHASE2_ROADMAP.md](./PHASE2_ROADMAP.md) — archived Phase 2 wave-by-wave development prompts
