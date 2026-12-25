# Agent Governance & Security Harness (Phase 1)

Cloud-agnostic, spec-driven **AI Agent Governance, Security, SDLC & FinOps Base Framework** built on **Google ADK (Python 2.11+)** following the harness principle: *Agent = Model + Harness* (the model reasons; deterministic harness code enforces policy, identity, budgets, state, safety, and telemetry).

The authoritative design specification is [agents-cli-spec.md](./agents-cli-spec.md). The original audit baseline is retained in [draft.agents-cli-spec.md](./draft.agents-cli-spec.md).

## Phase 1 Architecture

- **ADK Core Runtime (`app/`):** Top-level ADK 2.11 graph `Workflow` (`governance_orchestrator`) orchestrating a task-mode `policy_audit_specialist` (`output_schema=AuditReport`) inside a resumable `App(name="app")` backed by SQLite WAL session/memory storage (`AI_GOV_DATA_DIR`).
- **Deterministic Harness (`app/plugin.py`):** Runner-wide `GovernanceHarnessPlugin(BasePlugin)` implementing all 10 ADK 2.11 lifecycle hooks (`tool_args` / `result` signatures) with a 3-step fail-closed logical-AND chain:
  1. Local `DelegationScope` & budget check (monotonic attenuation, `max_depth=3`).
  2. Native `PyYAML` constitution & secret-redaction check (`policies/constitution.yaml`).
  3. **OPA** REST sidecar (`POST $OPA_URL/v1/data/agent/authz/allow`, `2.0s` timeout, `0` retries, fail-closed).
- **Identity (`app/identity.py`):** Pluggable `IdentityProvider` ABC backed in Phase 1 by local Ed25519-signed SPIFFE-formatted JWT-SVIDs (`spiffe://ai-gov.local/ns/<env>/agent/<name>`, 15m TTL) with mandatory fresh SVID minting on session resume.
- **Tamper-Evident Audit (`app/audit.py`):** Append-only SHA-256 hash-chained `audit.jsonl` with fsync and `verify_audit_chain`.
- **FinOps Ledger & Spend Ladder (`config/litellm_config.yaml`):** Both local `llama-server` (`http://10.112.111.80:8080/v1`, `$0.35 / 1M` input, `$1.05 / 1M` output) and Gemini API route through `litellm[proxy]`.
  - Progressive per-task thresholds: **Visibility (`$0.05`) → Warning (`$0.25`) → Downshift (`$0.50`) → HITL Approval (`$1.00`, `900s` timeout → `TIMEOUT_DENY`, `$50.00/hr` pro-rated labor) → Hard Suspension (`$2.50`)**.
- **Single Telemetry Path:** Native ADK OTel only (`otel_to_cloud=False`, `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT`). Duplicate `opentelemetry-instrumentation-google-genai` is intentionally excluded.

## Repository Layout

```text
app/               Google ADK Python 2.11 runtime, plugin, tools, schemas, identity, audit
config/            LiteLLM proxy configuration (primary-local, downshift-local, gemini-cloud)
deploy/systemd/    CPU-only systemd --user units (CUDA_VISIBLE_DEVICES="", MemoryHigh=1G, MemoryMax=2G)
evals/             agents-cli eval dataset & config (0.85 pass threshold)
openspec/          OpenSpec project configuration
policies/          Rego v1.0 authz policy and YAML constitution
scripts/           Ubuntu workstation setup script (uv venvs, Prisma generate, linger)
tests/             pytest unit & integration tests (cross-platform Windows & Ubuntu)
```

## Quickstart

### Local Development / Unit Tests (Windows or Ubuntu)

```bash
python -m pytest -v
opa check --strict policies
```

All local storage paths and endpoints are parameterized via `AI_GOV_DATA_DIR`, `LITELLM_BASE_URL`, `OPA_URL`, and `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`.

### Ubuntu AI Workstation Deployment

```bash
bash scripts/setup_ubuntu.sh
```

After setup:
1. Replace `REPLACE_ME` secrets in `~/.config/ai-gov/litellm.env` and `~/.config/ai-gov/adk.env`.
2. Confirm `MemoryMax=2147483648` across all three `systemd --user` units and `0 MiB` VRAM usage on `nvidia-smi` for `adk-core`, `litellm-proxy`, and `opa`.
3. Run live evals:
   ```bash
   agents-cli eval run --dataset evals/basic-dataset.json --config evals/eval_config.yaml
   ```

## Phase 2 Roadmap

See Section 13 of [agents-cli-spec.md](./agents-cli-spec.md) for Phase 2 extensions (`NeMo Guardrails`, `Headroom`, `context-mode`, `MCP-Zero`, `sdlc_delivery_squad` / `ai-sdlc` / `OpenFlows` / `agy`, `NVIDIA OpenShell` & `Sentry DPU`, `SPIRE`, `TokenEcon` / `Verovo` / `OpenCost`, and wire-protocol red teaming).
