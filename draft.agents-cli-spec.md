# Agent Specification: AI Agent Governance, Security, SDLC & FinOps Base Framework

## 1. Goal & Scope
Build a cloud-agnostic, Spec-Driven **AI Agent Governance, Security, SDLC & FinOps Base Framework** on **Google ADK (Python)** following the harness engineering principle (*Agent = Model + Harness*: the model reasons, the harness enforces everything else). The framework unifies deterministic Zero-Trust governance, progressive disclosure & dynamic context compression, durable memory/state, multi-agent role handoffs, hardware/software isolation, spec-driven AI-SDLC coding harnesses, protocol-level red teaming, and outcome-verified Agentic FinOps unit economics.

## 2. Full-Stack Harness, Governance, SDLC & FinOps Architecture
- **Core Runtime:** Google ADK (`adk_python`)
- **Governance & Compliance Baselines:**
  - **CSA Agentic Trust Framework (ATF) & MAESTRO:** Zero-Trust controls across identity, behavior, data, segmentation, and multi-agent threat modeling.
  - **OWASP Agentic Top 10 (v1.1 T1–T17), NIST AI RMF 1.0 & FinOps FOCUS:** Deterministic, fail-closed mitigation controls and standardized cloud/AI cost allocation.
- **AI Governance Harnesses (Runtime Policy, Constitution & Enforcement):**
  - **[aiming-lab/AutoHarness](https://github.com):** Lightweight harness engineering layer (`mode: enhanced` 14-step governance pipeline) providing YAML constitution rules, risk-pattern matching, token budgets, per-call cost attribution, and JSONL audit trails.
  - **[microsoft/agent-governance-toolkit](https://github.com) (AGT):** OS-style security kernel (`agent-governance-toolkit[full]` / `adk-agentmesh`) providing stateless fail-closed `AgentControl` evaluation, monotonic `DelegationScope` attenuation, circuit breakers/kill-switches, and tamper-evident Merkle audit logs.
  - **Open Policy Agent (OPA) + SPIFFE / OAuth 2.0:** Local sidecar/REST Policy Decision Point (`Rego`) enforcing default-deny RBAC/ABAC on tool and A2A calls without exposing raw secrets to the LLM.
- **Conversational & Semantic Guardrails:**
  - **NVIDIA NeMo Guardrails:** Programmable Colang rails intercepting user-to-LLM and LLM-to-user streams for jailbreak detection, indirect prompt injection defense, topical drift control, and PII redaction.
- **AI-SDLC Coding Harness Layer (Spec -> Plan -> Implement -> Cross-Harness Review -> Merge):**
  - **[ai-sdlc-framework/ai-sdlc](https://github.com/ai-sdlc-framework/ai-sdlc):** Declarative SDLC Decision Engine (`Pipeline`, `Decision`, `AgentRole`, `QualityGate`, `AutonomyPolicy`) enforcing Definition-of-Ready (DoR) gates, cross-harness reviewer independence (implementer != reviewer), and DSSE attestations on every code PR.
  - **[The-AgenticFlow/OpenFlows](https://github.com/The-AgenticFlow/OpenFlows):** Self-hosted multi-agent development team (`NEXUS` coordinator -> `FORGE` builder -> `SENTINEL` plan/code reviewer -> `VESSEL` CI/merge -> `LORE` docs) executing inside isolated workspaces with human-in-the-loop escalation traces.
  - **[google-antigravity/antigravity-cli](https://github.com/google-antigravity/antigravity-cli) (`agy`):** Terminal-native coding harness runtime for keyboard-driven, SSH/remote execution, multi-file edits, and bidirectional session export with Antigravity 2.0.
- **Progressive Disclosure & Dynamic Context Compression Harness:**
  - **[headroomlabs-ai/headroom](https://github.com):** Content-aware dynamic compression (`CacheAligner` -> `ContentRouter` -> `SmartCrusher`/`CodeCompressor`) with Cache-Compatible Reversible Compression (`CCR` / `headroom_retrieve`), KV-cache prefix preservation, and failure rule injection (`headroom learn`).
  - **[mksglu/context-mode](https://github.com):** Local sandboxed tool-output offloading (`ctx_execute`, `ctx_index`, `ctx_search`, `ctx_resume`) backed by SQLite FTS5 indexing and `AGENTS.md` rule injection to prevent context rot.
  - **[xfey/MCP-Zero](https://github.com):** Hierarchical semantic tool discovery routing over large MCP catalogs so only task-relevant tool schemas enter context.
- **Discovery, Registry & Static Supply-Chain Security:**
  - **agentregistry (`agentregistry-dev/agentregistry`):** Centralized MCP and A2A catalog verifying schema hashes and approved endpoints prior to tool binding.
  - **Aguara & Agentic Radar:** Pre-runtime static scanning of `SKILL.md` files, MCP server configs, and agent permission graphs.
- **Memory / State & Multi-Agent Orchestration Harnesses:**
  - **Memory / State Harness:** File-system + Git worktree isolation, `AGENTS.md` dynamic rule injection, and pluggable graph/session memory (`Mem0` / `Graphiti` / SQLite FTS5 state blocks).
  - **Orchestration / Multi-Agent Harness:** Typed DAG/graph role handoffs (`governance_orchestrator` -> specialist sub-agents) with isolated per-worker contexts, bounded review loops, and `adk-agentmesh` trust verification.
- **Execution Isolation & Hardware Enforcement:**
  - **NVIDIA OpenShell:** Kernel-level syscall filtering, default-deny network egress, and container/microVM sandboxing for code/bash execution.
  - **NVIDIA Sentry (BlueField DPU / DOCA):** Out-of-band, host-independent hardware telemetry and millisecond quarantine (toggleable via `ENABLE_SENTRY_DPU`).
- **Agentic AI FinOps & Unit Economics Stack (Gateway + Attribution + Outcome Verification):**
  - *Core Formula:* $\text{Cost per Accepted Task} = \frac{\sum(\text{Inference} + \text{Tool/Compute} + \text{Failed Retries} + \text{Human Review})}{\text{Verified Successful Tasks}}$
  - **Gateway Enforcement ([BerriAI/litellm](https://github.com/BerriAI/litellm)):** Unified OpenAI-compatible AI Gateway (`litellm` proxy + Python SDK) providing virtual keys, progressive spend thresholds (Visibility -> Warning -> Approval -> Downshift -> Hard Suspension), complexity-based auto-routing (`SIMPLE`/`MEDIUM`/`COMPLEX`), and cache-aware model routing across cloud and local endpoints (vLLM, Ollama, NVIDIA NIM).
  - **Trace-Level Attribution ([open-telemetry/opentelemetry-python-genai](https://github.com/open-telemetry/opentelemetry-python-genai) + [open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai) + Langfuse):** Emits standardized GenAI semantic convention spans/metrics decomposing uncached input, cache reads, cache writes, output tokens, and sub-agent calls into Langfuse for live trace attribution.
  - **Unit Economics & Outcome Verification:**
    - **Verovo (`roy-tong/Verovo`):** CLI, SDK, and MCP server reconciling inference/provider billing against verified task delivery to compute true cost-per-success.
    - **TokenEcon (`karmendra8386/agentic-ai-token-economics`):** Per-step cryptographic-style cost receipts decomposing prompt, completion, tool-call, and retrieval tokens with confidence-based tiered routing.
    - **AI Workflow Cost Analyzer (`ranajahanzaib/ai-workflow-cost-analyzer`):** Local DuckDB + OpenTelemetry economics engine modeling total accepted workflow cost including retries and human-in-the-loop review labor.
  - **Infrastructure & FinOps Governance:**
    - **Cloud FinOps Skills (`OptimNow/cloud-finops-skills`) & FinOps Agents (`Cletrics/finops-agents`):** MIT-licensed FOCUS-aligned skills dropped into `.agents/skills/` for automated cost-allocation audits.
    - **OpenCost (Apache 2.0):** Allocates Kubernetes/GPU compute spend (for self-hosted open-weights models) back to agent namespaces for blended inference unit costs.
- **Red Teaming & Evaluation Harnesses (`google-agents-cli-eval`):**
  - **[msaleme/red-team-blue-team-agent-fabric](https://github.com) (`agent-security-harness`):** Wire-protocol adversarial testing across MCP, A2A, decision governance, and human-in-the-loop (T10/T15) enforcing `PASS` / `FAIL` / `INCONCLUSIVE` serviced-target rigor.
  - **PyRIT (Microsoft), Garak (NVIDIA) & Promptfoo:** Multi-turn adaptive attacker campaigns, static model vulnerability sweeps, and deterministic CI/CD regression assertions.
  - **Evaluation Harnesses (`inspect_ai` / `SWE-bench` / `Terminal-Bench` patterns):** Sandboxed, trace-based task verification and scorer rubrics feeding verified success denominators into the FinOps layer.

## 3. Agent, Harness & Tool Topology
- **`governance_orchestrator` (Root ADK Agent):** Coordinates multi-agent role handoffs, enforces token/turn/dollar budgets via AutoHarness + LiteLLM, and routes tasks across SDLC and operational sub-agents.
- **`sdlc_delivery_squad` (`NEXUS` / `FORGE` / `SENTINEL` / `VESSEL`):** Executes spec-driven software tasks via `ai-sdlc` quality gates, `OpenFlows` workspace handoffs, and `antigravity-cli` (`agy`) terminal execution with mandatory reviewer independence and DSSE signing.
- **`progressive_disclosure_router`:** Combines **MCP-Zero** semantic tool shortlisting with **Headroom** / **context-mode** output sandboxing so raw tool dumps stay in local SQLite/CCR storage and KV-cache prefixes remain stable.
- **`policy_enforcement_kernel`:** Chains **AutoHarness** 14-step constitutional checks, **AGT** `AgentControl` / `adk-agentmesh`, and **OPA** (`POST /v1/data/agent/authz/allow`) into a single fail-closed decision point.
- **`finops_unit_economics_engine`:** Captures OpenTelemetry GenAI spans via **LiteLLM** + **Langfuse**, generates step receipts via **TokenEcon**, blends **OpenCost** GPU metrics, and computes verified cost-per-accepted-task via **Verovo** and **AI Workflow Cost Analyzer**.

## 4. Mandatory ADK Lifecycle Hooks (Deterministic Harness Layer)
All governance, context, SDLC, and FinOps controls execute deterministically outside the LLM reasoning loop:

1. **Pre-Inference, Context Hygiene & FinOps Routing Gate (`before_model_callback`):**
   - Run **NVIDIA NeMo Guardrails** input rails (prompt injection / jailbreak / topic check).
