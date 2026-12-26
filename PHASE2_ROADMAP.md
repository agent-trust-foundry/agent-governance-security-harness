# Phase 2 Development Roadmap & OpenCode Prompts

> **Repository:** `agent-trust-foundry/agent-governance-security-harness`
> **Authoritative Spec:** `agents-cli-spec.md` (Section 13)
> **Workstation Guardrail:** All auxiliary units run CPU-only (`CUDA_VISIBLE_DEVICES=""`, `MemoryHigh=1G`, `MemoryMax=2G`), leaving 100% of dual RTX A6000 VRAM (96 GB) for `llama-server` (`http://10.112.111`).

---

## Prompt 1 — Wave 2: Kernel Sandboxing, Conditional BlueField-4 Sentry DPU & Supply-Chain Scanners

```text
Switch to `main` (`git checkout main`), create a new branch `feat/phase2-wave2-sandbox-supplychain`, and implement Phase 2 Wave 2 per Section 13 of `agents-cli-spec.md`:

1. Kernel Sandbox & Conditional BlueField-4 Sentry DPU (`app/sandbox.py`, `app/config.py`, `deploy/openshell/policy.yaml`, `scripts/setup_ubuntu.sh`):
   - Implement `OpenShellExecutor` wrapping high-risk tool calls on Linux with syscall/network egress allowlists (with a clean local mock/fallback on Windows).
   - Make NVIDIA Sentry DPU completely optional and disabled by default on standard AI workstations (`ENABLE_SENTRY_DPU` env var defaulting to `"auto"`):
     * Implement `detect_bluefield4_hardware() -> bool` checking Linux PCIe/sysfs markers (NVIDIA/Mellanox vendor `0x15b3` + BlueField-4 device/board identifiers or `/dev/rshim*` DPU interfaces; returns `False` on Windows and non-DPU GPU workstations).
     * `SentryDpuInspector` only activates when `ENABLE_SENTRY_DPU == "true"` OR (`ENABLE_SENTRY_DPU == "auto"` and `detect_bluefield4_hardware()` is `True`).
     * Update `scripts/setup_ubuntu.sh` to auto-detect BlueField-4 hardware, keep `ENABLE_SENTRY_DPU=false` on standard GPU workstations, and only configure/enable Sentry DOCA hooks when BlueField-4 hardware is detected (or `--enable-sentry` is explicitly passed).
2. Registry Pinning & Static Supply-Chain Scanners (`app/registry.py`, `scripts/scan_supply_chain.py`):
   - Implement `AgentRegistryClient` verifying SHA-256 schema and tool hashes prior to tool registration (`TOOL_HASH_MISMATCH` fails closed).
   - Implement pre-runtime static scanner integrating `Aguara` and `Agentic Radar` rules against `policies/`, `SKILL.md`, and MCP configs.
3. Tests & Git Push:
   - Add unit tests in `tests/test_wave2_sandbox_supplychain.py` covering: (a) `SentryDpuInspector` disabled by default on standard workstations, (b) `detect_bluefield4_hardware()` auto-enabling Sentry when BlueField-4 sysfs/PCIe markers are mocked, (c) `OpenShellExecutor`, (d) `AgentRegistryClient` hash-mismatch fail-closed, and (e) static supply-chain scanning.
   - Run `python -m pytest -v` and `opa check --strict policies`, then commit and push `feat/phase2-wave2-sandbox-supplychain` to `origin`.
```

---

## Prompt 2 — Wave 3: Production SPIRE Identity, Merkle Audit & FinOps Consumers

```text
Switch back to `main` (`git checkout main`), create a new branch `feat/phase2-wave3-spire-finops`, and implement Phase 2 Wave 3 per Section 13 of `agents-cli-spec.md`:

1. Production Workload Identity (`app/identity_spire.py`):
   - Implement `SpireWorkloadIdentityProvider` fulfilling the `IdentityProvider` ABC over the SPIRE Agent Unix Workload API socket (`SPIFFE_ENDPOINT_SOCKET`), supporting X.509/JWT-SVID verification and monotonic `DelegationScope` attenuation.
2. Tamper-Evident Merkle Audit & DSSE Attestations (`app/merkle_audit.py`):
   - Implement `MerkleAuditTree` checkpointing batches of `audit.jsonl` entries with inclusion-proof verification (`AGT` pattern) and `ai-sdlc` DSSE envelope signing.
3. Downstream FinOps Consumers (`app/finops_consumers.py`, `scripts/finops_report.py`):
   - Implement offline reconciliation and analytics exporters reading LiteLLM + OTel + `audit.jsonl` for `TokenEcon` step receipts, `Verovo` cost-per-accepted-task reconciliation, `AI Workflow Cost Analyzer` (DuckDB query helper), and `OpenCost` GPU attribution tags.
4. Tests & Git Push:
   - Add unit tests in `tests/test_wave3_spire_finops.py` verifying `SpireWorkloadIdentityProvider` against the `IdentityProvider` contract and testing Merkle proofs + FinOps reconciliation.
   - Run `python -m pytest -v`, then commit and push `feat/phase2-wave3-spire-finops` to `origin`.
```

---

## Prompt 3 — Wave 4: SDLC Delivery Squad & Adversarial Red-Team Suite

```text
Switch back to `main` (`git checkout main`), create a new branch `feat/phase2-wave4-sdlc-redteam`, and implement Phase 2 Wave 4 per Section 13 of `agents-cli-spec.md`:

1. SDLC Delivery Squad (`app/sdlc_squad.py`):
   - Implement `sdlc_delivery_squad` as a top-level ADK 2.11 graph `Workflow` orchestrating `NEXUS` (architect/DoR gate), `FORGE` (isolated Git worktree coder via OpenFlows pattern), `SENTINEL` (security/policy reviewer), `VESSEL` (release/DSSE packager), and `LORE` (runbook/memory updater), all governed by `GovernanceHarnessPlugin` and monotonic `DelegationScope`.
2. Automated Red-Team & Eval Harness (`evals/redteam_owasp_t1_t17.json`, `scripts/run_redteam.py`):
   - Implement adversarial benchmark suite covering OWASP Agentic Top 10 v1.1 (T1–T17), MCP/A2A wire-protocol spoofing (`agent-security-harness` `PASS`/`FAIL`/`INCONCLUSIVE` schema), and adapters for `PyRIT`, `Garak`, and `Promptfoo` with strict `$2.50` per-run spend caps.
3. Tests & Git Push:
   - Add unit tests in `tests/test_wave4_sdlc_redteam.py` passing 100% on Windows and Ubuntu.
   - Run `python -m pytest -v`, then commit and push `feat/phase2-wave4-sdlc-redteam` to `origin`.
```
