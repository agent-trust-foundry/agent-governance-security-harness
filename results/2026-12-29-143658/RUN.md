# Benchmark run — 2026-12-29-143658 (Track B)

- **Run date (UTC):** 2026-12-29T09:07:13.234518+00:00
- **Track:** B — full-fidelity environment
- **Commit:** `fc19a96e453723c1b8448b818d92d6b5c56054b2` on `main` (describe: `v0.2.0-phase2-2-gfc19a96`; worktree DIRTY at run time)
- **Platform:** Linux 6.17.0-41-generic, Python 3.14.10, bwrap=True, opa=True
- **Kernel isolation (sandbox):** True (backend `linux_bwrap`)

## Reproduce

```bash
git clone git@github.com:agent-trust-foundry/agent-governance-security-harness && cd agent-governance-security-harness
git checkout fc19a96e453723c1b8448b818d92d6b5c56054b2
python scripts/run_benchmark.py --track B   # battery this run skipped: see status column
```

Cite any number below as: blob permalink into `results/2026-12-29-143658/<artifact>` at `fc19a96e453723c1b8448b818d92d6b5c56054b2`, run date 2026-12-29-143658, scoped to the cited eval/fixture set.

## Tier 2 outcome metrics

| Metric | Value | Artifact | Scope / caveats |
|---|---|---|---|
| pytest suite | rc=0, passed=True | `pytest.txt` | full suite, this commit |
| Red-team pass@1 | 1.000 | `redteam/` (one report per run) | /home/ubuntu/agent-governance-security-harness/evals/redteam_owasp_t1_t17.json |
| Red-team pass^5 (all runs) | True | `redteam/passk-run*.json` | determinism: identical per-case vectors=True |
| Enforcement latency p50 (sandbox ms) | 18.300 | `enforcement-latency.json` | n=200, kernel_isolation=True |
| Enforcement latency p95 (sandbox ms) | 20.200 | `enforcement-latency.json` | spawn-inclusive; OTel kernel p50/p95 planned (Track B) |
| Egress/containment escapes | 0 of 3 blocked=3 | `egress-containment.json` | policy-layer probes; see per-probe codes |
| SVID lifetime | 899.600s (config TTL 900s) | `identity-probes.json` | dev trust domain; expired SVID rejected=True |
| Delegation depth ceiling enforced at max_depth=3 | depth4_refused=True | `identity-probes.json` | widening/budget refusals=True |
| Registry fail-closed on drift | caught=4/4 | `registry-probes.json` | TOOL_HASH_MISMATCH on schema/description drift + unpinned tool |
| Audit-chain tamper detection | tampered_detected=True | `audit-tamper-demo.txt`, `audit-sample*.jsonl` | 1-byte flip -> entry_hash mismatch; deterministic verifier, no LLM judge |
| Merkle inclusion proofs | verified=True, size=25 | `merkle-inclusion.json` | RFC6962 root `17eb6d0afd2ee84f2a9d9375d022525ce42b6d8a6a7a68898573b35daea236e4` |
| FinOps reconciliation | exit=0 (reconciled) | `finops-bundle.json` | consumers ran; reconciliation status recorded verbatim |
| Supply-chain scan | exit=0 (clean) | `/home/ubuntu/agent-governance-security-harness/results/2026-12-29-143658/supply-chain-scan.json` | --json --fail-on high |

## Seal

- `run-manifest.json` sha256 (`run_sha256`): `a58aa71e3cc31eeb4043a722b9a9352e9268b82f30a42b0d6edb5304d26f9490`
- DSSE envelope: `benchmark-seal.json` — verified=True, key_id=`d339a8381e616e3b67a988f99edc558c9742ae52a22dc27f48296304a485fe0f`
- Public half committed at `keys/benchmark-seal.pub.pem`; private half `*.key.pem` is gitignored.
- Key freshly generated this run: False (persistent key of record across runs under `keys/`).

## Honesty labels

- Track A = no kernel isolation (Windows/dev-box fallback backend); every sandbox number carries `kernel_isolation=False`.
- Track A red-team runs use `httpx.MockTransport` OPA ALLOW doubles — DENY rates are not OPA-derived and are not claimed.
- Missing Tier 2 capabilities are labelled `planned`, never omitted.
- All numbers are from this machine's local runs (no CI exists); blob permalinks at this commit are the proof-of-execution credential.
