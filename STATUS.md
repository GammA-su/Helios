# STATUS

## Implemented Modules (with proofs)
- M0 Pins/manifest enforcement: `pins.lock.json`, `governance.verify_uv_lock_hash`; tests: `tests/test_core.py::test_verify_uv_lock_hash_matches`.
- M1 Curriculum (toy): deterministic families, novelty gate, quarantine log; tests: `tests/test_core.py::test_curriculum_*`.
- M2 PC-IR: `ir.Action` validation + trace hash check; tests: `tests/test_core.py::test_ir_*`, `tests/test_core.py::test_trace_hash_mismatch_fails_closed`.
- M3 Sandbox lanes: WASI lane schema (`src/sandbox_wasi.py`), container lane with pinned `image@digest`, caps, and fs diff (`src/sandbox_container.py`); tests: `tests/test_core.py::test_container_*`; script: `scripts/smoke_container_lane.sh`.
- M4 DVE + metamorphic: independent verifiers (`src/verifier_a.py`, `src/verifier_b.py`), metamorphic transforms (`src/metamorphic.py`); tests: `tests/test_core.py::test_verifier_disagreement_triggers_fail_closed`.
- M5 FAR: multi-strategy mutation suite + FAR budget check (`src/mutation_far.py`); engine gate in `src/engine.py`.
- M6 Receipts/ledger: deterministic receipt + hash chain + Merkle root/proofs (`src/receipts.py`, `src/ledger.py`); tests: `tests/test_core.py::test_merkle_*`.
- M7 Taint/diode: holdout aggregate export only (`src/taint.py`, `src/engine.py`); tests: `tests/test_core.py::test_taint_blocks_bundle_export_allows_aggregate`.
- M10 NBP enforcement: Ed25519 2-of-3 cert verification + registry chain + dev issuance (`src/enforce_runtime.py`, `src/registry.py`, `src/promote.py`); tests: `tests/test_core.py::test_cert_verify_*`, `tests/test_core.py::test_promote_issue_deterministic_and_runtime_verify`; script: `scripts/ci_bypass_proofs.sh`.

## Current Artifacts Emitted by `scripts/run_loop.sh`
- `out/proof_bundle/objects/<sha256>` (content-addressed JSON objects)
- `out/proof_bundle/receipts/<task_id>.json`
- `out/proof_bundle/ledger.json`
- `out/proof_bundle/objects/<bundle_manifest_hash>` (bundle manifest)
- `out/proof_bundle/objects/<run_manifest_hash>` (run manifest)
- `out/proof_bundle/objects/<curriculum_log_hash>` (curriculum log)
- `out/proof_bundle/objects/<verdict_a|verdict_b|verdict|metamorphic|far_report|mutation_manifest|sandbox_log|trace|solution|tool_evidence>.json`

## Remaining TODOs by Module
- M0: verify git commit matches repo HEAD; verify container digests against local images.
- M1: AST/MinHash novelty; delta-debugging; family quarantine beyond toy.
- M2: expand PC-IR action set and evidence enforcement across tools.
- M3: real WASI execution (deterministic); container lane hermetic runtime enforcement beyond best-effort caps.
- M4: independent harness diversity and metamorphic invariants beyond toy.echo.
- M5: SPRT prefilter + richer FAR CI reporting.
- M6: Merkle ledger proofs for large batches + inclusion proof artifacts in bundle.
- M7: taint lineage tracking + leakage detection/canaries.
- M8: teacher/student learning + adapters + router.
- M9: CB-ToT budgets + speculative decoding + SLO enforcement.
- M10: promotion gate policies + prod key management + CI bypass proofs tied to real eval artifacts.
