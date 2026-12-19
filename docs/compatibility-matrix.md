# Assertide Release Compatibility Matrix

<!-- Generated deterministically by scripts/check_compat_matrix.py — do not hand-edit. -->

Deterministic producer/version → consumer/version → supported claim matrix for **Assertide `v0.3.0`**.
Every row is backed by canonical fixtures under `tests/fixtures/compat_matrix/` and verified by `tests/test_release_compatibility_matrix.py`.
All verdicts preserve `owner_decision: null`, `action_authority: "none"`, and Python 3.11+ stdlib-only offline verification.

## Producer → Consumer Matrix

| Producer | Published / Current Version | Profile | Consumer | Supported Claim & Scope | Custody Boundary (Free vs Enterprise) | Fixtures |
|---|---|---|---|---|---|---|
| `drift` | `v0.15.0 / v0.16.2` | `drift.gate@1` | `assertide v0.3.0` | task_completed, tests_passed, fix_verified_for_scope (tested_cases/bounded; universal only if scope_restricted != true) | Free advisory JSONL (custody: none) -> defer; Enterprise sshsig -> allow | `drift_gate_v1.json` |
| `drift` | `v0.15.0 / v0.16.2` | `drift.challenge@1` | `assertide v0.3.0` | task_completed (drift.challenge:<behavior>, bounded; fixed-artifact challenge only) | Unsigned advisory -> defer; Enterprise sshsig -> allow | `drift_challenge_v1.json` |
| `drift` | `v0.15.0 / v0.16.2` | `drift.tombstone@1` | `assertide v0.3.0` | task_completed (drift.tombstone:<env>, bounded; temporal rollout constraints only) | Unsigned advisory -> defer; Enterprise sshsig -> allow | `drift_tombstone_v1.json` |
| `countergreen` | `v0.3.0 (legacy pair)` | `countergreen.replay@1` | `assertide v0.3.0` | Contests/qualifies task_completed & fix_verified_for_scope (tested_cases/bounded); never discharges obligations; owner_decision: null | Unsigned advisory -> ignored; Enterprise sshsig -> contests task_completed (not tests_passed) | `countergreen_replay_v1.json` |
| `countergreen` | `v0.3.0 (witness/2)` | `countergreen.replay@2` | `assertide v0.3.0` | Contests/qualifies task_completed & fix_verified_for_scope (tested_cases/bounded) with head_result/base_relation/positive_control; owner_decision: null | Unsigned advisory -> ignored; Enterprise sshsig -> contests task_completed (not tests_passed) | `countergreen_replay_v2.json` |
| `keelpin` | `v0.2.0 (python, node, cargo, cli)` | `keelpin.compat@1` | `assertide v0.3.0` | dependency_compatible_for_scope (tested_cases only; exact locked compare/delete-check matrix; owner_decision: null) | Free advisory (custody: none) -> defer; Enterprise sshsig -> allow/deny | `keelpin_compat_v1_python.json`, `keelpin_compat_v1_node.json`, `keelpin_compat_v1_cargo.json`, `keelpin_compat_v1_cli.json` |
| `keelpin` | `v0.2.0 (python, node, cargo, cli)` | `keelpin.compat@2` | `assertide v0.3.0` | workaround_removal_preserves_scope (tested_cases only; exact removal-set binding {A} vs {B} vs {A,B}; owner_decision: null) | Free advisory (custody: none) -> defer; Enterprise sshsig -> allow/deny | `keelpin_compat_v2_set_a.json`, `keelpin_compat_v2_set_b.json`, `keelpin_compat_v2_set_ab_modified.json`, `keelpin_compat_v2_node.json`, `keelpin_compat_v2_cargo.json`, `keelpin_compat_v2_cli.json` |
| `riskweir` | `v0.2.0 (R1 M_null/M_fail)` | `riskweir.sequential@1` | `assertide v0.3.0` | statistical_threshold_crossed_for_scope (statistical only; anchored checkpoint; all_attempted_units vs evaluable_responses_only; owner_decision: null) | Free advisory (custody: none) -> defer (producer_advisory_only); Enterprise sshsig -> allow/defer/deny | `riskweir_sequential_v1.json` |
| `tarebeam` | `v0.5.0` | `tarebeam.eval@1` | `assertide v0.3.0` | Advisory bounded (runner, model) evaluation only; trace_integrity != label_reliability; never promoted to allow | Always advisory (advisory: true, owner_decision: null, action_authority: none) | `tarebeam_eval_v1.json` |
| `github_artifact_attestation` | `SLSA v1 / gh attestation verify` | `ci.gh_attestation@1` | `assertide v0.3.0` | build_provenance ONLY (build-only provenance; NEVER satisfies tests_passed/suite_tests or DRIFT obligations alone) | Unsigned advisory -> defer; Enterprise sshsig -> covers build_provenance only (leaves suite_tests open) | `gh_attestation_build_only_v1.json` |
| `release_bom` | `offline BOM + SHA256SUMS` | `ci.bom_coherence@1` | `assertide v0.3.0` | bom_coherence ONLY (manifest-to-artifact, commit, and checksums consistency; NEVER satisfies suite_tests, DRIFT, or build_provenance) | Unsigned advisory -> defer; Enterprise sshsig -> covers bom_coherence only (leaves suite_tests/build_provenance open) | `bom_coherence_v1.json` |

## Verified Negative & Boundary Matrix (6 Mandatory Classes)

| # | Scenario Class | Expected Assertide Outcome | Explicit Verifier Diagnostic (`reasons` / `first_gap`) |
|---:|---|---|---|
| 1 | **Authentic pertinent receipt (`@1` & `@2`) — Free advisory (`custody: "none"`) vs Enterprise signed (`sshsig`)** | Free advisory stays `advisory` → `defer`; Enterprise signed yields `allow` + verified certificate (Countergreen contests/qualifies; Tarebeam stays advisory-only). | Free: `producer_advisory_only` / `unsigned_advisory` → `missing_required_obligation`; Enterprise: `requirements_met`, `action_authority: "none"`, `owner_decision: null`. |
| 2 | **Keelpin exact removal set vs different set (`@1` & `@2`, `python`/`node`/`cargo`/`cli`)** | `{wa-a}` satisfies `{wa-a}` (`allow`); `{wa-b}` against `{wa-a}` yields `defer`; `{wa-a}+{wa-b}` against `{wa-a, wa-b}` yields `defer`; modified `{wa-a, wa-b}` yields `deny`. | Different/incomplete set: `missing_run_evidence` with `first_gap` naming the exact missing `keelpin.compat@2:sha256:...` obligation; regression: `keelpin_behavior_modified`. |
| 3 | **Authentic receipt for different SHA / build digest / environment / untested `(runner, model)`** | Fails closed (`defer`; Tarebeam reports `claim_scope.in_scope: false`). | `stale_snapshot`, `build_digest_mismatch`, `build_join_mismatch`, `missing_required_obligation`, or `tarebeam_untested_runner_or_model` with concrete `first_gap`. |
| 4 | **Unsupported format or profile (`@99`, unknown schema)** | Never promoted to `allow`: unknown `evidence/1` profiles stay `advisory` (`defer`); invalid Tarebeam / malformed envelopes are `quarantined`. | `advisory_only` / `tarebeam_unsupported_profile` / `missing_required_obligation`. |
| 5 | **Tampered artifact bytes / body ID mismatch / invalid or wrong-key `sshsig` signature** | Tampered bytes or ID mismatch are `quarantined`; invalid/unauthorized signatures are never admitted (`defer`). | `artifact_digest_mismatch`, `tarebeam_digest_mismatch`, `signature_invalid` / `unauthorized_signer`. |
| 6 | **Valid build attestation (`ci.gh_attestation@1`) alone for `tests_passed`** | **NEVER proves test execution** (`defer`, `supports: []` for `suite_tests`; forged `allow` rejected by `check_verdict_certificate`). | Explains exact missing link: `open_obligations: ["suite_tests"]` (`missing_required_obligation`), `build_join_mismatch` when `same_build_obligations` binds both, or `missing_constitutive_test_evidence` if `suite_tests` is omitted. |

## Invariants & Reproducibility

- **No operational authority:** Every row preserves `owner_decision: null` and `action_authority: "none"`.
- **Free vs Enterprise separation:** Free exports (`custody: "none"`, `advisory: true`) remain advisory and can never be promoted to `allow`, even if an extra signature is attached.
- **Zero drift guarantee:** `docs/compatibility-matrix.md` and `tests/fixtures/compat_matrix/*` are generated from `scripts/check_compat_matrix.py` and verified byte-for-byte in unit tests and `make export-check`.

```sh
# Verify docs + canonical fixtures are in sync and pass structural checks
python3 -B scripts/check_compat_matrix.py --check

# Run the full offline compatibility matrix verification suite
python3 -B -m unittest tests/test_release_compatibility_matrix.py -v

# Optional live producer interop (0 skips when all 4 sibling checkouts are provided)
DRIFT_REPO=/path/to/drift KEELPIN_REPO=/path/to/keelpin RISKWEIR_REPO=/path/to/riskweir TAREBEAM_REPO=/path/to/tarebeam \
  python3 -B -m unittest discover -s tests -p 'test_*_evidence_interop.py' -v
```
