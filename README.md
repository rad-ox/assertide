<p align="center">
  <img src="assets/banner.svg" alt="ASSERTIDE — Evidence-Bound Intelligence" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/assertide/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/assertide/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/rad-ox/assertide/releases/latest"><img src="https://img.shields.io/github/v/release/rad-ox/assertide?label=preview&color=59E1BE" alt="Latest Preview Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-59E1BE" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <img src="https://img.shields.io/badge/action__authority-none-F59E0B" alt="action_authority: none" />
</p>

> **The tests are green. How far does the evidence actually reach?**  
> **ASSERTIDE** is a deterministic, zero-dependency `evidence/1` claim verifier and Agent Skill (`v0.1.2` public preview). Given Git/CI, SARIF, GitHub Actions, DRIFT, Countergreen, Keelpin, Riskweir, or distribution-shift receipts, it computes what a scoped claim is justified to say (`allow` / `defer` / `deny`), propagates invalidations through an immutable ledger, and never grants operational authority (`action_authority: "none"`).  
> **Skip it** if you need a CI test runner or release gate approval — Assertide verifies claim boundaries and leaves every merge or deploy decision to the owner.

<p align="center">
  <a href="#5-second-demo">5-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#evidence1-profiles">Profiles</a> ·
  <a href="#local-verification">Verification</a>
</p>

---

## 5-Second Demo

Requires Python 3.11+ and system OpenSSH (`ssh-keygen -Y`) on a [supported platform](#quick-start) — offline, zero packages installed:

```sh
python3 -B scripts/assertide_demo.py
```

One synthetic JUnit XML run (**12/12 passed** on `fixture / tested_cases`) becomes a signed `evidence/1` receipt. Only the claim changes:

| Claim | Verdict | What remains justified |
|---|---|---|
| Widen the pass to `production / universal` | **DEFER** · `scope_escalation` | Only `fixture / tested_cases`. |
| Use the same green run to authorize a release | **DEFER** · `missing_mandate`, `authority_out_of_scope` | CI pass stays valid in scope; zero release authority. |
| Assert the exact `fixture / tested_cases` run | **ALLOW** · `cert: verified`, `stable_until` | Exact scoped claim until the reported horizon; `auth: none`. |

The [demo](scripts/assertide_demo.py) verifies all three verdicts and cleans up the ephemeral dossier and key on exit.

---

## Caught in the Act

| Signal | What "green" does not prove | Assertide check |
|---|---|---|
| Narration without a run | That the suite actually ran | Requires admissible execution evidence (`missing_run_evidence`). |
| Empty suite, exit `0` | That any test was collected | `collected == 0` refutes `tests_passed` (`zero_tests_collected`). |
| Skipped tests or `--skip` | That the full suite ran | Skips emit `partial`; even a pinned skip allowance requires `passed > 0`, and `min_collected` / `required_case_ids` check the passed-case census. |
| Stale commit / SARIF / workflow | That the result holds on HEAD | Checks Git snapshot, SARIF `versionControlProvenance`, and GH Actions `headSha`. |
| Debug vs. release build on same SHA | That the distributed binary was tested | Pin `required_build_profile` or `required_build_digest`; `same_build_obligations` requires bound artifacts or an independent build digest. |
| Scope `fixture` → `production` | That tested cases generalize universally | Partial-order quantifiers + Pareto `undominated_alternatives`; no silent widening. |
| Duplicate origin / circular chain | Independent corroboration | Exact bitmask disjoint-origin packing + cycle exclusion (`circular_support`). |
| Revocation, challenge, or shift | That historical support still applies | Dung grounded appeal labelling (`IN/OUT/UNDEC`), reverse selector index, and owner-pinned `applicability.shift@1` separate from TTL. |
| Missing operational mandate | That green CI authorizes release/merge | Epistemic verdicts never grant permission (`action_authority: "none"`). |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="ASSERTIDE 4-Stage Epistemic Verification Pipeline" width="100%" />
</p>

Five core epistemic ideas over one exchange format (`evidence/1` + RFC 8785 JCS + OpenSSH `sshsig`):

- **DEBT** — surfaces open obligations, build-join gaps, skipped jobs, and missing case identities.
- **WARRANTY** — bounds every conclusion to verified subject, snapshot, scope, and disclosures.
- **APPEAL** — handles challenges, revocations, and supersessions deterministically without rewriting history.
- **LINEAGE** — preserves transitive provenance, disjoint roots, SPOF cut-sets, and reverse-index impact to external decisions.
- **HALF-LIFE** — separates TTL expiry from owner-pinned distribution shift and computes exact `stable_until` horizons.

**Standalone, with native DRIFT, Countergreen, Keelpin, and Riskweir receipt support:** Python 3.11+ standard library only (`dependencies = []`). No `.drift/` directory or producer runtime is required to review a dossier. Assertide checks these profiles under pinned trust and policy without editing `.drift/`, branch protection, or native inputs.

---

## Quick Start

**Supported platforms:** Linux and macOS (POSIX with `O_NOFOLLOW`, `O_DIRECTORY`, and `dir_fd` support, plus OpenSSH `ssh-keygen -Y`). Native Windows is unsupported; artifact verification fails closed with `artifact_verifier_unavailable` when the required POSIX capabilities are absent.

Install the local CLI (`~/.local/bin/assertide`) and Agent Skill links (`~/.copilot/skills/assertide`, `~/.agents/skills/assertide`):

```sh
make install
```

*(Without installing, use `./scripts/assertide` or `python3 -B -m assertide`; run `make uninstall` to remove the symlinks.)*

Use `assertide --version` for the CLI version and `assertide doctor` to run a live OpenSSH `-Y verify` self-test and check the required POSIX capabilities.

### Dossier Workflow (`init` → `ingest` + `sign` → `review`)

Run from the Git checkout with an owner-approved issuer, origin, and OpenSSH key pair. Set `DIR` to the dossier path and `REPORT` to the JUnit XML report.

```sh
set -eu
B="$DIR/receipts.json"

# 1. Initialize a protected dossier with auto-pinned policy digest
assertide init --out "$DIR" --subject checkout --git-head --now \
  --domain checkout --environment ci --issuer "$ISSUER" \
  --origin "$ORIGIN" --pubkey "$PUBKEY" --principal "$PRINCIPAL"

# 2. Stage the report under artifacts/, inherit metadata, and sign
assertide ingest git-ci "$REPORT" --case "$DIR" --stage \
  --append-bundle "$B" --allow-advisory
assertide sign --case "$DIR" --key "$KEY"

# 3. One-shot read-only review (<= 1.5 KiB brief + auto cert check)
assertide review --case "$DIR" --format brief
```

- Use `--snapshot "$SNAPSHOT"` and `--as-of "$UTC"` for deterministic pinning; optional policy flags include `--obligation-profile OBLIGATION=PROFILE`, `--max-skipped COUNT`, and `--min-collected OBLIGATION=COUNT`.
- `--allow-advisory` lets unsigned ingest succeed without granting trust. For multi-issuer dossiers, scope signing with `--issuer "$ISSUER"` and `--only-unsigned`.
- After an authorized edit to `policy.json`, inspect the new digest with `assertide pin --case "$DIR"` and apply it with `--confirm`.

### Additional Adapters & Inspection

```sh
A="$DIR/artifacts"
B="$DIR/receipts.json"

assertide ingest sarif "$A/results.sarif" \
  --case "$DIR" --append-bundle "$B" --allow-advisory
assertide ingest gh-actions "$A/run.json" \
  --release-json "$A/release.json" \
  --case "$DIR" --append-bundle "$B" --allow-advisory
assertide ingest drift "$A/gate.json" \
  --case "$DIR" --append-bundle "$B" --allow-advisory
assertide ingest countergreen \
  --record "$A/record.json" --receipt "$A/replay.json" \
  --verifier-cmd python3 --verifier-cmd path/to/cg_verify.py \
  --case "$DIR" --append-bundle "$B" --allow-advisory
assertide ingest shift "$A/shift-audit.json" \
  --case "$DIR" --append-bundle "$B" --allow-advisory

assertide review --case "$DIR" --format md    # PR-ready Markdown card
assertide review --case "$DIR" --format json  # Deterministic JSON
assertide impact --ledger ledger.jsonl --receipt incoming.json --json
assertide verify-ledger --ledger ledger.jsonl \
  --checkpoint 'sha256:HEX:BYTE_COUNT'
```

- **GitHub release tags:** When a release export targets a branch, pass `--release-tag-proof PATH` with `--release-json` to pin the tag to its peeled commit ([tag-peel format](references/protocol-evidence-v1.md#github-release-tag-peel)); this does not establish release immutability.
- **DRIFT:** `ingest drift <gate.json>` converts raw gate JSON to `drift.gate@1`; `ingest drift-evidence <evidence.jsonl>` imports unsigned bare `evidence/1` carriers from `drift gate --evidence-out` as advisory.
- **Keelpin (`keelpin.compat@1`):** Inspect `keelpin export-evidence` with `ingest keelpin-evidence "$EXPORT" --json --allow-advisory`, pin `--predicate dependency_compatible_for_scope --obligation "$OBLIGATION"`, then stage and review (or pass `--sig "$SIG"` instead of re-signing). See [Keelpin compatibility](references/protocol-evidence-v1.md#keelpin-compatibility).
- **Riskweir (`riskweir.sequential@1`):** Inspect `riskweir export-evidence` with `ingest riskweir-evidence "$EXPORT" --json --allow-advisory`, pin `--predicate statistical_threshold_crossed_for_scope --obligation "$OBLIGATION" --quantifier statistical`, then stage only the artifacts declared in the carrier and review (`prosegui` keeps the obligation open; `incomparabile` is contrary). See [Riskweir sequential evidence](references/protocol-evidence-v1.md#riskweir-sequential-evidence).

```sh
# Stage & review a Keelpin carrier
assertide ingest keelpin-evidence "$EXPORT" \
  --report "$REPORT" --lock "$LOCK" \
  --case "$DIR" --stage --append-bundle "$B" --allow-advisory
assertide sign --case "$DIR" --key "$KEY"
assertide review --case "$DIR" --format brief

# Stage & review a signed Riskweir carrier
assertide ingest riskweir-evidence "$EXPORT" \
  --verdict "$VERDICT" --policy "$POLICY" \
  --ledger "$LEDGER" --checkpoint "$CHECKPOINT" \
  --sig "$SIG" --principal "$PRINCIPAL" \
  --case "$DIR" --stage --append-bundle "$B" --allow-advisory
assertide review --case "$DIR" --format brief
```

| Exit code | Meaning |
|---:|---|
| `0` | Positive epistemic verdict or successful command (`allow`, `admissible`, `valid`, `ok`); never an operational mandate. |
| `1` | Insufficient basis, advisory-only evidence, or re-review required (`defer`, `advisory`, `needs_review`). |
| `2` | Claim refuted or input quarantined (`deny`, `refuted`, `quarantined`). |
| `3` | Usage, configuration, missing/unpinned policy or trust, or `adapter_disabled`. |

---

## GitHub Action

Run deterministic, zero-build reviews directly in GitHub Actions with [`.github/actions/assertide-review/action.yml`](.github/actions/assertide-review/action.yml) (`mode: shadow` by default; `mode: gate` opt-in; always `action_authority: none`):

```yaml
- uses: rad-ox/assertide/.github/actions/assertide-review@v0.1.2
  with:
    case-dir: path/to/dossier
    format: brief
    mode: shadow   # opt-in 'gate' fails the step unless decision == allow
```

---

## `evidence/1` Profiles

| Source | Profiles | Key non-escalation guarantee |
|---|---|---|
| Git/CI | `ci.test_run@1`, `ci.fix_check@1`, `ci.obligation@1` | Optional JUnit `case_ids` census lists only passed cases; positive test support requires at least one pass. |
| SARIF 2.1.0 | `ci.sarif@1` | Checks each run's revision, resolves rule-inherited levels, excludes only accepted suppressions (including omitted status), and fails on `executionSuccessful: false`. |
| GitHub Actions | `ci.gh_actions@1` | Checks top-level `status`/`conclusion` as well as jobs. `require_immutable_release` requires immutability and a release target pinned to the reviewed SHA. |
| DRIFT | `drift.gate@1`, `drift.challenge@1`, `drift.tombstone@1` | `bound != verified`, waivers never discharge obligations, fixed-artifact challenge scope, external-authority tombstone. |
| Countergreen | `countergreen.replay@1` | Preserves `owner_decision: null`; `gap_witness` never proves a HEAD defect on `tests_passed`. |
| Keelpin | `keelpin.compat@1` | Completed preservation supports the exact tested matrix; completed changes refute preservation. No upgrade, merge, or deletion authority. |
| Riskweir | `riskweir.sequential@1` | A signed, head-anchored crossing supports only the pinned statistical claim. Unsigned is advisory; no promotion authority. |
| Shift audit | `applicability.shift@1` | Owner-pinned shift threshold independent from TTL; `covered_share` is never correctness probability. |
| Ledger | `evidence.change@1`, `claim.verdict@1` | Hash-chained append-only history; verdict certificate checks independently recompute transitive `derived_from` roots. No operational mandate fields. |

---

## Local Verification

```sh
make ci
```

Runs all smoke and unit suites (Python 3.11+ stdlib only), SVG XML validation, the 5-second demo, and the zero-private-keys scan.

## Preview Status & Documentation

`v0.1.2` is an **initial public preview** verified locally on Python 3.11 and 3.14; prospective multi-repository external shadow piloting remains open before `v1.0`.

- [Agent Skill (`SKILL.md`)](SKILL.md)
- [Protocol `evidence/1`](references/protocol-evidence-v1.md) · [JSON Schema](schemas/evidence-v1.schema.json)
- [Changelog](docs/CHANGELOG.md) · [Slice 1 Conformance](docs/slice-1-conformance.md) · [Slice 2 Adapters](docs/slice-2-adapters.md) · [Slice 3 HALF-LIFE](docs/slice-3-halflife.md) · [Hardening](docs/hardening-deterministic-core.md) · [Epistemic Primitives](docs/epistemic-primitives-block.md)
- [Synthetic CI handoff](examples/synthetic-ci-handoff/claim.json) is a legacy Slice 0 reference fixture, not directly reviewable without a Slice 1 `trust_policy.json` and `policy_id` in `policy.json`.
- [MIT License](LICENSE) · [Security](.github/SECURITY.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of Conduct](.github/CODE_OF_CONDUCT.md)
