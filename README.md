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
> **ASSERTIDE** is a deterministic, zero-dependency `evidence/1` claim verifier and Agent Skill (`v0.1.1` public preview). Given Git/CI, SARIF, GitHub Actions, DRIFT, Countergreen, or distribution-shift receipts, it computes exactly what a scoped completion claim is justified to say (`allow` / `defer` / `deny`), propagates invalidations through an immutable ledger, and never grants operational authority (`action_authority: "none"`).

<p align="center">
  <a href="#5-second-demo">5-Second Demo</a> ·
  <a href="#what-assertide-catches">What It Catches</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#evidence1-profiles">Profiles</a> ·
  <a href="#local-verification">Verification</a>
</p>

---

## 5-Second Demo

Requires only Python 3.11+ and system OpenSSH (`ssh-keygen -Y`) — offline, zero packages installed:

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

## What Assertide Catches

| Signal | What "green" does not prove | Assertide check |
|---|---|---|
| Narration without a run | That the suite actually ran | Requires admissible execution evidence (`missing_run_evidence`). |
| Empty suite, exit `0` | That any test was collected | `collected == 0` refutes `tests_passed` (`zero_tests_collected`). |
| Skipped tests or `--skip` | That the full suite ran | `skipped > 0` emits `outcome: "partial"` (`DEFER`); `min_collected` & `required_case_ids` catch dropped/duplicated cases. |
| Stale commit / SARIF / workflow | That the result holds on HEAD | Checks Git snapshot, SARIF `versionControlProvenance`, and GH Actions `headSha`. |
| Debug vs. release build on same SHA | That the distributed binary was tested | Optional `required_build_profile`, `required_build_digest`, and `same_build_obligations` joins. |
| Scope `fixture` → `production` | That tested cases generalize universally | Partial-order quantifiers + Pareto `undominated_alternatives`; no silent widening. |
| Duplicate origin / circular chain | Independent corroboration | Exact bitmask disjoint-origin packing + cycle exclusion (`circular_support`). |
| Revocation, challenge, or shift | That historical support still applies | Dung grounded appeal labelling (`IN/OUT/UNDEC`), reverse selector index, owner-pinned `applicability.shift@1` separate from TTL. |
| Missing operational mandate | That green CI authorizes release/merge | Epistemic verdicts never grant permission (`action_authority: "none"`). |

---

## Architecture

<p align="center">
  <img src="assets/workflow.svg" alt="ASSERTIDE 4-Stage Epistemic Verification Pipeline" width="100%" />
</p>

Five core epistemic ideas over one exchange format (`evidence/1` + RFC 8785 JCS + OpenSSH `sshsig`):

- **DEBT** — surfaces open obligations, build-join gaps, skipped jobs, and missing case identities.
- **WARRANTY** — bounds every conclusion to verified subject, snapshot, scope, and disclosures.
- **APPEAL** — handles challenges, revocations, and supersessions deterministically without rewriting history.
- **LINEAGE** — preserves transitive provenance, disjoint roots, SPOF cut-sets, and reverse-index impact to external decisions.
- **HALF-LIFE** — separates TTL expiry from owner-pinned distribution shift and computes exact `stable_until` horizons.

**General-purpose standalone, with DRIFT and Countergreen as first-class citizens:** pure Python 3.11+ standard library (`dependencies = []`), zero `.drift/` directory and zero DRIFT or Countergreen runtime dependency for any Git/CI repository. When [DRIFT](https://github.com/rad-ox/drift) (`drift.gate@1`, `drift.challenge@1`, `drift.tombstone@1`, including direct `drift gate --evidence-out` output) or [Countergreen](https://github.com/rad-ox/countergreen) (`countergreen.replay@1`) receipts are present, Assertide consumes them natively in read-only shadow mode — enforcing `bound != verified`, non-supporting waivers, `owner_decision: null`, and selective conflict propagation without touching `.drift/`, branch protection, or native artifacts.

---

## Quick Start

Install the local CLI (`~/.local/bin/assertide`) and Agent Skill links (`~/.copilot/skills/assertide`, `~/.agents/skills/assertide`):

```sh
make install
```

*(Without installing, use `./scripts/assertide` or `python3 -B -m assertide`; run `make uninstall` to remove the symlinks.)*

### 3-Command Workflow (`init` → `ingest` + `sign` → `review`)

```sh
# 1. Initialize a protected dossier with auto-pinned policy digest
assertide init --out "$DIR" --subject checkout --snapshot "$SNAPSHOT" \
  --domain checkout --environment ci --as-of "$NOW" --issuer "$ISSUER" \
  --origin "$ORIGIN" --pubkey "$PUBKEY" --principal "$PRINCIPAL"

# 2. Ingest native evidence (inherits dossier metadata) and sign with explicit OpenSSH key
set -eu
assertide ingest git-ci "$DIR/artifacts/junit.xml" --case "$DIR" \
  --append-bundle "$DIR/receipts.json" --allow-advisory
assertide sign --case "$DIR" --key "$KEY"

# 3. One-shot read-only review (<= 1.5 KiB brief + auto certificate check on allow)
assertide review --case "$DIR" --format brief
```

Additional adapters and inspection commands:

```sh
assertide ingest sarif "$DIR/artifacts/results.sarif" --case "$DIR" --append-bundle "$DIR/receipts.json" --allow-advisory
assertide ingest gh-actions "$DIR/artifacts/run.json" --release-json "$DIR/artifacts/release.json" --case "$DIR" --append-bundle "$DIR/receipts.json" --allow-advisory
assertide ingest drift "$DIR/artifacts/gate.json" --case "$DIR" --append-bundle "$DIR/receipts.json" --allow-advisory
assertide ingest countergreen --record "$DIR/artifacts/record.json" --receipt "$DIR/artifacts/replay.json" --verifier-cmd python3 --verifier-cmd path/to/cg_verify.py --case "$DIR" --append-bundle "$DIR/receipts.json" --allow-advisory
assertide ingest shift "$DIR/artifacts/shift-audit.json" --case "$DIR" --append-bundle "$DIR/receipts.json" --allow-advisory

assertide review --case "$DIR" --format md          # PR-ready Markdown card
assertide review --case "$DIR" --format json        # canonical deterministic JSON
assertide impact --ledger ledger.jsonl --receipt incoming.json --json
assertide verify-ledger --ledger ledger.jsonl --checkpoint 'sha256:HEX:BYTE_COUNT'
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
- uses: rad-ox/assertide/.github/actions/assertide-review@v0.1.1
  with:
    case-dir: path/to/dossier
    format: brief
    mode: shadow   # opt-in 'gate' fails the step unless decision == allow
```

---

## `evidence/1` Profiles

| Source | Profiles | Key non-escalation guarantee |
|---|---|---|
| Git/CI | `ci.test_run@1`, `ci.fix_check@1`, `ci.obligation@1` | Skipped tests emit `partial`; optional build profile/digest & Case-Identity Census. |
| SARIF 2.1.0 | `ci.sarif@1` | Validates `versionControlProvenance[*].revisionId == snapshot` offline. |
| GitHub Actions | `ci.gh_actions@1` | Skipped/cancelled jobs stay open debt; `isImmutable: false` disclosed (`require_immutable_release` opt-in). |
| DRIFT | `drift.gate@1`, `drift.challenge@1`, `drift.tombstone@1` | `bound != verified`, waivers never discharge obligations, fixed-artifact challenge scope, external-authority tombstone. |
| Countergreen | `countergreen.replay@1` | Preserves `owner_decision: null`; `gap_witness` never proves a HEAD defect on `tests_passed`. |
| Shift audit | `applicability.shift@1` | Owner-pinned shift threshold independent from TTL; `covered_share` is never correctness probability. |
| Ledger | `evidence.change@1`, `claim.verdict@1` | Hash-chained append-only history (`verify-ledger`); zero operational mandate fields. |

---

## Local Verification

```sh
make ci
```

Runs all smoke and unit suites (Python 3.11+ stdlib only), SVG XML validation, the 5-second demo, and the zero-private-keys scan.

## Preview Status & Documentation

`v0.1.1` is an **initial public preview** verified locally on Python 3.11 and 3.14; prospective multi-repository external shadow piloting remains open before `v1.0`.

- [Agent Skill (`SKILL.md`)](SKILL.md)
- [Protocol `evidence/1`](references/protocol-evidence-v1.md) · [JSON Schema](schemas/evidence-v1.schema.json)
- [Changelog](docs/CHANGELOG.md) · [Slice 1 Conformance](docs/slice-1-conformance.md) · [Slice 2 Adapters](docs/slice-2-adapters.md) · [Slice 3 HALF-LIFE](docs/slice-3-halflife.md) · [Hardening](docs/hardening-deterministic-core.md) · [Epistemic Primitives](docs/epistemic-primitives-block.md)
- [MIT License](LICENSE) · [Security](.github/SECURITY.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of Conduct](.github/CODE_OF_CONDUCT.md)
