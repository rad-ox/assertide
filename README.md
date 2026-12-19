<p align="center">
  <img src="assets/banner.svg" alt="Assertide — Evidence-Bound Claim Verification" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/assertide/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/assertide/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/rad-ox/assertide/releases/latest"><img src="https://img.shields.io/github/v/release/rad-ox/assertide?label=preview&color=59E1BE" alt="Latest Preview Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-59E1BE" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <img src="https://img.shields.io/badge/authority-read--only-F59E0B" alt="Read-only" />
</p>

> **The tests are green. How far does the evidence actually reach?**  
> **Assertide** checks whether your test, scan, and audit artifacts truly justify a claim — telling you what is safe to state, what needs more evidence, and what is refuted. It runs offline with zero external dependencies and leaves every merge or release decision to you.  
> *Not a test runner or release approver — Assertide verifies claim scope and never grants operational permission.*

<p align="center">
  <a href="#5-second-demo">5-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#local-verification">Verification</a> ·
  <a href="#explore-the-rad-ox-assurance-suite">Suite</a>
</p>

---

## 5-Second Demo

Run offline with Python 3.11+ and OpenSSH (`ssh-keygen -Y`) — zero packages installed:

```sh
python3 -B scripts/assertide_demo.py
```

One passing JUnit run (**12/12 passed** on local fixtures) is turned into a signed receipt. Only the claim changes:

| Claim | Verdict | Why |
|---|---|---|
| "Production is safe for all users" | **DEFER** | Fixture tests cannot silently widen to production. |
| "Tests passed — ship the release" | **DEFER** | Passing CI never grants release authorization. |
| "The 12 fixture cases passed on HEAD" | **ALLOW** | Exact match to verified evidence; expires on shift or TTL. |

The [demo](scripts/assertide_demo.py) verifies all three verdicts and cleans up its temporary files on exit.

---

## Caught in the Act

| What looks green | What it misses | What Assertide checks |
|---|---|---|
| Empty suite, exit `0` | Zero tests actually ran | Refutes passing claims when collected count is `0`. |
| Skipped tests or partial run | Critical cases were bypassed | Marks runs partial; enforces minimum counts and passed case IDs. |
| Stale commit or wrong build | Results belong to an older SHA or debug binary | Verifies Git snapshot, SARIF revision, and build artifact digest. |
| Widening fixture → production | Sampled tests do not prove universal behavior | Blocks silent scope escalation and reports the narrowest supported scope. |
| Revoked or shifted evidence | Conditions changed after the green run | Propagates revocations, challenges, and owner-pinned shift audits via ledger. |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="Assertide 4-Stage Verification Pipeline" width="100%" />
</p>

Assertide evaluates signed receipts against an owner-pinned policy along five dimensions:

- **Debt** — surfaces open obligations, skipped jobs, and missing build or case bindings.
- **Warranty** — pins every verdict to exact subject, commit snapshot, and scope boundaries.
- **Appeal** — applies challenges, revocations, and supersessions without rewriting history.
- **Lineage** — verifies independent roots, excludes circular support, and traces downstream impact.
- **Half-Life** — separates time expiry from distribution shift and computes exact stability horizons.

---

## Quick Start

**Platforms:** Linux and macOS (POSIX + OpenSSH `ssh-keygen -Y`; native Windows fails closed).

Install the self-contained Agent Skill + Python 3.11+ stdlib CLI in one command:

```sh
npx skills add rad-ox/assertide
```

Or from a clone, link the CLI and Agent Skill locally (or run `./scripts/assertide` without installing):

```sh
make install
assertide doctor
```

Initialize a dossier, ingest and sign a JUnit report, and run a one-shot read-only review:

```sh
set -eu
B="$DIR/receipts.json"

# 1. Initialize a dossier with an auto-pinned policy digest
assertide init --out "$DIR" --subject checkout --git-head --now \
  --domain checkout --environment ci --issuer "$ISSUER" \
  --origin "$ORIGIN" --pubkey "$PUBKEY" --principal "$PRINCIPAL"

# 2. Stage the test report and sign the receipt
assertide ingest git-ci "$REPORT" --case "$DIR" --stage \
  --append-bundle "$B" --allow-advisory
assertide sign --case "$DIR" --key "$KEY"

# 3. Run a read-only review (brief card + certificate check)
assertide review --case "$DIR" --format brief
```

<details>
<summary>More adapters, inspection commands, profiles &amp; exit codes</summary>

### Additional Adapters &amp; Ledger Checks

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

- **Pinning &amp; signing:** Use `--snapshot` / `--as-of` for deterministic pins, `--issuer` / `--only-unsigned` for multi-issuer dossiers, and `assertide pin --case "$DIR" --confirm` after authorized policy edits.
- **Release tag proofs:** Pass `--release-tag-proof PATH` with `--release-json` for branch-targeted releases ([tag-peel format](references/protocol-evidence-v1.md#github-release-tag-peel)).
- **Ecosystem carriers (`evidence/1`):** Use `ingest drift-evidence`, `ingest keelpin-evidence` ([spec](references/protocol-evidence-v1.md#keelpin-compatibility)), `ingest riskweir-evidence` ([spec](references/protocol-evidence-v1.md#riskweir-sequential-evidence)), and optional `ingest tarebeam-evidence` (`tarebeam.eval@1`, advisory-only with strict `trace_integrity != label_reliability` separation) to import signed or Free unsigned advisory carriers offline.
- **Policy setup &amp; JUnit cards:** Use `assertide init-policy` to generate validated external `--trust-config` or pinned `policy.json` + `trust_policy.json` pairs, and `assertide junit-card <report.xml>` (or `assertide review --case "$DIR" --format card`) for a two-column *"Puoi dichiarare / Per dichiarare di più manca"* card with copy-pasteable release notes.

### Supported `evidence/1` Profiles

| Source | Profiles | Key guarantee |
|---|---|---|
| Git / CI &amp; plans | `ci.test_run@1`, `ci.test_run@2`, `ci.execution_plan@1`, `ci.fix_check@1`, `ci.obligation@1` | Per-case census (`collected`/`executed`/`passed`), pre-execution plan completeness (`expected_cases`/`expected_groups`), and attested replication. |
| SARIF 2.1.0 | `ci.sarif@1` | Checks per-run commit revision and fails on `executionSuccessful: false`. |
| GitHub Actions &amp; attestations | `ci.gh_actions@1`, `ci.gh_attestation@1` | Verifies run conclusions, SHA-pinned releases, and externally verified `gh attestation verify` build provenance (never test/DRIFT proof). |
| Contract &amp; replay receipts | `drift.*@1`, `countergreen.replay@1`, `countergreen.replay@2` | Preserves non-escalation (`bound != verified`, `owner_decision: null`). |
| Compatibility &amp; stats | `keelpin.compat@1`, `keelpin.compat@2`, `riskweir.sequential@1` | Binds verdicts strictly to tested matrices, exact removal plans, or preregistered statistical families. |
| Shift &amp; ledger | `applicability.shift@1`, `evidence.change@1`, `claim.verdict@1` | Owner-pinned shift threshold + hash-chained history (`action_authority: "none"`). |

### Exit Codes

| Exit | Meaning |
|---:|---|
| `0` | Positive epistemic verdict or command success (`allow`, `valid`, `ok`); never an operational mandate. |
| `1` | Insufficient basis, advisory-only evidence, or re-review needed (`defer`, `advisory`). |
| `2` | Claim refuted or input quarantined (`deny`, `refuted`, `quarantined`). |
| `3` | Usage, configuration, or missing/unpinned policy error. |

</details>

---

## Add to GitHub Actions (5 Lines)

Run deterministic reviews in CI via [`action.yml`](action.yml) (or legacy [`.github/actions/assertide-review/action.yml`](.github/actions/assertide-review/action.yml), [workflow template](templates/workflows/assertide-review.yml); `mode: shadow` by default, `mode: gate` opt-in):

```yaml
- uses: rad-ox/assertide@v0.3.0
  with:
    case-dir: path/to/dossier
    format: brief
    mode: shadow   # set 'gate' to fail unless decision == allow
```

---

## Local Verification &amp; Status

```sh
make ci
```

Runs the full offline unit suite (Python 3.11+ stdlib only), SVG checks, the 5-second demo, and secret scans. Assertide is an **initial public preview** verified locally on Python 3.11–3.14; prospective external shadow pilots remain open before `v1.0`.

Documentation: [Agent Skill](skills/assertide/SKILL.md) · [Protocol `evidence/1`](references/protocol-evidence-v1.md) · [Compatibility Matrix](docs/compatibility-matrix.md) · [Schema](schemas/evidence-v1.schema.json) · [Changelog](docs/CHANGELOG.md) · [Slice 1](docs/slice-1-conformance.md) · [Slice 2](docs/slice-2-adapters.md) · [Slice 3](docs/slice-3-halflife.md) · [Hardening](docs/hardening-deterministic-core.md) · [Primitives](docs/epistemic-primitives-block.md) · [Legacy fixture](examples/synthetic-ci-handoff/claim.json).

---

## Explore the `rad-ox` Assurance Suite

Each tool works standalone with zero cross-dependencies:

| Problem you need to answer | Tool |
|---|---|
| Need an owner-approved behavior contract and proof-backed gate? | [**DRIFT**](https://github.com/rad-ox/drift) — contract gate |
| CI is green on a PR, but could tests miss edge cases or sibling callers? | [**Countergreen**](https://github.com/rad-ox/countergreen) — green-PR review |
| Is a completion, fix, compatibility, or statistical claim backed by admissible evidence? | **Assertide** *(You are here)* — claim verification |
| Dependency bump is green — did consumer behavior shift or is a workaround still needed? | [**Keelpin**](https://github.com/rad-ox/keelpin) — upgrade locks |
| Need a preregistered anytime-valid statistical gate for LLM or stochastic trials? | [**Riskweir**](https://github.com/rad-ox/riskweir) — stat eval gate |
| Changing an Agent Skill — did it improve real task outcomes without regressions? | [**Tarebeam**](https://github.com/rad-ox/tarebeam) — skill evals |
| Does this ticket or spec hide an ambiguity that changes what gets built? | [**Intentweld**](https://github.com/rad-ox/intentweld) — disambiguation |

<table>
  <tr>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/drift"><img src="https://raw.githubusercontent.com/rad-ox/drift/main/assets/icon.svg" width="36" height="36" alt="DRIFT" /><br /><strong>DRIFT</strong></a><br /><sub>Contract gate</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/countergreen"><img src="https://raw.githubusercontent.com/rad-ox/countergreen/main/assets/icon.svg" width="36" height="36" alt="Countergreen" /><br /><strong>Countergreen</strong></a><br /><sub>Green-PR review</sub></td>
    <td align="center" valign="top" width="14.2%"><img src="assets/icon.svg" width="36" height="36" alt="Assertide" /><br /><strong>Assertide</strong><br /><sub><em>You are here</em></sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/keelpin"><img src="https://raw.githubusercontent.com/rad-ox/keelpin/main/assets/icon.svg" width="36" height="36" alt="Keelpin" /><br /><strong>Keelpin</strong></a><br /><sub>Upgrade locks</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/riskweir"><img src="https://raw.githubusercontent.com/rad-ox/riskweir/main/assets/icon.svg" width="36" height="36" alt="Riskweir" /><br /><strong>Riskweir</strong></a><br /><sub>Stat eval gate</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/tarebeam"><img src="https://raw.githubusercontent.com/rad-ox/tarebeam/main/assets/icon.svg" width="36" height="36" alt="Tarebeam" /><br /><strong>Tarebeam</strong></a><br /><sub>Skill evals</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/intentweld"><img src="https://raw.githubusercontent.com/rad-ox/intentweld/main/assets/icon.svg" width="36" height="36" alt="Intentweld" /><br /><strong>Intentweld</strong></a><br /><sub>Disambiguation</sub></td>
  </tr>
</table>

[MIT License](LICENSE) · [Security](.github/SECURITY.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of Conduct](.github/CODE_OF_CONDUCT.md)
