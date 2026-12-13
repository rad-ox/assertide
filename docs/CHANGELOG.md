# Changelog

## v0.1.2 (2026-12-12)

- **Trust policy config & actionable `DEFER`:** Add external `--trust-config <file>` for `init`/`review` (strict mechanism/policy split, zero hardcoded presets) and actionable `DEFER` next-step options with impacts while keeping `action_authority: "none"`.
- **GitHub attestation & release tag-peel binding:** Add `ingest gh-attestation` for `build_provenance` verified externally via `gh attestation verify` (no Sigstore crypto in stdlib core), and `ingest gh-actions --release-tag-proof` to pin branch-targeted releases against peeled tag commits without implying release immutability.
- **Riskweir interop:** `ingest riskweir-evidence` imports native Enterprise `riskweir.sequential@1` carriers. Review authenticates and binds a head-anchored crossing only to the pinned statistical family, policy and lineage. `prosegui` leaves obligations open; `incomparabile` refutes the scoped claim. No Riskweir runtime or promotion authority.
- **Keelpin interop:** `ingest keelpin-evidence` imports compare and workaround-removal exports without changing IDs or granting trust. Review checks the native report and lock, authenticates the issuer, and adjudicates `dependency_compatible_for_scope` for the pinned matrix only. Regressions refute preservation; incomplete or unverified results leave open obligations. No Keelpin runtime is required and no action authority is granted.

- **Verdict fixes:** Require at least one passing test even with a skip allowance. Same-build joins require bound artifacts or an independent build digest, not a shared label. Verdict certificate verification independently recomputes transitive derivation roots.
- **Adapter hardening:** JUnit records only passed case IDs and accounts for pytest call/teardown failures reported separately. SARIF resolves inherited rule levels, honors only accepted suppressions, and catches failed invocations. GitHub Actions ingestion checks run-level status and conclusion, binds the attempt, and requires a SHA-pinned target for release immutability to count. Countergreen's missing HEAD and policy bindings remain disqualifying during replay.
- **Performance and scaling:** Stream build-artifact hashing, avoid deep-copying carriers during admission, and tune verification worker counts. Limit stability-horizon reevaluation to relevant times without recomputing the load-bearing core; add a single-origin fast path and reduce critical-cut checks.
- **GitHub Action:** Review once and render the selected report and optional step summary from that verified result; cap oversized summaries.
- **Ledger:** Serialize appends with a POSIX file lock through flush and `fsync`; reject truncated final lines.
- **CLI:** Add `--version`, a live signature self-test in `doctor`, `init --git-head --now` and policy flags, `ingest --stage`, explicit `pin --confirm`, and parallel signing with `--issuer` and `--only-unsigned` filters. Import bare DRIFT JSONL via `ingest drift-evidence` without adding trust or changing receipt IDs. The offline demo now uses the same `init` → `ingest` → `sign` → `review` flow.

## v0.1.1 (2026-12-10)

- Apply `min_collected` and `required_case_ids` only to supporting test receipts. Failing or empty test runs still refute the claim, even alongside a passing receipt.
- Require revision provenance for every SARIF 2.1.0 run. Reports with a missing or mismatched run revision yield `stale_revision` and cannot discharge the scan obligation.
- Pin CI to the Node 24 releases of `actions/checkout` (v7.0.1) and `actions/setup-python` (v7.1.0).

## v0.1.0 (2026-12-09) — Initial Public Preview (MIT)

- **Standalone `evidence/1` kernel (`assertide/`):** Python 3.11+ standard-library-only verification (`dependencies = []`), RFC 8785 canonicalization (JCS), OpenSSH `sshsig` detached signature verification via system `ssh-keygen -Y` with pure-stdlib header pre-filtering and parallel `VerificationCache`, mandatory external policy pinning, and `action_authority: "none"` throughout.
- **Five core epistemic laws:** `DEBT` (open obligations, build identity joins, `min_collected`, Case-Identity Census), `WARRANTY` (scoped conclusions, partial-order quantifiers, Pareto undominated scope alternatives), `APPEAL` (Dung grounded event labelling `IN/OUT/UNDEC`, event-on-event revocations, admissible-only supersession), `LINEAGE` (exact bitmask independence packing, cycle exclusion, reverse selector index, load-bearing core & SPOF cuts, independent verdict certificate checker), and `HALF-LIFE` (owner-pinned `applicability.shift@1` independent from TTL expiry, exact `stable_until` stability horizon).
- **Read-only shadow adapters (`assertide/adapters/`):**
  - Generic CI & release: `git-ci` (JUnit XML + JSON, `outcome: "partial"` on skipped tests, `--build-profile`/`--artifact-file`, `--record-case-ids`), `sarif` (offline SARIF 2.1.0 with `versionControlProvenance` revision check), `gh-actions` (offline `gh run view` / `gh release view` JSON with skipped/cancelled jobs as open debt and `isImmutable` disclosure), and `shift` (`applicability.shift@1`).
  - First-class native ecosystem support (optional, zero runtime dependency): DRIFT (`drift.gate@1`, `drift.challenge@1`, `drift.tombstone@1`, aligned with DRIFT `main`) and Countergreen (`countergreen.replay@1` with TOCTOU-free native verifier binding and `owner_decision: null`).
- **Zero-friction LLM-first CLI & reusable GitHub Action:** `assertide init`, `assertide ingest --case --append-bundle --allow-advisory`, `assertide sign --case --key`, 1-shot `assertide review --case --format brief` (`<= 1.5 KiB` with auto certificate verification), `handoff`, `impact --receipt`, `verify-ledger`, `make install`, 5-second offline demo (`scripts/assertide_demo.py`), Observatory Deck SVG assets, and composite GitHub Action `.github/actions/assertide-review/action.yml` (`mode: shadow` default, `mode: gate` opt-in).
- **Verification:** Verified on Python 3.11 and Python 3.14 (135+ tests including 200-dossier metamorphic law oracle, DRIFT `evidence/1` interop, and retrospective release overclaim scenarios). External prospective shadow pilot remains open before v1.0.
