# Changelog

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
