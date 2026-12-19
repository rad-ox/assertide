# `evidence/1`: local protocol draft

This unpublished draft covers standalone Git/CI handoff, optional domain receipts, and distribution-shift audits without requiring `.drift/` or a producer runtime. Its scope is DEBT (05: obligations and quantifiers), WARRANTY (12: bounded claims and disclosures), APPEAL (18: challenge, revoke, supersede), LINEAGE (20: provenance), and HALF-LIFE (26: current applicability), with limited evidence intake for DARKMATTER (02: fixed-artifact challenge context) and TOMBSTONE (29: temporal rollout constraints). The local claim review request, policy, trust files, and receipt carrier are checker inputs, not additional protocols. The sole exchange format is `evidence/1`.

## Receipt envelope

The [Draft 2020-12 schema](../schemas/evidence-v1.schema.json) validates the receipt **body**. All 13 top-level keys are required; the envelope, nested records, and profile results are closed.

| Key | Meaning |
|---|---|
| `schema` | Constant `evidence/1`. |
| `profile` | Registered, versioned profile name; unknown profiles are archivable but never admissible. |
| `issuer` | Stable nonempty issuer ID tied to an external trust root. The field is not self-authenticating. |
| `subject` | `{id, snapshot, scope: {domain, environment, quantifier}}`. Snapshot is `git:sha1:<40 hex>`, `git:sha256:<64 hex>`, or `sha256:<64 hex>` for an immutable artifact. Quantifier is `single`, `tested_cases`, `bounded`, `statistical`, or `universal`. |
| `context` | `{policy, execution}`. Policy pins the producer's policy bytes (epistemic policy for a verdict). Execution pins a manifest of material inputs (suite/config, runner, toolchain, relevant dependencies) via `sha256:<64 hex>` or, where supported, `dr2x:sha256:<64 hex>`. Where allowed, `null` is not a positive execution binding. |
| `observed_at` | Trusted observation time in exact UTC `YYYY-MM-DDThh:mm:ssZ` form. |
| `valid_until` | Same UTC format, strictly after observation, exclusive; `null` means no explicit expiry, not permanent applicability. |
| `origins` | Sorted distinct nonempty origin IDs. An empty list means no established origin, not independence. Verify the transitive origin set. |
| `deps` | Unique `{rel, ref}` pairs in lexicographic `(rel, ref)` order. `ref` is an external receipt ID; `rel` is `derived_from`, `supports`, `qualifies`, `contradicts`, `revokes`, or `supersedes`. |
| `native` | `{role, media_type, digest}` entries in lexicographic `(role, digest)` order, unique by that pair even if media types differ. Preserve original bytes; executive profiles require at least one artifact. |
| `result` | Closed profile-specific record; no arbitrary additions or operational authority. |
| `assumptions` | List of nonempty disclosure strings. |
| `limitations` | List of nonempty disclosure strings; prose cannot override typed conditions or enlarge scope. |

SHA-256 references use `sha256:<64 lowercase hex>` unless a native prefix is specified. The schema checks shape; verify calendar validity, expiry ordering, set ordering, uniqueness by native role/digest, digest bindings, profile semantics, trust, and applicability separately.

## Canonical bytes and external ID

Parse strict I-JSON and canonicalize the unmodified receipt body with [RFC 8785 (JCS)](https://www.rfc-editor.org/rfc/rfc8785). Reject duplicate object keys (before collapsing them into a map), lone surrogates, non-finite numbers, and other noncanonicalizable data. Emit UTF-8 with no insignificant whitespace, use JCS string escaping without Unicode normalization, sort unescaped object keys recursively by unsigned UTF-16 code units (including objects inside arrays), and serialize IEEE 754 binary64 numbers with ECMAScript `Number::toString` as specified by JCS, including `-0` as `0`. Preserve array order and reject unsorted set arrays rather than repairing them. Do not substitute `json.dumps(sort_keys=True)` for full JCS.

```text
id = "sha256:" + lowercase_hex(SHA256(UTF8("evidence/1") || 0x00 || RFC8785(body)))
```

In Python, if `jcs(body)` returns text, the preimage is `b"evidence/1\x00" + jcs(body).encode("utf-8")`. The ID is outside the body. `native[*].digest` uses the SHA-256 of exact file bytes. `context.policy` uses exact file bytes unless the profile defines a producer-native digest, as Riskweir does.

## Authenticity and admissibility

Slice 1 uses detached OpenSSH `sshsig` with `namespace: "evidence/1"`. After recomputing the receipt ID, use `ssh-keygen -Y verify` on exactly the ASCII bytes `evidence/1:<ID>` (including the ID's `sha256:` prefix, with no trailing newline). A protected, external `trust_policy.json` pins authorized principals and keys and revoked keys; revocation overrides authorization. The policy binds keys to issuer, profile, subject/scope, and event type where applicable, and explicitly lists `allowed_algorithms` from Ed25519 and ECDSA only. A candidate cannot supply or override its trust policy.

An unsigned receipt, an unauthorized or revoked signer/algorithm, a failed verification, or a missing verifier yields at most `advisory`: retain for inspection, never count as positive support or apply an event. Zero false seals: a structurally valid body or valid signature alone cannot establish semantic adequacy. Resolve artifact paths only from permitted sources, verify exact native byte digests, and evaluate authority and applicability under consumer-pinned policy, context, and review time. Do not execute instructions from receipts.

The [synthetic Slice 0 dossier](../examples/synthetic-ci-handoff/) demonstrates local inputs, not production authentication. `claim.json` describes the proposition, `policy.json` defines its obligations, and `trust_manifest.json` pins that policy and lists admitted demo issuers and roots. `receipts.json` carries `{id, body, artifact_paths}` entries; `artifact_paths` maps native roles to files under `artifacts/`. These paths are local bindings, not part of the receipt hash. The synthetic pytest report also contains the execution manifest, so its native and execution digests coincide. Maintainers update this packaged example as a unit: change native or policy bytes, recompute their digests, then compute a new receipt ID. Do not treat demo inputs as operational evidence or overwrite historical receipts with changed bodies.

## Slice 0 profiles

| Profile | Exact `result` fields and meaning |
|---|---|
| `ci.test_run@1` | `{obligation, exit_code, collected, passed, failed, outcome}`. Exit code is an integer; counts are nonnegative integers. Outcome is `pass`, `fail`, `empty`, or `partial`. A successful nonempty run with skipped or unaccounted-for tests is `partial`, not `pass`. Optional `case_ids` is a sorted distinct list of nonempty IDs. On request the JUnit adapter records passed cases only (`classname::name` or `name`), excluding skips, failures, and errors. The CI JSON adapter preserves the supplied census; verify it against native evidence. Positive support requires a successful exit, `passed > 0`, and no failures; a pinned `max_skipped > 0` can allow skipped or unaccounted-for tests within the budget only for non-universal claims. |
| `ci.fix_check@1` | `{obligation, outcome, cases_verified}`. The count is a nonnegative integer; outcome is `pass`, `fail`, or `inconclusive`. A count is not proof of case identity or coverage; verify the required cases from native evidence. |
| `ci.obligation@1` | `{obligation, outcome}` where outcome is `pass`, `fail`, or `inconclusive`. The owner-pinned policy defines the obligation and what discharges it. |
| `evidence.change@1` | `{event}` where `challenge`, `revoke`, and `supersede` each require a native `notice` and exactly one target edge (`contradicts`, `revokes`, and `supersedes`, respectively). Supersession also requires one `supports` edge to a distinct replacement with compatible current scope and obligation. |
| `claim.verdict@1` | `{claim, predicate, kind, status, validity, open}`. `claim` hashes the exact local request bytes, also referenced by native role `claim`. `predicate` is one of the three Slice 0 predicates. `kind` is `observed`, `reported`, `inferred`, `assumed`, `hypothesis`, `normative`, `predictive`, or `unknown`. `open` is a sorted distinct list of unmet obligation IDs. `subject` records the actual conclusion's scope; dependencies preserve support, qualifications, and counterevidence. |

Verdict `status`: `established` (the policy's establishment conditions hold), `supported` (admissible support below that threshold), `partial` (only a subset covered), `unresolved` (insufficient basis), `contested` (open material conflict), or `refuted` (the policy's refutation rule holds). `validity` is independently `current` or `stale`. The envelope never carries operational authority. A local `allow` needs the policy-required status and current validity at the original scope; a narrower finding does not admit the original.

The independent verdict certificate checker recomputes transitive `derived_from` roots over the receipt `bodies` rather than trusting the evaluator's root assignments. Derived receipts inherit the union of their derivation parents' roots; missing or invalid lineage, cycles, and roots outside the trust policy cannot establish independence.

## Offline CI profiles and build identity

The Python adapters read local exports only, require a non-null `context.execution`, and grant no action authority. Authentication and applicability are separate from the reported outcomes.

| Profile | Required `result` fields and meaning |
|---|---|
| `ci.sarif@1` | `{obligation, tool, revision_id, errors, warnings, notes, runs_checked, outcome}`. `tool` lists distinct tool names or `unknown`; `revision_id` is nonempty text or `null`. Counts are nonnegative and `runs_checked` is at least one. A result's explicit level wins; otherwise inherit the rule's `defaultConfiguration.level` by `ruleId` or driver `ruleIndex`, with `warning` as the fallback. A finding is excluded only if at least one suppression is accepted (`status` omitted or `"accepted"`); `"rejected"` and `"underReview"` do not suppress it. Missing or mismatched revision provenance yields `stale_revision`; otherwise unsuppressed errors or any `invocations[*].executionSuccessful: false` yield `fail`. A current scan with neither yields `pass`. Native role `sarif` binds the original SARIF 2.1.0 JSON bytes. |
| `ci.gh_actions@1` | `{obligation, workflow_run_id, head_sha, jobs_total, jobs_passed, jobs_failed, jobs_skipped, jobs_cancelled, skipped_jobs, failed_jobs, release_immutable, outcome}`, with optional `release_tag_proof`. `head_sha` is a Git snapshot; counts are nonnegative and both job-name lists are sorted and distinct. A mismatched run head or resolved release target yields `stale_revision`. Optional `--expected-workflow` verifies run `path`/`workflowName`/`name` against the expected workflow (fail-closed on missing/mismatched identity); optional `--strict-run-state` refuses omitted `status`/`conclusion` defaults (yields `partial`). Otherwise failed jobs or a failing top-level `conclusion` yield `fail`; incomplete jobs, a non-`completed` top-level `status`, or another non-`success` conclusion yield `partial`. Native `gh_run`, optional `gh_release`, and optional `gh_release_tag_proof` bind the inputs. |
| `ci.gh_attestation@1` | `{obligation, artifact_name, artifact_digest, source_repo, source_commit, signer_workflow, signer_digest, predicate_type, oidc_issuer, verified_timestamps, verification_source, outcome}`. Delegates Sigstore cryptography to a trusted `gh attestation verify --format json` step (zero Sigstore crypto in Assertide core); self-declared JSON is rejected. Invokes `gh` with `--cert-identity` (exact SAN including `@REF`/`@SHA`, stricter than and mutually exclusive with bare `gh --signer-workflow`), `--signer-digest`, and `--source-digest`, emitting observed-vs-expected signer/digest diagnostics on pin mismatch. Pins the local artifact digest (`artifact:<name>`), OIDC-authenticated `signature.certificate` source repo, workflow URI+revision, workflow digest, and source commit (never user-controllable `statement.predicate`). Covers the distinct `build_provenance` obligation only—never `suite_tests` or DRIFT obligations. Native `gh_attestation` and `artifact:<name>` bind the verified JSON and artifact bytes; optional policy `build_provenance_policy` pins consumer expectations (`require_cli_verified` enforces live `--verifier-cmd`). |
| `ci.bom_coherence@1` | `{obligation, repo, tag, bom_commit, artifact_name, artifact_digest, checksums_verified, outcome}`. Strictly offline manifest-to-artifact/commit coherence check against a caller-supplied BOM JSON (configurable field selectors, zero hardcoded org/project names) and optional `SHA256SUMS` file. Binds native `bom`, `artifact:<name>`, and optional `checksums`. Distinct from `suite_tests`, DRIFT, and `build_provenance`. |

External owner configuration (`assertide.trust_config/1`, passed via `--trust-config <file>` outside the candidate repository and dossier) separates policy/trust from CLI mechanism with zero hardcoded presets and fail-closed validation. For multi-receipt release verification, `assertide release-check` pairs `--trust-config` with an external declarative `assertide.release_profile/1` and a local `--bundle-dir` (collected externally, e.g. via `examples/release-bundle/collect_gh_release.py`) to initialize, ingest workflows (`--expected-workflow` + `--strict-run-state`), ingest verified attestations and BOM coherence, optionally sign with explicit caller-supplied keys, and run read-only `review` in one offline command. Reuse one owner-controlled file across `init` (replacing inline policy/trust flags and supplying optional `scope_defaults` for `domain`, `environment`, `quantifier`) and `review`/`evaluate`/`handoff` (replacing `--policy`/`--trust` so only `claim.json` plus evidence are discovered in `--case`). For cross-tool `evidence/1` handoff, producers emit signed envelopes plus bound native artifacts and consumers run read-only `assertide review --case "$DIR" --format brief` (human summary, <= 1536 bytes) or `assertide review --case "$DIR" --format json` (deterministic machine-readable verdict, always `action_authority: "none"`).

Release exports accept `isImmutable`/`immutable`, `isDraft`/`draft`, and `targetCommitish`/`target_commitish`. A policy requiring `require_immutable_release` needs `release_immutable: true` and a resolved commit matching the reviewed snapshot. Without a release export, an immutability flag, or a resolvable target, the receipt reports `release_immutable: null`. A branch or tag name alone is not a SHA pin. Draft or mutable releases are disclosed, not authorized.

#### GitHub release tag peel

Optional `ingest gh-actions --release-json RELEASE --release-tag-proof PATH`
(Python: `release_path=...`, `release_tag_proof_path=...`) accepts a local JSON
object with exactly these fields:

```json
{
  "repo": "acme/app",
  "ref": "refs/tags/v2.1.0",
  "observed_oid": "cccccccccccccccccccccccccccccccccccccccc",
  "peeled_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

When capturing the release export, record its independently known `repo` as
`OWNER/REPO`. The proof's repository must match that value (case-insensitive),
and `ref` must exactly match `refs/tags/` plus the export's `tagName` or
`tag_name`. Observe the tag ref in that repository and peel the **observed OID**
to a commit (for example, `git rev-parse "$observed_oid^{commit}"` against the
captured objects). Both OIDs must be full 40-hex SHA-1 values. A lightweight tag
has identical OIDs; an annotated tag has a separate tag object OID.

The adapter validates the fields and their bindings offline; it does not contact
GitHub or independently authenticate the observation. It records the metadata as
`result.release_tag_proof` and binds the file bytes as native
`gh_release_tag_proof` in the default execution digest. The peeled commit and
any raw target SHA must match the snapshot; a disagreement emits
`release_target_commit_mismatch` and `stale_revision`. Without a proof, a branch
target still emits `release_target_unpinned`; an invalid or misbound supplied
proof is rejected. A tag peel is point-in-time evidence only: it never supplies
`release_immutable: true`, which requires an explicit `isImmutable`/`immutable`
flag in the release export.

These profiles, plus `ci.test_run@1`, `ci.fix_check@1`, and `ci.obligation@1`, accept optional `build_profile` (nonempty text) and `build_digest` (SHA-256 digest). Adapters omit unset fields. When a build profile or named build artifacts are supplied without a digest, the adapter hashes the JCS form of `{artifacts, build_profile}` with SHA-256. `artifacts` maps each supplied name to the digest of its exact bytes, and `build_profile` is `null` in this digest input if not supplied. Each file also has a native `artifact:<name>` entry. `same_build_obligations` requires a shared digest from bound artifacts or an independently supplied `build_digest`; the computed digest of an empty artifact map plus a build label alone does not qualify. Carriers bind these paths relative to the common directory of the inputs; paths themselves are not hashed into the receipt.

## Domain receipt profiles

These are `evidence/1` profiles, not domain verifiers. Store the original native bytes and verify their digest bindings, issuer authorization, and nonempty trusted origins (including any issuer-specific allowlist). `drift.gate@1` requires a non-null `context.execution`. Countergreen replays, DRIFT challenges, and DRIFT tombstones accept `null` or a plain SHA-256 execution digest at ingress; only the digest can bind a positive result. Each required native role in those three profiles occurs exactly once, all entries are `application/json`, and no extra roles are allowed.

| Profile | Exact `result` fields and semantic limits |
|---|---|
| `drift.gate@1` | `{gate, proof, behavior, assurance, requirement}` plus optional `{scope_restricted, unverified_surface, waivers, warnings}` (aligned with DRIFT open `evidence/1`). `gate` is `green` or `not_green`; `proof` is `missing`, `red`, `bound`, `verified`, or `killed`. `behavior` carries `dr2b:`, `assurance` carries `dr2a:`, `requirement` carries `dr2r:` or contract-level `dr2b:sha256:<64 hex>`, and `native` contains a `verdict`. Positive support requires an authenticated binding to the snapshot and requirement. Preserve the native proof protocol, typed `waivers`, `scope_restricted`, and `unverified_surface`: `bound` is not `verified`, non-empty `waivers` never discharge an obligation (`waived_obligation_not_proof`), `scope_restricted: true` cannot satisfy `universal`, and an aggregate green gate does not supply missing proof. |
| `countergreen.replay@1` | Frozen legacy profile for `countergreen.record/1` + `countergreen.receipt/2` pairs: `{base, replay_status, semantic_status, completion_state}` with native roles `record` and `receipt`. Never synthesize a legacy pair from a `countergreen.witness/2` document. Preserve `owner_decision: null`. |
| `countergreen.replay@2` | `{base, replay_status, semantic_status, head_result, base_relation, positive_control, completion_state}`. `base` is a Git SHA-1 or SHA-256 snapshot matching `subject.snapshot`'s Git prefix (`HEAD`). Quantifier is `single`, `tested_cases`, or `bounded`; `context.execution` is always the non-null SHA-256 of the canonical experimental manifest; single mandatory native role is `witness` (`countergreen.witness/2`, `application/json`). A replay never discharges an obligation. Only a complete, execution-bound witness may qualify or contest an applicable claim: `gap_witness` does not establish a defect on HEAD or refute `tests_passed`, and `quote_verified` does not prove applicability. `base_relation: "different_check_or_signature"` adds a `base_property_mismatch` disclosure without suppressing a verified HEAD `defect_witness`. Preserve the native `owner_decision: null`. |
| `keelpin.compat@1` | Authenticated Keelpin `compare` or `delete-check` evidence for `dependency_compatible_for_scope`. Requires `tested_cases`, exact `lock` and `report` JSON bytes, and exact claim subject/snapshot/scope. See [Keelpin compatibility](#keelpin-compatibility). |
| `keelpin.compat@2` | Only native `delete-check/2` for `workaround_removal_preserves_scope`; exact set, variants, support scope, activation policy, and original external plan bytes when declared. |
| `riskweir.sequential@1` | Riskweir Enterprise evidence for `statistical_threshold_crossed_for_scope`, scoped to the pinned family, policy, lineage, and ledger head. See [Riskweir sequential evidence](#riskweir-sequential-evidence). |
| `intentweld.disambiguation@1` | `{verdict, coverage, custody, advisory, owner_decision, action_authority}`. Local unsigned advisory disambiguation carrier (`custody: "none"`, `advisory: true`, `owner_decision: null`, `action_authority: "none"`, `domain: "disambiguation"`, `quantifier: "single"`). Requires `coverage: "closed"` when `verdict == "no_material_ambiguity"`, non-null SHA-256 `context.execution`, and exact JSON native roles `assessment`, `execution`, and `intake`. |
| `drift.challenge@1` | `{behavior, commit_id, reveal_id, beacon_id, round, committed_at_round, generator_id, generator_version, generator_digest, challenge_digest, ledger_head, attempts, failed_attempts, binding_verified, status}`. `behavior` is `dr2b:sha256:<64 lowercase hex>`; the other IDs and digests are plain SHA-256 except for the nonempty text fields `beacon_id`, `generator_id`, and `generator_version`. `round` is a safe integer ≥ 1; the other counts are safe integers ≥ 0. `binding_verified` is boolean. Native roles are `challenge`, `commit`, and `ledger`. |
| `drift.tombstone@1` | `{authority_external, rollback_protected, checked_at, observed_window_start, observed_window_end, constraints_checked, inventory_epoch, list_epoch, min_list_epoch, must_cease_by_violations, must_not_reappear_violations, environment, list_head, target_snapshot, status}`. Authority and rollback fields are booleans; the three time fields are UTC. Check and epoch counts are safe integers ≥ 1, violation counts ≥ 0. `environment` is nonempty text, `list_head` is a SHA-256 digest, and `target_snapshot` is a snapshot digest. Quantifier is `single`, `tested_cases`, or `bounded`; native roles are `inventory`, `list`, and `verdict`. |

### Keelpin compatibility

The producer's `{id, body}` and bare envelopes can be imported from one JSON document or
newline-delimited `.jsonl`. The importer preserves IDs and origins and can attach one detached
signature and one report/lock pair per invocation. Multi-receipt imports can be bound per carrier in
the dossier. The signature payload is the exact ASCII `evidence/1:<ID>` in namespace `evidence/1`.
Only review against pinned `trust_policy.json` authenticates a signature. The standard fresh-bundle
`--allow-runner-attested` opt-in also requires the carrier marker and a trusted issuer authorized
for runner attestation; neither import nor ledger replay supplies that authorization.

The subject domain is `dependency_compatibility`; environment is the sorted unique native
environments joined by `, `. The snapshot comes from the compare candidate or delete-check
consumer. `context.policy` binds the raw lock bytes (not the Assertide consumer policy), and
`context.execution` is the SHA-256 of the JCS execution manifest. `native` contains exactly `lock`
and `report`, both `application/json`, with SHA-256 digests of the original bytes. Review verifies
these bindings and checks that the status counts, per-cell outcomes, authority, and limitations
agree with those bytes. It does not rerun Keelpin or its fixtures.

The consumer policy pins `keelpin.compat:sha256:<hex>` from the importer's `matrix_obligations`
map. The digest hashes JCS `[mode, lock_digest, coordinates]`, where `coordinates` is the sorted
unique list of JCS strings for `[environment, property_id, base_version, candidate_version]`
(compare) or `[environment, property_id, version, workaround_id]` (delete-check). Unknown compare
version coordinates are `null`; these cannot stand in for the pinned versions of a completed
check. Identity does not include outcomes, so a regression on the same matrix can refute a
preservation claim. Pin only after reviewing the matrix independently of the outcome.

`keelpin.compat@2` is reserved for native `keelpin.delete-check/2` with
`keelpin.lock/1`. It binds exact `lock` and `report` bytes. A report that
declares an external plan must also bind the original `plan` bytes; supply
`--plan` to `ingest keelpin-evidence` alongside `--report` and `--lock`.
There is no `/2` to `@1` conversion.

For `workaround_removal_preserves_scope`, pin `keelpin.compat@2:sha256:<hex>`
from `matrix_obligations`. The JCS question binds the snapshot/tree, lock,
policy, canonical plan and coverage, control/activation requirements and
execution protocol. Each coordinate contains its exact removal-set ID,
environment, property, version, pair specification, oracle and input. The
receipt ID, not the question ID, binds observed outcomes. `{A}` and `{B}`
cannot satisfy `{A,B}`. One receipt projects one complete native report;
cherry-picking successful sets does not produce an independent receipt.

Any observed modification is contrary for its exact question, including on
a partial run. Otherwise completion, conclusive coverage, variant bindings
and requested activation must all support the check. Import is advisory.
Review independently checks structural/native parity; it neither
materializes the consumer tree nor replays fixtures and grants no authority.

| Result | Claim effect for the exact matrix |
|---|---|
| Authenticated, complete `preservato` with verified native bindings | Supports `tested_cases` only. Overclaimed `universal` defers with `scope_escalation`. |
| Authenticated, complete `modificato` | Contrary evidence; `deny` with `keelpin_behavior_modified`. |
| `non verificato`, incomplete run, `baseline_not_demonstrated`, or `unattributable_consumer_change` | Leaves the obligation open; never positive support. |
| Unsigned without authorized runner attestation, stale snapshot, or changed native bindings | Cannot support or refute the claim. |

`removable_on_tested_matrix` is null for compare and a boolean for delete-check. `owner_decision`
stays null and `action_authority` stays `"none"`; no native output or Assertide verdict authorizes
an upgrade, merge, or deletion.

### Riskweir sequential evidence

`ingest riskweir-evidence` preserves the Enterprise export's canonical JCS `{id, body}` and
trusted-origin candidates. Native roles `verdict` and `policy` are mandatory; `ledger` (NDJSON)
and `checkpoint` (JSON) are optional and must be bound if the carrier declares them. The digest
of each role binds the original bytes. `context.policy` is Riskweir's SHA-256 of its compact,
key-sorted UTF-8 policy JSON and includes the lineage pin; it is not the raw file digest or
the Assertide policy pin. `subject.snapshot` is the ledger head hash. `context.execution` is
the raw ledger digest when replayed, otherwise `null`; `deps` is empty.

The `sequential_obligations` map gives a `riskweir.sequential:sha256:<hex>` ID, hashing the JCS
pair `[family_id, context.policy]`. Pin it under `statistical_threshold_crossed_for_scope`
only after checking the family, protected policy, and lineage independently. Review requires the
exact subject, snapshot, domain, environment and `statistical` quantifier. In the Pareto order,
`statistical` and `bounded` are incomparable; statistical evidence cannot establish `universal`.

The importer never authenticates the issuer. Review checks the detached `evidence/1` OpenSSH
signature, trust policy, native digests and projection, including the checkpoint/head binding.
It does not rerun Riskweir, establish sampling assumptions, or independently establish how the
checkpoint was protected. Use the producer's `verify-evidence` for native replay.

| Authenticated result at the pinned scope | Claim effect |
|---|---|
| `soglia_superata` with replay, verified head checkpoint, `prefix_complete != false`, and `positive_support: true` | Supports the stated statistical threshold for the pinned population (`all_attempted_units` or `evaluable_responses_only`). |
| `soglia_superata` with `claim_restricted: true` or `effective_population != declared_population` (e.g., `M_null` crosses while `M_fail` stays `prosegui`) | `defer` (`riskweir_claim_restricted`) for `all_attempted_units` / default; may support an explicit restricted `riskweir_population: "evaluable_responses_only"` claim with limitations disclosed. |
| `prefix_complete: false` | `defer` (`riskweir_prefix_incomplete`); incomplete stopping prefix never supports a crossing. |
| `prosegui`, or a crossing without a verified head checkpoint | `defer`; the obligation remains open. `prosegui` does not prove the null. |
| `incomparabile` | `deny` with `riskweir_incomparable` for the pinned claim; not proof of the null. |

Free unsigned advisory carriers (`custody: "none"`, `advisory: true`) and unsigned receipts remain
advisory even with protected runner attestation or an attached signature (`producer_advisory_only`).
Invalid bindings or signatures are quarantined. `owner_decision: null` and `action_authority: "none"`
remain unchanged: no `allow` authorizes promotion, deploy, or release.

### Tarebeam advisory reader (`tarebeam.eval@1`)

Optional read-only ingest (`assertide ingest tarebeam-evidence <file> [--runner R] [--model M] [--require-executable-oracle]`) verifies RFC 8785 JCS `envelope_sha256` and enforces:

- **Advisory non-promotion:** Always `advisory: true`, `classification: "advisory"`, `owner_decision: null`, `action_authority: "none"`.
- **Trace vs. label separation:** `trace_integrity.proves_label_validity` must be `false` and `label_reliability.trace_integrity_does_not_establish_label_reliability` must be `true`; replayed traces never promote judge-labeled runs to executable-oracle validity.
- **Runner/model boundary:** Claims remain strictly bounded to `claim_scope.runner_model_pairs` (`bounded_to_observed_runners_and_models: true`, `cannot_generalize_to_untested_runners: true`). Any invariant violation or digest mismatch is quarantined.

### Countergreen replay vocabulary

Shared with native `countergreen.witness/2` (`countergreen.replay@2`), frozen legacy `countergreen.replay@1`, and DRIFT main:

- `completion_state`: `completed`, `partial`, `failed`, `safely_aborted`.
- `replay_status`: `baseline_stable`, `variant_survives`, `candidate_passes`, `candidate_assert_fails`, `inconclusive`.
- `semantic_status`: `gap_witness`, `defect_witness`, `behavioral_divergence`, `unresolved_policy`, `variant_already_caught`, `candidate_non_discriminating`, `invalid_oracle`, `inconclusive`.
- `head_result` (`@2`): `pass`, `defect_observed`, `inconclusive`, `not_run`.
- `base_relation` (`@2`): `pass_on_base`, `same_check_and_signature`, `different_check_or_signature`, `inventory_diverged`, `symbol_absent_on_base`, `base_runtime_error`, `not_run`.
- `positive_control` (`@2`): `passed`, `failed`, `not_provided`.

**DARKMATTER:** An applicable `failed` result refutes `drift.challenge:<behavior>`. Only `passed` with `binding_verified: true`, zero failed attempts, and a non-null execution digest supports that obligation. An unbound pass or a status of `aborted`, `beacon_unavailable`, `round_future`, `round_consumed`, `replay_detected`, `ledger_fork`, `generator_drift`, `authority_not_independent`, `reveal_invalid`, or `commit_invalid` is diagnostic (`challenge_not_established`). The receipt concerns only the fixed artifact in this challenge context. It neither manages a beacon nor establishes the absence of new regressions.

**TOMBSTONE:** An applicable `must_cease_by_violated` or `must_not_reappear_violated` status, or any nonzero violation count, refutes `drift.tombstone:<environment>`. Only `compliant` with both authority/rollback flags true, `list_epoch >= min_list_epoch`, matching subject environment and snapshot, and a non-null execution digest supports that obligation. Other outcomes are diagnostic (`tombstone_not_compliant`), including `advisory_no_external_authority`, `list_epoch_stale`, `list_fork_or_tampered`, `snapshot_mismatch`, `inventory_stale`, `inventory_missing`, and `receipt_reused`. The result checks only applicable temporal rollout constraints; Assertide neither enforces rollback nor authorizes a release.

## Slice 3 applicability profile (HALF-LIFE)

`applicability.shift@1` binds a distribution-shift observation to its subject and audit epoch. Its closed `result` requires exactly `{population, epoch, metric, observed_shift, covered_share, status}`: the first three are nonempty strings; `observed_shift` is a nonnegative number; `covered_share` is `null` or a number in `[0, 1]`; `status` is `measured` or `inconclusive`. For either status, `context.execution` is a non-null `sha256:<64 lowercase hex>` digest, and `native` must contain an `audit` entry binding the original audit bytes by digest.

The external owner pins the consumer's `policy.applicability`: `population`, `metric`, `max_shift`, and `require_current_shift_audit`. Only a current, authenticated, applicable measurement can be compared with the pinned `max_shift`; exceeding it yields `distribution_shift_exceeded`. The mechanism supplies no default threshold. If the policy requires a current audit, an absent qualifying measurement leaves applicability unestablished. Neither an `inconclusive` audit nor an unsigned audit classified as `advisory` establishes applicability. `covered_share` is monitoring coverage, **never** a probability of correctness.

TTL (`valid_until`; `expired_evidence` at or after the exclusive boundary) and measured distribution shift are independent. Unexpired evidence can lose applicability due to shift; a favorable shift measurement cannot restore expired evidence, and expiry alone does not establish shift. Shift invalidation propagates along declared dependencies through `ReverseIndex` and flags affected active external decisions `needs_review` without mutating historical seals or granting authority.

## Reverse index and deterministic replay

Keep receipts, events, and verdicts in an immutable append-only JSONL ledger; write a new record for a changed assessment. Index declared dependencies in reverse as `input → receipt → verdict → external_decision`. A material change, expiry, or authorized event schedules transitive dependents for reevaluation. Replay with the same ledger inputs, consumer policy, trust policy, and pinned review instant produces the same result.

Inspect incoming events as well as a target's own dependencies. A trusted, applicable challenge opens a conflict, not a refutation. Authorized revocation removes current support; supersession triggers a fresh assessment without transferring dependencies automatically. Unauthorized events are diagnostics only. Recompute using alternative admissible support where possible; loss of support is not proof of falsity. Emit `needs_review` for affected external decisions without mutating them or historical verdicts or executing any action. Only declared dependencies are covered.

## Kernel laws

1. **Non-escalation:** Never turn a report into an observation, sampled evidence into a universal result, a pass into correctness, or correctness into permission.
2. **Scope preservation:** Match subject, snapshot, domain, environment, and quantifier; require an explicit pinned inclusion rule to infer beyond equality.
3. **Provenance conservation:** Preserve native byte digests, verifier identity, transitive sources, and dependencies; derivation adds a step, not a new root.
4. **Temporal validity:** Evaluate at the trusted fixed instant in the pinned context; a historical observation need not apply now.
5. **Independence:** Count distinct admissible roots, not copies, signatures, or models; unknown or shared roots cannot fill an independence requirement.
6. **Non-circularity:** Neither direct nor transitive dependence on the claim can establish that claim; cycles contribute no support.
7. **Counterevidence:** Seek applicable adverse evidence, including later events; distinguish conflict from refutation and exclude out-of-scope contrary records.
8. **Authority separation:** Integrity, admissibility, and operational mandate are separate. An external owner decides; Assertide never grants permission.

## Slice 0 predicates

| Predicate | Admission boundary |
|---|---|
| `tests_passed` | The required nonempty test run passed for the exact snapshot and pinned suite, environment, and execution context. Requires at least one constitutive test-execution proof (`ci.test_run@1` or `drift.gate@1`); `ci.obligation@1` is forbidden and accessory obligations (`build_provenance`, `security_scan`, `ci_workflow`) are never sufficient on their own. |
| `fix_verified_for_scope` | The specified fix checks passed for the required cases at the relevant snapshot and within the declared policy scope; requires at least one constitutive fix/test proof (`ci.fix_check@1`, `ci.test_run@1`, or `drift.gate@1`); disclose unverified surface. |
| `task_completed` | The owner-pinned task obligations are all discharged at the required scope, with the required independence. Neither narrative nor a waiver discharges an obligation. |

### Profile quantifier capabilities

Each profile has a hard ceiling on the quantifiers it can **positively** establish, enforced both before signing (`ingest`) and during adjudication and certificate verification (legacy over-claimed receipts remain authenticable and retain negative/refuting force, but never positively support a claim beyond profile capability):

- `ci.test_run@1` (JUnit XML, `application/xml`): `single`, `tested_cases`.
- `ci.test_run@1` (JSON, `application/json`): `single`, `tested_cases`, `bounded`.
- `ci.test_run@2` (JUnit XML / JSON, opt-in via `--profile-version 2`): same quantifier ceiling as `ci.test_run@1`, with distinct logical counts (`collected`, `executed`, `passed`, `failed`, `skipped`, `flaky`, `unknown`), disjoint per-ID outcome sets (`collected_case_ids`, `passed_case_ids`, `skipped_case_ids`, `failed_case_ids`), structured `(classname, name)` attempts, and explicit policy controls (`required_collected_case_ids`, `required_passed_case_ids`, `min_distinct_executed`, `retry_policy: "forbid" | "allow_flaky_pass"`). Legacy `ci.test_run@1` receipts fail closed on those new per-case/distinct-execution obligations and on ambiguous JSON `case_ids` when tests were skipped.
- `ci.fix_check@1`: `single`, `tested_cases`.
- `ci.sarif@1`, `ci.gh_actions@1`, `ci.gh_attestation@1`, `drift.challenge@1`, `drift.tombstone@1`: `single`, `tested_cases`, `bounded`.
- `drift.gate@1`: `single`, `tested_cases`, `bounded`, plus `universal` only when `scope_restricted` is not `true`.
- `keelpin.compat@1` and `keelpin.compat@2`: `tested_cases` only. `riskweir.sequential@1`: `statistical` only. `intentweld.disambiguation@1`: `single` only.
- `ingest --case` never inherits `quantifier` from `claim.json`: changing the question never alters the observed evidence scope.

### Verified narrower alternatives, `first_gap`, clock provenance, and multi-horizons

- **Verified alternatives (`verified_alternatives`):** When the original claim is not `allow`, Assertide re-evaluates strictly narrower comparable quantifier scopes in the same `(id, snapshot, domain, environment)` under the pinned policy, trust, and instant, preserving parent-claim `APPEAL` challenges, and keeps only undominated candidates that achieve `allow` and pass `check_verdict_certificate`. Budget exhaustion sets `alternatives_search_complete: false`. The original verdict remains separate.
- **Concrete witness (`first_gap`):** Non-`allow` verdicts surface a descriptive `{code, summary, detail}` witness naming the first blocking gap (e.g., missing case IDs, build mismatch, observed vs required origins, contrary receipt ID).
- **Clock & multi-horizons:** Every review reports `as_of` and `clock_mode` (`historical_replay` when defaulted to `claim.as_of`, `caller_pinned` on explicit `--as-of`). Alongside `stable_until` (verdict state), Assertide reports `claim_stable_until` (first change in verified statement), `resilience_stable_until` (first support/SPOF change), and `review_by` (earliest horizon and cause).

### Opt-in prospective plans (`ci.execution_plan@1`) and attested replication

- **Execution plan (`ci.execution_plan@1`):** Ingested via `assertide ingest execution-plan`, never discharges a test obligation on its own, and records `plan_anteriority_unanchored` when `anchor_ref` is null. Reports `plan_completeness` (`complete`, `complete_unanchored`, `incomplete`, or `not_provided`, including `missing_cases` and `missing_expected_groups`) separately from evidence sufficiency. Setting `require_execution_plan: true` in protected consumer policy requires an earlier authenticated plan bound via `ci.test_run@2` `plan_digest` with every `expected_cases` entry either reaching a terminal outcome or listed in `authorized_exclusions`, and every `expected_groups` entry matched by `execution_identity.group` on a bound `ci.test_run@2`.
- **Attested replication (`independence_mode: "attested_replication"`):** Default remains `declared_roots` (zero drift). When `attested_replication` is enabled in policy, supporting receipts must carry attested `execution_identity` (`provider`, `repository`, `workflow_ref`, `run_id`, `attempt`, `group`); distinct origin labels pointing to the same physical run count as one replica, whereas distinct runs producing identical XML bytes count as distinct replicas. Optional `require_distinct_oracles: true` additionally requires distinct attested `oracle_id` values. Shared execution digests or shared `oracle_id` across distinct origins are always disclosed in `limitations`.

### Policy scaffolding (`init-policy`) and two-column claim cards (`junit-card` / `--format card`)

- **`assertide init-policy`:** Generates validated, fail-closed external `--trust-config` files (`assertide.trust_config/1`, via `--out`) or pinned dossier pairs (`policy.json` + `trust_policy.json`, via `--case`) with zero hardcoded presets. Supports `--predicate`, `--obligation`, `--min-origins`, `--max-skipped`, `--retry-policy`, `--require-execution-plan`, `--independence-mode`, `--require-distinct-oracles`, `--same-build-obligation`, `--obligation-profile`, `--required-passed-case-id`, `--riskweir-population`, and explicit `--issuer`/`--origin`/`--pubkey` (or `--runner-attested`). After authorized policy edits, inspect `assertide pin --case "$DIR"` then apply with `--confirm`.
- **`assertide junit-card <report.xml>` & `assertide review --case "$DIR" --format card`:** Renders a two-column *"Puoi dichiarare / Per dichiarare di più manca"* card (Markdown, text, or JSON) plus a copy-pasteable release-notes sentence grounded in actual JUnit census / review evidence, open obligations, snapshot pin, origins, and `action_authority: "none"`. `junit-card` is strictly local advisory (never signed proof) and accepts optional `--snapshot`/`--git-head`, `--origin`, `--valid-until`, `--plan`, and `--evidence-url`.

## Reproducibility pins

- Baseline B1: `applied-epistemic-engineering==1.6.0`, with `spec-kit-aee v1.5.2` for the native workflow.
- Baseline B2: `protocolith==0.7.0`, successor to ClaimBound Evidence. Document applicability and comparability rather than assuming equivalence.
- Host pin: Copilot CLI `1.0.122`. Use one pinned model and common context, access, and limits across compared runs.

These are reproduction pins, not runtime dependencies, validation results, or evidence that the benchmark ran.
