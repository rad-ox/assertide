"""Pure evidence packing, argument labelling, and verdict checks."""

from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .envelope import (
    CHALLENGE_PROFILE, GH_ATTESTATION_PROFILE, TOMBSTONE_PROFILE, is_test_or_drift_obligation,
    quantifier_covers, validate_envelope, validate_utc,
)
from .jcs import MAX_SAFE_INT, SHA256_PATTERN, jcs_bytes, sha256_bytes
from .keelpin import PREDICATE as KEELPIN_PREDICATE, PROFILE as KEELPIN_PROFILE, vote as _keelpin_vote
from .riskweir import PREDICATE as RISKWEIR_PREDICATE, PROFILE as RISKWEIR_PROFILE, vote as _riskweir_vote
from .trust import TrustPolicy


MAX_PACKING_NODES = 100_000
_LINEAGE = {"derived_from", "supports", "qualifies"}  # Match graph._lineage.
_CI_RUN_PROFILES = frozenset({"ci.test_run@1", "ci.sarif@1", "ci.gh_actions@1", GH_ATTESTATION_PROFILE})
_EXACT_PROFILE_PREDICATES = {KEELPIN_PROFILE: KEELPIN_PREDICATE, RISKWEIR_PROFILE: RISKWEIR_PREDICATE}
_PROTECTED_BUILD_FIELDS = frozenset({
    "required_build_profile", "required_build_digest", "same_build_obligations",
    "min_collected", "required_case_ids", "max_skipped", "require_immutable_release",
    "build_provenance_policy",
})
_PROV_REPO = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_PROV_WORKFLOW = re.compile(r"^https://[A-Za-z0-9.-]+/[^/\s]+/[^/\s]+/.+@\S+$")
_PROV_HEX = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


@dataclass(frozen=True)
class IndependencePacking:
    satisfied: bool
    count: int
    witness: tuple[str, ...]
    inconclusive: bool


def _profile_matches_predicate(profile: str, predicate: str) -> bool:
    if profile in _EXACT_PROFILE_PREDICATES:
        return predicate == _EXACT_PROFILE_PREDICATES[profile]
    return predicate not in _EXACT_PROFILE_PREDICATES.values()


def pack_independent_supports(
    candidates: Iterable[str], roots: Mapping[str, frozenset[str]], minimum: int, *,
    max_nodes: int = MAX_PACKING_NODES,
) -> IndependencePacking:
    """Decide threshold feasibility; counts below the threshold are best seen."""
    if minimum <= 0:
        return IndependencePacking(True, 0, (), False)
    valid = sorted(rid for rid in candidates if roots.get(rid))
    if not valid:
        return IndependencePacking(False, 0, (), False)
    if all(len(roots[rid]) == 1 for rid in valid):
        by_origin: dict[str, str] = {}
        for rid in valid:
            by_origin.setdefault(next(iter(roots[rid])), rid)
        return IndependencePacking(len(by_origin) >= minimum, len(by_origin),
                                   tuple(list(by_origin.values())[:minimum]), False)

    valid.sort(key=lambda rid: (len(roots[rid]), rid))
    picks = []
    used_roots: set[str] = set()
    for rid in valid:
        if used_roots.isdisjoint(roots[rid]):
            picks.append(rid)
            used_roots.update(roots[rid])
    if len(picks) >= minimum:
        return IndependencePacking(True, len(picks), tuple(sorted(picks[:minimum])), False)

    origins = sorted({origin for rid in valid for origin in roots[rid]})
    bits = {origin: 1 << i for i, origin in enumerate(origins)}
    by_mask: dict[int, str] = {}
    for rid in valid:
        # Identical masks have equal size, so the first ID is the smallest.
        by_mask.setdefault(sum(bits[origin] for origin in roots[rid]), rid)
    items = sorted(by_mask.items(), key=lambda item: (item[0].bit_count(), item[1]))
    suffix_union = [0] * (len(items) + 1)
    for i in range(len(items) - 1, -1, -1):
        suffix_union[i] = suffix_union[i + 1] | items[i][0]

    best = picks
    chosen: list[str] = []
    # Each frame reuses its parent's chosen prefix. Visit inclusion first.
    pending: list[tuple[int, int, int, str | None]] = [(0, 0, 0, None)]
    nodes = 0
    while pending and nodes < max_nodes:
        i, used_mask, depth, added = pending.pop()
        nodes += 1
        del chosen[depth:]
        if added is not None:
            chosen.append(added)
        count = len(chosen)
        if count == minimum:
            return IndependencePacking(True, minimum, tuple(sorted(chosen)), False)
        if count > len(best):
            best = chosen.copy()
        if count + len(items) - i < minimum or not (~used_mask & suffix_union[i]):
            continue
        mask, rid = items[i]
        pending.append((i + 1, used_mask, count, None))
        if not (used_mask & mask):
            pending.append((i + 1, used_mask | mask, count, rid))
    return IndependencePacking(False, len(best), tuple(sorted(best)), bool(pending))


@dataclass(frozen=True)
class EventLabelling:
    in_events: frozenset[str]
    out_events: frozenset[str]
    undec_events: frozenset[str]


def grounded_event_labelling(events: Iterable[str], attacks: Mapping[str, Iterable[str]]) -> EventLabelling:
    """Compute Dung's grounded labelling on the induced event graph."""
    nodes = set(events)
    targets_of = {node: nodes.intersection(attacks.get(node, ())) for node in nodes}
    remaining_attackers = dict.fromkeys(nodes, 0)
    for targets in targets_of.values():
        for target in targets:
            remaining_attackers[target] += 1
    in_set = {node for node, count in remaining_attackers.items() if not count}
    out_set: set[str] = set()
    pending = deque(in_set)
    while pending:
        for target in targets_of[pending.popleft()] - out_set:
            out_set.add(target)
            for node in targets_of[target]:
                remaining_attackers[node] -= 1
                if remaining_attackers[node] == 0 and node not in in_set and node not in out_set:
                    in_set.add(node)
                    pending.append(node)
    return EventLabelling(frozenset(in_set), frozenset(out_set), frozenset(nodes - in_set - out_set))


def _scope_covers(available: dict, wanted: dict, inclusion: bool) -> bool:
    return available == wanted or (
        inclusion and available["domain"] == wanted["domain"]
        and available["environment"] == wanted["environment"]
        and quantifier_covers(available["quantifier"], wanted["quantifier"])
    )


def undominated_scope_alternatives(rows: Iterable[dict], *, allow_scope_inclusion: bool) -> list[dict]:
    """Keep strictly undominated alternatives without hiding contested scopes."""
    groups = defaultdict(list)
    for row in rows:
        subject = row["subject"]
        scope = subject["scope"]
        key = (subject["id"], subject["snapshot"], scope["domain"], scope["environment"], row["contested"])
        groups[key].append((row, scope, set(row["obligations"])))
    surviving = [
        row for group in groups.values() for row, scope, obligations in group
        if not any(
            obligations <= other_obligations and (scope != other_scope or obligations < other_obligations)
            and _scope_covers(other_scope, scope, allow_scope_inclusion)
            for _, other_scope, other_obligations in group
        )
    ]
    return sorted(surviving, key=lambda row: jcs_bytes(row["subject"]))


@dataclass(frozen=True)
class LoadBearingCore:
    core_receipts: tuple[str, ...]
    critical_receipts: tuple[str, ...]
    critical_origins: tuple[str, ...]
    inconclusive: bool = False


def _single_origin_core(
    ordered: list[str], obligations: Mapping[str, str], origins: Mapping[str, str],
    required: set[str] | frozenset[str], minimum: int,
) -> LoadBearingCore:
    obligation_counts = Counter(obligations[r] for r in ordered if r in obligations)
    origin_counts = Counter(origins.values())
    distinct = len(origin_counts)
    if not required <= obligation_counts.keys() or distinct < minimum:
        return LoadBearingCore((), (), ())

    def obligation_cut(rid: str) -> bool:
        ob = obligations.get(rid)
        return ob in required and obligation_counts[ob] == 1

    critical_receipts = tuple(r for r in ordered if obligation_cut(r)
                              or (distinct == minimum and origin_counts[origins[r]] == 1))
    if distinct == minimum:
        critical_origins = tuple(sorted(origin_counts))
    else:
        by_obligation: dict[str, set[str]] = defaultdict(set)
        for rid in ordered:
            ob = obligations.get(rid)
            if ob in required:
                by_obligation[ob].add(origins[rid])
        critical_origins = tuple(sorted({next(iter(group)) for group in by_obligation.values() if len(group) == 1}))

    # Use the same removal order as the general path, updating just the two
    # sufficiency counters affected by each removal.
    core = []
    for rid in ordered:
        origin = origins[rid]
        last_origin = origin_counts[origin] == 1
        if obligation_cut(rid) or (last_origin and distinct == minimum):
            core.append(rid)
        else:
            distinct -= last_origin
            origin_counts[origin] -= 1
            if rid in obligations:
                obligation_counts[obligations[rid]] -= 1
    return LoadBearingCore(tuple(core), critical_receipts, critical_origins)


def compute_load_bearing_core(
    accepted_rids: Iterable[str], obligations_by_rid: Mapping[str, str],
    roots_by_rid: Mapping[str, frozenset[str]], required_obligations: set[str] | frozenset[str],
    minimum: int, *, per_obligation: bool = False,
) -> LoadBearingCore:
    """Keep a provably sufficient core and report only proven critical cuts."""
    accepted = set(accepted_rids)
    ordered = sorted(accepted)
    if not per_obligation and all(len(roots_by_rid.get(r, ())) == 1 for r in ordered):
        origins = {r: next(iter(roots_by_rid[r])) for r in ordered}
        return _single_origin_core(ordered, obligations_by_rid, origins, required_obligations, minimum)

    required_order = sorted(required_obligations)
    inconclusive = False

    def satisfies(subset: set[str]) -> bool | None:
        nonlocal inconclusive
        if not required_obligations <= {obligations_by_rid[r] for r in subset if r in obligations_by_rid}:
            return False
        groups = (((r for r in subset if obligations_by_rid.get(r) == ob) for ob in required_order)
                  if per_obligation else (subset,))
        unknown = False
        for group in groups:
            packing = pack_independent_supports(group, roots_by_rid, minimum)
            if packing.inconclusive:
                unknown = inconclusive = True
            elif not packing.satisfied:
                return False
        return None if unknown else True

    if satisfies(accepted) is not True:
        return LoadBearingCore((), (), (), inconclusive)
    core = accepted.copy()
    for rid in ordered:
        if satisfies(core - {rid}) is True:
            core.remove(rid)
    # Any cut that leaves the proven core intact cannot be critical.
    ordered_core = tuple(rid for rid in ordered if rid in core)
    critical_receipts = tuple(rid for rid in ordered_core if satisfies(accepted - {rid}) is False)
    by_origin: dict[str, set[str]] = {o: set() for r in core for o in roots_by_rid.get(r, ())}
    for rid in accepted:
        for origin in roots_by_rid.get(rid, ()):
            if origin in by_origin:
                by_origin[origin].add(rid)
    critical_origins = tuple(origin for origin in sorted(by_origin) if satisfies(accepted - by_origin[origin]) is False)
    return LoadBearingCore(ordered_core, critical_receipts, critical_origins, inconclusive)


def _drift_domain_vote(body: dict) -> tuple[str | None, str | None]:
    """Keep judgement and certificate eligibility aligned on domain receipt results."""
    profile, result = body["profile"], body["result"]
    if profile == CHALLENGE_PROFILE:
        obligation = f"drift.challenge:{result['behavior']}"
        if result["status"] == "failed":
            return obligation, "obligation_failed"
        if (result["status"] == "passed" and result["binding_verified"] is True and result["failed_attempts"] == 0
                and body["context"]["execution"] is not None):
            return obligation, "supports"
        return obligation, "challenge_not_established"
    if profile == TOMBSTONE_PROFILE:
        obligation = f"drift.tombstone:{result['environment']}"
        if (result["status"] in {"must_cease_by_violated", "must_not_reappear_violated"}
                or result["must_cease_by_violations"] > 0 or result["must_not_reappear_violations"] > 0):
            return obligation, "obligation_failed"
        subject = body["subject"]
        if (result["status"] == "compliant" and result["authority_external"] is True
                and result["rollback_protected"] is True and result["list_epoch"] >= result["min_list_epoch"]
                and result["environment"] == subject["scope"]["environment"]
                and result["target_snapshot"] == subject["snapshot"] and body["context"]["execution"] is not None):
            return obligation, "supports"
        return obligation, "tombstone_not_compliant"
    return None, None


def _ci_run_vote(body: dict, *, max_skipped: int = 0, quantifier: str) -> str | None:
    profile, vote = body["profile"], body["result"]
    outcome = vote["outcome"]
    if profile == "ci.test_run@1":
        if vote["exit_code"] != 0 or vote["failed"] > 0:
            return "test_assertion_failed"
        if vote["collected"] == 0:
            return "zero_tests_collected"
        skipped = _skipped_tests(vote)
        if skipped or outcome == "partial":
            if (quantifier != "universal" and 0 < max_skipped and skipped <= max_skipped
                    and 0 < vote["passed"] <= vote["collected"] and outcome in {"pass", "partial"}):
                return "supports"
            return "tests_skipped_or_not_run"
        if vote["passed"] == vote["collected"] and outcome == "pass":
            return "supports"
    elif profile == "ci.sarif@1":
        if outcome == "stale_revision":
            return "sarif_revision_mismatch"
        if outcome == "fail" or vote["errors"] > 0:
            return "obligation_failed"
        if outcome == "pass" and vote["errors"] == 0:
            return "supports"
    elif profile == "ci.gh_actions@1":
        if outcome == "stale_revision":
            return "stale_snapshot"
        if outcome == "fail" or vote["jobs_failed"] > 0:
            return "obligation_failed"
        if (outcome == "partial" or vote["jobs_skipped"] > 0 or vote["jobs_cancelled"] > 0
                or vote["jobs_passed"] < vote["jobs_total"]):
            return "gh_actions_jobs_skipped"
        if outcome == "pass" and vote["jobs_passed"] == vote["jobs_total"] > 0:
            return "supports"
    elif profile == GH_ATTESTATION_PROFILE:
        if is_test_or_drift_obligation(vote["obligation"]):
            return "provenance_not_test_or_drift_proof"
        if outcome == "stale_revision" or vote["source_commit"] != body["subject"]["snapshot"]:
            return "stale_snapshot"
        if outcome == "fail" or vote["verified_timestamps"] < 1:
            return "obligation_failed"
        if outcome == "pass" and vote["verified_timestamps"] >= 1:
            return "supports"
    return None


def _skipped_tests(result: dict) -> int:
    return max(result.get("skipped") or 0, result["collected"] - result["passed"])


def _invalid_build_policy_field(policy: dict) -> str | None:
    def text(value: object) -> bool:
        return isinstance(value, str) and bool(value.strip())

    def count(value: object, minimum: int) -> bool:
        return type(value) is int and minimum <= value <= MAX_SAFE_INT

    for name in sorted(_PROTECTED_BUILD_FIELDS & policy.keys()):
        value = policy[name]
        if name == "required_build_profile":
            valid = text(value)
        elif name == "required_build_digest":
            valid = isinstance(value, str) and re.fullmatch(SHA256_PATTERN, value) is not None
        elif name == "same_build_obligations":
            valid = (isinstance(value, list) and len(value) >= 2 and all(map(text, value))
                     and len(set(value)) == len(value) and set(value) <= set(policy["required_obligations"]))
        elif name == "min_collected":
            valid = isinstance(value, dict) and all(text(ob) and count(n, 1) for ob, n in value.items())
        elif name == "required_case_ids":
            valid = isinstance(value, dict) and all(
                text(ob) and isinstance(ids, list) and all(map(text, ids))
                for ob, ids in value.items())
        elif name == "max_skipped":
            valid = count(value, 0)
        elif name == "build_provenance_policy":
            req = {"source_repo", "signer_workflow", "signer_digest"}
            opt = {"predicate_type", "oidc_issuer", "require_cli_verified"}
            valid = (isinstance(value, dict) and req <= value.keys() <= req | opt
                     and isinstance(value["source_repo"], str) and _PROV_REPO.fullmatch(value["source_repo"]) is not None
                     and isinstance(value["signer_workflow"], str) and _PROV_WORKFLOW.fullmatch(value["signer_workflow"]) is not None
                     and isinstance(value["signer_digest"], str) and _PROV_HEX.fullmatch(value["signer_digest"]) is not None
                     and ("predicate_type" not in value or text(value["predicate_type"]))
                     and ("oidc_issuer" not in value or text(value["oidc_issuer"]))
                     and ("require_cli_verified" not in value or type(value["require_cli_verified"]) is bool))
        else:
            valid = type(value) is bool
        if not valid:
            return name
    return None


def _build_policy_rejection(body: dict, policy: dict, obligation: str, *, positive: bool) -> str | None:
    profile, vote = body["profile"], body["result"]
    if profile == GH_ATTESTATION_PROFILE and is_test_or_drift_obligation(obligation):
        return "provenance_not_test_or_drift_proof"
    if positive:
        for field in ("build_profile", "build_digest"):
            if (wanted := policy.get("required_" + field)) is not None and vote.get(field) != wanted:
                return field + "_mismatch"
        if (profile == "ci.gh_actions@1" and policy.get("require_immutable_release")
                and vote.get("release_immutable") is not True):
            return "release_tag_not_immutable"
        if profile == GH_ATTESTATION_PROFILE:
            if vote.get("source_commit") != body["subject"]["snapshot"]:
                return "stale_snapshot"
            if prov := policy.get("build_provenance_policy"):
                if (vote.get("source_repo", "").lower() != prov["source_repo"].lower()
                        or vote.get("signer_workflow") != prov["signer_workflow"]
                        or vote.get("signer_digest", "").lower() != prov["signer_digest"].lower()
                        or ("predicate_type" in prov and vote.get("predicate_type") != prov["predicate_type"])
                        or ("oidc_issuer" in prov and vote.get("oidc_issuer") != prov["oidc_issuer"])
                        or (prov.get("require_cli_verified") is True
                            and vote.get("verification_source") != "gh_cli_verified")):
                    return "provenance_policy_mismatch"
        if profile == "ci.test_run@1":
            if vote["collected"] < policy.get("min_collected", {}).get(obligation, 0):
                return "insufficient_collected_tests"
            if required_ids := policy.get("required_case_ids", {}).get(obligation):
                case_ids = vote.get("case_ids") or ()
                if len(case_ids) > vote["passed"] or not set(required_ids) <= set(case_ids):
                    return "missing_required_case_ids"
    return None


def _build_join_groups(bodies: Mapping[str, dict], obligations: Mapping[str, str],
                       joined: set[str]) -> dict[str, set[str]]:
    by_build: dict[str, set[str]] = defaultdict(set)
    for rid, obligation in obligations.items():
        if obligation not in joined:
            continue
        body = bodies[rid]
        vote = body["result"]
        if (digest := vote.get("build_digest")) is None:
            continue
        empty_profile_digest = sha256_bytes(jcs_bytes({"artifacts": {}, "build_profile": vote.get("build_profile")}))
        if (digest != empty_profile_digest
                or any(item.get("role", "").startswith("artifact:") for item in body.get("native", ()))):
            by_build[digest].add(rid)
    return {digest: group for digest, group in by_build.items() if {obligations[r] for r in group} == joined}


def _positive_obligation(body: dict, *, max_skipped: int = 0, quantifier: str | None = None) -> str | None:
    profile, vote = body["profile"], body["result"]
    if profile in _CI_RUN_PROFILES:
        if _ci_run_vote(body, max_skipped=max_skipped,
                        quantifier=quantifier or body["subject"]["scope"]["quantifier"]) == "supports":
            return vote["obligation"]
    elif profile == "ci.fix_check@1":
        if vote["outcome"] == "pass" and vote["cases_verified"] > 0:
            return vote["obligation"]
    elif profile == "ci.obligation@1":
        if vote["outcome"] == "pass":
            return vote["obligation"]
    elif profile == "drift.gate@1":
        if vote["gate"] == "green" and vote["proof"] in {"verified", "killed"} and not vote.get("waivers"):
            return vote["requirement"]
    elif profile in {CHALLENGE_PROFILE, TOMBSTONE_PROFILE}:
        obligation, state = _drift_domain_vote(body)
        if state == "supports":
            return obligation
    elif profile == KEELPIN_PROFILE:
        obligation, state = _keelpin_vote(body)
        if state == "supports":
            return obligation
    elif profile == RISKWEIR_PROFILE:
        obligation, state = _riskweir_vote(body)
        if state == "supports":
            return obligation
    return None


def _current_at(body: dict, now: str) -> bool:
    return body["observed_at"] <= now and (body["valid_until"] is None or now < body["valid_until"])


def _certificate_roots(
    candidates: Mapping[str, str], bodies: Mapping[str, dict], target: str, snapshot: str,
    trusted_origins: frozenset[str], now: str,
) -> dict[str, frozenset[str]]:
    """Resolve validated lineage in postorder, memoizing failures as empty roots."""
    resolved: dict[str, frozenset[str]] = {}
    for candidate in candidates:
        visiting: set[str] = set()
        pending = [(candidate, False)]
        while pending:
            rid, expanded = pending.pop()
            if expanded:
                visiting.remove(rid)
                body = bodies[rid]
                upstream = [(edge["rel"], edge["ref"]) for edge in body["deps"] if edge["rel"] in _LINEAGE]
                root = frozenset()
                if all(resolved.get(ref) for _, ref in upstream):
                    inherited = [resolved[ref] for rel, ref in upstream if rel == "derived_from"]
                    root = frozenset().union(*inherited) if inherited else frozenset(body["origins"])
                resolved[rid] = root if root <= trusted_origins else frozenset()
                continue
            # A back edge has no resolved root; its dependents fail at exit.
            if rid == target or rid in visiting or rid in resolved:
                continue
            body = bodies.get(rid)
            if rid not in candidates:  # Cited candidates already passed these checks.
                checked = validate_envelope(body, declared_id=rid)
                if (not checked.valid_envelope or checked.advisory_only or body["profile"] == "evidence.change@1"
                        or body["subject"]["snapshot"] != snapshot or not _current_at(body, now)):
                    resolved[rid] = frozenset()
                    continue
            visiting.add(rid)
            pending.append((rid, True))
            pending.extend((edge["ref"], False) for edge in body["deps"] if edge["rel"] in _LINEAGE)
    return {rid: resolved[rid] for rid in candidates if resolved.get(rid)}


def check_verdict_certificate(
    result: dict, bodies: Mapping[str, dict], policy: dict, trust: TrustPolicy, now: str,
) -> tuple[bool, list[str]]:
    """Check cited evidence, not authenticity or the completeness of the dossier.

    The caller supplies the pinned policy and authenticated, active bodies.
    Derived witnesses are checked by resolving their lineage independently over bodies.
    """
    if not isinstance(result, dict) or result.get("decision") != "allow" or result.get("action_authority") != "none":
        return False, ["not_epistemic_allow"]
    verdict = result.get("verdict")
    checked = validate_envelope(verdict)
    if not checked.valid_envelope or verdict["profile"] != "claim.verdict@1":
        return False, ["invalid_verdict_envelope"]
    if checked.receipt_id != result.get("verdict_id"):
        return False, ["verdict_digest_mismatch"]
    seal = verdict["result"]
    if seal["status"] != "established" or seal["validity"] != "current" or seal["open"]:
        return False, ["verdict_not_established"]
    if not trust.pinned_policy_digest or trust.pinned_policy_digest != verdict["context"]["policy"]:
        return False, ["policy_pin_mismatch"]
    if validate_utc(now) is None or not _current_at(verdict, now):
        return False, ["verdict_not_current"]
    if not isinstance(policy, dict):
        return False, ["invalid_policy"]
    required, minimum = policy.get("required_obligations"), policy.get("min_independent_origins")
    inclusion = policy.get("allow_scope_inclusion")
    profiles, per_obligation = policy.get("obligation_profiles", {}), policy.get("require_independence_per_obligation", False)
    predicate = seal["predicate"]
    if (not isinstance(required, list) or not required or not all(isinstance(ob, str) and ob for ob in required)
            or type(minimum) is not int or minimum < 0 or type(inclusion) is not bool
            or type(per_obligation) is not bool or not isinstance(profiles, dict)
            or policy.get("predicate", predicate) != predicate
            or policy.get("required_status", "established") != "established"
            or _invalid_build_policy_field(policy) is not None):
        return False, ["invalid_policy"]
    support_refs = {dep["ref"] for dep in verdict["deps"] if dep["rel"] == "supports"}
    invalidated = set(result.get("invalidated_supports", ()))
    for dep in verdict["deps"]:
        if dep["rel"] == "contradicts":
            return False, ["contrary_verdict_dependency"]
        if dep["rel"] == "revokes":
            rev_body = bodies.get(dep["ref"])
            target = (rev_body["deps"][0]["ref"] if isinstance(rev_body, dict)
                      and isinstance(rev_body.get("deps"), list) and rev_body["deps"] else None)
            rescued_ok = (result.get("rescued") is True and bool(invalidated)
                          and invalidated.isdisjoint(support_refs)
                          and (target is None or (target not in support_refs and target != seal["claim"])))
            if not rescued_ok:
                return False, ["contrary_verdict_dependency"]

    subject = verdict["subject"]
    verified: dict[str, str] = {}
    errors = []
    for dep in verdict["deps"]:
        if dep["rel"] != "supports":
            continue
        rid = dep["ref"]
        body = bodies.get(rid)
        checked_support = validate_envelope(body, declared_id=rid)
        if not checked_support.valid_envelope or checked_support.advisory_only:
            errors.append(f"invalid_support:{rid}")
            continue
        supported, profile = body["subject"], body["profile"]
        obligation = _positive_obligation(body, max_skipped=policy.get("max_skipped", 0),
                                          quantifier=subject["scope"]["quantifier"])
        allowed = profiles.get(obligation, ["ci.test_run@1", "drift.gate@1"] if predicate == "tests_passed" else [profile])
        origins = frozenset(body["origins"])
        if (obligation is None or not isinstance(allowed, list) or profile not in allowed
                or not _profile_matches_predicate(profile, predicate)
                or (predicate == "tests_passed" and profile == "ci.obligation@1")
                or _build_policy_rejection(body, policy, obligation, positive=True) is not None
                or (profile == "drift.gate@1" and body["result"].get("scope_restricted") is True
                    and subject["scope"]["quantifier"] == "universal")
                or any(supported[key] != subject[key] for key in ("id", "snapshot"))
                or not _scope_covers(supported["scope"], subject["scope"],
                                     inclusion and profile not in _EXACT_PROFILE_PREDICATES)
                or not _current_at(body, now) or not origins or not origins <= trust.trusted_origins):
            errors.append(f"ineligible_support:{rid}")
            continue
        verified[rid] = obligation
    roots = _certificate_roots(verified, bodies, seal["claim"], subject["snapshot"], trust.trusted_origins, now)
    for rid in tuple(verified):
        if rid not in roots:
            errors.append(f"ineligible_support:{rid}")
            del verified[rid]
    if not set(required) <= set(verified.values()):
        errors.append("missing_required_obligation")
    if joined := set(policy.get("same_build_obligations", ())):
        cited_join = {rid for rid, obligation in verified.items() if obligation in joined}
        groups = _build_join_groups(bodies, verified, joined)
        if not any(group == cited_join for group in groups.values()):
            errors.append("build_join_mismatch")

    witness = result.get("independence_witness", [])
    if (not isinstance(witness, (list, tuple))
            or any(not isinstance(rid, str) or rid not in roots for rid in witness)):
        return False, errors + ["invalid_independence_witness"]
    if per_obligation:
        used_by_ob: dict[str, set[str]] = defaultdict(set)
        counts: dict[str, int] = defaultdict(int)
        for rid in witness:
            obligation = verified[rid]
            if not used_by_ob[obligation].isdisjoint(roots[rid]):
                return False, errors + ["overlapping_independence_witness"]
            used_by_ob[obligation].update(roots[rid])
            counts[obligation] += 1
        if any(counts[obligation] < minimum for obligation in required):
            errors.append("insufficient_independence_per_obligation")
    else:
        if len(witness) < minimum:
            return False, errors + ["invalid_independence_witness"]
        used: set[str] = set()
        for rid in witness:
            if not used.isdisjoint(roots[rid]):
                return False, errors + ["overlapping_independence_witness"]
            used.update(roots[rid])
    return not errors, errors
