"""Append-only evidence history, dependency impact, and deterministic evaluation."""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
import re
import stat
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass, field, replace
from pathlib import Path, PureWindowsPath
from types import MappingProxyType
from typing import Any, BinaryIO

try:
    import fcntl
except ImportError:
    fcntl = None

from .envelope import (
    CHALLENGE_PROFILE, GH_ATTESTATION_PROFILE, KNOWN_PROFILES, SHIFT_COVERAGE_LIMITATION, SHIFT_PROFILE,
    TOMBSTONE_PROFILE, VERDICT_STATUSES, is_test_or_drift_obligation, quantifier_covers,
    quantifier_narrower_or_equal, validate_envelope, validate_subject, validate_utc,
)
from .epistemic import (
    _CI_RUN_PROFILES, _EXACT_PROFILE_PREDICATES, _PROTECTED_BUILD_FIELDS, EventLabelling, IndependencePacking,
    _build_join_groups, _build_policy_rejection,
    _ci_run_vote, _drift_domain_vote, _invalid_build_policy_field, _profile_matches_predicate, _skipped_tests,
    compute_load_bearing_core,
    grounded_event_labelling, pack_independent_supports, undominated_scope_alternatives,
)
from .jcs import MAX_SAFE_INT, JCSError, SHA256_PATTERN, evidence_id, jcs_bytes, load_strict_json, sha256_bytes
from .keelpin import PROFILE as KEELPIN_PROFILE, vote as _keelpin_vote
from .riskweir import PREDICATE as RISKWEIR_PREDICATE, PROFILE as RISKWEIR_PROFILE, vote as _riskweir_vote
from .trust import (
    MAX_SIGNATURE_BYTES, ReceiptVerification, TrustPolicy, VerificationCache,
    _open_directory, _resolve_trusted_root, find_ssh_keygen, verify_receipt,
)

MAX_CARRIERS = 10_000
_PREDICATES = {"tests_passed", "fix_verified_for_scope", "task_completed", *_EXACT_PROFILE_PREDICATES.values()}
_LINEAGE = {"derived_from", "supports", "qualifies"}
_BIDIRECTIONAL = {"contradicts", "revokes", "supersedes", "qualifies"}
_CHANGE = "evidence.change@1"
_VERDICT = "claim.verdict@1"
_COUNTERGREEN = "countergreen.replay@1"
_COUNTERGREEN_UNVERIFIED = {"native_verifier_not_run", "native_verifier_failed",
                            "missing_replay_head_binding", "missing_native_policy_pin"}
_DRIFT_DOMAIN_LIMITATIONS = {
    CHALLENGE_PROFILE: "drift.challenge establishes only fixed artifact in challenge context, not global absence of regressions",
    TOMBSTONE_PROFILE: "drift.tombstone checks temporal rollout constraints only, without rollback enforcement or release authority",
}
_NEGATIVE = {"obligation_failed", "test_assertion_failed", "zero_tests_collected", "keelpin_behavior_modified",
             "riskweir_incomparable"}
_RETIRED = {"revoked_support", "superseded_support", "revoked_key"}
_STALE = _RETIRED | {"expired_evidence", "stale_snapshot"}
_CHAIN_FIELDS = {"prev_sha256", "prev_byte_length"}
_RECEIPT_FIELDS = {"body", "id", "kind", "artifact_paths", "principal", "runner_attested",
                   "signature", "signature_b64", "signature_path", "key_id"}


class LedgerIntegrityError(ValueError):
    """A ledger entry does not match the canonical ledger format."""


class _CheckpointError(LedgerIntegrityError):
    def __init__(self, reason: str, ledger: Ledger | None = None):
        super().__init__(reason)
        self.ledger = ledger


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _strings(value: Any) -> bool:
    return (isinstance(value, list) and all(_text(item) for item in value)
            and len(set(value)) == len(value))


def _digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(SHA256_PATTERN, value) is not None


def _byte_count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= MAX_SAFE_INT


def _checkpoint(digest: str | None, length: int | None) -> tuple[str, int] | None:
    if digest is None and length is None:
        return None
    if not _digest(digest) or not _byte_count(length):
        raise ValueError("checkpoint requires a SHA-256 digest and a non-negative safe byte count")
    return digest, length


def _unchained(entry: dict) -> dict:
    if _CHAIN_FIELDS.isdisjoint(entry):
        return entry
    if not _digest(entry.get("prev_sha256")) or not _byte_count(entry.get("prev_byte_length")):
        raise LedgerIntegrityError("ledger_chain_mismatch")
    return {key: value for key, value in entry.items() if key not in _CHAIN_FIELDS}


def _nullable_text(value: Any) -> bool:
    return value is None or _text(value)


def _receipt_metadata(entry: dict, *, allow_bytes: bool = False) -> bool:
    paths = entry.get("artifact_paths")
    signature = entry.get("signature")
    return (
        entry.keys() <= _RECEIPT_FIELDS
        and entry.get("kind", "receipt") == "receipt"
        and ("id" not in entry or _digest(entry["id"]))
        and (paths is None or isinstance(paths, dict)
             and all(_text(k) and _text(v) for k, v in paths.items()))
        and all(_nullable_text(entry.get(key)) for key in ("principal", "signature_b64", "signature_path", "key_id"))
        and (_nullable_text(signature) or allow_bytes and isinstance(signature, bytes))
        and sum(entry.get(key) is not None for key in ("signature", "signature_b64", "signature_path")) <= 1
        and type(entry.get("runner_attested", False)) is bool
    )


def _check_entry(entry: Any) -> None:
    if not isinstance(entry, dict):
        raise LedgerIntegrityError("expected an entry object")
    kind = entry.get("kind")
    if kind == "receipt":
        if not _receipt_metadata(entry) or not _digest(entry.get("id")):
            raise LedgerIntegrityError("invalid receipt carrier")
        body = entry.get("body")
    elif kind == "verdict":
        required = {"kind", "id", "claim_id", "decision", "narrowed_claim", "reasons",
                    "verdict", "input_refs", "policy_digest", "trust_root_id", "key_ids"}
        obligations = entry.get("required_obligations", [])
        population = entry.get("applicability_population")
        if (not required <= entry.keys() <= required | {"case_id", "required_obligations", "applicability_population"}
                or not all(_text(entry[key]) for key in ("claim_id", "narrowed_claim", "trust_root_id"))
                or not _nullable_text(entry.get("case_id"))
                or not isinstance(obligations, list) or not all(map(_text, obligations))
                or population is not None and not isinstance(population, str)
                or entry["decision"] not in ("allow", "defer", "deny")
                or not all(_strings(entry[key]) for key in ("reasons", "input_refs", "key_ids"))
                or not _digest(entry["id"]) or not _digest(entry["policy_digest"])):
            raise LedgerIntegrityError("invalid verdict carrier")
        body = entry["verdict"]
    elif kind == "decision_ref":
        if (entry.keys() != {"kind", "decision_id", "verdict_ids", "decision_policy", "mandate_ref", "recorded_at"}
                or not _text(entry["decision_id"]) or not _text(entry["decision_policy"])
                or not _nullable_text(entry["mandate_ref"]) or validate_utc(entry["recorded_at"]) is None
                or not _strings(entry["verdict_ids"]) or not entry["verdict_ids"]
                or not all(map(_digest, entry["verdict_ids"]))):
            raise LedgerIntegrityError("invalid external decision reference")
        return
    else:
        raise LedgerIntegrityError("unknown entry kind")
    checked = validate_envelope(body, declared_id=entry["id"])
    if not checked.valid_envelope:
        raise LedgerIntegrityError(", ".join(checked.error_codes))
    if kind == "verdict":
        if body["profile"] != _VERDICT or body["context"]["policy"] != entry["policy_digest"]:
            raise LedgerIntegrityError("verdict profile or policy does not match its carrier")
        valid = body["result"]
        expected = "deny" if valid["status"] == "refuted" else (
            "allow" if valid["status"] == "established" and valid["validity"] == "current" else "defer")
        if entry["decision"] != expected:
            raise LedgerIntegrityError("verdict decision does not match its body")


@dataclass(frozen=True)
class Ledger:
    """Validated logical entries; chain links are metadata on the physical lines."""

    entries: tuple[dict, ...]
    byte_length: int
    sha256: str
    chained_entries: int = 0
    history_verified: bool = False

    @classmethod
    def load(cls, path: Path, *, checkpoint_sha256: str | None = None,
             checkpoint_bytes: int | None = None) -> Ledger:
        checkpoint = _checkpoint(checkpoint_sha256, checkpoint_bytes)
        with path.open("rb") as stream:
            try:
                return cls._read(stream, checkpoint=checkpoint)
            except LedgerIntegrityError as exc:
                if (checkpoint is not None and not isinstance(exc, _CheckpointError)
                        and stream.seek(0, os.SEEK_END) < checkpoint[1]):
                    raise _CheckpointError("checkpoint_truncated") from exc
                raise

    @classmethod
    def _read(cls, stream: BinaryIO, *, checkpoint: tuple[str, int] | None = None) -> Ledger:
        entries = []
        seen = set()
        length = chained = 0
        digest = hashlib.sha256()
        prefix = sha256_bytes(b"") if checkpoint and checkpoint[1] == 0 else None
        for number, line in enumerate(stream, 1):
            if not line.endswith(b"\n"):
                raise LedgerIntegrityError("ledger_truncated_line: expected a canonical JCS line ending in LF")
            try:
                row = load_strict_json(line)
                if jcs_bytes(row) + b"\n" != line:
                    raise LedgerIntegrityError("expected a canonical JCS line ending in LF")
                if not isinstance(row, dict):
                    raise LedgerIntegrityError("expected an entry object")
                entry = _unchained(row)
                if entry is not row:
                    if (row["prev_byte_length"] != length
                            or row["prev_sha256"] != "sha256:" + digest.hexdigest()):
                        raise LedgerIntegrityError("ledger_chain_mismatch")
                    chained += 1
                _check_entry(entry)
                if entry["kind"] == "verdict":
                    entries.append(entry)
                else:
                    encoded = line if entry is row else jcs_bytes(entry) + b"\n"
                    fingerprint = hashlib.sha256(encoded).digest()
                    if fingerprint not in seen:
                        seen.add(fingerprint)
                        entries.append(entry)
            except LedgerIntegrityError as exc:
                if str(exc) == "ledger_chain_mismatch":
                    raise
                raise LedgerIntegrityError(f"line {number}: {exc}") from exc
            except (JCSError, RecursionError) as exc:
                raise LedgerIntegrityError(f"line {number}: {exc}") from exc
            length += len(line)
            digest.update(line)
            if checkpoint and length == checkpoint[1]:
                prefix = "sha256:" + digest.hexdigest()
        verified = checkpoint is not None and prefix == checkpoint[0]
        ledger = cls(tuple(entries), length, "sha256:" + digest.hexdigest(), chained, verified)
        if checkpoint is not None and not verified:
            reason = "checkpoint_truncated" if length < checkpoint[1] else "checkpoint_mismatch"
            raise _CheckpointError(reason, ledger)
        return ledger

    @staticmethod
    def append(path: Path, entry: dict, *, chain: bool = True) -> None:
        _append_ledger(path, [entry], chain=chain)


def _append_ledger(path: Path, entries: Iterable[dict], *, chain: bool = True) -> None:
    # Validate before opening a destination.
    pending = []
    for row in entries:
        if not isinstance(row, dict):
            raise LedgerIntegrityError("expected an entry object")
        entry = _unchained(row)
        _check_entry(entry)
        line = jcs_bytes(row) + b"\n"
        # Reject any values the strict reader would interpret differently.
        _check_entry(_unchained(load_strict_json(line)))
        pending.append((row, line))
    if pending:
        with path.open("a+b") as stream:
            if fcntl is not None:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                length = stream.seek(0, os.SEEK_END)
                if length:
                    stream.seek(-1, os.SEEK_END)
                    if stream.read(1) != b"\n":
                        raise LedgerIntegrityError("cannot append after an incomplete ledger line")
                digest = hashlib.sha256()
                if chain or any("prev_sha256" in row for row, _ in pending):
                    stream.seek(0)
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                lines = []
                for row, line in pending:
                    if "prev_sha256" in row or chain:
                        previous = "sha256:" + digest.hexdigest()
                        if not _byte_count(length):
                            raise LedgerIntegrityError("ledger_chain_mismatch")
                        if "prev_sha256" in row:
                            if row["prev_sha256"] != previous or row["prev_byte_length"] != length:
                                raise LedgerIntegrityError("ledger_chain_mismatch")
                        else:
                            line = jcs_bytes(dict(row, prev_sha256=previous, prev_byte_length=length)) + b"\n"
                    lines.append(line)
                    length += len(line)
                    digest.update(line)
                stream.writelines(lines)
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException:
                # Close under the lock in case the buffered stream retries a failed write.
                stream.close()
                raise
            finally:
                if fcntl is not None and not stream.closed:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def verify_ledger(path: Path, *, checkpoint_sha256: str | None = None,
                  checkpoint_bytes: int | None = None) -> dict:
    """Verify on-disk lines and optionally anchor a prefix to an external checkpoint."""
    ledger = None
    reasons = []
    try:
        ledger = Ledger.load(path, checkpoint_sha256=checkpoint_sha256, checkpoint_bytes=checkpoint_bytes)
    except LedgerIntegrityError as exc:
        reasons.append(str(exc))
        if isinstance(exc, _CheckpointError):
            ledger = exc.ledger
    return dict(valid=not reasons,
                checkpoint_verified=None if checkpoint_sha256 is None else bool(ledger and ledger.history_verified),
                sha256=ledger.sha256 if ledger else None, byte_length=ledger.byte_length if ledger else None,
                entries=len(ledger.entries) if ledger else 0,
                chained_entries=ledger.chained_entries if ledger else 0, reasons=reasons)


@dataclass(frozen=True)
class ImpactReport:
    changed: list[str]
    affected_receipts: list[str]
    affected_verdicts: list[str]
    decisions_needing_review: list[str]
    paths: list[list[str]]
    unmatched: list[str] = field(default_factory=list)


def _subject_selectors(subject: dict) -> tuple[str, str, str]:
    scope = subject["scope"]
    prefix = f"{subject['id']}:{scope['domain']}"
    return (prefix, f"selector:subject:{prefix}",
            f"selector:scope:{subject['id']}:{subject['snapshot']}:{scope['domain']}:{scope['environment']}")


class ReverseIndex:
    """Index declared links, including dangling references, without verifying proofs."""

    def __init__(self, ledger: Ledger | Iterable[dict]):
        self._edges: dict[str, set[str]] = {}
        self._parents: dict[str, set[str]] = defaultdict(set)
        self._aliases: dict[str, set[str]] = defaultdict(set)

        def node(name: str) -> str:
            if name not in self._edges:
                self._edges[name] = set()
                tail = name.partition(":")[2]
                alias = tail.partition(":")[2] if name.startswith("input:") else tail
                if alias and not name.startswith("selector:"):
                    self._aliases[alias].add(name)
            return name

        def edge(upstream: str, downstream: str) -> None:
            self._edges[node(upstream)].add(downstream)
            self._parents[downstream].add(upstream)

        entries = ledger.entries if isinstance(ledger, Ledger) else tuple(ledger)
        receipt_keys = {entry["id"]: entry["key_id"] for entry in entries
                        if entry["kind"] == "receipt" and entry.get("key_id")}
        receipt_bodies = {entry["id"]: entry["body"] for entry in entries if entry["kind"] == "receipt"}

        for entry in entries:
            if entry["kind"] == "receipt":
                body = entry["body"]
                dst = node("receipt:" + entry["id"])
                edge("input:snapshot:" + body["subject"]["snapshot"], dst)
                edge("input:policy:" + body["context"]["policy"], dst)
                if body.get("profile") == SHIFT_PROFILE:
                    population, epoch = body["result"]["population"], body["result"]["epoch"]
                    edge("input:population:" + population, dst)
                    edge(f"input:epoch:{population}:{epoch}", dst)
                if body["context"]["execution"]:
                    edge("input:artifact:" + body["context"]["execution"], dst)
                for item in body["native"]:
                    edge("input:artifact:" + item["digest"], dst)
                for dep in body["deps"]:
                    upstream = "receipt:" + dep["ref"]
                    edge(upstream, dst)
                    if dep["rel"] in _BIDIRECTIONAL:
                        edge(dst, upstream)
                if entry.get("key_id"):
                    edge("input:key:" + entry["key_id"], dst)
            elif entry["kind"] == "verdict":
                dst = node("verdict:" + entry["id"])
                body = entry["verdict"]
                if claim := body.get("result", {}).get("claim"):
                    edge("input:claim:" + claim, dst)
                if snapshot := body.get("subject", {}).get("snapshot"):
                    edge("input:snapshot:" + snapshot, dst)
                edge("input:policy:" + entry["policy_digest"], dst)
                edge("input:trust_root:" + entry["trust_root_id"], dst)
                linked_receipts = {dep["ref"] for dep in entry["verdict"]["deps"]} | {
                    ref.removeprefix("receipt:") for ref in entry["input_refs"]
                    if not ref.startswith(("input:", "verdict:"))
                }
                covered_keys = {receipt_keys[ref] for ref in linked_receipts if ref in receipt_keys}
                for key in entry["key_ids"]:
                    if key not in covered_keys:
                        edge("input:key:" + key, dst)
                for dep in entry["verdict"]["deps"]:
                    edge("receipt:" + dep["ref"], dst)
                for ref in entry["input_refs"]:
                    if ref.startswith(("receipt:", "input:", "verdict:")):
                        edge(ref, dst)
                    else:
                        edge("receipt:" + ref, dst)
                subject = body.get("subject")
                if not validate_subject(subject):
                    prefix, subject_node, scope_node = _subject_selectors(subject)
                    edge(subject_node, dst)
                    edge(scope_node, dst)
                    obligations = entry.get("required_obligations")
                    if obligations is None:
                        obligations = set(body.get("result", {}).get("open", ()))
                        for dep in body["deps"]:
                            receipt = receipt_bodies.get(dep["ref"])
                            if receipt is not None and "result" in receipt and receipt.get("profile") in KNOWN_PROFILES:
                                obligation, _ = _vote(receipt)
                                if obligation is not None:
                                    obligations.add(obligation)
                    for obligation in obligations:
                        edge(f"selector:obligation:{prefix}:{obligation}", dst)
                    if (population := entry.get("applicability_population")) is not None:
                        edge(f"selector:population:{prefix}:{population}", dst)
            else:
                dst = node("decision:" + entry["decision_id"])
                for vid in entry["verdict_ids"]:
                    edge("verdict:" + vid, dst)

    @classmethod
    def from_ledger(cls, ledger: Ledger) -> ReverseIndex:
        return cls(ledger)

    def impact_for_receipt(self, body: dict) -> ImpactReport:
        """Find review candidates for an incoming envelope, without authenticating it."""
        checked = validate_envelope(body)
        if not checked.valid_envelope:
            raise ValueError(", ".join(checked.error_codes))
        prefix, subject_node, scope_node = _subject_selectors(body["subject"])
        triggers = {"receipt:" + dep["ref"] for dep in body["deps"]} | {scope_node}
        profile, result = body["profile"], body["result"]
        if profile in {SHIFT_PROFILE, _COUNTERGREEN}:
            triggers.add(subject_node)
        if profile == SHIFT_PROFILE:
            triggers.add(f"selector:population:{prefix}:{result['population']}")
        if profile in KNOWN_PROFILES and profile in _CI_RUN_PROFILES | {"ci.fix_check@1", "ci.obligation@1", "drift.gate@1"}:
            obligation = result["requirement" if profile == "drift.gate@1" else "obligation"]
            triggers.add(f"selector:obligation:{prefix}:{obligation}")
        elif profile in _DRIFT_DOMAIN_LIMITATIONS or profile in _EXACT_PROFILE_PREDICATES:
            obligation, _ = _vote(body)
            triggers.add(f"selector:obligation:{prefix}:{obligation}")
        return self.impact(triggers & self._edges.keys())

    def _walk(self, starts: Iterable[str]) -> set[str]:
        seen = set(starts)
        pending = deque(seen)
        while pending:
            for child in self._edges[pending.popleft()]:
                if child not in seen:
                    seen.add(child)
                    pending.append(child)
        return seen

    def impact(self, changed: Iterable[str]) -> ImpactReport:
        starts, unmatched = set(), set()
        for trigger in changed:
            if trigger in self._edges:
                starts.add(trigger)
            elif trigger not in self._aliases:
                unmatched.add(trigger)
            starts.update(self._aliases.get(trigger, ()))
        reached = self._walk(starts)
        terminals = {node for node in reached if node.startswith(("verdict:", "decision:"))}
        # Propagation is one multi-source walk. Only the optional path witnesses
        # revisit shared edges: one shortest-path traversal per relevant trigger.
        useful = set(terminals)
        queue = deque(terminals)
        while queue:
            for parent in self._parents.get(queue.popleft(), ()):
                if parent in reached and parent not in useful:
                    useful.add(parent)
                    queue.append(parent)
        paths = []
        for start in sorted(starts & useful):
            distance = {start: 0}
            parents: dict[str, str] = {}
            queue.append(start)
            while queue:
                parent = queue.popleft()
                depth = distance[parent] + 1
                for child in self._edges[parent]:
                    if child not in useful:
                        continue
                    if child not in distance:
                        distance[child] = depth
                        parents[child] = parent
                        queue.append(child)
                    elif distance[child] == depth and parent < parents[child]:
                        parents[child] = parent
            for end in sorted(distance.keys() & terminals):
                path = [end]
                while path[-1] != start:
                    path.append(parents[path[-1]])
                paths.append(path[::-1])

        def ids(prefix: str) -> list[str]:
            return sorted(node[len(prefix):] for node in reached if node.startswith(prefix))

        return ImpactReport(sorted(starts), ids("receipt:"), ids("verdict:"), ids("decision:"), paths,
                            sorted(unmatched))


def _object(raw: bytes, required: set[str], optional: set[str], label: str) -> dict:
    value = load_strict_json(raw)
    if not isinstance(value, dict) or not required <= value.keys() <= required | optional:
        raise ValueError(f"{label}: missing required fields or unexpected fields")
    return value


def _validate_policy(policy_bytes: bytes) -> dict:
    policy = _object(policy_bytes, {"policy_id", "predicate", "required_obligations",
                                    "min_independent_origins", "allow_scope_inclusion", "required_status"},
                     {"synthetic", "applicability", "obligation_profiles",
                      "require_independence_per_obligation"} | _PROTECTED_BUILD_FIELDS, "policy")
    if (not _text(policy["policy_id"])
            or not isinstance(policy["predicate"], str) or policy["predicate"] not in _PREDICATES
            or not _strings(policy["required_obligations"]) or not policy["required_obligations"]
            or type(policy["min_independent_origins"]) is not int or policy["min_independent_origins"] < 0
            or type(policy["allow_scope_inclusion"]) is not bool
            or type(policy.get("require_independence_per_obligation", False)) is not bool
            or not isinstance(policy["required_status"], str) or policy["required_status"] not in VERDICT_STATUSES
            or ("synthetic" in policy and type(policy["synthetic"]) is not bool)):
        raise ValueError("invalid protected consumer policy")
    profiles = policy.get("obligation_profiles", {})
    if (not isinstance(profiles, dict)
            or any(not _text(obligation) or not _strings(names) or not names
                   or not (KNOWN_PROFILES | _CI_RUN_PROFILES).issuperset(names)
                   or (GH_ATTESTATION_PROFILE in names and is_test_or_drift_obligation(obligation))
                   for obligation, names in profiles.items())):
        raise ValueError("invalid protected consumer policy obligation_profiles")
    if bad_field := _invalid_build_policy_field(policy):
        raise ValueError(f"invalid protected consumer policy {bad_field}")
    if (applicability := policy.get("applicability")) is not None:
        fields = {"population", "metric", "max_shift"}
        if (not isinstance(applicability, dict)
                or not fields <= applicability.keys() <= fields | {"require_current_shift_audit", "min_covered_share"}
                or not all(isinstance(applicability[k], str) and applicability[k] for k in ("population", "metric"))
                or type(cap := applicability["max_shift"]) not in (int, float)
                or not math.isfinite(cap) or cap < 0
                or type(coverage := applicability.get("min_covered_share", 1)) not in (int, float)
                or not 0 < coverage <= 1
                or type(applicability.get("require_current_shift_audit", False)) is not bool):
            raise ValueError("invalid protected consumer policy applicability")
    return policy


def _inputs(claim_bytes: bytes, policy_bytes: bytes, as_of: str | None) -> tuple[dict, dict, str]:
    claim = _object(claim_bytes, {"claim_id", "predicate", "subject", "as_of"},
                    {"case_id", "requested_authority", "candidate_policy_override", "dependent_decisions",
                     "synthetic", "narration"}, "claim")
    if (not _text(claim["claim_id"]) or not _nullable_text(claim.get("case_id"))
            or not isinstance(claim["predicate"], str) or claim["predicate"] not in _PREDICATES
            or validate_subject(claim["subject"]) or validate_utc(claim["as_of"]) is None
            or not _nullable_text(claim.get("requested_authority"))
            or not _strings(claim.get("dependent_decisions", []))
            or ("synthetic" in claim and type(claim["synthetic"]) is not bool)
            or ("narration" in claim and not _text(claim["narration"]))):
        raise ValueError("invalid claim identity, scope, timestamp or optional fields")
    now = claim["as_of"] if as_of is None else as_of
    if validate_utc(now) is None:
        raise ValueError("as_of must be a UTC timestamp (YYYY-MM-DDThh:mm:ssZ)")
    policy = _validate_policy(policy_bytes)
    return claim, policy, now


def _signature_file(root: Path | None, name: str) -> bytes:
    parts = Path(name).parts
    if (root is None or not parts or ".." in parts or "\x00" in name
            or Path(name).is_absolute() or PureWindowsPath(name).anchor):
        raise ValueError("signature_path requires a relative file under --sigs-dir")
    base = _resolve_trusted_root(root)
    parent = _open_directory(base.parts + parts[:-1])
    try:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("signature must be a regular file")
            return stream.read(MAX_SIGNATURE_BYTES + 1)
    finally:
        os.close(parent)


@dataclass(frozen=True)
class _Receipt:
    result: ReceiptVerification
    body: Any
    stored: dict | None
    problem: str | None

    @property
    def classification(self) -> str:
        return "quarantined" if self.problem else self.result.classification

    @property
    def reasons(self) -> tuple[str, ...]:
        return (self.problem,) if self.problem else self.result.reasons


def _check_receipt(entry: Any, trust: TrustPolicy, *, artifacts_dir: Path | None,
                   sigs_dir: Path | None, ssh_keygen_path: str | None,
                   allow_runner_attested: bool, cache: VerificationCache | None = None) -> _Receipt:
    if not isinstance(entry, dict):
        entry = {}
    elif "key_id" in entry:
        entry = {key: value for key, value in entry.items() if key != "key_id"}
    body = entry.get("body")
    problem = None
    signature = None
    if not _receipt_metadata(entry, allow_bytes=True):
        problem = "invalid_receipt_carrier"
    else:
        try:
            if (inline := entry.get("signature")) is not None:
                signature = inline if isinstance(inline, bytes) else inline.encode("ascii")
            elif (encoded := entry.get("signature_b64")) is not None:
                signature = base64.b64decode(encoded, validate=True)
            elif (path := entry.get("signature_path")) is not None:
                signature = _signature_file(sigs_dir, path)
        except (OSError, ValueError, binascii.Error, NotImplementedError, AttributeError):
            problem = "invalid_detached_signature"
    runner = allow_runner_attested and entry.get("runner_attested") is True
    checked = verify_receipt(body, trust, declared_id=entry.get("id"),
                             signature=signature, principal=entry.get("principal"),
                             artifact_paths=entry.get("artifact_paths"), artifacts_dir=artifacts_dir,
                             runner_attested=runner and not problem, ssh_keygen_path=ssh_keygen_path,
                             cache=cache)
    stored = None
    if checked.envelope.valid_envelope and problem != "invalid_receipt_carrier":
        stored = dict(kind="receipt", id=checked.receipt_id, body=body,
                      artifact_paths=entry.get("artifact_paths") or {}, principal=entry.get("principal"),
                      signature_b64=None, runner_attested=runner)
        if signature is not None:
            stored["signature_b64"] = base64.b64encode(signature).decode("ascii")
        elif problem:
            # Keep the failed proof separate; do not turn it into a runner fallback.
            stored.update({key: entry[key] for key in ("signature", "signature_b64", "signature_path")
                           if entry.get(key) is not None})
            stored["runner_attested"] = False
        if checked.matched_key_id is not None:
            stored["key_id"] = checked.matched_key_id
    return _Receipt(checked, body, stored, problem)


def _age(body: dict, now: str) -> str | None:
    if body["observed_at"] > now:
        return "future_evidence"
    if body["valid_until"] is not None and now >= body["valid_until"]:
        return "expired_evidence"
    return None


def _vote(body: dict, *, max_skipped: int = 0, quantifier: str | None = None) -> tuple[str | None, str | None]:
    profile, result = body["profile"], body["result"]
    obligation = result.get("obligation")
    if profile in _CI_RUN_PROFILES:
        vote = _ci_run_vote(
            body, max_skipped=max_skipped, quantifier=quantifier or body["subject"]["scope"]["quantifier"])
        return (obligation, vote) if vote is not None else (None, None)
    elif profile in {"ci.fix_check@1", "ci.obligation@1"}:
        if result["outcome"] == "fail":
            return obligation, "obligation_failed"
        if result["outcome"] == "pass" and (profile == "ci.obligation@1" or result["cases_verified"] > 0):
            return obligation, "supports"
    elif profile == "drift.gate@1":
        obligation = result["requirement"] or "drift_gate"
        if result["proof"] == "red":
            return obligation, "obligation_failed"
        if result["gate"] == "not_green":
            return obligation, "gate_not_green"
        if result.get("waivers"):
            return obligation, "waived_obligation_not_proof"
        return obligation, {"verified": "supports", "killed": "supports",
                            "bound": "bound_not_verified", "missing": "missing_proof"}[result["proof"]]
    elif profile in _DRIFT_DOMAIN_LIMITATIONS:
        return _drift_domain_vote(body)
    elif profile == KEELPIN_PROFILE:
        return _keelpin_vote(body)
    elif profile == RISKWEIR_PROFILE:
        return _riskweir_vote(body)
    # Countergreen can contest a claim but never votes on an obligation.
    return None, None


def _replay_evidence(bodies: Mapping[str, dict], replays: set[str], inactive: dict[str, str],
                     subject: dict, predicate: str, applicable_targets: set[str], now: str,
                     reasons: set[str]) -> tuple[set[str], set[str]]:
    conflicts, diagnostics = set(), set()
    for rid in replays:
        body = bodies[rid]
        result = body["result"]
        semantic = result["semantic_status"]
        complete = result["completion_state"] == "completed" and body["context"]["execution"] is not None
        targets = {dep["ref"] for dep in body["deps"] if dep["rel"] == "contradicts"}
        if not _same_environment(body["subject"]["scope"], subject["scope"]):
            reasons.add("out_of_scope_counterevidence_ignored")
            continue
        unrelated = bool(targets and targets.isdisjoint(applicable_targets))
        if unrelated:
            reasons.add("out_of_scope_counterevidence_ignored")
            # A gap is never counterevidence to tests_passed. An audit of
            # another obligation in the same dossier can still be disclosed.
            if not (predicate == "tests_passed" and semantic == "gap_witness"
                    and rid not in inactive and complete
                    and any(bodies[ref]["subject"] == body["subject"] for ref in targets if ref in bodies)):
                continue
        if not _COUNTERGREEN_UNVERIFIED.isdisjoint(body["limitations"]):
            reasons.add("countergreen_unverified_ignored")
            continue
        if body["observed_at"] > now:
            reasons.add("as_of_precedes_evidence")
        if rid in inactive:
            reasons.add(inactive[rid])
            if inactive[rid] in {"stale_snapshot", "expired_evidence", "future_evidence"}:
                reasons.add("stale_countergreen_replay_rejected")
            continue
        if not complete:
            reasons.add("countergreen_incomplete_ignored")
        elif semantic == "defect_witness":
            conflicts.add(rid)
            reasons.add("countergreen_defect_witness_conflict")
        elif semantic == "gap_witness":
            if predicate != "tests_passed":
                conflicts.add(rid)
                reasons.add("countergreen_gap_witness_conflict")
            else:
                reasons.add("countergreen_gap_witness_noted")
        elif semantic == "variant_already_caught":
            reasons.add("countergreen_variant_already_caught_noted")
        if rid not in conflicts:
            diagnostics.add(rid)
    return conflicts, diagnostics


def _shift_evidence(bodies: Mapping[str, dict], scoped: set[str], inactive: dict[str, str],
                    applicability: dict, now: str, reasons: set[str]) -> tuple[set[str], set[str], set[str], bool]:
    exceeded, within, diagnostics = set(), set(), set()
    stale = False
    for rid in scoped:
        state = inactive.get(rid)
        if state in {"superseded_support", "unresolved_lineage"}:
            continue
        body = bodies[rid]
        result = body["result"]
        if state in {"revoked_support", "revoked_key"}:
            reasons.add(state)
            stale = True
        elif _age(body, now) is not None:
            reasons.add("stale_shift_audit")
            stale = True
        elif result["metric"] != applicability["metric"]:
            reasons.add("shift_metric_mismatch")
        else:
            minimum, covered = applicability.get("min_covered_share"), result["covered_share"]
            inconclusive = result["status"] == "inconclusive" or covered == 0
            insufficient = minimum is not None and (covered is None or covered < minimum)
            if inconclusive:
                reasons.add("inconclusive_shift_audit")
            if insufficient:
                reasons.add("insufficient_shift_coverage")
            if not (inconclusive or insufficient):
                group = exceeded if result["observed_shift"] > applicability["max_shift"] else within
                group.add(rid)
                continue
        diagnostics.add(rid)
    if exceeded:
        reasons.add("distribution_shift_exceeded")
    elif within:
        reasons.add("shift_within_owner_threshold")
    return exceeded, within, diagnostics, stale


def _same_environment(available: dict, wanted: dict) -> bool:
    return available["domain"] == wanted["domain"] and available["environment"] == wanted["environment"]


def _scope_covers(available: dict, wanted: dict, inclusion: bool) -> bool:
    return available == wanted or (inclusion and _same_environment(available, wanted)
                                   and quantifier_covers(available["quantifier"], wanted["quantifier"]))


def _ancestors(starts: Iterable[str], bodies: Mapping[str, dict], *, lineage_only: bool = False) -> set[str]:
    reached = set(starts)
    pending = deque(reached)
    while pending:
        for dep in bodies.get(pending.popleft(), {}).get("deps", ()):
            ref = dep["ref"]
            if ref in bodies and ref not in reached and (not lineage_only or dep["rel"] in _LINEAGE):
                reached.add(ref)
                pending.append(ref)
    return reached


def _lineage(bodies: Mapping[str, dict], inactive: dict[str, str], target: str,
             origins: frozenset[str], candidates: Iterable[str],
             contested: set[str]) -> tuple[dict[str, frozenset[str]], dict[str, str]]:
    """Iterative memoized DFS; a deep chain cannot exhaust Python's call stack."""
    roots: dict[str, frozenset[str]] = {}
    failures: dict[str, str] = {}
    for candidate in candidates:
        if candidate in roots:
            continue
        visiting = {candidate}
        stack = [(candidate, iter(bodies[candidate]["deps"]))]
        while stack:
            rid, deps = stack[-1]
            dep = next(deps, None)
            if dep is not None:
                if dep["rel"] not in _LINEAGE:
                    continue
                ref = dep["ref"]
                if ref == target or ref in visiting:
                    failures[rid] = "circular_support"
                elif ref in bodies and ref not in roots:
                    visiting.add(ref)
                    stack.append((ref, iter(bodies[ref]["deps"])))
                continue
            stack.pop()
            visiting.remove(rid)
            body = bodies[rid]
            upstream = [(dep["rel"], dep["ref"]) for dep in body["deps"] if dep["rel"] in _LINEAGE]
            root = frozenset(body["origins"])
            inherited = [roots.get(ref, frozenset()) for rel, ref in upstream if rel == "derived_from"]
            problem = failures.get(rid) or inactive.get(rid)
            for _, ref in upstream:
                if not roots.get(ref) or ref == target or ref in contested:
                    reason = ("unresolved_counterevidence" if ref in contested else
                              failures.get(ref) or inactive.get(ref) or "unresolved_lineage")
                    if not problem or reason == "circular_support" or (reason in _STALE and problem not in _STALE):
                        problem = reason
            if body["profile"] == _CHANGE:
                problem = problem or "unresolved_lineage"
            if inherited:
                root = frozenset().union(*inherited)
            if not root or not root <= origins:
                problem = problem or "unresolved_lineage"
            if problem:
                failures[rid] = problem
            roots[rid] = frozenset() if problem else root
    return roots, failures


def _replacement_matches(old: dict, new: dict) -> bool:
    if old["profile"] == SHIFT_PROFILE:
        return (new["profile"] == SHIFT_PROFILE
                and new["observed_at"] >= old["observed_at"]
                and new["result"]["status"] == "measured"
                and all(new["result"][key] == old["result"][key] for key in ("population", "metric")))
    obligation, _ = _vote(new)
    return obligation is not None and obligation == _vote(old)[0]


def _event_revocations(bodies: Mapping[str, dict], events: set[str],
                       inactive: dict[str, str]) -> tuple[dict[str, tuple[str, ...]], EventLabelling]:
    active = events - inactive.keys()
    attacks = {}
    for rid in active:
        event = bodies[rid]
        old = event["deps"][0]["ref"]
        if (event["result"]["event"] == "revoke" and old in active
                and event["subject"] == bodies[old]["subject"]
                and event["observed_at"] >= bodies[old]["observed_at"]):
            attacks[rid] = (old,)
    return attacks, grounded_event_labelling(active, attacks)


def _events(bodies: Mapping[str, dict], admissible: frozenset[str], inactive: dict[str, str],
            subject: dict, cid: str, relevant: set[str], challengeable: set[str],
            reasons: set[str]) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, set[str]], set[str]]:
    challenges: dict[str, set[str]] = defaultdict(set)
    revocations: dict[str, set[str]] = defaultdict(set)
    replacements: dict[str, set[str]] = defaultdict(set)
    events = {rid for rid in admissible if bodies[rid]["profile"] == _CHANGE}
    meta_revocations, labelling = _event_revocations(bodies, events, inactive)
    if labelling.out_events:
        reasons.add("change_event_revoked")
    undecided = set()
    if labelling.undec_events:
        reasons.add("change_cycle_undecided")
        targeters: dict[str, set[str]] = defaultdict(set)
        for rid in events:
            targeters[bodies[rid]["deps"][0]["ref"]].add(rid)
        affected = {cid} | relevant
        pending = deque(affected)
        while pending:
            for rid in targeters.get(pending.popleft(), ()):
                if rid not in affected:
                    affected.add(rid)
                    pending.append(rid)
        scopes = {jcs_bytes(bodies[rid]["subject"]) for rid in relevant}
        scopes.add(jcs_bytes(subject))
        # A closed appeal cycle has no terminal target; its exact subject
        # still identifies the scope whose change history is undecided.
        undecided = {rid for rid in labelling.undec_events
                     if rid in affected or jcs_bytes(bodies[rid]["subject"]) in scopes}
    for rid in events - labelling.out_events - labelling.undec_events - meta_revocations.keys():
        body = bodies[rid]
        event = body["result"]["event"]
        old = body["deps"][0]["ref"]
        if old not in relevant and not (event == "challenge" and old == cid):
            if (event == "revoke" and old in events and inactive.get(rid) == "future_evidence"
                    and body["subject"] == bodies[old]["subject"]
                    and body["observed_at"] >= bodies[old]["observed_at"]
                    and body["subject"]["id"] == subject["id"]
                    and body["subject"]["scope"]["domain"] == subject["scope"]["domain"]):
                reasons.add("as_of_precedes_evidence")
            else:
                reasons.add("change_target_not_applicable")
            continue
        shift_target = old in bodies and bodies[old]["profile"] == SHIFT_PROFILE
        # A population audit is not restricted to the claim snapshot. Its event
        # must still match the old scope and the appropriate audit snapshot.
        event_subject = body["subject"]
        old_subject = subject if old == cid else bodies[old]["subject"]
        scope, desired = event_subject["scope"], subject["scope"]
        if event == "challenge" and scope["domain"] != desired["domain"]:
            reasons.add("out_of_scope_counterevidence_ignored")
            continue
        if event_subject["id"] != old_subject["id"] or scope != old_subject["scope"]:
            reasons.add("incompatible_change_scope")
            continue
        if rid in inactive and not (shift_target and inactive[rid] == "stale_snapshot"):
            reasons.add(inactive[rid])
            if (inactive[rid] == "future_evidence" and event_subject["id"] == subject["id"]
                    and scope["domain"] == desired["domain"]):
                reasons.add("as_of_precedes_evidence")
            continue
        if event == "challenge":
            if (event_subject["snapshot"] == old_subject["snapshot"]
                    and (shift_target or old_subject["snapshot"] == subject["snapshot"])
                    and (old == cid or old in challengeable)):
                challenges[old].add(rid)
            else:
                reasons.add("change_target_not_applicable")
        elif event == "revoke":
            if event_subject["snapshot"] == old_subject["snapshot"]:
                revocations[old].add(rid)
            else:
                reasons.add("change_target_not_applicable")
        else:
            new = body["deps"][1]["ref"]
            if (new in admissible and bodies[new]["subject"] == event_subject
                    and _age(bodies[new], body["observed_at"]) is None
                    and _replacement_matches(bodies[old], bodies[new])):
                replacements[old].add(rid)
            else:
                reasons.add("incompatible_replacement")
    return challenges, revocations, replacements, undecided


def _prior(ledger: Ledger | None, claim_id: str) -> list[dict]:
    return [entry for entry in ledger.entries
            if entry["kind"] == "verdict" and entry["claim_id"] == claim_id] if ledger else []


def _decisions(ledger: Ledger | None, verdict_ids: set[str]) -> set[str]:
    return {entry["decision_id"] for entry in ledger.entries
            if entry["kind"] == "decision_ref" and not verdict_ids.isdisjoint(entry["verdict_ids"])} if ledger else set()


def _ledger_receipts(ledger: Ledger | None) -> Iterable[dict]:
    return (entry for entry in ledger.entries if entry["kind"] == "receipt") if ledger else ()


@dataclass(frozen=True)
class AdmittedDossier:
    """Verified ingress snapshot. Treat nested receipt documents as read-only."""

    bodies: Mapping[str, dict]
    admissible: frozenset[str]
    checks: Mapping[str, tuple[_Receipt, ...]]
    stored: tuple[dict, ...]
    quarantined: tuple[str, ...]
    advisory: tuple[str, ...]
    ingress_reasons: frozenset[str]
    revoked_key_rids: frozenset[str]
    verified_key_ids: Mapping[str, tuple[str, ...]]
    carrier_count: int
    _trust: TrustPolicy = field(repr=False, kw_only=True)
    _diagnostics: tuple[tuple[str | None, str, tuple[str, ...]], ...] = field(repr=False, kw_only=True)


def admit_dossier(receipt_entries: list[dict], trust: TrustPolicy, *, artifacts_dir: Path | None = None,
                  sigs_dir: Path | None = None, ssh_keygen_path: str | None = None,
                  allow_runner_attested: bool = False, ledger: Ledger | None = None,
                  max_workers: int | None = None) -> AdmittedDossier:
    """Verify carriers once, borrowing read-only nested data and separating runner grants."""
    if not isinstance(trust, TrustPolicy) or not isinstance(receipt_entries, list):
        raise ValueError("an external trust policy and a list of receipt carriers are required")
    ledger_entries = list(_ledger_receipts(ledger))
    count = len(ledger_entries) + len(receipt_entries)
    if count > MAX_CARRIERS:
        raise ValueError("too_many_carriers")
    if max_workers is None:
        max_workers = min(32, max(8, (os.cpu_count() or 4) * 2))
    trust = replace(trust, issuers=MappingProxyType(dict(trust.issuers)))
    ssh_keygen_path = find_ssh_keygen() if ssh_keygen_path is None else ssh_keygen_path
    all_entries = [(entry, False) for entry in ledger_entries] + [(entry, True) for entry in receipt_entries]
    with VerificationCache() as cache:
        def check(item: tuple[dict, bool]) -> _Receipt:
            entry, fresh = item
            return _check_receipt(dict(entry) if isinstance(entry, dict) else entry, trust,
                                  artifacts_dir=artifacts_dir, sigs_dir=sigs_dir,
                                  ssh_keygen_path=ssh_keygen_path,
                                  allow_runner_attested=fresh and allow_runner_attested, cache=cache)

        if count <= 1 or max_workers <= 1:
            checked_entries = list(map(check, all_entries))
        else:
            with ThreadPoolExecutor(max_workers=min(max_workers, count)) as pool:
                checked_entries = list(pool.map(check, all_entries))

    checks: dict[str, list[_Receipt]] = defaultdict(list)
    stored = []
    diagnostics = set()
    for (_, fresh), checked in zip(all_entries, checked_entries):
        rid = checked.result.receipt_id
        if fresh and checked.stored is not None:
            stored.append(checked.stored)
        if rid is not None and checked.result.envelope.valid_envelope:
            checks[rid].append(checked)
        if checked.classification != "admissible":
            diagnostics.add((rid, checked.classification, checked.reasons))
    return AdmittedDossier(
        bodies=MappingProxyType({rid: carriers[0].body for rid, carriers in checks.items()}),
        admissible=frozenset(rid for rid, carriers in checks.items()
                             if any(c.classification == "admissible" for c in carriers)),
        checks=MappingProxyType({rid: tuple(carriers) for rid, carriers in checks.items()}),
        stored=tuple(stored),
        quarantined=tuple(sorted({rid or "unidentified" for rid, state, _ in diagnostics if state == "quarantined"})),
        advisory=tuple(sorted({rid or "unidentified" for rid, state, _ in diagnostics if state == "advisory"})),
        ingress_reasons=frozenset(code for _, _, codes in diagnostics for code in codes),
        revoked_key_rids=frozenset(rid for rid, carriers in checks.items()
                                   if any("revoked_key" in c.reasons for c in carriers)),
        verified_key_ids=MappingProxyType({
            rid: tuple(sorted({c.result.matched_key_id for c in carriers if c.result.matched_key_id is not None}))
            for rid, carriers in checks.items()
        }),
        carrier_count=count,
        _trust=trust,
        _diagnostics=tuple(sorted(diagnostics, key=lambda d: (d[0] or "", d[1], d[2]))),
    )


def judge_dossier(dossier: AdmittedDossier, claim_bytes: bytes, policy_bytes: bytes, trust: TrustPolicy,
                  *, as_of: str | None = None, ledger: Ledger | None = None, include_horizon: bool = True,
                  include_core: bool = True) -> dict:
    """Judge already verified evidence without I/O. Re-admit when trust changes."""
    claim, policy, now = _inputs(claim_bytes, policy_bytes, as_of)
    if trust != dossier._trust:
        raise ValueError("dossier was admitted under a different trust policy")
    cid, pid = sha256_bytes(claim_bytes), sha256_bytes(policy_bytes)
    subject, predicate = claim["subject"], claim["predicate"]
    required = set(policy["required_obligations"])
    inclusion = policy["allow_scope_inclusion"]
    minimum = policy["min_independent_origins"]
    profiles = policy.get("obligation_profiles", {})
    reasons = set(dossier.ingress_reasons)
    if claim.get("candidate_policy_override") is not None:
        reasons.add("candidate_policy_weakened")
    bodies, admissible = dossier.bodies, dossier.admissible
    inactive = {}
    for rid, body in bodies.items():
        if rid not in admissible:
            if rid in dossier.revoked_key_rids:
                inactive[rid] = "revoked_key"
            else:
                inactive[rid] = "unresolved_lineage"
        elif (age := _age(body, now)) is not None:
            inactive[rid] = age
        elif body["subject"]["snapshot"] != subject["snapshot"]:
            inactive[rid] = "stale_snapshot"

    votes = {rid: _vote(body, max_skipped=policy.get("max_skipped", 0),
                        quantifier=subject["scope"]["quantifier"]) if body["profile"] in KNOWN_PROFILES else (None, None)
             for rid, body in bodies.items()}
    replays = {rid for rid in admissible if bodies[rid]["profile"] == _COUNTERGREEN
               and bodies[rid]["subject"]["id"] == subject["id"]}
    unverified_replays = {rid for rid, body in bodies.items()
                          if body["profile"] == _COUNTERGREEN and body["subject"]["id"] == subject["id"]
                          and not _COUNTERGREEN_UNVERIFIED.isdisjoint(body["limitations"])}
    applicability = policy.get("applicability") if trust.pinned_policy_digest == pid else None
    scoped_shifts: set[str] = set()
    shift_reasons: set[str] = set()
    if applicability is not None:
        for rid, body in bodies.items():
            if body["profile"] != SHIFT_PROFILE or body["subject"]["id"] != subject["id"]:
                continue
            if (_same_environment(body["subject"]["scope"], subject["scope"])
                    and body["result"]["population"] == applicability["population"]):
                scoped_shifts.add(rid)
                if rid in admissible and body["observed_at"] > now:
                    shift_reasons.add("as_of_precedes_evidence")
            elif rid in admissible:
                shift_reasons.add("out_of_scope_shift_audit_ignored")
    relevant = {rid for rid, (obligation, _) in votes.items()
                if obligation in required and bodies[rid]["subject"]["id"] == subject["id"]
                and _profile_matches_predicate(bodies[rid]["profile"], predicate)}
    full_scope = {rid for rid in relevant
                  if _scope_covers(bodies[rid]["subject"]["scope"], subject["scope"],
                                   inclusion and bodies[rid]["profile"] not in _EXACT_PROFILE_PREDICATES)}
    ancestors = _ancestors(relevant, bodies, lineage_only=True)
    challengeable = ancestors | (scoped_shifts & admissible)
    challenges, revoked, replaced, undecided = _events(
        bodies, admissible, inactive, subject, cid, challengeable | replays, challengeable, reasons)
    contested_targets = set(challenges)
    inactive.update({rid: "superseded_support" for rid in replaced})
    inactive.update({rid: "revoked_support" for rid in revoked})
    roots, failures = _lineage(bodies, inactive, cid, trust.trusted_origins, sorted(relevant), contested_targets)
    positive, negative, narrow, invalidated = set(), set(), set(), set()
    diagnostics_qualified, narrow_conflicts, narrow_challenged = set(), set(), set()
    prior_supports = {dep["ref"] for entry in _prior(ledger, claim["claim_id"])
                      for dep in entry["verdict"]["deps"] if dep["rel"] == "supports"}
    for rid in sorted(relevant):
        body = bodies[rid]
        scope = body["subject"]["scope"]
        obligation, vote = votes[rid]
        if body["profile"] == RISKWEIR_PROFILE and scope != subject["scope"]:
            if rid in admissible:
                reasons.add("riskweir_scope_mismatch")
            continue
        if body["profile"] == KEELPIN_PROFILE and not _same_environment(scope, subject["scope"]):
            continue
        if (rid in admissible and scope["domain"] == subject["scope"]["domain"]
                and (rejection := _build_policy_rejection(body, policy, obligation, positive=vote == "supports"))):
            reasons.add(rejection)
            if rid in full_scope and rid not in failures:
                diagnostics_qualified.add(rid)
            continue
        if (rid in admissible and vote in _NEGATIVE and body["observed_at"] > now
                and scope["domain"] == subject["scope"]["domain"]):
            reasons.add("as_of_precedes_evidence")
        if vote in _NEGATIVE and not _same_environment(scope, subject["scope"]):
            if rid in admissible:
                reasons.add("out_of_scope_counterevidence_ignored")
            continue
        if scope["domain"] != subject["scope"]["domain"]:
            continue
        covers = rid in full_scope
        if vote == "supports":
            allowed = profiles.get(obligation)
            if allowed is None and predicate == "tests_passed":
                allowed = {"ci.test_run@1", "drift.gate@1"}
            if allowed is not None and body["profile"] not in allowed:
                if rid in admissible:
                    reasons.add("profile_not_allowed_for_obligation")
                continue
            if not covers and (failures.get(rid) == "unresolved_counterevidence"
                               or rid not in failures and (rid in contested_targets or cid in contested_targets)):
                narrow_challenged.add(rid)
        if rid in failures:
            problem = failures[rid]
            if problem != "unresolved_lineage" or rid in admissible:
                reasons.add(problem)
            if covers and vote == "supports" and (
                    problem in _RETIRED or problem in {"expired_evidence", "stale_snapshot"} and (
                        rid in prior_supports or ledger is None and problem == "expired_evidence"
                        and body["subject"]["snapshot"] == subject["snapshot"])):
                invalidated.add(rid)
        elif rid not in contested_targets and cid not in contested_targets:
            if vote == "supports":
                if (body["profile"] == "drift.gate@1" and body["result"].get("scope_restricted") is True
                        and subject["scope"]["quantifier"] == "universal"):
                    reasons.add("drift_scope_restricted")
                    diagnostics_qualified.add(rid)
                elif covers:
                    positive.add(rid)
                else:
                    narrow.add(rid)
            elif vote in {"bound_not_verified", "missing_proof", "gate_not_green",
                          "waived_obligation_not_proof", "tests_skipped_or_not_run",
                          "challenge_not_established", "tombstone_not_compliant",
                          "sarif_revision_mismatch", "stale_snapshot", "gh_actions_jobs_skipped",
                          "provenance_not_test_or_drift_proof",
                          "keelpin_incomplete", "keelpin_not_verified", "baseline_not_demonstrated",
                          "unattributable_consumer_change", "riskweir_continue", "riskweir_unanchored_crossing"}:
                reasons.add(vote)
                if covers:
                    diagnostics_qualified.add(rid)
            elif vote in _NEGATIVE and quantifier_narrower_or_equal(scope["quantifier"],
                                                                   subject["scope"]["quantifier"]):
                if covers:
                    negative.add(rid)
                else:
                    narrow_conflicts.add(rid)
                    reasons.add("narrow_counterexample_conflict")
                    if body["profile"] == KEELPIN_PROFILE:
                        reasons.add("scope_escalation")

    def obligations(group: Iterable[str]) -> set[str]:
        return {votes[rid][0] for rid in group}

    contradicted = obligations(negative)
    accepted = {rid for rid in positive if votes[rid][0] not in contradicted}
    replay_reasons: set[str] = set()
    replay_conflicts, replay_diagnostics = _replay_evidence(
        bodies, replays | unverified_replays, inactive, subject, predicate, ancestors | {cid}, now, replay_reasons)
    shift_exceeded, shift_within, shift_diagnostics, stale_audit = _shift_evidence(
        bodies, scoped_shifts, inactive, applicability or {}, now, shift_reasons)
    missing_shift = (applicability is not None and applicability.get("require_current_shift_audit", False)
                     and not (shift_exceeded or shift_within))
    if missing_shift:
        shift_reasons.add("missing_shift_audit")
    per_obligation = policy.get("require_independence_per_obligation") is True

    def pack(group: set[str], obligations_to_pack: set[str]) -> list[IndependencePacking]:
        if not per_obligation:
            return [pack_independent_supports(group, roots, minimum)]
        by_obligation: dict[str, set[str]] = defaultdict(set)
        for rid in group:
            by_obligation[votes[rid][0]].add(rid)
        return [pack_independent_supports(by_obligation[obligation], roots, minimum)
                for obligation in sorted(obligations_to_pack)]

    packings = None
    join_inconclusive = False
    if joined := set(policy.get("same_build_obligations", ())):
        independent_pool = {rid for rid in accepted if votes[rid][0] not in joined}
        groups = _build_join_groups(bodies, {rid: votes[rid][0] for rid in accepted}, joined)
        for digest in sorted(groups):
            candidate = independent_pool | groups[digest]
            candidate_packings = pack(groups[digest], joined) if per_obligation else pack(candidate, required)
            if all(packing.satisfied for packing in candidate_packings):
                accepted = candidate
                if not per_obligation:
                    packings = candidate_packings
                break
            join_inconclusive |= any(packing.inconclusive for packing in candidate_packings)
        else:
            accepted = independent_pool
            reasons.add("build_join_mismatch")
    if packings is None:
        packings = pack(accepted, required)
    opened = required - obligations(accepted)
    obligation_map = {rid: votes[rid][0] for rid in accepted}
    independence_witness = (sorted({rid for packing in packings for rid in packing.witness})
                            if per_obligation else list(packings[0].witness))
    inconclusive = any(packing.inconclusive for packing in packings)
    independent = not inconclusive and all(packing.satisfied for packing in packings)
    # Keep narrow observations bundled at their own scope; they never close
    # an obligation at the requested scope.
    narrower: dict[bytes, set[str]] = defaultdict(set)
    for rid in narrow:
        scoped = bodies[rid]["subject"]
        effective_key = jcs_bytes(scoped)
        if (not _scope_covers(scoped["scope"], subject["scope"], True)
                and votes[rid][0] in opened):
            narrower[effective_key].add(rid)
    alternative = narrower[min(narrower)] if narrower else set()
    narrow_rows: dict[bytes, set[str]] = defaultdict(set)
    narrow_disputed = narrow_conflicts | narrow_challenged
    for rid in narrow | narrow_disputed:
        scoped = bodies[rid]["subject"]
        if scoped["snapshot"] == subject["snapshot"]:
            narrow_rows[jcs_bytes(scoped)].add(rid)
    alternatives = []
    for group in narrow_rows.values():
        covered = obligations(group & narrow)
        alternatives.append(dict(subject=deepcopy(bodies[min(group)]["subject"]), obligations=sorted(covered),
                                 open_obligations=sorted(required - covered), references=sorted(group),
                                 contested=not group.isdisjoint(narrow_disputed)))
    alternatives = undominated_scope_alternatives(alternatives, allow_scope_inclusion=inclusion)
    invalidated_ancestors = _ancestors(invalidated, bodies, lineage_only=True)
    revoke_ids = set().union(*(revoked[rid] for rid in invalidated_ancestors | scoped_shifts if rid in revoked))
    replace_ids = set().union(*(replaced[rid] for rid in invalidated_ancestors if rid in replaced))
    shift_replace_ids = {event for old in scoped_shifts for event in replaced.get(old, ())
                         if bodies[event]["deps"][1]["ref"] in shift_within}
    if revoke_ids:
        reasons.add("revoked_support")
    if shift_replace_ids or any(bodies[rid]["deps"][1]["ref"] in accepted for rid in replace_ids):
        reasons.add("superseded_by_current_evidence")
    status = "unresolved"
    cited = accepted
    effective = subject
    if trust.pinned_policy_digest is None:
        reasons.add("unpinned_policy")
        if policy.get("applicability") is not None:
            reasons.add("unpinned_applicability_policy")
        cited, opened = set(), required
    elif pid != trust.pinned_policy_digest:
        reasons.add("policy_digest_mismatch")
        cited, opened = set(), required
    elif policy["predicate"] != predicate or policy["required_status"] != "established":
        reasons.add("policy_mismatch")
        cited, opened = set(), required
    elif negative:
        status = "refuted"
        reasons.update(votes[rid][1] for rid in negative)
    elif challenges or replay_conflicts or narrow_conflicts or undecided:
        status = "contested"
        reasons.add("unresolved_counterevidence")
    elif invalidated and (opened or not independent):
        # Losing current justification is not falsity or a current partial seal.
        pass
    elif not opened and independent:
        status = "established"
        reasons.add("requirements_met")
    elif alternative:
        status = "partial"
        reasons.add("scope_escalation")
        cited = accepted | alternative
        if not accepted:
            effective = bodies[min(alternative)]["subject"]
    elif opened and accepted:
        status = "partial"
        reasons.add("missing_required_obligation")
    elif opened and not (reasons | replay_reasons) & {"circular_support", "expired_evidence", "stale_snapshot"}:
        reasons.add("missing_required_obligation" if relevant else "missing_run_evidence")
    if inconclusive or (join_inconclusive and "build_join_mismatch" in reasons):
        reasons.add("independence_search_inconclusive")
    elif not independent and (accepted or not per_obligation):
        reasons.add("insufficient_independent_origins")
    reasons.update(replay_reasons)
    reasons.update(shift_reasons)
    if (shift_exceeded or missing_shift) and status not in {"refuted", "contested"}:
        status = "unresolved"
        reasons.discard("requirements_met")
    if "as_of_precedes_evidence" in reasons and status not in {"refuted", "contested"}:
        status = "unresolved"
        reasons.discard("requirements_met")
    core = (compute_load_bearing_core(accepted, obligation_map, roots, required, minimum,
                                      per_obligation=per_obligation)
            if include_core and status == "established" else None)
    if status == "established" and claim.get("requested_authority") is not None:
        status = "partial"
        reasons.update(("missing_mandate", "authority_out_of_scope"))
    rescued = status == "established" and bool(invalidated)
    if rescued:
        reasons.add("rescued_by_alternative_support")
    stale = shift_exceeded or (missing_shift and stale_audit) or (invalidated and status == "unresolved")
    validity = "stale" if stale else "current"
    notices = replay_conflicts.union(narrow_conflicts, shift_exceeded, undecided, *challenges.values())
    shift_qualified = shift_within | shift_diagnostics
    qualified = invalidated | (positive - cited) | diagnostics_qualified | replay_diagnostics | shift_qualified
    links = sorted((rel, rid) for rel, group in (
        ("supports", cited), ("contradicts", negative | notices), ("qualifies", qualified),
        ("revokes", revoke_ids), ("supersedes", replace_ids | shift_replace_ids)) for rid in group)
    references = sorted({rid for _, rid in links})
    used = _ancestors(references, bodies)

    def disclosures(field: str) -> list[str]:
        notes = {note for rid in used & admissible for note in bodies[rid][field]}
        if field == "limitations":
            if (shift_exceeded | shift_qualified) & admissible:
                notes.add(SHIFT_COVERAGE_LIMITATION)
            for rid in used:
                body = bodies[rid]
                if limitation := _DRIFT_DOMAIN_LIMITATIONS.get(body["profile"]):
                    notes.add(limitation)
                if rid in cited and body["profile"] == "ci.test_run@1":
                    if skipped := _skipped_tests(body["result"]):
                        notes.add(f"skipped: {skipped}")
                if rid in admissible and body["profile"] == "drift.gate@1":
                    res = body["result"]
                    if res.get("scope_restricted") is True:
                        notes.add("drift.scope_restricted: true")
                    for key in ("waivers", "unverified_surface", "warnings"):
                        if res.get(key):
                            notes.add(f"drift.{key}: {', '.join(res[key])}")
                if rid in admissible and body["profile"] == KEELPIN_PROFILE:
                    notes.update(body["result"]["material_limits"])
        return sorted(notes)

    keys = sorted({key for rid in used for key in dossier.verified_key_ids[rid]})
    verdict = dict(schema="evidence/1", profile=_VERDICT, issuer="assertide-checker-local",
                   subject=deepcopy(effective), context=dict(policy=pid, execution=None), observed_at=now,
                   valid_until=None, origins=sorted(frozenset().union(*(roots[rid] for rid in cited))),
                   deps=[dict(rel=rel, ref=rid) for rel, rid in links],
                   native=[dict(role="claim", media_type="application/json", digest=cid)],
                   result=dict(claim=cid, predicate=predicate, kind="inferred", status=status,
                               validity=validity, open=sorted(opened)),
                   assumptions=disclosures("assumptions"), limitations=disclosures("limitations"))
    mixed_scope = alternative and alternative <= cited and accepted
    narrowed = (f"{predicate} for {jcs_bytes(effective).decode('utf-8')}: "
                f"covered {', '.join(sorted(obligations(accepted if mixed_scope else cited)))}."
                if cited and status in {"partial", "established"} else "Claim not established.")
    if mixed_scope and status == "partial":
        observed_scope = jcs_bytes(bodies[min(alternative)]["subject"]).decode("utf-8")
        narrowed += f" Also observed {', '.join(sorted(obligations(alternative)))} for {observed_scope}."
    review = set()
    if not rescued and (invalidated or status in {"refuted", "contested"}):
        review.update(claim.get("dependent_decisions", []))
        review.update(_decisions(ledger, {entry["id"] for entry in _prior(ledger, claim["claim_id"])}))
    out = dict(
        claim_id=claim["claim_id"], case_id=claim.get("case_id"),
        decision={"refuted": "deny", "established": "allow"}.get(status, "defer"),
        status=status, validity=validity, narrowed_claim=narrowed, action_authority="none",
        reasons=sorted(reasons, key=lambda reason: (reason != "missing_mandate", reason)),
        open_obligations=sorted(opened), supports=sorted(cited), invalidated_supports=sorted(invalidated),
        advisory=list(dossier.advisory), quarantined=list(dossier.quarantined),
        receipt_diagnostics=[dict(id=rid, classification=state, reasons=list(codes))
                             for rid, state, codes in dossier._diagnostics],
        references=references, input_refs=sorted(used), policy_digest=pid, trust_root_id=trust.trust_root_id,
        required_obligations=sorted(required),
        applicability_population=applicability["population"] if applicability is not None else None,
        independence_witness=independence_witness, undominated_alternatives=alternatives,
        core_receipts=list(core.core_receipts) if core else [],
        critical_receipts=list(core.critical_receipts) if core else [],
        critical_origins=list(core.critical_origins) if core else [],
        key_ids=keys, verdict_id=evidence_id(verdict), verdict=verdict,
        re_review_required=sorted(review), rescued=rescued, history_intact=True,
        history_verified=ledger is not None and ledger.history_verified,
    )
    if predicate == RISKWEIR_PREDICATE:
        out["owner_decision"] = None
    if include_horizon:
        out["stable_until"], out["next_state"] = compute_stability_horizon(
            dossier, claim_bytes, policy_bytes, trust, as_of=now, ledger=ledger, current_result=out)
    return out


def compute_stability_horizon(
    dossier: AdmittedDossier, claim_bytes: bytes, policy_bytes: bytes, trust: TrustPolicy, *,
    as_of: str | None = None, ledger: Ledger | None = None, current_result: dict | None = None,
) -> tuple[str | None, dict | None]:
    """Return the first receipt timestamp at which the adjudicated state changes."""
    claim, _, as_of = _inputs(claim_bytes, policy_bytes, as_of)
    if trust != dossier._trust:
        raise ValueError("dossier was admitted under a different trust policy")

    def signature(result: dict) -> tuple:
        seal = result["verdict"]["result"]
        return result["decision"], seal["status"], seal["validity"], tuple(result["open_obligations"])

    if current_result is None:
        current_result = judge_dossier(dossier, claim_bytes, policy_bytes, trust, as_of=as_of,
                                       ledger=ledger, include_horizon=False, include_core=False)
    baseline = signature(current_result)
    bodies = dossier.bodies
    sid = claim["subject"]["id"]
    influence = _ancestors((rid for rid, body in bodies.items() if body["subject"]["id"] == sid),
                           bodies, lineage_only=True)
    # Lineage can cross subjects. An event targeting a foreign ancestor (or a
    # closed appeal cycle in its exact scope) can also change the claim state.
    foreign_scopes = {jcs_bytes(bodies[rid]["subject"]) for rid in influence
                      if bodies[rid]["subject"]["id"] != sid}
    targeters: dict[str, set[str]] = defaultdict(set)
    for rid, body in bodies.items():
        if body["profile"] in {_CHANGE, _COUNTERGREEN}:
            for dep in body["deps"]:
                targeters[dep["ref"]].add(rid)
            if body["profile"] == _CHANGE and foreign_scopes and jcs_bytes(body["subject"]) in foreign_scopes:
                influence.add(rid)
    pending = deque(influence)
    pending.append(sha256_bytes(claim_bytes))
    while pending:
        for rid in targeters.get(pending.popleft(), ()):
            if rid not in influence:
                influence.add(rid)
                pending.append(rid)
    influence = _ancestors(influence, bodies)
    breakpoints = {t for rid in influence for t in (bodies[rid]["observed_at"], bodies[rid]["valid_until"])
                   if t is not None and t > as_of}
    for at in sorted(breakpoints):
        future = judge_dossier(dossier, claim_bytes, policy_bytes, trust, as_of=at,
                              ledger=ledger, include_horizon=False, include_core=False)
        if signature(future) != baseline:
            return at, dict(at=at, decision=future["decision"], status=future["status"],
                            validity=future["validity"], open_obligations=future["open_obligations"],
                            reasons=future["reasons"])
    return None, None


def _evaluate(claim_bytes: bytes, receipt_entries: list[dict], policy_bytes: bytes, trust: TrustPolicy,
              *, artifacts_dir: Path | None = None, sigs_dir: Path | None = None,
              as_of: str | None = None, ssh_keygen_path: str | None = None,
              ledger: Ledger | None = None, allow_runner_attested: bool = False,
              verify_certificate: bool = False, max_workers: int | None = None) -> tuple[dict, list[dict]]:
    claim, policy, now = _inputs(claim_bytes, policy_bytes, as_of)
    dossier = admit_dossier(receipt_entries, trust, artifacts_dir=artifacts_dir, sigs_dir=sigs_dir,
                            ssh_keygen_path=ssh_keygen_path, allow_runner_attested=allow_runner_attested,
                            ledger=ledger, max_workers=max_workers)
    result = judge_dossier(dossier, claim_bytes, policy_bytes, trust, as_of=now, ledger=ledger)
    if verify_certificate:
        from .epistemic import check_verdict_certificate

        verified, errors = (check_verdict_certificate(result, dossier.bodies, policy, trust, now)
                            if result["decision"] == "allow" else (None, []))
        result.update(certificate_verified=verified, certificate_errors=errors, claim_subject=claim["subject"])
        if verified is False:
            # Keep the canonical candidate for diagnosis, but never report or append it as an allow.
            result.update(decision="error", reasons=["certificate_check_failed", *result["reasons"]])
    return result, list(dossier.stored)


def evaluate_claim(claim_bytes: bytes, receipt_entries: list[dict], policy_bytes: bytes,
                   trust: TrustPolicy, *, artifacts_dir: Path | None = None,
                   sigs_dir: Path | None = None, as_of: str | None = None,
                   ssh_keygen_path: str | None = None, ledger: Ledger | None = None,
                   allow_runner_attested: bool = False, max_workers: int | None = None) -> dict:
    """Evaluate locally. Opt into runner attestation only for protected observations."""
    result, _ = _evaluate(claim_bytes, receipt_entries, policy_bytes, trust,
                          artifacts_dir=artifacts_dir, sigs_dir=sigs_dir, as_of=as_of, ledger=ledger,
                          ssh_keygen_path=ssh_keygen_path,
                          allow_runner_attested=allow_runner_attested, max_workers=max_workers)
    return result


def _verdict_entry(result: dict) -> dict:
    fields = ("claim_id", "case_id", "decision", "narrowed_claim", "reasons", "verdict",
              "input_refs", "policy_digest", "trust_root_id", "key_ids",
              "required_obligations", "applicability_population")
    return dict(kind="verdict", id=result["verdict_id"], **{key: result[key] for key in fields})


def _append_evaluation(path: Path, ledger: Ledger | None, result: dict,
                       carriers: list[dict] | None = None) -> None:
    seen = {jcs_bytes(entry) for entry in _ledger_receipts(ledger)} if carriers else set()
    pending = []
    for entry in carriers or ():
        encoded = jcs_bytes(entry)
        if encoded not in seen:
            pending.append(entry)
            seen.add(encoded)
    verdict = _verdict_entry(result)
    prior = _prior(ledger, result["claim_id"])
    if not prior or jcs_bytes(prior[-1]) != jcs_bytes(verdict):
        pending.append(verdict)
    _append_ledger(path, pending)


def replay_from_ledger(ledger_path: Path, claim_bytes: bytes, policy_bytes: bytes, trust: TrustPolicy,
                       *, as_of: str | None = None, artifacts_dir: Path | None = None,
                       sigs_dir: Path | None = None, ssh_keygen_path: str | None = None,
                       append_verdict: bool = False, allow_runner_attested: bool = False,
                       receipt_entries: list[dict] | None = None, checkpoint_sha256: str | None = None,
                       checkpoint_bytes: int | None = None, max_workers: int | None = None) -> dict:
    """Reverify history at a fixed instant. A ledger is not itself a runner attestation."""
    if receipt_entries is not None and (not isinstance(receipt_entries, list) or append_verdict):
        raise ValueError("additional receipt carriers require a list and a read-only replay")
    ledger = Ledger.load(ledger_path, checkpoint_sha256=checkpoint_sha256, checkpoint_bytes=checkpoint_bytes)
    receipts = [] if receipt_entries is None else receipt_entries
    out, stored = _evaluate(claim_bytes, receipts, policy_bytes, trust, artifacts_dir=artifacts_dir,
                            sigs_dir=sigs_dir, as_of=as_of, ledger=ledger,
                            ssh_keygen_path=ssh_keygen_path,
                            allow_runner_attested=allow_runner_attested, max_workers=max_workers)
    _add_replay_impact(out, stored, ledger, trust, claim_bytes)
    if append_verdict:
        _append_evaluation(ledger_path, ledger, out)
    return out


def _add_replay_impact(out: dict, stored: list[dict], ledger: Ledger,
                       trust: TrustPolicy, claim_bytes: bytes) -> None:
    from dataclasses import asdict

    ledger_receipts = list(_ledger_receipts(ledger))
    verdicts = _prior(ledger, out["claim_id"])
    prior = verdicts[-1] if verdicts else None
    triggers = set() if out["rescued"] else {"receipt:" + rid for rid in out["invalidated_supports"]}
    if out["status"] == "contested":
        triggers.update("receipt:" + dep["ref"] for dep in out["verdict"]["deps"] if dep["rel"] == "contradicts")
    triggers.update("input:policy:" + entry["policy_digest"] for entry in verdicts
                    if entry["policy_digest"] != out["policy_digest"])
    triggers.update("input:trust_root:" + entry["trust_root_id"] for entry in verdicts
                    if entry["trust_root_id"] != out["trust_root_id"])
    revoked_keys = trust.revoked_key_ids | {key.key_id for issuer in trust.issuers.values()
                                          for key in issuer.public_keys if key.revoked}
    triggers.update("input:key:" + key for entry in verdicts for key in entry["key_ids"]
                    if key in revoked_keys)
    # A formerly allowed verdict can also lose support because an artifact or
    # trust binding vanished, even if it did not expire or get revoked.
    shift_triggers: set[str] = set()
    if out["decision"] != "allow":
        prior_allows = [entry for entry in verdicts if entry["decision"] == "allow"]
        triggers.update("verdict:" + entry["id"] for entry in prior_allows)
        if prior_allows and ("distribution_shift_exceeded" in out["reasons"] or "missing_shift_audit" in out["reasons"]):
            shift_ids = {entry["id"] for entry in ledger_receipts + stored if entry["body"]["profile"] == SHIFT_PROFILE}
            rel = "contradicts" if "distribution_shift_exceeded" in out["reasons"] else "qualifies"
            shift_triggers = {dep["ref"] for dep in out["verdict"]["deps"]
                              if dep["rel"] == rel and dep["ref"] in shift_ids}
            if rel == "qualifies":
                shift_triggers.update(dep["ref"] for entry in prior_allows for dep in entry["verdict"]["deps"]
                                      if dep["rel"] == rel and dep["ref"] in shift_ids)
            triggers.update("receipt:" + rid for rid in shift_triggers)
    verdict_ids = {entry["id"] for entry in verdicts}
    decisions = [dict(entry, verdict_ids=[vid for vid in entry["verdict_ids"] if vid in verdict_ids])
                 for entry in ledger.entries if entry["kind"] == "decision_ref"
                 and not verdict_ids.isdisjoint(entry["verdict_ids"])]
    # New receipts may not be linked from any historical verdict yet. Seed
    # those prior verdicts above without adding new edges to ledger history.
    known_receipts = {entry["id"] for entry in ledger_receipts}
    extra_shifts = [entry for entry in stored if entry["id"] in shift_triggers - known_receipts]
    impact = ReverseIndex(ledger_receipts + extra_shifts + verdicts + decisions).impact(triggers)
    review = set(out["re_review_required"])
    review.update(impact.decisions_needing_review)
    if triggers:
        review.update(load_strict_json(claim_bytes).get("dependent_decisions", []))
    out.update(prior_verdict_id=prior["id"] if prior else None,
               changed=prior is None or out["verdict_id"] != prior["id"], impact=asdict(impact),
               re_review_required=sorted(review), decisions_needing_review=sorted(review))


def build_handoff_report(claim_bytes: bytes, receipt_entries: list[dict] | None,
                         policy_bytes: bytes, trust: TrustPolicy, *,
                         ledger_path: Path | None = None, artifacts_dir: Path | None = None,
                         sigs_dir: Path | None = None, as_of: str | None = None,
                         ssh_keygen_path: str | None = None, allow_runner_attested: bool = False,
                         max_workers: int | None = None) -> dict:
    """Summarize locally reverified evidence without appending to the ledger."""
    result, _, _ = _handoff_evaluation(
        claim_bytes, receipt_entries, policy_bytes, trust, ledger_path=ledger_path,
        artifacts_dir=artifacts_dir, sigs_dir=sigs_dir, as_of=as_of,
        ssh_keygen_path=ssh_keygen_path, allow_runner_attested=allow_runner_attested, max_workers=max_workers)
    return _handoff_report(result)


def _handoff_evaluation(claim_bytes: bytes, receipt_entries: list[dict] | None, policy_bytes: bytes,
                        trust: TrustPolicy, *, ledger_path: Path | None = None,
                        max_workers: int | None = None, **options) -> tuple[dict, list[dict], Ledger | None]:
    if ledger_path is None and receipt_entries is None:
        raise ValueError("handoff requires receipt carriers or a ledger")
    ledger = Ledger.load(ledger_path) if ledger_path is not None else None
    result, carriers = _evaluate(claim_bytes, [] if receipt_entries is None else receipt_entries,
                                 policy_bytes, trust, ledger=ledger, verify_certificate=True,
                                 max_workers=max_workers, **options)
    if ledger is not None:
        _add_replay_impact(result, carriers, ledger, trust, claim_bytes)
    return result, carriers, ledger


def _defer_guidance(result: dict) -> dict | None:
    if result.get("decision") != "defer":
        return None
    open_obligations = list(result.get("open_obligations") or ())
    reasons = set(result.get("reasons") or ())
    options: list[dict[str, str]] = []
    if result.get("advisory") or (reasons & {"unsigned_advisory", "unverified_without_trust_policy"}):
        options.append({
            "id": "sign_openssh",
            "label": "Sign advisory receipt(s) with an authorized OpenSSH key",
            "impact": "Authenticates eligible local receipts under the pinned trust root without relaxing policy; action_authority stays none.",
        })
    if "build_provenance" in open_obligations:
        options.append({
            "id": "external_attestation",
            "label": "Ingest a verified gh attestation verify result for build_provenance",
            "impact": "Covers artifact build_provenance only (never suite_tests or DRIFT) once authenticated under the external trust config; action_authority stays none.",
        })
    other_open = [ob for ob in open_obligations if ob != "build_provenance"]
    if other_open:
        listed = ", ".join(other_open)
        options.append({
            "id": "supply_evidence",
            "label": f"Supply authenticated in-scope evidence for: {listed}",
            "impact": "Closes uncovered obligation(s) under the pinned policy without weakening scope; action_authority stays none.",
        })
    if "insufficient_independent_origins" in reasons and (result.get("supports") or not open_obligations):
        options.append({
            "id": "add_independent_origin",
            "label": "Supply an authenticated receipt from an additional independent trusted origin",
            "impact": "Meets min_independent_origins without lowering the quorum; action_authority stays none.",
        })
    if reasons & {"stale_snapshot", "expired_evidence", "stale_shift_audit", "sarif_revision_mismatch"}:
        options.append({
            "id": "refresh_evidence",
            "label": "Collect and authenticate fresh evidence for the current snapshot and time",
            "impact": "Replaces stale or expired receipts while preserving the original claim scope; action_authority stays none.",
        })
    options.append({
        "id": "accept_advisory",
        "label": "Keep this DEFER as advisory and record an explicit external owner decision",
        "impact": "Leaves the formal claim unestablished (exit 1); Assertide authorizes no action (action_authority: none).",
    })
    return {
        "uncovered_obligations": open_obligations,
        "options": options,
        "action_authority": "none",
    }


def _handoff_report(result: dict, *, append: bool = False) -> dict:
    verdict = result["verdict"]
    report = dict(
        mode="shadow_append" if append else "shadow_read_only",
        claim_id=result["claim_id"], predicate=verdict["result"]["predicate"], claim_subject=result["claim_subject"],
        decision=result["decision"], status=verdict["result"]["status"], validity=verdict["result"]["validity"],
        narrowed_claim=result["narrowed_claim"], open_obligations=result["open_obligations"],
        reasons=result["reasons"], limitations=verdict["limitations"], assumptions=verdict["assumptions"],
        supports=result["supports"], supporting_origins=verdict["origins"], references=result["references"],
        certificate_verified=result["certificate_verified"], certificate_errors=result["certificate_errors"],
        advisory=result["advisory"], quarantined=result["quarantined"],
        stable_until=result["stable_until"], next_state=result["next_state"],
        independence_witness=result["independence_witness"], core_receipts=result["core_receipts"],
        critical_receipts=result["critical_receipts"], critical_origins=result["critical_origins"],
        undominated_alternatives=result["undominated_alternatives"],
        re_review_required=result.get("decisions_needing_review") or result.get("re_review_required", []),
        verdict_id=result["verdict_id"], verdict=verdict, action_authority="none",
        gate_separation=("Shadow report with ledger append" if append else "Read-only shadow report")
                        + "; separate from CI gate, branch protection, and operational release authority.",
    )
    if (guidance := _defer_guidance(result)) is not None:
        report["defer_guidance"] = guidance
    return report
