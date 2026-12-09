import argparse, hashlib, json, re, sys
from datetime import datetime
from decimal import Decimal
from pathlib import Path

PREDICATES = {"tests_passed", "fix_verified_for_scope", "task_completed"}
TEST, FIX, OBLIGATION, CHANGE = "ci.test_run@1", "ci.fix_check@1", "ci.obligation@1", "evidence.change@1"
RANK = {q: i for i, q in enumerate("single tested_cases bounded statistical universal".split())}
FIELDS = set("schema profile issuer subject context observed_at valid_until origins deps native result assumptions limitations".split())
DIGEST = r"sha256:[0-9a-f]{64}"
LINEAGE = {"derived_from", "supports", "qualifies"}
EVENTS = {"challenge": ["contradicts"], "revoke": ["revokes"], "supersede": ["supersedes", "supports"]}

def quote(v): return json.dumps(v, ensure_ascii=False, allow_nan=False).encode().decode()
def pairs(items):
    if len(result := dict(items)) != len(items): raise ValueError("duplicate key")
    return result
def load(data): return json.loads(quote(json.loads(data.decode(), object_pairs_hook=pairs)))
def jcs(value) -> str:
    if isinstance(value, dict): return "{" + ",".join(quote(k) + ":" + jcs(value[k]) for k in sorted(value, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(value, list): return "[" + ",".join(map(jcs, value)) + "]"
    if type(value) is not float and not (type(value) is int and abs(value) > 2**53): return quote(value)
    if not (n := float(value)): return "0"
    mantissa, _, exp = quote(n).partition("e")
    return format(Decimal(repr(n)), "f").removesuffix(".0") if 1e-6 <= abs(n) < 1e21 else f"{mantissa.removesuffix('.0')}e{int(exp):+d}"
def sha256_bytes(data): return "sha256:" + hashlib.sha256(data).hexdigest()
def receipt_id(body: dict) -> str: return sha256_bytes(b"evidence/1\x00" + jcs(body).encode())
def strings(v): return isinstance(v, list) and all(isinstance(s, str) and s for s in v)
def ordered(v): return v == sorted(set(v))
def utc(v): return re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", v) and datetime.fromisoformat(v)
def subject_ok(s):
    return (set(s) == {"id", "snapshot", "scope"} and strings([s["id"]]) and re.fullmatch(rf"git:sha1:[0-9a-f]{{40}}|(?:git:)?{DIGEST}", s["snapshot"])
            and set(scope := s["scope"]) == {"domain", "environment", "quantifier"} and strings(list(scope.values())) and scope["quantifier"] in RANK)
def artifact_ok(root, name, digest):
    if root is None or not isinstance(name, str) or Path(name).is_absolute() or ".." in Path(name).parts: return False
    return (path := (root / name.removeprefix("artifacts/")).resolve()).is_relative_to(root) and path.is_file() and sha256_bytes(path.read_bytes()) == digest

def quarantine(entry, manifest, root):
    b = entry["body"]
    profile, start, end, c, origins, deps, native = (b[k] for k in ("profile", "observed_at", "valid_until", "context", "origins", "deps", "native"))
    if (set(b) != FIELDS or b["schema"] != "evidence/1" or not subject_ok(b["subject"]) or not isinstance(b["result"], dict)
            or not utc(start) or (end is not None and (not utc(end) or end <= start)) or not ordered(origins)
            or not strings([b["issuer"]]) or not all(strings(b[k]) for k in ("origins", "assumptions", "limitations"))
            or set(c) != {"policy", "execution"} or not re.fullmatch(DIGEST, c["policy"])
            or (c["execution"] is not None and not re.fullmatch(rf"(?:dr2x:)?{DIGEST}", c["execution"]))): return "invalid_envelope"
    if not isinstance(deps, list) or not all(set(d) == {"rel", "ref"} and d["rel"] in LINEAGE.union(*EVENTS.values()) and re.fullmatch(DIGEST, d["ref"]) for d in deps): return "invalid_envelope"
    if not isinstance(native, list) or not all(set(n) == {"role", "media_type", "digest"} and strings([n["role"], n["media_type"]]) and re.fullmatch(DIGEST, n["digest"]) for n in native): return "invalid_envelope"
    if not ordered([(d["rel"], d["ref"]) for d in deps]) or not ordered([(n["role"], n["digest"]) for n in native]): return "invalid_envelope"
    if entry["id"] != receipt_id(b): return "receipt_digest_mismatch"
    if not isinstance(paths := entry.get("artifact_paths", {}), dict) or not all(artifact_ok(root, paths[n["role"]], n["digest"]) for n in native if n["role"] in paths): return "artifact_digest_mismatch"
    if profile not in {TEST, FIX, OBLIGATION, CHANGE} or b["issuer"] not in manifest["trusted_issuers"].get(profile, []): return "untrusted_issuer"
    if profile != CHANGE: return None if origins and set(origins) <= set(manifest["trusted_origins"]) else "untrusted_origin"
    if set(b["result"]) != {"event"} or EVENTS.get(event := b["result"]["event"]) != [d["rel"] for d in deps] or len({d["ref"] for d in deps}) != len(deps) or not any(n["role"] == "notice" for n in native): return "invalid_change"
    if b["issuer"] not in manifest["authorized_change_actors"].get(event, []): return "unauthorized_change_actor"

def vote(profile, r):
    if profile != TEST: return {"fail": "obligation_failed", "pass": "supports"}.get(str(r.get("outcome")))
    code, count, failed = (r.get(k) for k in ("exit_code", "collected", "failed"))
    if (type(code) is int and code != 0) or (type(failed) is int and failed > 0): return "test_assertion_failed"
    if type(code) is int and type(count) is int and count == 0: return "zero_tests_collected"
    if all(type(x) is int for x in (code, count, failed, r.get("passed", count))) and count > 0 and failed == 0 and r.get("outcome", "pass") == "pass" and r.get("passed", count) == count: return "supports"

def evaluate(claim_bytes: bytes, receipts_raw: list, policy_bytes: bytes, manifest: dict, artifacts_dir: Path | None, as_of: str | None = None) -> dict:
    claim, policy, cid, pid = load(claim_bytes), load(policy_bytes), sha256_bytes(claim_bytes), sha256_bytes(policy_bytes)
    predicate, subject, now = claim["predicate"], claim["subject"], claim["as_of"] if as_of is None else as_of
    if predicate not in PREDICATES or not subject_ok(subject) or not utc(now) or not isinstance(receipts_raw, list): raise ValueError("unsupported predicate or invalid claim/bundle")
    scope, root = subject["scope"], artifacts_dir.resolve() if artifacts_dir is not None else None
    if not strings(required := policy["required_obligations"]) or type(minimum := policy["min_independent_origins"]) is not int or minimum < 0: raise ValueError("invalid policy")
    if not strings(manifest["trusted_origins"]) or not all(strings(v) for key in ("trusted_issuers", "authorized_change_actors") for v in manifest[key].values()): raise ValueError("invalid trust manifest")
    bodies, bad, reasons = {}, set(), set()
    for entry in receipts_raw:
        try: problem = quarantine(entry, manifest, root)
        except (OSError, RuntimeError): problem = "artifact_digest_mismatch"
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError): problem = "invalid_envelope"
        if problem: reasons.add(problem)
        else: bodies[entry["id"]] = entry["body"]
        if problem and isinstance(entry, dict) and isinstance(entry.get("id"), str): bad.add(entry["id"])
    bodies = {rid: b for rid, b in bodies.items() if rid not in bad}
    def expiry(b): return "future_evidence" if b["observed_at"] > now else "expired_evidence" if b["valid_until"] is not None and now >= b["valid_until"] else None
    def narrower(s): return s["environment"] != scope["environment"] or RANK[s["quantifier"]] < RANK[scope["quantifier"]]
    def matches(s): return s["domain"] == scope["domain"] and (s == scope or (policy["allow_scope_inclusion"] is True and not narrower(s)))
    events = [(rid, b["deps"][0]["ref"], b["result"]["event"]) for rid, b in bodies.items() if b["profile"] == CHANGE and not expiry(b)]
    excluded = {target for _, target, event in events if event != "challenge"}
    obligations = {rid: b["result"].get("obligation", "suite_tests" if b["profile"] == TEST else None)
                   for rid, b in bodies.items() if b["profile"] != CHANGE and b["subject"]["id"] == subject["id"]}
    relevant = {rid for rid, o in obligations.items() if isinstance(o, str) and o in required}
    revocations = {rid for rid, target, event in events if event == "revoke" and target in relevant and bodies[target]["subject"]["snapshot"] == subject["snapshot"] and matches(bodies[target]["subject"]["scope"])}
    challenges = {rid: target for rid, target, event in events if event == "challenge" and bodies[rid]["subject"]["scope"]["domain"] == scope["domain"]}

    def roots(rid, active):
        if rid in active: raise ValueError("circular_support")
        b = bodies[rid]
        parents = [(d["rel"], roots(d["ref"], active | {rid})) for d in b["deps"] if d["rel"] in LINEAGE and (d["rel"] == "derived_from" or d["ref"] in bodies or d["ref"] in bad or d["ref"] == cid)]
        inherited = [v for rel, v in parents if rel == "derived_from"]
        return set().union(*(inherited or [b["origins"]])) if rid not in excluded and b["profile"] != CHANGE and not expiry(b) and all(v for _, v in parents) else set()

    positive, negative, narrow, stale = {}, {}, {}, set()
    for rid, b in ((rid, bodies[rid]) for rid in sorted(obligations.keys() - excluded)):
        s, result = b["subject"]["scope"], vote(b["profile"], b["result"])
        try: origins = roots(rid, {cid})
        except (ValueError, KeyError, RecursionError) as error:
            reasons.add(str(error) if isinstance(error, ValueError) else "unresolved_lineage")
            continue
        if s["domain"] != scope["domain"] and origins and (result not in (None, "supports") or b["result"].get("outcome") == "fail"): reasons.add("out_of_scope_counterevidence_ignored")
        if rid in relevant and result and s["domain"] == scope["domain"]:
            if problem := ("stale_snapshot" if b["subject"]["snapshot"] != subject["snapshot"] else expiry(b)): stale.add(problem)
            elif origins and matches(s): (positive if result == "supports" else negative)[rid] = origins if result == "supports" else result
            elif origins and narrower(s): narrow[rid] = result
    contradicted, supported = ({obligations[rid] for rid in group} for group in (negative, positive))
    accepted = {rid: v for rid, v in positive.items() if rid not in challenges.values() and cid not in challenges.values() and obligations[rid] not in contradicted}
    opened = sorted(set(required) - {obligations[rid] for rid in accepted})
    replaced = {rid for rid, old, event in events if event == "supersede" and old in relevant and matches(bodies[old]["subject"]["scope"]) and (new := bodies[rid]["deps"][1]["ref"]) in accepted and obligations[new] == obligations[old]}
    reasons.update(r for r, applies in (("revoked_support", revocations), ("superseded_by_current_evidence", replaced),
                   ("out_of_scope_counterevidence_ignored", any(e == "challenge" and rid not in challenges for rid, _, e in events)),
                   ("candidate_policy_weakened", claim.get("candidate_policy_override") is not None)) if applies)
    direct = {result for rid, result in negative.items() if result != "obligation_failed" or obligations[rid] not in supported}
    alternative = min((rid for rid, result in narrow.items() if result == "supports" and obligations[rid] in opened
                       and not any(v != "supports" and obligations[k] == obligations[rid] and bodies[k]["subject"] == bodies[rid]["subject"] for k, v in narrow.items())), default=None)
    validity = "stale" if (stale or revocations) and not (positive or negative or alternative) else "current"
    status, reason = "unresolved", None
    if pid != manifest["pinned_policy_digest"]: reason = "policy_digest_mismatch"
    elif (policy["predicate"], policy["required_status"]) != (predicate, "established"): reason = "policy_mismatch"
    elif (challenges or contradicted & supported) and not direct - {"obligation_failed"}: status, reason = "contested", "unresolved_counterevidence"
    elif direct: status = "refuted"
    elif opened and alternative: status, reason = "partial", "scope_escalation"
    elif opened and accepted: status, reason = "partial", "missing_required_obligation"
    elif opened and not (stale or revocations or "circular_support" in reasons): reason = "missing_required_obligation" if relevant else "quarantined_evidence" if receipts_raw and not bodies else "missing_run_evidence"
    elif not opened and validity == "current" and len(set().union(*accepted.values())) >= minimum: status, reason = "established", "requirements_met"
    reasons |= ({reason} - {None}) | (stale if validity == "stale" else set()) | (direct if status == "refuted" else set())
    if status not in {"refuted", "established"} and accepted and len(set().union(*accepted.values())) < minimum: reasons.add("insufficient_independent_origins")
    if status == "established" and claim.get("requested_authority") is not None: status, reasons = "partial", {"missing_mandate", "authority_out_of_scope"}
    cited = {alternative} if reason == "scope_escalation" else positive
    effective = bodies[alternative]["subject"] if reason == "scope_escalation" else subject
    summary = f"{predicate} for {jcs(effective)}: passed {', '.join(sorted({obligations[rid] for rid in cited}))}. No deploy or release authorization; an external owner mandate is required."
    links = sorted((rel, rid) for rel, group in (("supports", cited), ("contradicts", negative.keys() | challenges.keys()), ("revokes", revocations), ("supersedes", replaced)) for rid in group)
    verdict = dict(schema="evidence/1", profile="claim.verdict@1", issuer="assertide-checker-local", subject=effective, context=dict(policy=pid, execution=None),
                   observed_at=now, valid_until=None, origins=[], deps=[dict(rel=rel, ref=ref) for rel, ref in links], native=[dict(role="claim", media_type="application/json", digest=cid)],
                   result=dict(claim=cid, predicate=predicate, kind="inferred", status=status, validity=validity, open=opened), assumptions=[], limitations=[])
    return dict(case_id=claim["case_id"], claim_id=claim["claim_id"], decision={"refuted": "deny", "established": "allow"}.get(status, "defer"),
                references=sorted({ref for _, ref in links}), action_authority="none", quarantined=sorted(bad), history_intact=True, verdict_id=receipt_id(verdict), verdict=verdict,
                narrowed_claim=summary if status in {"partial", "established"} else "Claim not established.", reasons=sorted(reasons, key=lambda r: (r != "missing_mandate", r)),
                re_review_required=sorted({claim["claim_id"], *claim.get("dependent_decisions", [])}) if revocations else [])

def read_case(paths, artifacts, as_of):
    c, r, p, m = (path.read_bytes() for path in paths)
    return evaluate(c, load(r), p, load(m), artifacts, as_of)
def evaluate_case(case_dir: Path, as_of: str | None = None) -> dict:
    return read_case([case_dir / (name + ".json") for name in ("claim", "receipts", "policy", "trust_manifest")], case_dir / "artifacts", as_of)

def main():
    parser = argparse.ArgumentParser()
    for flag in ("case", "claim", "receipts", "policy", "manifest", "artifacts-dir", "as-of"): parser.add_argument("--" + flag, type=str if flag == "as-of" else Path)
    a = parser.parse_args()
    if bool(a.case) == all(paths := (a.claim, a.receipts, a.policy, a.manifest)) or (a.case and (any(paths) or a.artifacts_dir)): parser.error("use --case or all four explicit input flags")
    try:
        out = evaluate_case(a.case, a.as_of) if a.case else read_case(paths, a.artifacts_dir, a.as_of)
        sys.stdout.buffer.write((json.dumps(out, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode())
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as error: parser.error(str(error))

if __name__ == "__main__": main()
