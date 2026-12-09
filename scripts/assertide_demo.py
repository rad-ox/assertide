#!/usr/bin/env python3
"""Compare three claims against the same signed synthetic CI run."""

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-B", "-m", "assertide"]
OBSERVED = "2026-12-07T11:00:00Z"
AS_OF = "2026-12-07T12:00:00Z"
UNTIL = "2026-12-10T00:00:00Z"
SNAPSHOT = "git:sha1:9f4c2a1b8e7d6c5a4f3e2d1c0b9a8f7e6d5c4b3a"
SCOPE = {"domain": "checkout", "environment": "fixture", "quantifier": "tested_cases"}
ISSUER = "demo-ci"
ORIGIN = "fixture-runner"
PRINCIPAL = "ci@assertide.test"


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def run(args, work, expected=0):
    result = subprocess.run(args, cwd=ROOT, env=os.environ | {"TMPDIR": str(work), "NO_COLOR": "1"},
                            capture_output=True, text=True, encoding="utf-8", timeout=10)
    if result.returncode != expected:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(f"expected exit {expected}, got {result.returncode}: {detail}")
    return result.stdout


def write_junit(report):
    cases = (
        "empty_cart", "single_item", "multiple_items", "valid_coupon",
        "expired_coupon", "coupon_floor", "tax_exempt", "tax_rounding",
        "standard_shipping", "free_shipping", "missing_address", "currency_mismatch",
    )
    suite = ET.Element("testsuite", name="checkout", tests=str(len(cases)), failures="0",
                       errors="0", skipped="0", time="0.120")
    for case in cases:
        ET.SubElement(suite, "testcase", classname="checkout.FixtureTests",
                      name=f"test_{case}", time="0.010")
    ET.ElementTree(suite).write(report, encoding="utf-8", xml_declaration=True)


def prepare_case(work, ssh_keygen):
    report = work / "artifacts" / "junit.xml"
    report.parent.mkdir()
    write_junit(report)
    policy = work / "policy.json"
    write_json(policy, {
        "policy_id": "demo-policy",
        "predicate": "tests_passed",
        "required_obligations": ["suite_tests"],
        "min_independent_origins": 1,
        "allow_scope_inclusion": False,
        "required_status": "established",
    })
    digest = "sha256:" + hashlib.sha256(policy.read_bytes()).hexdigest()
    key = work / "demo-ed25519"
    run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], work)
    public_key = " ".join(key.with_suffix(".pub").read_text(encoding="utf-8").split()[:2])
    write_json(work / "trust_policy.json", {
        "schema": "assertide.trust/1",
        "trust_root_id": "demo-trust",
        "allowed_algorithms": ["ssh-ed25519"],
        "trusted_origins": [ORIGIN],
        "pinned_policy_digest": digest,
        "issuers": {ISSUER: {
            "principals": [PRINCIPAL],
            "public_keys": [{"key_id": "demo-key", "algorithm": "ssh-ed25519", "key": public_key}],
            "allowed_profiles": ["ci.test_run@1"],
            "allowed_origins": [ORIGIN],
        }},
    })

    bundle = json.loads(run([
        *CLI, "ingest", "git-ci", str(report), "--json", "--exit-code", "0",
        "--subject", "checkout", "--snapshot", SNAPSHOT, "--domain", SCOPE["domain"],
        "--environment", SCOPE["environment"], "--quantifier", SCOPE["quantifier"],
        "--issuer", ISSUER, "--origin", ORIGIN, "--principal", PRINCIPAL,
        "--policy-digest", digest, "--observed-at", OBSERVED, "--valid-until", UNTIL,
    ], work, expected=1))
    receipt, = bundle["receipts"]
    receipt_id = receipt["id"]
    result = receipt["body"]["result"]
    if (result["collected"], result["passed"], result["outcome"]) != (12, 12, "pass"):
        raise ValueError(f"unexpected CI receipt: {result}")
    payload = work / "evidence"
    payload.write_bytes(bundle["signing_payloads"][receipt_id].encode("ascii"))
    run([ssh_keygen, "-q", "-Y", "sign", "-f", str(key), "-n", "evidence/1", str(payload)], work)
    key.unlink()
    receipt["signature_b64"] = base64.b64encode(payload.with_suffix(".sig").read_bytes()).decode("ascii")
    write_json(work / "receipts.json", [receipt])
    return receipt_id


def review(work, receipt_id, *, label, scope, authority=None, reasons=()):
    claim = {
        "claim_id": label,
        "predicate": "tests_passed",
        "subject": {"id": "checkout", "snapshot": SNAPSHOT, "scope": scope},
        "as_of": AS_OF,
    }
    if authority is not None:
        claim["requested_authority"] = authority
    write_json(work / "claim.json", claim)
    command = [*CLI, "review", "--case", str(work), "--format"]
    decision, status = ("defer", 1) if reasons else ("allow", 0)
    brief = run([*command, "brief"], work, status)
    verdict = json.loads(run([*command, "json"], work, status))
    if not (
        brief.startswith(f"ASSERTIDE · {decision.upper()}")
        and "auth: none" in brief
        and all(reason in brief for reason in reasons)
        and verdict["decision"] == decision
        and verdict["action_authority"] == "none"
        and set(reasons) <= set(verdict["reasons"])
        and verdict["verdict"]["subject"]["scope"] == SCOPE
        and verdict["supports"] == [receipt_id]
        and (reasons or (
            verdict["certificate_verified"] is True and "cert: verified" in brief
            and verdict["stable_until"] == UNTIL and f"stable_until: {UNTIL}" in brief
        ))
    ):
        raise ValueError(f"{label}: unexpected review result\n{brief.rstrip()}")
    detail = ", ".join(reasons) if reasons else f"cert: verified · stable_until: {UNTIL}"
    return f"  {decision.upper():5}  {label:23}  {detail} · auth: none"


def main():
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        print("Demo failed: OpenSSH ssh-keygen is required.", file=sys.stderr)
        return 1
    try:
        with tempfile.TemporaryDirectory(prefix="assertide-demo-", dir=ROOT) as temporary:
            work = Path(temporary)
            receipt_id = prepare_case(work, ssh_keygen)
            summaries = [
                review(work, receipt_id, label="Overclaimed scope",
                       scope=SCOPE | {"environment": "production", "quantifier": "universal"},
                       reasons=("scope_escalation",)),
                review(work, receipt_id, label="Missing release mandate", scope=SCOPE, authority="release",
                       reasons=("missing_mandate", "authority_out_of_scope")),
                review(work, receipt_id, label="Exact scoped claim", scope=SCOPE),
            ]
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"Demo failed: {exc}", file=sys.stderr)
        return 1
    print("ASSERTIDE  /  ONE SIGNED RUN, THREE CLAIMS")
    print(f"  Synthetic CI: 12/12 passed · fixture / tested_cases · {receipt_id[:19]}…")
    print("\n".join(summaries))
    print("  Verified conclusion stays within fixture / tested_cases.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
