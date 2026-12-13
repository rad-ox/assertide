#!/usr/bin/env python3
"""Compare three claims against the same signed synthetic CI run."""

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


def write_junit(report, *, cases=None, classname="checkout.FixtureTests"):
    if cases is None:
        cases = (
            "empty_cart", "single_item", "multiple_items", "valid_coupon",
            "expired_coupon", "coupon_floor", "tax_exempt", "tax_rounding",
            "standard_shipping", "free_shipping", "missing_address", "currency_mismatch",
        )
    suite = ET.Element("testsuite", name="checkout", tests=str(len(cases)), failures="0",
                       errors="0", skipped="0", time="0.120")
    for case in cases:
        ET.SubElement(suite, "testcase", classname=classname,
                      name=case if case.startswith("test_") else f"test_{case}", time="0.010")
    ET.ElementTree(suite).write(report, encoding="utf-8", xml_declaration=True)


def run_selective_ci_showcase(work, ssh_keygen):
    """Two 12/12 green reports; only one ran Billing::test_refund."""
    key = work / "selective-ed25519"
    run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], work)
    common = (
        "empty_cart", "single_item", "multiple_items", "valid_coupon",
        "expired_coupon", "coupon_floor", "tax_exempt", "tax_rounding",
        "standard_shipping", "free_shipping", "missing_address",
    )
    rows = []
    for label, last_case, expected_code in (
        ("Report A (no refund)", "cosmetic_banner", 1),
        ("Report B (with refund)", "refund", 0),
    ):
        case_dir = work / ("sel-" + last_case)
        run([
            *CLI, "init", "--out", str(case_dir), "--subject", "billing", "--snapshot", SNAPSHOT,
            "--domain", "billing", "--environment", "ci", "--quantifier", "tested_cases",
            "--as-of", AS_OF, "--issuer", ISSUER, "--origin", ORIGIN,
            "--pubkey", str(key.with_suffix(".pub")), "--principal", PRINCIPAL,
            "--required-case-id", "suite_tests=Billing::test_refund",
        ], work)
        report = case_dir / "junit.xml"
        write_junit(report, cases=(*common, last_case), classname="Billing")
        run([
            *CLI, "ingest", "git-ci", str(report), "--profile-version", "2",
            "--case", str(case_dir), "--stage", "--exit-code", "0",
            "--observed-at", OBSERVED, "--valid-until", UNTIL,
            "--append-bundle", str(case_dir / "receipts.json"), "--allow-advisory", "--json",
        ], work)
        run([*CLI, "sign", "--case", str(case_dir), "--key", str(key)], work)
        verdict = json.loads(run([*CLI, "review", "--case", str(case_dir), "--format", "json"], work, expected_code))
        brief = run([*CLI, "review", "--case", str(case_dir), "--format", "brief"], work, expected_code)
        if expected_code == 1:
            gap = (verdict.get("first_gap") or {}).get("summary", "")
            if "Billing::test_refund" not in gap or "Billing::test_refund" not in brief:
                raise ValueError(f"selective-CI demo did not surface missing case ID: {brief}")
            rows.append(f"  DEFER  {label:23}  12/12 green · {gap} · auth: none")
        else:
            if verdict["decision"] != "allow" or verdict["certificate_verified"] is not True:
                raise ValueError(f"selective-CI demo expected allow: {verdict}")
            rows.append(f"  ALLOW  {label:23}  12/12 green · Billing::test_refund passed · cert: verified · auth: none")
    key.unlink()
    return rows


def prepare_case(work, ssh_keygen):
    key = work / "demo-ed25519"
    run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], work)
    run([
        *CLI, "init", "--out", str(work), "--subject", "checkout", "--snapshot", SNAPSHOT,
        "--domain", SCOPE["domain"], "--environment", SCOPE["environment"],
        "--quantifier", SCOPE["quantifier"], "--as-of", AS_OF,
        "--issuer", ISSUER, "--origin", ORIGIN,
        "--pubkey", str(key.with_suffix(".pub")), "--principal", PRINCIPAL,
    ], work)

    report = work / "junit.xml"
    write_junit(report)
    bundle = json.loads(run([
        *CLI, "ingest", "git-ci", str(report), "--case", str(work), "--stage",
        "--exit-code", "0", "--observed-at", OBSERVED, "--valid-until", UNTIL,
        "--append-bundle", str(work / "receipts.json"), "--allow-advisory", "--json",
    ], work))
    receipt, = bundle["receipts"]
    result = receipt["body"]["result"]
    if (bundle["classification"] != "advisory"
            or (result["collected"], result["passed"], result["outcome"]) != (12, 12, "pass")):
        raise ValueError(f"unexpected CI receipt: {result}")
    run([*CLI, "sign", "--case", str(work), "--key", str(key)], work)
    key.unlink()
    return receipt["id"]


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
    verdict = json.loads(run([*command, "json"], work, status))
    brief = run([*command, "brief"], work, status)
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
        with tempfile.TemporaryDirectory(prefix="assertide-demo-") as temporary:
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
            selective_rows = run_selective_ci_showcase(work, ssh_keygen)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"Demo failed: {exc}", file=sys.stderr)
        return 1
    print("ASSERTIDE  /  ONE SIGNED RUN, THREE CLAIMS")
    print(f"  Synthetic CI: 12/12 passed · fixture / tested_cases · {receipt_id[:19]}…")
    print("\n".join(summaries))
    print("  Verified conclusion stays within fixture / tested_cases.")
    print("ASSERTIDE  /  SELECTIVE CI: SAME 12/12 TOTALS, ONLY ONE RAN REFUND")
    print("\n".join(selective_rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
