"""Local command-line entrypoints; receipt and trust inputs never grant actions."""

from __future__ import annotations

import os
import sys
from time import perf_counter

_EXIT = {"allow": 0, "admissible": 0, "valid": 0, "ok": 0,
         "defer": 1, "advisory": 1, "needs_review": 1,
         "deny": 2, "refuted": 2, "quarantined": 2, "error": 3}
_INGEST_CONTEXT = ("subject", "snapshot", "domain", "environment", "quantifier",
                   "issuer", "policy_digest", "observed_at", "origin")
_INIT_PROFILES = ("ci.test_run@1", "ci.test_run@2", "ci.execution_plan@1", "ci.fix_check@1", "ci.obligation@1",
                  "ci.sarif@1", "ci.gh_actions@1", "ci.gh_attestation@1", "ci.bom_coherence@1", "drift.gate@1",
                  "drift.challenge@1", "drift.tombstone@1", "countergreen.replay@1", "countergreen.replay@2",
                  "applicability.shift@1", "evidence.change@1", "keelpin.compat@1", "keelpin.compat@2",
                  "riskweir.sequential@1")
_PROFILE_EXPORT_ADAPTERS = {"keelpin-evidence", "riskweir-evidence", "tarebeam-evidence"}


def _format_flags(parser: argparse.ArgumentParser) -> None:
    from argparse import SUPPRESS

    parser.add_argument("--json", action="store_true", default=SUPPRESS,
                        help="emit canonical UTF-8 JSON")
    parser.add_argument("--no-color", action="store_true", default=SUPPRESS,
                        help="disable terminal colors")


def _path(sub: argparse.ArgumentParser, argument: str, **kwargs) -> None:
    from pathlib import Path

    sub.add_argument(argument, type=Path, **kwargs)


def _verify_receipt_args(verify: argparse.ArgumentParser) -> None:
    _path(verify, "receipt")
    _path(verify, "--trust", required=True)
    _path(verify, "--sig")
    verify.add_argument("--principal")
    _path(verify, "--artifacts-dir", help="artifact store (raw envelopes use digest-named files)")
    verify.add_argument("--runner-attested", action="store_true",
                        help="assert a protected runner observation (trusted callers only)")


def _verify_ledger_args(verify_history: argparse.ArgumentParser) -> None:
    _path(verify_history, "--ledger", required=True)
    verify_history.add_argument("--checkpoint", metavar="SHA256:BYTES")


def _case_args(sub: argparse.ArgumentParser, name: str) -> None:
    _path(sub, "--case", help="discover claim.json, policy.json, trust_policy.json and local evidence")
    _path(sub, "--trust-config", help="external policy and trust config outside the candidate repo")
    _path(sub, "--receipts", help=("additional fresh receipt bundle (read-only replay)" if name == "replay"
                                  else "receipt bundle (required without --ledger)"))
    for flag in ("--claim", "--policy", "--trust", "--ledger", "--artifacts-dir", "--sigs-dir"):
        _path(sub, flag)
    sub.add_argument("--as-of", help="override the claim time (YYYY-MM-DDThh:mm:ssZ)")
    sub.add_argument("--max-workers", type=int, help="cap parallel receipt verification")
    sub.add_argument("--allow-runner-attested", action="store_true",
                     help="accept protected runner observations from the fresh bundle only")
    if name != "handoff":
        sub.add_argument("--append", action="store_true",
                         help="append to an existing ledger" if name == "review"
                         else "append records without rewriting history")
    if name in {"handoff", "review"}:
        sub.add_argument("--format", choices=("brief", "text", "md", "card", "json"),
                         default="brief" if name == "review" else "text")


def _init_args(init: argparse.ArgumentParser) -> None:
    _path(init, "--out", required=True)
    _path(init, "--trust-config", help="external policy and trust config outside the candidate repo")
    init.add_argument("--subject", required=True)
    for flag in ("--domain", "--environment", "--issuer"):
        init.add_argument(flag)
    snapshot = init.add_mutually_exclusive_group()
    snapshot.add_argument("--snapshot")
    snapshot.add_argument("--git-head", action="store_true", help="use the current Git repository's HEAD")
    timestamp = init.add_mutually_exclusive_group()
    timestamp.add_argument("--as-of")
    timestamp.add_argument("--now", action="store_true", help="use the current UTC time")
    init.add_argument("--quantifier")
    init.add_argument("--predicate")
    init.add_argument("--claim-id")
    init.add_argument("--obligation", action="append")
    init.add_argument("--min-origins", type=int)
    init.add_argument("--build-profile")
    init.add_argument("--allow-scope-inclusion", action="store_true")
    init.add_argument("--max-skipped", type=int)
    init.add_argument("--obligation-profile", action="append", metavar="OBLIGATION=PROFILE")
    init.add_argument("--require-immutable-release", action="store_true")
    init.add_argument("--same-build-obligation", action="append", metavar="OBLIGATION")
    init.add_argument("--min-collected", action="append", metavar="OBLIGATION=COUNT")
    init.add_argument("--required-case-id", action="append", metavar="OBLIGATION=CASE_ID")
    init.add_argument("--origin", action="append")
    init.add_argument("--principal")
    init.add_argument("--key-id")
    init.add_argument("--profile", action="append")
    authentication = init.add_mutually_exclusive_group()
    _path(authentication, "--pubkey")
    authentication.add_argument("--runner-attested", action="store_true")


def _init_policy_args(sub: argparse.ArgumentParser) -> None:
    _path(sub, "--out", help="output path for an external assertide.trust_config/1 file")
    _path(sub, "--case", help="existing or new directory to write policy.json and trust_policy.json")
    sub.add_argument("--policy-id")
    sub.add_argument("--trust-root-id")
    sub.add_argument("--predicate", default="tests_passed")
    sub.add_argument("--obligation", action="append")
    sub.add_argument("--domain", help="optional scope_defaults.domain")
    sub.add_argument("--environment", help="optional scope_defaults.environment")
    sub.add_argument("--quantifier", help="optional scope_defaults.quantifier")
    sub.add_argument("--min-origins", type=int, default=1)
    sub.add_argument("--allow-scope-inclusion", action="store_true")
    sub.add_argument("--max-skipped", type=int)
    sub.add_argument("--retry-policy", choices=("forbid", "allow_flaky_pass"))
    sub.add_argument("--require-execution-plan", action="store_true")
    sub.add_argument("--independence-mode", choices=("declared_roots", "attested_replication"))
    sub.add_argument("--require-distinct-oracles", action="store_true")
    sub.add_argument("--build-profile")
    sub.add_argument("--require-immutable-release", action="store_true")
    sub.add_argument("--same-build-obligation", action="append", metavar="OBLIGATION")
    sub.add_argument("--obligation-profile", action="append", metavar="OBLIGATION=PROFILE")
    sub.add_argument("--min-collected", action="append", metavar="OBLIGATION=COUNT")
    sub.add_argument("--min-distinct-executed", action="append", metavar="OBLIGATION=COUNT")
    sub.add_argument("--required-case-id", action="append", metavar="OBLIGATION=CASE_ID")
    sub.add_argument("--required-collected-case-id", action="append", metavar="OBLIGATION=CASE_ID")
    sub.add_argument("--required-passed-case-id", action="append", metavar="OBLIGATION=CASE_ID")
    sub.add_argument("--riskweir-population", choices=("all_attempted_units", "evaluable_responses_only"))
    sub.add_argument("--issuer", required=True)
    sub.add_argument("--origin", action="append", required=True)
    sub.add_argument("--principal")
    sub.add_argument("--key-id")
    sub.add_argument("--profile", action="append")
    sub.add_argument("--subject", action="append", help="optional allowed_subjects restriction")
    sub.add_argument("--force", action="store_true", help="allow replacing an existing output file")
    authentication = sub.add_mutually_exclusive_group(required=True)
    _path(authentication, "--pubkey")
    authentication.add_argument("--runner-attested", action="store_true")


def _junit_card_args(sub: argparse.ArgumentParser) -> None:
    _path(sub, "input", help="JUnit XML report path")
    snapshot = sub.add_mutually_exclusive_group()
    snapshot.add_argument("--snapshot", help="immutable Git commit or SHA-256 snapshot")
    snapshot.add_argument("--git-head", action="store_true", help="use the current Git repository's HEAD")
    sub.add_argument("--origin", action="append", default=[], help="evidence origin label (repeatable)")
    sub.add_argument("--valid-until", help="optional UTC expiry horizon (YYYY-MM-DDThh:mm:ssZ)")
    _path(sub, "--plan", help="optional ci.execution_plan@1 or native plan JSON")
    sub.add_argument("--evidence-url", help="optional link to the CI run or report artifact for release notes")
    sub.add_argument("--subject", help="optional subject identifier")
    sub.add_argument("--domain", help="optional domain label")
    sub.add_argument("--environment", help="optional environment label")
    sub.add_argument("--format", choices=("md", "text", "json"), default="md")


def _pin_args(pin: argparse.ArgumentParser) -> None:
    for flag in ("--case", "--policy", "--trust"):
        _path(pin, flag)
    pin.add_argument("--confirm", action="store_true", help="apply a changed digest to the trust policy")


def _sign_args(sign: argparse.ArgumentParser) -> None:
    _path(sign, "--case", help="default to <case>/receipts.json in place and <case>/sigs")
    _path(sign, "--bundle")
    _path(sign, "--key", required=True)
    _path(sign, "--sigs-dir")
    _path(sign, "--out")
    sign.add_argument("--principal")
    sign.add_argument("--in-place", action="store_true")
    sign.add_argument("--issuer", help="sign only receipts from this issuer")
    sign.add_argument("--only-unsigned", action="store_true", help="skip carriers with existing signatures")
    sign.add_argument("--force", action="store_true", help="allow replacing another principal's signature")
    sign.add_argument("--max-workers", type=int, help="cap parallel OpenSSH signing")


def _ingest_args(ingest: argparse.ArgumentParser) -> None:
    adapters = ingest.add_subparsers(dest="adapter", required=True)
    git_ci = adapters.add_parser("git-ci", help="ingest a CI test report", allow_abbrev=False)
    execution_plan = adapters.add_parser("execution-plan", help="ingest a pre-execution test plan",
                                         allow_abbrev=False)
    drift = adapters.add_parser("drift", help="ingest a native gate verdict", allow_abbrev=False)
    drift_evidence = adapters.add_parser("drift-evidence", help="import bare evidence envelopes from JSONL",
                                         allow_abbrev=False)
    keelpin_evidence = adapters.add_parser("keelpin-evidence", help="import a Keelpin evidence carrier or JSONL",
                                           allow_abbrev=False)
    riskweir_evidence = adapters.add_parser("riskweir-evidence", help="import a Riskweir evidence carrier",
                                           allow_abbrev=False)
    tarebeam_evidence = adapters.add_parser("tarebeam-evidence", help="import a Tarebeam advisory evidence/1 envelope",
                                           allow_abbrev=False)
    countergreen = adapters.add_parser("countergreen", help="ingest a native replay", allow_abbrev=False)
    shift = adapters.add_parser("shift", help="ingest a population shift audit", allow_abbrev=False)
    sarif = adapters.add_parser("sarif", help="ingest a SARIF analysis report", allow_abbrev=False)
    gh_actions = adapters.add_parser("gh-actions", help="ingest a GitHub Actions workflow run", allow_abbrev=False)
    gh_attestation = adapters.add_parser(
        "gh-attestation", help="ingest a verified `gh attestation verify` build_provenance result",
        allow_abbrev=False,
    )
    bom = adapters.add_parser(
        "bom", help="ingest an offline BOM/manifest coherence check against a local artifact",
        allow_abbrev=False,
    )
    native_adapters = (git_ci, execution_plan, drift, countergreen, shift, sarif, gh_actions, gh_attestation, bom)
    for sub in (*native_adapters, drift_evidence, keelpin_evidence, riskweir_evidence, tarebeam_evidence):
        _format_flags(sub)
        sub.add_argument("--stage", action="store_true",
                         help="copy external native inputs into <case>/artifacts before ingesting")
        sub.add_argument("--allow-advisory", action="store_true",
                         help="exit 0 instead of 1 on unsigned advisory ingest (classification stays advisory)")
        sub.add_argument("--disable-adapter", action="append", default=[])
        _path(sub, "--append-ledger")
        outputs = sub.add_mutually_exclusive_group()
        _path(outputs, "--out", help="write the receipt bundle to a new file instead of stdout")
        _path(outputs, "--append-bundle", help="append new carriers atomically to a receipt bundle")
    for sub in native_adapters:
        _path(sub, "--case", help="inherit explicit claim, policy, and trust inputs from a dossier")
        for name in _INGEST_CONTEXT[:-1]:
            sub.add_argument("--" + name.replace("_", "-"))
        sub.add_argument("--origin", action="append")
        sub.add_argument("--valid-until")
        sub.add_argument("--principal")
        sub.add_argument("--runner-attested", action="store_true",
                         help="assert a protected runner observation (trusted callers only)")
        for flag in ("--sig", "--sigs-dir", "--trust"):
            _path(sub, flag)
    _path(drift_evidence, "--case", help="name a dossier for artifact staging")
    _path(drift_evidence, "input")
    for flag in ("input", "--case", "--report", "--lock", "--plan", "--sig"):
        _path(keelpin_evidence, flag)
    keelpin_evidence.add_argument("--principal", help="principal for the detached --sig")
    for flag in ("input", "--case", "--verdict", "--policy", "--ledger", "--checkpoint", "--sig"):
        _path(riskweir_evidence, flag)
    riskweir_evidence.add_argument("--principal", help="principal for the detached --sig")
    for flag in ("input", "--case"):
        _path(tarebeam_evidence, flag)
    tarebeam_evidence.add_argument("--runner", help="target runner to check against observed (runner, model) scope")
    tarebeam_evidence.add_argument("--model", help="target model to check against observed (runner, model) scope")
    tarebeam_evidence.add_argument("--require-executable-oracle", action="store_true",
                                   help="flag if label_reliability.oracle_mode is not executable")
    for sub in (git_ci, execution_plan, sarif, gh_actions):
        _path(sub, "input")
        sub.add_argument("--build-profile")
        sub.add_argument("--build-digest")
        sub.add_argument("--artifact-file", action="append", metavar="[NAME=]PATH")
        sub.add_argument("--obligation", default="suite_tests" if sub is git_ci else None)
    git_ci.add_argument("--format", choices=("auto", "junit", "json"), default="auto")
    git_ci.add_argument("--command", dest="run_command", action="append")
    git_ci.add_argument("--runner")
    git_ci.add_argument("--exit-code", type=int, help="override the inferred process exit code for JUnit")
    git_ci.add_argument("--record-case-ids", action="store_true")
    git_ci.add_argument("--profile-version", type=int, choices=(1, 2), default=1,
                        help="test-run profile version: 1 (ci.test_run@1, default) or 2 (ci.test_run@2)")
    git_ci.add_argument("--plan-digest", help="optional sha256 digest binding ci.test_run@2 to a ci.execution_plan@1")
    git_ci.add_argument("--exec-provider", help="attested CI provider for execution_identity (v2)")
    git_ci.add_argument("--exec-repo", help="attested repository for execution_identity (v2)")
    git_ci.add_argument("--exec-workflow", help="attested workflow ref for execution_identity (v2)")
    git_ci.add_argument("--exec-run-id", help="attested workflow run ID for execution_identity (v2)")
    git_ci.add_argument("--exec-attempt", type=int, help="attested run attempt (>=1) for execution_identity (v2)")
    git_ci.add_argument("--exec-group", help="attested job/test group for execution_identity (v2)")
    git_ci.add_argument("--oracle-id", help="optional oracle/dataset identifier for common-cause checks (v2)")
    _path(gh_actions, "--release-json")
    _path(gh_actions, "--release-tag-proof", metavar="PATH", help="local tag-peel JSON (requires --release-json)")
    gh_actions.add_argument("--expected-workflow",
                            help="fail closed unless run workflow path/name matches this expected workflow")
    gh_actions.add_argument("--strict-run-state", action="store_true",
                            help="do not default omitted run status/conclusion to completed/success")
    _path(gh_attestation, "input", nargs="?", help="pre-captured `gh attestation verify --format json` file")
    _path(gh_attestation, "--artifact", required=True, help="local build artifact file to hash and bind")
    gh_attestation.add_argument("--artifact-name", help="explicit artifact label (default: basename of --artifact)")
    gh_attestation.add_argument("--source-repo", required=True, help="pinned OWNER/REPO source repository")
    gh_attestation.add_argument("--signer-workflow", required=True,
                                help="pinned signer workflow and revision ([https://HOST/]OWNER/REPO/PATH@REF)")
    gh_attestation.add_argument("--signer-digest", required=True,
                                help="pinned 40-char/64-char Git commit digest of the signer workflow")
    gh_attestation.add_argument("--github-host", default="github.com")
    gh_attestation.add_argument("--predicate-type", default="https://slsa.dev/provenance/v1")
    gh_attestation.add_argument("--cert-oidc-issuer", default="https://token.actions.githubusercontent.com")
    gh_attestation.add_argument("--deny-self-hosted-runners", action="store_true")
    gh_attestation.add_argument("--verifier-cmd", action="append",
                                help="trusted `gh` command tokens to run `attestation verify` directly")
    _path(gh_attestation, "--bundle", help="optional offline attestation bundle passed to --verifier-cmd")
    _path(gh_attestation, "--custom-trusted-root", help="optional trusted_root.jsonl passed to --verifier-cmd")
    _path(gh_attestation, "--verify-out", help="destination for verified JSON output when using --verifier-cmd")
    gh_attestation.add_argument("--build-profile")
    gh_attestation.add_argument("--build-digest")
    gh_attestation.add_argument("--obligation", default="build_provenance")
    gh_attestation.add_argument("--execution-digest")
    _path(bom, "input", help="local BOM JSON file")
    _path(bom, "--artifact", required=True, help="local release artifact file to hash and check against the BOM")
    bom.add_argument("--artifact-name", help="explicit artifact label (default: basename of --artifact)")
    bom.add_argument("--repo", required=True, help="pinned OWNER/REPO entry selector")
    bom.add_argument("--tag", help="optional expected release tag")
    _path(bom, "--checksums", help="optional local SHA256SUMS file to verify alongside the BOM")
    bom.add_argument("--entries-key", default="entries", help="BOM JSON array field name (default: entries)")
    bom.add_argument("--repo-field", default="repo")
    bom.add_argument("--tag-field", default="tag")
    bom.add_argument("--commit-field", default="commit_sha")
    bom.add_argument("--artifact-name-field", default="artifact")
    bom.add_argument("--artifact-digest-field", default="sha256")
    bom.add_argument("--build-profile")
    bom.add_argument("--build-digest")
    bom.add_argument("--obligation", default="bom_coherence")
    bom.add_argument("--execution-digest")
    _path(drift, "verdict")
    drift.add_argument("--contract")
    drift.add_argument("--case-name", help="select a case inside the native DRIFT verdict")
    _path(countergreen, "--witness", help="path to countergreen.witness/2 JSON (exports countergreen.replay@2)")
    _path(countergreen, "--dir", dest="bundle_dir", help="path to countergreen.witness/2 CAS bundle directory")
    _path(countergreen, "--record")
    _path(countergreen, "--receipt")
    _path(countergreen, "--blob")
    countergreen.add_argument("--verifier-cmd", action="append")
    _path(shift, "audit")
    for sub in (countergreen, shift):
        sub.add_argument("--target-ref", action="append")
    for sub in (drift, countergreen, shift):
        sub.add_argument("--execution-digest")


def _impact_args(impact: argparse.ArgumentParser) -> None:
    _path(impact, "--ledger", required=True)
    impact.add_argument("--changed", action="append", default=[], metavar="NODE")
    _path(impact, "--receipt", help="find review candidates for an incoming receipt or receipt carrier")


def _release_check_args(sub: argparse.ArgumentParser) -> None:
    _path(sub, "--profile", required=True, help="external assertide.release_profile/1 JSON outside candidate repo")
    _path(sub, "--bundle-dir", required=True, help="local evidence directory assembled by an external collector")
    _path(sub, "--trust-config", required=True, help="external assertide.trust_config/1 JSON outside candidate repo")
    _path(sub, "--out-case", required=True, help="new dossier directory to populate and evaluate offline")
    sub.add_argument("--subject")
    sub.add_argument("--snapshot")
    sub.add_argument("--domain")
    sub.add_argument("--environment")
    sub.add_argument("--quantifier")
    sub.add_argument("--claim-id")
    timestamp = sub.add_mutually_exclusive_group()
    timestamp.add_argument("--as-of")
    timestamp.add_argument("--now", action="store_true")
    _path(sub, "--sign-key", help="explicit OpenSSH key to sign all staged receipts")
    sub.add_argument("--sign-principal")
    sub.add_argument("--sign-issuer-key", action="append", metavar="ISSUER=KEY",
                     help="sign staged receipts per issuer with explicit OpenSSH keys")
    sub.add_argument("--allow-runner-attested", action="store_true")
    sub.add_argument("--max-workers", type=int)
    sub.add_argument("--format", choices=("brief", "text", "md", "card", "json"), default="brief")


_CASE_COMMANDS = {"evaluate", "replay", "handoff", "review"}
_COMMANDS = {
    "doctor": ("check Python and the local OpenSSH verifier", None),
    "init": ("create a local dossier with an explicit trust policy", _init_args),
    "init-policy": ("create a validated external trust-config or pinned policy/trust pair", _init_policy_args),
    "junit-card": ("render a two-column JUnit claim card with release-notes text", _junit_card_args),
    "pin": ("compute or update pinned_policy_digest with explicit confirmation", _pin_args),
    "sign": ("sign a bundle with an explicit OpenSSH key", _sign_args),
    "verify-receipt": ("verify integrity and provenance of a receipt", _verify_receipt_args),
    "verify-ledger": ("check canonical ledger lines and an optional external checkpoint", _verify_ledger_args),
    "evaluate": ("evaluate a claim using a receipt bundle", None),
    "replay": ("reverify a claim against immutable ledger history", None),
    "handoff": ("report a scoped verdict without modifying history", None),
    "review": ("review a local case in one step (read-only by default)", None),
    "release-check": ("evaluate a local release/BOM bundle offline from external policy and profile", _release_check_args),
    "ingest": ("read native evidence and emit a receipt bundle", _ingest_args),
    "impact": ("trace changes to verdicts and external decisions", _impact_args),
    "inspect": ("inspect a receipt or ledger without authenticating it", lambda sub: _path(sub, "path")),
}


def _show_root_help() -> None:
    print("usage: assertide [-h] [--json] [--no-color] [-V] COMMAND ...\n"
          "\nEvaluate local evidence; never authorize actions.\n\ncommands:")
    for name, (description, _) in _COMMANDS.items():
        print(f"  {name:16} {description}")
    print("\noptions:\n"
          "  -h, --help        show this help message and exit\n"
          "  --json            emit canonical UTF-8 JSON\n"
          "  --no-color        disable terminal colors\n"
          "  -V, --version     show the installed version and exit")


def _show_riskweir_ingest_help() -> None:
    print("""usage: assertide ingest riskweir-evidence [OPTIONS] input

Import a canonical Riskweir Enterprise carrier as advisory.
Bind all declared native artifacts when attaching a detached signature.

options:
  -h, --help            show this help message and exit
  --verdict PATH        native Riskweir verdict
  --policy PATH         native Riskweir policy
  --ledger PATH         native ledger, if declared in the carrier
  --checkpoint PATH     native checkpoint, if declared in the carrier
  --sig PATH            detached OpenSSH signature
  --principal NAME      principal for the detached signature
  --case DIR            dossier whose artifact store is used
  --stage               copy native files into the dossier artifact store
  --out PATH            write a new receipt bundle instead of stdout
  --append-bundle PATH  append carriers atomically (alternative to --out)
  --append-ledger PATH  append carriers to an Assertide ledger
  --allow-advisory      exit 0 on advisory ingest without making it trusted
  --disable-adapter NAME
  --json                emit canonical UTF-8 JSON with obligation IDs
  --no-color            disable terminal colors""")


def _parser(arguments: list[str] | None = None) -> argparse.ArgumentParser:
    from argparse import ArgumentParser

    class _Parser(ArgumentParser):
        def error(self, message: str) -> None:
            raise ValueError(message)

    parser = _Parser(prog="assertide", description="Evaluate local evidence; never authorize actions.",
                     allow_abbrev=False)
    _format_flags(parser)
    parser.add_argument("-V", "--version", action="store_true", help="show the installed version and exit")
    commands = parser.add_subparsers(dest="command", required=True)
    # Only the two value-less global flags can precede a concrete command.
    # Help, unknown input, and missing commands need the complete help table.
    first = next((arg for arg in arguments or () if arg not in {"--json", "--no-color"}), None)
    names = (first,) if first in _COMMANDS else _COMMANDS
    for name in names:
        help_text, builder = _COMMANDS[name]
        sub = commands.add_parser(name, help=help_text, allow_abbrev=False)
        # Top-level help uses the command names and summaries, not their flags.
        if first in {"-h", "--help"}:
            continue
        _format_flags(sub)
        if name in _CASE_COMMANDS:
            _case_args(sub, name)
        elif builder is not None:
            builder(sub)
    return parser


def _candidate_roots(*paths: Path | None, dossier_paths: tuple[Path | None, ...] = ()) -> list[Path]:
    from pathlib import Path
    import subprocess

    roots: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)

    for dossier in dossier_paths:
        if dossier is not None:
            add(dossier)

    probes: list[Path] = [Path.cwd()]
    for item in paths:
        if item is None:
            continue
        probe = item if item.is_dir() else item.parent
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        if probe.is_dir():
            probes.append(probe)

    checked_dirs: set[Path] = set()
    for directory in probes:
        resolved_dir = directory.resolve()
        if resolved_dir in checked_dirs:
            continue
        checked_dirs.add(resolved_dir)
        try:
            proc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(resolved_dir), "rev-parse",
                 "--show-toplevel", "--git-dir", "--git-common-dir"],
                capture_output=True, text=True, timeout=5, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        for raw_line in proc.stdout.splitlines():
            text = raw_line.strip()
            if not text:
                continue
            candidate = Path(text)
            if not candidate.is_absolute():
                candidate = resolved_dir / candidate
            add(candidate)
    return roots


def _resolve_case(args: argparse.Namespace) -> None:
    case = args.case
    if case is not None and not case.is_dir():
        raise ValueError(f"--case must name a directory: {case}")
    if args.trust_config is not None:
        if args.policy is not None or args.trust is not None:
            raise ValueError("--trust-config cannot be combined with --policy or --trust")
    required_files = (("claim", "claim.json"),) if args.trust_config is not None else (
        ("claim", "claim.json"), ("policy", "policy.json"), ("trust", "trust_policy.json"),
    )
    for name, filename in required_files:
        if getattr(args, name) is None:
            if case is None:
                raise ValueError(f"{args.command} requires --{name} or --case")
            candidate = case / filename
            if not candidate.is_file():
                raise ValueError(f"missing {filename} in {case}; supply --{name}")
            setattr(args, name, candidate)
    if case is not None:
        for name, filename in (("receipts", "receipts.json"), ("ledger", "ledger.jsonl"),
                               ("artifacts_dir", "artifacts"), ("sigs_dir", "sigs")):
            if getattr(args, name) is not None:
                continue
            candidate = case / filename
            if name.endswith("_dir"):
                if candidate.is_dir():
                    setattr(args, name, candidate)
            elif candidate.is_file():
                setattr(args, name, candidate)
            elif candidate.exists() or candidate.is_symlink():
                raise ValueError(f"{candidate} must be a regular file; supply --{name}")
    if args.ledger is None and (args.command == "replay" or getattr(args, "append", False)):
        raise ValueError("--append requires --ledger" if getattr(args, "append", False)
                         else "replay requires --ledger")
    if args.receipts is None and args.ledger is None:
        raise ValueError(f"{args.command} requires --receipts or --ledger"
                         + (f"; no receipts.json or ledger.jsonl in {case}" if case is not None else ""))
    if args.trust_config is not None:
        from .graph import _validate_policy
        from .trust import load_trust_config

        roots = _candidate_roots(
            args.case, args.claim, args.receipts, args.ledger, args.artifacts_dir, args.sigs_dir,
            dossier_paths=(args.case,),
        )
        args._loaded_trust_config = load_trust_config(
            args.trust_config, candidate_roots=roots, policy_validator=_validate_policy,
        )
    else:
        args._loaded_trust_config = None


def _doctor(started: float) -> tuple[str, dict]:
    import shutil
    import subprocess
    from pathlib import Path

    binary = shutil.which("ssh-keygen")
    version = None
    sshsig_self_test = None
    platform_supported = bool(hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
                              and os.open in os.supports_dir_fd)
    if binary:
        from .trust import verify_sshsig

        # Public Ed25519 vector from evals/vectors/sshsig_vectors.
        signature = b"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgWMHMChDFR+JsPssIa1VkZou1o/
5zQ+TxKWFg9ysgIxkAAAAKZXZpZGVuY2UvMQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gt
ZWQyNTUxOQAAAECgeLdcKNNr3mXcJNVt37yOoaxcnbJqa/SKV+PvROdYIzR/MmuWB7F8vQ
XrT07jhuGD9MvXyyqq+iPsrOXXPD8E
-----END SSH SIGNATURE-----
"""
        sshsig_self_test, _, _ = verify_sshsig(
            "sha256:6eb9ed26971094c571d0877248d92183a40f66c1e526947095869f985ce50a62",
            signature, principal="ci-primary@assertide.test", ssh_keygen_path=binary,
            allowed_algorithms={"ssh-ed25519"}, revoked_key_ids=set(),
            allowed_keys=[dict(key_id="k-ed25519-1", algorithm="ssh-ed25519",
                               key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFjBzAoQxUfibD7LCGtVZGaLtaP+c0Pk8SlhYPcrICMZ")],
        )
        # ssh-keygen itself has no version switch. Ask its OpenSSH companion
        # in the same installation, not an unrelated ssh earlier in PATH.
        companion = Path(binary).with_name("ssh")
        if companion.is_file() and os.access(companion, os.X_OK):
            try:
                check = subprocess.run([str(companion.absolute()), "-V"], capture_output=True,
                                       timeout=2, check=False)
                if check.returncode == 0:
                    version = (check.stderr or check.stdout).decode("utf-8", "replace").strip() or None
            except (OSError, subprocess.TimeoutExpired):
                pass
    state = ("error" if sys.version_info < (3, 11)
             else "ok" if (sshsig_self_test and platform_supported) else "advisory")
    return state, dict(status=state, python=sys.version.split()[0], ssh_keygen=binary,
                       openssh_version=version, sshsig_self_test=sshsig_self_test,
                       platform_supported=platform_supported, latency_ms=round((perf_counter() - started) * 1000, 2))


def _verify(args: argparse.Namespace) -> tuple[str, dict]:
    from .envelope import validate_envelope
    from .graph import _check_receipt
    from .jcs import load_strict_json
    from .trust import find_ssh_keygen, load_trust_policy

    trust = load_trust_policy(args.trust)
    raw = load_strict_json(args.receipt.read_bytes())
    if isinstance(raw, dict) and "body" in raw:
        entry = dict(raw)
    else:
        entry = {"body": raw}
        envelope = validate_envelope(raw)
        if envelope.valid_envelope:
            entry["artifact_paths"] = {item["role"]: item["digest"] for item in raw["native"]}
    if args.sig is not None:
        for key in ("signature", "signature_b64", "signature_path"):
            entry.pop(key, None)
        entry["signature"] = args.sig.read_bytes()
    if args.principal is not None:
        entry["principal"] = args.principal
    entry["runner_attested"] = args.runner_attested
    checked = _check_receipt(entry, trust, artifacts_dir=args.artifacts_dir, sigs_dir=None,
                             ssh_keygen_path=find_ssh_keygen(), allow_runner_attested=args.runner_attested)
    result = checked.result
    return checked.classification, dict(
        classification=checked.classification, receipt_id=result.receipt_id,
        profile=checked.body.get("profile") if isinstance(checked.body, dict) else None,
        scope=checked.body["subject"]["scope"] if result.envelope.valid_envelope else None,
        valid_envelope=result.envelope.valid_envelope, reasons=list(checked.reasons),
        auth_mode="rejected" if checked.problem else result.auth_mode,
        matched_key_id=result.matched_key_id, action_authority="none")


def _case_policy_and_trust(args: argparse.Namespace) -> tuple[bytes, object]:
    from .trust import load_trust_policy

    loaded = getattr(args, "_loaded_trust_config", None)
    if loaded is not None:
        return loaded.policy_bytes, loaded.trust
    return args.policy.read_bytes(), load_trust_policy(args.trust)


def _evaluate_bundle(args: argparse.Namespace) -> tuple[str, dict]:
    from .graph import Ledger, _append_evaluation, _evaluate

    receipts = _bundle(args.receipts) if args.receipts is not None else []
    ledger = None
    if args.ledger is not None:
        try:
            ledger = Ledger.load(args.ledger)
        except FileNotFoundError:
            if not args.append or args.receipts is None:
                raise
    policy_bytes, trust = _case_policy_and_trust(args)
    result, carriers = _evaluate(
        args.claim.read_bytes(), receipts, policy_bytes, trust,
        artifacts_dir=args.artifacts_dir, sigs_dir=args.sigs_dir, as_of=args.as_of,
        ledger=ledger, allow_runner_attested=args.allow_runner_attested, max_workers=args.max_workers)
    if args.append and result["decision"] != "error":
        _append_evaluation(args.ledger, ledger, result, carriers)
    return result["decision"], result


def _bundle(path: Path) -> list:
    from .jcs import load_strict_json

    receipts = load_strict_json(path.read_bytes())
    if not isinstance(receipts, list):
        raise ValueError("--receipts must contain a list of receipt carriers")
    return receipts


def _same_path(left: Path, right: Path) -> bool:
    if left.resolve() == right.resolve():
        return True
    try:
        return left.samefile(right)
    except FileNotFoundError:
        return False


def _write_target(path: Path, *, replace: bool = False) -> None:
    from stat import S_ISREG

    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not replace:
        raise ValueError(f"refusing to overwrite {path}")
    if not S_ISREG(mode):
        raise ValueError(f"not a regular file: {path}")


def _atomic_write(path: Path, raw: bytes, *, replace: bool = False) -> None:
    from pathlib import Path
    from tempfile import NamedTemporaryFile

    with NamedTemporaryFile(dir=path.parent, prefix=".assertide-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(raw)
            stream.close()
            if replace:
                os.replace(temporary, path)
            else:
                os.link(temporary, path)  # Publish atomically without clobbering an existing file.
        finally:
            temporary.unlink(missing_ok=True)


def _git_head() -> str:
    import re
    import subprocess

    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                              timeout=5, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("--git-head requires git and a repository with a readable HEAD") from exc
    if re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", head) is None:
        raise ValueError("--git-head returned an invalid Git object ID")
    return f"git:{'sha1' if len(head) == 40 else 'sha256'}:{head.decode('ascii')}"


def _policy_pairs(values: list[str], flag: str, metavar: str):
    for value in values:
        obligation, separator, item = value.partition("=")
        if not separator or not obligation.strip() or not item.strip():
            raise ValueError(f"{flag} requires {metavar}")
        yield obligation, item


def _init(args: argparse.Namespace) -> tuple[str, dict]:
    from datetime import datetime, timezone
    from shlex import quote

    from .envelope import validate_subject
    from .graph import _inputs, _validate_policy
    from .jcs import jcs_bytes, sha256_bytes
    from .trust import ALLOWED_SSH_KEY_TYPES, load_trust_config, load_trust_policy

    if args.snapshot is None and not args.git_head:
        raise ValueError("--snapshot or --git-head is required")
    if args.as_of is None and not args.now:
        raise ValueError("--as-of or --now is required")
    snapshot = _git_head() if args.git_head else args.snapshot
    as_of = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if args.now else args.as_of

    trust_config_digest = None
    trust_root_id = None
    if args.trust_config is not None:
        inline_conflicts = (
            args.issuer is not None or args.origin is not None or args.pubkey is not None
            or args.runner_attested or args.principal is not None or args.key_id is not None
            or args.profile is not None or args.obligation is not None or args.min_origins is not None
            or args.predicate is not None or args.build_profile is not None or args.allow_scope_inclusion
            or args.max_skipped is not None or args.obligation_profile is not None
            or args.require_immutable_release or args.same_build_obligation is not None
            or args.min_collected is not None or args.required_case_id is not None
        )
        if inline_conflicts:
            raise ValueError("--trust-config cannot be combined with inline policy or trust flags")
        tc = load_trust_config(
            args.trust_config,
            candidate_roots=_candidate_roots(dossier_paths=(args.out,)),
            policy_validator=_validate_policy,
        )
        domain = args.domain if args.domain is not None else tc.scope_defaults.get("domain")
        environment = args.environment if args.environment is not None else tc.scope_defaults.get("environment")
        quantifier = args.quantifier if args.quantifier is not None else tc.scope_defaults.get("quantifier", "tested_cases")
        if not domain or not environment:
            raise ValueError("--domain and --environment are required unless set in --trust-config scope_defaults")
        predicate = tc.policy["predicate"]
        subject = dict(id=args.subject, snapshot=snapshot,
                       scope=dict(domain=domain, environment=environment, quantifier=quantifier))
        if errors := validate_subject(subject):
            raise ValueError("; ".join(errors))
        claim_id = args.claim_id if args.claim_id is not None else f"{args.subject}-{predicate}"
        claim = dict(claim_id=claim_id, predicate=predicate, subject=subject, as_of=as_of)
        claim_raw, policy_raw, trust_raw = jcs_bytes(claim), tc.policy_bytes, tc.trust_bytes
        _inputs(claim_raw, policy_raw, None)
        pin = sha256_bytes(policy_raw)
        trust_config_digest = tc.config_digest
        trust_root_id = tc.trust_root_id
    else:
        missing_inline = [flag for flag, val in (
            ("--domain", args.domain), ("--environment", args.environment),
            ("--issuer", args.issuer), ("--origin", args.origin),
        ) if not val]
        if missing_inline:
            raise ValueError(f"missing required init flag(s) (or pass --trust-config): {', '.join(missing_inline)}")
        if args.pubkey is None and not args.runner_attested:
            raise ValueError("one of the arguments --pubkey --runner-attested is required (or pass --trust-config)")
        quantifier = "tested_cases" if args.quantifier is None else args.quantifier
        predicate = "tests_passed" if args.predicate is None else args.predicate
        min_origins = 1 if args.min_origins is None else args.min_origins
        subject = dict(id=args.subject, snapshot=snapshot,
                       scope=dict(domain=args.domain, environment=args.environment, quantifier=quantifier))
        if errors := validate_subject(subject):
            raise ValueError("; ".join(errors))
        claim_id = args.claim_id if args.claim_id is not None else f"{args.subject}-{predicate}"
        claim = dict(claim_id=claim_id, predicate=predicate, subject=subject, as_of=as_of)
        policy = dict(policy_id=f"{claim_id}-policy", predicate=predicate,
                      required_obligations=args.obligation or ["suite_tests"], min_independent_origins=min_origins,
                      allow_scope_inclusion=args.allow_scope_inclusion, required_status="established")
        if args.build_profile is not None:
            policy["required_build_profile"] = args.build_profile
        if args.max_skipped is not None:
            policy["max_skipped"] = args.max_skipped
        if args.require_immutable_release:
            policy["require_immutable_release"] = True
        if args.same_build_obligation is not None:
            policy["same_build_obligations"] = args.same_build_obligation
        for field, values, flag, metavar in (
            ("obligation_profiles", args.obligation_profile, "--obligation-profile", "OBLIGATION=PROFILE"),
            ("required_case_ids", args.required_case_id, "--required-case-id", "OBLIGATION=CASE_ID"),
        ):
            if values is not None:
                grouped = policy[field] = {}
                for obligation, item in _policy_pairs(values, flag, metavar):
                    grouped.setdefault(obligation, []).append(item)
        if args.min_collected is not None:
            counts = policy["min_collected"] = {}
            for obligation, count in _policy_pairs(args.min_collected, "--min-collected", "OBLIGATION=COUNT"):
                try:
                    minimum = int(count)
                except ValueError as exc:
                    raise ValueError("--min-collected requires an integer COUNT") from exc
                if counts.setdefault(obligation, minimum) != minimum:
                    raise ValueError(f"conflicting --min-collected counts for {obligation}")
        claim_raw, policy_raw = jcs_bytes(claim), jcs_bytes(policy)
        _inputs(claim_raw, policy_raw, None)

        profiles = args.profile or list(_INIT_PROFILES)
        issuer = dict(principals=[] if args.principal is None else [args.principal], public_keys=[],
                      allowed_profiles=profiles, allowed_origins=args.origin,
                      allowed_subjects=[args.subject], allowed_domains=[args.domain])
        algorithms = []
        if args.pubkey is not None:
            if not args.principal:
                raise ValueError("--principal is required with --pubkey")
            if not args.pubkey.is_file():
                raise ValueError(f"--pubkey must be a regular file: {args.pubkey}")
            lines = args.pubkey.read_bytes().strip().splitlines()
            fields = lines[0].split(maxsplit=2) if len(lines) == 1 else []
            if len(fields) < 2 or (algorithm := fields[0].decode("ascii")) not in ALLOWED_SSH_KEY_TYPES:
                raise ValueError("--pubkey must contain a supported OpenSSH public key")
            issuer["public_keys"].append(dict(
                key_id=f"{args.issuer}-k1" if args.key_id is None else args.key_id, algorithm=algorithm,
                key=b" ".join(fields[:2]).decode("ascii"),
            ))
            algorithms.append(algorithm)
        else:
            if args.key_id is not None:
                raise ValueError("--key-id requires --pubkey")
            issuer["runner_attested_profiles"] = profiles
        pin = sha256_bytes(policy_raw)
        trust_root_id = f"{claim_id}-trust"
        trust_raw = jcs_bytes(dict(schema="assertide.trust/1", trust_root_id=trust_root_id,
                                   allowed_algorithms=algorithms, trusted_origins=args.origin,
                                   issuers={args.issuer: issuer}, pinned_policy_digest=pin))
        load_trust_policy(trust_raw, policy_bytes=policy_raw)

    paths = {args.out / name: raw for name, raw in (
        ("claim.json", claim_raw), ("policy.json", policy_raw), ("trust_policy.json", trust_raw),
    )}
    for path in paths:
        _write_target(path)
    directories = [args.out / name for name in ("artifacts", "sigs")]
    for directory in directories:
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise ValueError(f"not a dossier directory: {directory}")
    for directory in directories:
        directory.mkdir(parents=True, exist_ok=True)
    for path, raw in paths.items():
        _atomic_write(path, raw)
    next_command = (f"assertide ingest git-ci <report> --case {quote(str(args.out))} --stage "
                    f"--append-bundle {quote(str(args.out / 'receipts.json'))} --allow-advisory")
    out = dict(created_paths=[str(p) for p in (*paths, *directories)],
               pinned_policy_digest=pin, next_command=next_command)
    if trust_config_digest is not None:
        out["trust_root_id"] = trust_root_id
        out["trust_config_digest"] = trust_config_digest
    return "ok", out


def _init_policy(args: argparse.Namespace) -> tuple[str, dict]:
    from shlex import quote

    from .envelope import QUANTIFIER_RANK
    from .graph import _validate_policy
    from .jcs import jcs_bytes, sha256_bytes
    from .trust import ALLOWED_SSH_KEY_TYPES, load_trust_policy

    if (args.out is None) == (args.case is None):
        raise ValueError("init-policy requires exactly one of --out (trust_config) or --case (dossier pair)")
    predicate = args.predicate
    policy_id = args.policy_id or f"{predicate}-policy"
    trust_root_id = args.trust_root_id or f"{policy_id}-trust"
    policy: dict = dict(
        policy_id=policy_id, predicate=predicate,
        required_obligations=args.obligation or ["suite_tests"],
        min_independent_origins=args.min_origins,
        allow_scope_inclusion=args.allow_scope_inclusion,
        required_status="established",
    )
    if args.build_profile is not None:
        policy["required_build_profile"] = args.build_profile
    if args.max_skipped is not None:
        policy["max_skipped"] = args.max_skipped
    if args.retry_policy is not None:
        policy["retry_policy"] = args.retry_policy
    if args.require_execution_plan:
        policy["require_execution_plan"] = True
    if args.independence_mode is not None:
        policy["independence_mode"] = args.independence_mode
    if args.require_distinct_oracles:
        policy["require_distinct_oracles"] = True
    if args.require_immutable_release:
        policy["require_immutable_release"] = True
    if args.same_build_obligation is not None:
        policy["same_build_obligations"] = args.same_build_obligation
    if args.riskweir_population is not None:
        policy["riskweir_population"] = args.riskweir_population
    for field, values, flag, metavar in (
        ("obligation_profiles", args.obligation_profile, "--obligation-profile", "OBLIGATION=PROFILE"),
        ("required_case_ids", args.required_case_id, "--required-case-id", "OBLIGATION=CASE_ID"),
        ("required_collected_case_ids", args.required_collected_case_id,
         "--required-collected-case-id", "OBLIGATION=CASE_ID"),
        ("required_passed_case_ids", args.required_passed_case_id,
         "--required-passed-case-id", "OBLIGATION=CASE_ID"),
    ):
        if values is not None:
            grouped: dict[str, list[str]] = {}
            for obligation, item in _policy_pairs(values, flag, metavar):
                grouped.setdefault(obligation, []).append(item)
            policy[field] = grouped
    for field, values, flag in (
        ("min_collected", args.min_collected, "--min-collected"),
        ("min_distinct_executed", args.min_distinct_executed, "--min-distinct-executed"),
    ):
        if values is not None:
            counts: dict[str, int] = {}
            for obligation, count in _policy_pairs(values, flag, "OBLIGATION=COUNT"):
                try:
                    minimum = int(count)
                except ValueError as exc:
                    raise ValueError(f"{flag} requires an integer COUNT") from exc
                if counts.setdefault(obligation, minimum) != minimum:
                    raise ValueError(f"conflicting {flag} counts for {obligation}")
            policy[field] = counts

    policy_raw = jcs_bytes(policy)
    _validate_policy(policy_raw)
    pin = sha256_bytes(policy_raw)

    profiles = args.profile or list(_INIT_PROFILES)
    issuer: dict = dict(
        principals=[] if args.principal is None else [args.principal],
        public_keys=[],
        allowed_profiles=profiles,
        allowed_origins=args.origin,
    )
    if args.subject:
        issuer["allowed_subjects"] = args.subject
    if args.domain:
        issuer["allowed_domains"] = [args.domain]
    algorithms: list[str] = []
    if args.pubkey is not None:
        if not args.principal:
            raise ValueError("--principal is required with --pubkey")
        if not args.pubkey.is_file():
            raise ValueError(f"--pubkey must be a regular file: {args.pubkey}")
        lines = args.pubkey.read_bytes().strip().splitlines()
        fields = lines[0].split(maxsplit=2) if len(lines) == 1 else []
        if len(fields) < 2 or (algorithm := fields[0].decode("ascii")) not in ALLOWED_SSH_KEY_TYPES:
            raise ValueError("--pubkey must contain a supported OpenSSH public key")
        issuer["public_keys"].append(dict(
            key_id=f"{args.issuer}-k1" if args.key_id is None else args.key_id,
            algorithm=algorithm,
            key=b" ".join(fields[:2]).decode("ascii"),
        ))
        algorithms.append(algorithm)
    else:
        if args.key_id is not None:
            raise ValueError("--key-id requires --pubkey")
        issuer["runner_attested_profiles"] = profiles

    trust_section = dict(
        allowed_algorithms=algorithms,
        trusted_origins=args.origin,
        issuers={args.issuer: issuer},
        pinned_policy_digest=pin,
    )
    trust_raw = jcs_bytes(dict(schema="assertide.trust/1", trust_root_id=trust_root_id, **trust_section))
    load_trust_policy(trust_raw, policy_bytes=policy_raw)

    if args.out is not None:
        scope_defaults: dict[str, str] = {}
        if args.domain:
            scope_defaults["domain"] = args.domain
        if args.environment:
            scope_defaults["environment"] = args.environment
        if args.quantifier:
            if args.quantifier not in QUANTIFIER_RANK:
                raise ValueError(f"unknown --quantifier: {args.quantifier}")
            scope_defaults["quantifier"] = args.quantifier
        config: dict = dict(
            schema="assertide.trust_config/1",
            trust_root_id=trust_root_id,
            policy=policy,
            trust=trust_section,
        )
        if scope_defaults:
            config["scope_defaults"] = scope_defaults
        config_raw = jcs_bytes(config) + b"\n"
        _write_target(args.out, replace=args.force)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(args.out, config_raw, replace=args.force)
        next_cmd = (
            f"assertide init --out <dossier> --subject <subject> --git-head --now "
            f"--trust-config {quote(str(args.out))}"
        )
        return "ok", dict(
            mode="trust_config",
            created_paths=[str(args.out)],
            trust_root_id=trust_root_id,
            pinned_policy_digest=pin,
            config_digest=sha256_bytes(config_raw),
            next_command=next_cmd,
            owner_decision=None,
            action_authority="none",
        )

    args.case.mkdir(parents=True, exist_ok=True)
    policy_path, trust_path = args.case / "policy.json", args.case / "trust_policy.json"
    _write_target(policy_path, replace=args.force)
    _write_target(trust_path, replace=args.force)
    _atomic_write(policy_path, policy_raw, replace=args.force)
    _atomic_write(trust_path, trust_raw, replace=args.force)
    next_cmd = f"assertide review --case {quote(str(args.case))} --format card"
    return "ok", dict(
        mode="case_pair",
        created_paths=[str(policy_path), str(trust_path)],
        trust_root_id=trust_root_id,
        pinned_policy_digest=pin,
        next_command=next_cmd,
        owner_decision=None,
        action_authority="none",
    )


def _junit_card(args: argparse.Namespace) -> tuple[str, dict]:
    from .adapters import AdapterError
    from .cards import build_junit_card
    from .envelope import validate_utc

    if args.valid_until is not None and validate_utc(args.valid_until) is None:
        raise ValueError("--valid-until must be a UTC timestamp (YYYY-MM-DDThh:mm:ssZ)")
    snapshot = _git_head() if args.git_head else args.snapshot
    try:
        card = build_junit_card(
            args.input,
            snapshot=snapshot,
            origins=args.origin,
            valid_until=args.valid_until,
            plan_path=args.plan,
            evidence_url=args.evidence_url,
            subject=args.subject,
            domain=args.domain,
            environment=args.environment,
        )
    except AdapterError as exc:
        return "quarantined", dict(
            kind="junit_card",
            advisory=True,
            owner_decision=None,
            action_authority="none",
            classification="quarantined",
            reasons=[str(exc)],
            can_claim=["Nessuna dichiarazione ammissibile: report JUnit rifiutato o incompleto."],
            missing_for_more=[f"Report JUnit XML valido con elementi <testcase>: {exc}"],
            release_notes_sentence=f"Report JUnit non ammissibile ({exc}); nessuna dichiarazione consentita. action_authority: none.",
            evidence_refs=[str(args.input)],
            origins=list(args.origin or ()),
            expiry_horizon=args.valid_until or "non fissata",
        )
    return "ok", card


def _pin(args: argparse.Namespace) -> tuple[str, dict]:
    from .graph import _validate_policy
    from .jcs import jcs_bytes, load_strict_json, sha256_bytes
    from .trust import load_trust_policy

    if args.case is not None and not args.case.is_dir():
        raise ValueError(f"--case must name a directory: {args.case}")
    policy_path, trust_path = args.policy, args.trust
    if args.case is not None:
        policy_path = policy_path or args.case / "policy.json"
        trust_path = trust_path or args.case / "trust_policy.json"
    if policy_path is None or trust_path is None:
        raise ValueError("pin requires --case or both --policy and --trust")
    if not policy_path.is_file() or not trust_path.is_file():
        raise ValueError("--policy and --trust must name regular files")
    if _same_path(policy_path, trust_path):
        raise ValueError("--policy and --trust must be distinct files")
    policy_raw, trust_raw = policy_path.read_bytes(), trust_path.read_bytes()
    _validate_policy(policy_raw)
    load_trust_policy(trust_raw)
    trust_obj = load_strict_json(trust_raw)
    previous_digest = trust_obj.get("pinned_policy_digest")
    computed_digest = sha256_bytes(policy_raw)
    changed = previous_digest != computed_digest
    applied = changed and args.confirm
    if applied:
        trust_obj["pinned_policy_digest"] = computed_digest
        updated = jcs_bytes(trust_obj)
        load_trust_policy(updated, policy_bytes=policy_raw)
        _write_target(trust_path, replace=True)
        _atomic_write(trust_path, updated, replace=True)
    state = "needs_review" if changed and not applied else "ok"
    return state, dict(status=state, previous_digest=previous_digest, computed_digest=computed_digest,
                       changed=changed, applied=applied, trust_path=str(trust_path), policy_path=str(policy_path))


def _carrier_ids(receipts: list) -> list[str]:
    from .graph import _receipt_metadata
    from .jcs import evidence_id

    ids = []
    for index, entry in enumerate(receipts):
        if not isinstance(entry, dict) or not _receipt_metadata(entry) or not isinstance(entry.get("body"), dict):
            raise ValueError(f"invalid receipt carrier at index {index}")
        rid = evidence_id(entry["body"])
        if entry.get("id", rid) != rid:
            raise ValueError(f"receipt_digest_mismatch at index {index}")
        ids.append(rid)
    return ids


def _sign(args: argparse.Namespace) -> tuple[str, dict]:
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path, PureWindowsPath
    import subprocess
    from tempfile import TemporaryDirectory

    from .graph import _signature_file
    from .jcs import jcs_bytes, load_strict_json, signing_payload
    from .trust import _principal, find_ssh_keygen, load_trust_policy

    protect_principals = False
    if args.case is not None:
        if not args.case.is_dir():
            raise ValueError(f"--case must be an existing directory: {args.case}")
        if args.bundle is None:
            args.bundle = args.case / "receipts.json"
        if args.sigs_dir is None:
            args.sigs_dir = args.case / "sigs"
        if args.out is None and not args.in_place:
            args.in_place = True
        trust_path = args.case / "trust_policy.json"
        if (args.principal is None or (args.issuer is None and not args.force)) and trust_path.is_file():
            trust = load_trust_policy(trust_path)
            protect_principals = len(trust.issuers) > 1 and args.issuer is None and not args.force
            issuer = trust.issuers.get(args.issuer)
            if args.issuer is None and len(trust.issuers) == 1:
                issuer = next(iter(trust.issuers.values()))
            if args.principal is None and issuer is not None and len(issuer.principals) == 1:
                args.principal = issuer.principals[0]
    if args.bundle is None or args.sigs_dir is None:
        raise ValueError("provide --case or both --bundle and --sigs-dir")

    if not args.key.is_file():
        raise ValueError(f"--key must be a regular file: {args.key}")
    with args.key.open("rb") as stream:
        header = stream.readline(128).rstrip(b"\r\n")
    # ssh-keygen can strip .pub and use a neighboring private key. Require
    # an explicit private-key file before delegating any signing.
    if (args.key.suffix == ".pub" or not header.startswith(b"-----BEGIN ")
            or not header.endswith(b"PRIVATE KEY-----")):
        raise ValueError("--key must name an OpenSSH or PEM private key, not a public key")
    if not args.bundle.is_file():
        raise ValueError(f"--bundle must be a regular file: {args.bundle}")
    bundle = load_strict_json(args.bundle.read_bytes())
    if args.in_place:
        if not isinstance(bundle, list):
            raise ValueError("--in-place requires a carrier list, not an ingest result object")
        if args.out is not None and args.out.resolve() != args.bundle.resolve():
            raise ValueError("--in-place can only write to --bundle")
    receipts = bundle.get("receipts") if isinstance(bundle, dict) else bundle
    if not isinstance(receipts, list):
        raise ValueError("--bundle must contain a receipt carrier list or an ingest result with receipts")
    ids = _carrier_ids(receipts)
    out = args.bundle if args.in_place else args.out
    if args.principal is not None and not _principal(args.principal):
        raise ValueError("--principal must be a literal OpenSSH principal")
    if out is not None:
        if _same_path(out, args.key) or (not args.in_place and _same_path(out, args.bundle)):
            raise ValueError("--out cannot overwrite --key or --bundle without explicit --in-place for the bundle")
        if not out.parent.is_dir():
            raise ValueError(f"bundle output directory does not exist: {out.parent}")
        _write_target(out, replace=args.in_place)

    if args.sigs_dir.is_symlink():
        raise ValueError("--sigs-dir must not be a symbolic link")
    selected = []
    preserved_paths = set()
    for entry in receipts:
        name = entry.get("signature_path")
        path = Path(name) if name is not None else None
        if path is not None and (not path.parts or ".." in path.parts or "\x00" in name
                                 or path.is_absolute() or PureWindowsPath(name).anchor):
            path = None
        use = args.issuer is None or entry["body"].get("issuer") == args.issuer
        protect = protect_principals and entry.get("principal") != args.principal
        if use and (args.only_unsigned or protect):
            has_signature = entry.get("signature") is not None or entry.get("signature_b64") is not None
            if path is not None:
                try:
                    _signature_file(args.sigs_dir, name)
                    has_signature = True
                except (FileNotFoundError, NotADirectoryError):
                    pass
            if has_signature and args.only_unsigned:
                use = False
            elif has_signature and protect:
                raise ValueError("refusing to overwrite existing signature for another principal; "
                                 "pass --issuer, --only-unsigned, or --force")
        selected.append(use)
        if not use and path is not None:
            preserved_paths.add(args.sigs_dir / path)

    signatures = {}
    for rid in dict.fromkeys(rid for rid, use in zip(ids, selected) if use):
        destination = args.sigs_dir / (rid.removeprefix("sha256:") + ".sig")
        replace = destination not in preserved_paths
        # The same evidence body can have several carriers. Never change
        # the detached proof that a skipped carrier still references.
        if not replace:
            stem = destination.stem
            number = 1
            while True:
                destination = args.sigs_dir / f"{stem}-{number}.sig"
                if destination not in preserved_paths and not (destination.exists() or destination.is_symlink()):
                    break
                number += 1
        if any(_same_path(destination, path) for path in (args.bundle, args.key, out) if path is not None):
            raise ValueError("signature output conflicts with a bundle or key path")
        _write_target(destination, replace=replace)
        signatures[rid] = (destination, replace)

    if signatures:
        ssh_keygen = find_ssh_keygen()
        if ssh_keygen is None:
            raise ValueError("ssh-keygen is unavailable")
        max_workers = args.max_workers if args.max_workers is not None else min(32, max(8, (os.cpu_count() or 4) * 2))
        with TemporaryDirectory(prefix="assertide-sign-") as directory:
            # OpenSSH can otherwise use an agent for a public key passed as -f.
            signing_env = dict(os.environ)
            signing_env.pop("SSH_AUTH_SOCK", None)

            def sign_one(rid: str) -> bytes:
                payload = Path(directory) / rid.removeprefix("sha256:")
                payload.write_bytes(signing_payload(rid))
                try:
                    check = subprocess.run(
                        [ssh_keygen, "-q", "-Y", "sign", "-f", str(args.key.absolute()),
                         "-n", "evidence/1", str(payload)],
                        timeout=15, stdin=subprocess.DEVNULL, capture_output=True, check=False, env=signing_env,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise ValueError(f"ssh-keygen signing timed out for {rid}") from exc
                if check.returncode != 0:
                    raise ValueError(f"ssh-keygen signing failed for {rid} (exit {check.returncode})")
                return payload.with_suffix(".sig").read_bytes()

            if len(signatures) > 1:
                with ThreadPoolExecutor(max_workers=max_workers) as workers:
                    signed = list(workers.map(sign_one, signatures))
            else:
                signed = [sign_one(next(iter(signatures)))]
            args.sigs_dir.mkdir(parents=True, exist_ok=True)
            for (destination, replace), raw in zip(signatures.values(), signed):
                _atomic_write(destination, raw, replace=replace)
    if out is not None and (signatures or not args.in_place):
        updated = []
        for entry, rid, use in zip(receipts, ids, selected):
            if not use:
                updated.append(entry)
                continue
            carrier = {k: v for k, v in entry.items() if k not in {"signature", "signature_b64", "key_id"}}
            carrier.update(id=rid, signature_path=signatures[rid][0].name)
            if args.principal is not None:
                carrier["principal"] = args.principal
            updated.append(carrier)
        _atomic_write(out, jcs_bytes(updated) + b"\n", replace=args.in_place)
    return "ok", dict(signed_count=len(signatures), receipt_ids=list(signatures),
                      signature_files=[str(path) for path, _ in signatures.values()], sigs_dir=str(args.sigs_dir))


def _handoff(args: argparse.Namespace) -> tuple[str, dict]:
    from .graph import _append_evaluation, _handoff_evaluation, _handoff_report

    receipts = _bundle(args.receipts) if args.receipts is not None else None
    policy_bytes, trust = _case_policy_and_trust(args)
    result, carriers, ledger = _handoff_evaluation(
        args.claim.read_bytes(), receipts, policy_bytes, trust, ledger_path=args.ledger,
        artifacts_dir=args.artifacts_dir, sigs_dir=args.sigs_dir, as_of=args.as_of,
        allow_runner_attested=args.allow_runner_attested, max_workers=args.max_workers)
    if "policy_digest_mismatch" in result["reasons"] or "policy_mismatch" in result["reasons"]:
        raise ValueError("consumer policy does not match the trust pin or claim")
    if "unpinned_policy" in result["reasons"]:
        raise ValueError("trust policy is missing pinned_policy_digest; run `assertide pin --case <dir> --confirm` "
                         "or supply a pinned trust policy")
    append = args.command == "review" and args.append and result["certificate_verified"] is not False
    report = _handoff_report(result, append=append)
    if append:
        _append_evaluation(args.ledger, ledger, result, carriers)
    return report["decision"], report


def _resolve_ingest_case(args: argparse.Namespace) -> tuple[object, list[Path]]:
    from pathlib import Path

    from .jcs import load_strict_json, sha256_bytes
    from .trust import load_trust_policy

    case = args.case
    dossier_inputs = []
    if case is not None:
        if (args.adapter == "drift" and not args.stage and args.case_name is None and case == Path(case.name)
                and case.name not in {"", ".."} and not case.exists() and not case.is_symlink()
                and all(getattr(args, name) is not None for name in _INGEST_CONTEXT)):
            # Legacy DRIFT invocation: --case named a native case, not a dossier.
            args.case = None
            args.case_name, case = case.name, None
        elif not case.is_dir():
            raise ValueError(f"--case must name a directory: {case}")
    if case is not None:
        dossier_inputs = [case / name for name in ("claim.json", "policy.json", "trust_policy.json")]
    if args.adapter == "drift-evidence" or args.adapter in _PROFILE_EXPORT_ADAPTERS:
        return None, dossier_inputs
    if case is not None:
        claim_path, policy_path, trust_path = dossier_inputs
        # Never inherit quantifier from claim.json: the claim states the question,
        # whereas the adapter establishes the observed evidence scope independently.
        claim_names = ("subject", "snapshot", "domain", "environment", "observed_at")
        if any(getattr(args, name) is None for name in claim_names) and claim_path.is_file():
            claim = load_strict_json(claim_path.read_bytes())
            if not isinstance(claim, dict):
                raise ValueError(f"{claim_path}: expected a JSON object")
            subject = claim.get("subject")
            subject = subject if isinstance(subject, dict) else {}
            scope = subject.get("scope")
            scope = scope if isinstance(scope, dict) else {}
            inherited = dict(subject=subject.get("id"), snapshot=subject.get("snapshot"),
                             observed_at=claim.get("as_of"), domain=scope.get("domain"),
                             environment=scope.get("environment"))
            for name, value in inherited.items():
                if getattr(args, name) is None and isinstance(value, str):
                    setattr(args, name, value)
        if args.quantifier is None:
            args.quantifier = "tested_cases"
        if args.policy_digest is None and policy_path.is_file():
            args.policy_digest = sha256_bytes(policy_path.read_bytes())
        if args.trust is None and (trust_path.exists() or trust_path.is_symlink()):
            args.trust = trust_path
        if args.sigs_dir is None and (case / "sigs").is_dir():
            args.sigs_dir = case / "sigs"

    if args.trust is not None and not args.trust.is_file():
        raise ValueError(f"--trust must be a regular file: {args.trust}")
    trust = load_trust_policy(args.trust) if args.trust is not None else None
    if case is not None and trust is not None:
        if args.issuer is None and len(trust.issuers) == 1:
            args.issuer = next(iter(trust.issuers))
        if args.origin is None:
            issuer = trust.issuers.get(args.issuer)
            allowed = issuer.allowed_origins if issuer is not None else None
            if len(trust.trusted_origins) == 1 and (allowed is None or trust.trusted_origins <= allowed):
                args.origin = sorted(trust.trusted_origins)
            elif allowed is not None and len(allowed) == 1 and allowed <= trust.trusted_origins:
                args.origin = sorted(allowed)
    missing = [name for name in _INGEST_CONTEXT[:-1] if not (getattr(args, name) or "").strip()]
    if not args.origin or not all(origin.strip() for origin in args.origin):
        missing.append("origin")
    if missing:
        flags = ", ".join("--" + name.replace("_", "-") for name in missing)
        raise ValueError(f"missing or ambiguous ingest fields: {flags}")
    return trust, dossier_inputs


def _artifact_files(values: list[str] | None) -> dict[str, Path]:
    from pathlib import Path

    files = {}
    for value in values or ():
        name, separator, path = value.partition("=")
        if not separator:
            name, path = Path(value).name, value
        if not name.strip() or not path.strip() or name in files:
            raise ValueError("--artifact-file requires a distinct non-empty name and path")
        files[name] = Path(path)
    return files


def _append_bundle(path: Path, receipts: list[dict]) -> None:
    from .jcs import jcs_bytes

    _write_target(path, replace=True)
    exists = path.is_file()
    existing = _bundle(path) if exists else []
    _carrier_ids(existing)
    # Deduplicate carriers, not just bodies: another carrier can add a valid proof.
    seen = {jcs_bytes(entry) for entry in existing}
    pending = []
    for entry in receipts:
        if (encoded := jcs_bytes(entry)) not in seen:
            pending.append(entry)
            seen.add(encoded)
    if pending or not exists:
        _atomic_write(path, jcs_bytes(existing + pending) + b"\n", replace=exists)


def _stage_native(source: Path, destination: Path) -> None:
    from .adapters import _read_regular_bytes

    raw = _read_regular_bytes(source)
    try:
        existing = _read_regular_bytes(destination) if destination.exists() or destination.is_symlink() else None
        if existing is None:
            _atomic_write(destination, raw)
            return
    except FileExistsError:
        existing = _read_regular_bytes(destination)
    if existing != raw:
        raise ValueError(f"refusing to overwrite {destination} with different bytes")


def _rebase_staged_artifacts(args: argparse.Namespace, result: dict, root: Path, native: list[Path]) -> None:
    from pathlib import Path

    from .adapters import _native_base_dir

    # Adapters bind paths relative to their own native input directory. A
    # dossier verifier instead opens them relative to the case's artifact store.
    if args.adapter == "drift-evidence":
        return  # Bare envelopes have no local artifact bindings.
    role_paths = args.adapter == "countergreen" or args.adapter in _PROFILE_EXPORT_ADAPTERS
    base = None if role_paths else _native_base_dir(*native)
    for receipt in result["receipts"]:
        for role, name in receipt["artifact_paths"].items():
            if role_paths:
                path = getattr(args, role).resolve()
            else:
                path = base / name
            relative = path.relative_to(root)
            if relative.parts[0] == "artifacts":
                relative = Path("artifacts") / relative  # Verification strips one conventional prefix.
            receipt["artifact_paths"][role] = relative.as_posix()


def _ingest(args: argparse.Namespace) -> tuple[str, dict]:
    from .adapters import AdapterDisabledError, is_adapter_disabled
    from .jcs import jcs_bytes

    if is_adapter_disabled(args.adapter, args.disable_adapter):
        raise AdapterDisabledError(f"adapter_disabled: {args.adapter} adapter is disabled")
    if args.stage and args.case is None:
        raise ValueError("--stage requires --case")
    if args.adapter == "drift-evidence" and is_adapter_disabled("drift", args.disable_adapter):
        raise AdapterDisabledError("adapter_disabled: drift adapter is disabled")
    trust, dossier_inputs = _resolve_ingest_case(args)
    native = {name: path for name in ("input", "verdict", "record", "receipt", "blob", "audit", "release_json",
                                     "release_tag_proof", "checksums",
                                     "artifact", "report", "lock", "plan", "policy", "ledger", "checkpoint")
              if (path := getattr(args, name, None)) is not None}
    artifact_files = _artifact_files(getattr(args, "artifact_file", None))
    native_paths = [*native.values(), *artifact_files.values()]
    extra_sources = [path for name in ("sig", "trust", "bundle", "custom_trusted_root")
                     if (path := getattr(args, name, None)) is not None]
    sources = native_paths + extra_sources
    for source in sources:
        source.stat()  # Even an optional input must exist when explicitly supplied.
    staged = {}
    outside = []
    if args.adapter == "gh-attestation" and getattr(args, "verifier_cmd", None):
        if args.verify_out is None:
            if args.case is not None:
                args.verify_out = (args.case / "artifacts") / f"{args.artifact.name}.gh-attestation.json"
            else:
                raise ValueError("--verify-out or --case is required with --verifier-cmd")
    if args.case is not None:
        artifacts = args.case / "artifacts"
        if args.stage and (artifacts.is_symlink() or (artifacts.exists() and not artifacts.is_dir())):
            raise ValueError(f"not a dossier directory: {artifacts}")
        root = artifacts.resolve()
        outside = [path for path in native_paths
                   if not (args.adapter in _PROFILE_EXPORT_ADAPTERS and path == args.input)
                   and not path.resolve().is_relative_to(root)]
        if args.adapter == "gh-attestation" and getattr(args, "verify_out", None) is not None:
            if not args.verify_out.resolve().is_relative_to(root):
                if args.stage:
                    raise ValueError("--verify-out must be inside <case>/artifacts when --stage is used")
                outside.append(args.verify_out)
        if args.stage:
            staged = {path: root / path.name for path in outside if path != getattr(args, "verify_out", None)}
    protected = [*sources, *dossier_inputs, *staged.values()]
    if getattr(args, "verify_out", None) is not None:
        protected.append(args.verify_out)
    bundle_path = args.out if args.out is not None else args.append_bundle
    if bundle_path is not None:
        if args.append_ledger is not None and _same_path(bundle_path, args.append_ledger):
            raise ValueError("bundle output and --append-ledger must be distinct paths")
        if any(_same_path(bundle_path, source) for source in protected):
            raise ValueError("bundle output cannot name a native or dossier input")
        _write_target(bundle_path, replace=args.append_bundle is not None)
    seen = set()
    if args.append_ledger is not None:
        from .graph import Ledger, _append_ledger

        target = args.append_ledger
        if any(_same_path(target, source) for source in protected):
            raise ValueError("--append-ledger cannot name a native or dossier input")
        try:
            seen = {jcs_bytes(entry) for entry in Ledger.load(target).entries}
        except FileNotFoundError:
            pass

    if staged:
        root.mkdir(exist_ok=True)
        for source, destination in staged.items():
            _stage_native(source, destination)
        for name, source in native.items():
            setattr(args, name, staged.get(source, source))
        artifact_files = {name: staged.get(path, path) for name, path in artifact_files.items()}
    result = _ingest_native(args, trust, artifact_files)
    if (args.stage
            or ((args.adapter in _PROFILE_EXPORT_ADAPTERS or args.adapter == "gh-attestation")
                and args.case is not None and not outside)):
        bound_paths = [getattr(args, name) for name in native] + list(artifact_files.values())
        if args.adapter == "gh-attestation" and args.verify_out is not None:
            bound_paths.append(args.verify_out)
        _rebase_staged_artifacts(args, result, root, bound_paths)
    elif outside:
        result["warnings"] = [*result.get("warnings", []), "artifact_outside_case_dir"]

    state = result["classification"]
    receipts = result["receipts"]
    if state == "quarantined":
        # A carrier has no quarantine marker. Do not put one in a consumable bundle.
        receipts = []
    elif args.adapter == "countergreen" and state == "advisory":
        # Otherwise a later verifier could accept an envelope signature as
        # if it also authenticated the native replay.
        receipts = [dict(entry, signature_b64=None, runner_attested=False) for entry in receipts]
    if args.out is not None:
        raw = jcs_bytes(receipts) + b"\n"
        with args.out.open("xb") as stream:
            stream.write(raw)
    elif args.append_bundle is not None:
        _append_bundle(args.append_bundle, receipts)
    if args.append_ledger is not None:
        pending = []
        for receipt in receipts:
            entry = dict(receipt, kind="receipt")
            encoded = jcs_bytes(entry)
            if encoded not in seen:
                pending.append(entry)
                seen.add(encoded)
        _append_ledger(args.append_ledger, pending)
    exit_state = "ok" if state == "advisory" and args.allow_advisory else state
    return exit_state, dict(result, receipts=receipts, action_authority="none")


def _ingest_native(args: argparse.Namespace, trust: object, artifact_files: dict[str, Path]) -> dict:
    if args.adapter == "drift-evidence":
        from .adapters.drift import ingest_drift_evidence_jsonl

        return ingest_drift_evidence_jsonl(args.input, disabled=args.disable_adapter)
    if args.adapter == "keelpin-evidence":
        from .adapters.keelpin import ingest_keelpin_evidence

        return ingest_keelpin_evidence(args.input, report=args.report, lock=args.lock, plan=args.plan, signature=args.sig,
                                       principal=args.principal, disabled=args.disable_adapter)
    if args.adapter == "riskweir-evidence":
        from .adapters.riskweir import ingest_riskweir_evidence

        return ingest_riskweir_evidence(args.input, verdict=args.verdict, policy=args.policy, ledger=args.ledger,
                                        checkpoint=args.checkpoint, signature=args.sig, principal=args.principal,
                                        disabled=args.disable_adapter)
    if args.adapter == "tarebeam-evidence":
        from .adapters.tarebeam import ingest_tarebeam_evidence

        return ingest_tarebeam_evidence(
            args.input, target_runner=args.runner, target_model=args.model,
            require_executable_oracle=args.require_executable_oracle, disabled=args.disable_adapter,
        )
    options = dict(
        subject_id=args.subject, snapshot=args.snapshot, domain=args.domain,
        environment=args.environment, quantifier=args.quantifier, issuer=args.issuer,
        origins=args.origin, policy_digest=args.policy_digest, observed_at=args.observed_at,
        valid_until=args.valid_until, signature_path=args.sig, principal=args.principal,
        runner_attested=args.runner_attested, trust=trust,
        disabled=args.disable_adapter, sigs_dir=args.sigs_dir,
    )
    if args.adapter in {"git-ci", "execution-plan", "sarif", "gh-actions"}:
        for name in ("build_profile", "build_digest", "obligation"):
            if (value := getattr(args, name)) is not None:
                options[name] = value
        if artifact_files:
            options["artifact_files"] = artifact_files
    if args.adapter == "execution-plan":
        from .adapters.execution_plan import ingest_execution_plan

        return ingest_execution_plan(args.input, **options)
    if args.adapter == "git-ci":
        from .adapters.git_ci import ingest_git_ci

        if args.record_case_ids:
            options["record_case_ids"] = True
        exec_fields = {
            "provider": args.exec_provider, "repository": args.exec_repo,
            "workflow_ref": args.exec_workflow, "run_id": args.exec_run_id,
            "attempt": args.exec_attempt, "group": args.exec_group,
        }
        if any(v is not None for v in exec_fields.values()):
            if not all(v is not None for v in exec_fields.values()):
                raise ValueError(
                    "execution_identity requires all of --exec-provider, --exec-repo, "
                    "--exec-workflow, --exec-run-id, --exec-attempt, and --exec-group"
                )
            options["execution_identity"] = exec_fields
        if args.plan_digest is not None:
            options["plan_digest"] = args.plan_digest
        if args.oracle_id is not None:
            options["oracle_id"] = args.oracle_id
        return ingest_git_ci(args.input, format_kind=args.format, command=args.run_command,
                             runner=args.runner, exit_code=args.exit_code,
                             profile_version=args.profile_version, **options)
    if args.adapter == "sarif":
        from .adapters.sarif import ingest_sarif

        return ingest_sarif(args.input, **options)
    if args.adapter == "gh-actions":
        from .adapters.gh_actions import ingest_gh_actions

        return ingest_gh_actions(args.input, release_path=args.release_json,
                                 release_tag_proof_path=args.release_tag_proof,
                                 expected_workflow=args.expected_workflow,
                                 require_explicit_run_state=args.strict_run_state, **options)
    if args.adapter == "bom":
        from .adapters.bom import ingest_bom_coherence

        for name in ("build_profile", "build_digest", "obligation"):
            if (value := getattr(args, name)) is not None:
                options[name] = value
        return ingest_bom_coherence(
            args.input, artifact_path=args.artifact, artifact_name=args.artifact_name,
            repo=args.repo, tag=args.tag, checksums_path=args.checksums,
            entries_key=args.entries_key, repo_field=args.repo_field, tag_field=args.tag_field,
            commit_field=args.commit_field, artifact_name_field=args.artifact_name_field,
            artifact_digest_field=args.artifact_digest_field,
            execution_digest=args.execution_digest, **options,
        )
    if args.adapter == "gh-attestation":
        from .adapters.gh_attestation import ingest_gh_attestation

        for name in ("build_profile", "build_digest", "obligation"):
            if (value := getattr(args, name)) is not None:
                options[name] = value
        return ingest_gh_attestation(
            args.input, artifact_path=args.artifact, artifact_name=args.artifact_name,
            source_repo=args.source_repo, signer_workflow=args.signer_workflow,
            signer_digest=args.signer_digest, github_host=args.github_host,
            predicate_type=args.predicate_type, oidc_issuer=args.cert_oidc_issuer,
            deny_self_hosted_runners=args.deny_self_hosted_runners,
            verifier_cmd=args.verifier_cmd, bundle_path=args.bundle,
            custom_trusted_root=args.custom_trusted_root, verify_out=args.verify_out,
            execution_digest=args.execution_digest, **options,
        )
    if args.adapter == "drift":
        from .adapters.drift import ingest_drift_gate

        return ingest_drift_gate(args.verdict, execution_digest=args.execution_digest,
                                 contract_name=args.contract, case_name=args.case_name, **options)
    if args.adapter == "shift":
        from .adapters.shift import ingest_shift_audit

        return ingest_shift_audit(args.audit, execution_digest=args.execution_digest,
                                  target_refs=args.target_ref, **options)
    from .adapters.countergreen import ingest_countergreen_replay, ingest_countergreen_witness

    if args.witness is not None or args.bundle_dir is not None:
        if args.record is not None or args.receipt is not None:
            raise ValueError("cannot combine --witness/--dir with legacy --record/--receipt")
        if args.witness is not None and args.bundle_dir is not None:
            raise ValueError("supply either --witness or --dir, not both")
        return ingest_countergreen_witness(
            args.witness or (args.bundle_dir / "witness.json"),
            blob_path=args.blob, bundle_dir=args.bundle_dir,
            verifier_cmd=args.verifier_cmd, target_refs=args.target_ref,
            execution_digest=args.execution_digest, **options,
        )
    if args.record is None or args.receipt is None:
        raise ValueError("countergreen ingest requires --witness/--dir (v2) or both --record and --receipt (legacy v1)")
    return ingest_countergreen_replay(
        args.record, args.receipt, blob_path=args.blob, verifier_cmd=args.verifier_cmd,
        target_refs=args.target_ref, execution_digest=args.execution_digest, **options)


def _inspect(path: Path) -> tuple[str, dict]:
    from io import BytesIO

    from .envelope import validate_envelope
    from .graph import Ledger, _receipt_metadata
    from .jcs import JCSError, load_strict_json

    raw = path.read_bytes()
    try:
        body = load_strict_json(raw) if raw else None
    except JCSError:
        body = None
    if body is None or isinstance(body, dict) and body.get("kind") in ("receipt", "verdict", "decision_ref"):
        ledger = Ledger._read(BytesIO(raw))
        counts = {kind: 0 for kind in ("receipt", "verdict", "decision_ref")}
        profiles = set()
        for entry in ledger.entries:
            kind = entry["kind"]
            counts[kind] += 1
            if kind == "receipt":
                profiles.add(entry["body"]["profile"])
            elif kind == "verdict":
                profiles.add(entry["verdict"]["profile"])
        return "valid", dict(kind="ledger", integrity="valid", sha256=ledger.sha256,
                             byte_length=ledger.byte_length, counts=counts, profiles=sorted(profiles))
    if isinstance(body, list):
        items = []
        all_ok = True
        any_adv = False
        for idx, entry in enumerate(body):
            if not isinstance(entry, dict) or "body" not in entry or not _receipt_metadata(entry):
                all_ok = False
                items.append(dict(index=idx, integrity="invalid", receipt_id=None, profile=None,
                                  reasons=["invalid_receipt_carrier"]))
                continue
            res = validate_envelope(entry["body"], declared_id=entry.get("id"))
            ok = res.valid_envelope
            all_ok = all_ok and ok
            any_adv = any_adv or (ok and res.advisory_only)
            items.append(dict(index=idx, integrity="valid" if ok else "invalid", receipt_id=res.receipt_id,
                              profile=entry["body"].get("profile") if isinstance(entry["body"], dict) else None,
                              reasons=list(res.error_codes)))
        state = ("advisory" if any_adv else "valid") if all_ok else "quarantined"
        return state, dict(kind="receipt_bundle", integrity="valid" if all_ok else "invalid",
                           count=len(items), items=items, authenticated=False)
    if isinstance(body, dict) and body.get("profile") == "tarebeam.eval@1":
        from .tarebeam import evaluate_tarebeam_claim, validate_tarebeam_evidence

        valid, doc, errors = validate_tarebeam_evidence(raw)
        if not valid or doc is None:
            return "quarantined", dict(
                kind="tarebeam_evidence", integrity="invalid", profile="tarebeam.eval@1",
                reasons=errors, authenticated=False, owner_decision=None, action_authority="none",
            )
        summary = evaluate_tarebeam_claim(doc)
        return "advisory", dict(
            kind="tarebeam_evidence", integrity="valid", profile="tarebeam.eval@1",
            envelope_sha256=summary["envelope_sha256"],
            claim_scope=summary["claim_scope"],
            trace_integrity=summary["trace_integrity"],
            label_reliability=summary["label_reliability"],
            reasons=summary["reasons"],
            authenticated=False, owner_decision=None, action_authority="none",
        )
    declared = None
    bad_carrier = False
    if isinstance(body, dict) and "body" in body:
        bad_carrier = not _receipt_metadata(body)
        declared, body = body.get("id"), body["body"]
    result = validate_envelope(body, declared_id=declared)
    intact = result.valid_envelope and not bad_carrier
    state = ("advisory" if result.advisory_only else "valid") if intact else "quarantined"
    return state, dict(kind="receipt", integrity="valid" if intact else "invalid",
                       receipt_id=result.receipt_id,
                       profile=body.get("profile") if isinstance(body, dict) else None,
                       scope=body["subject"]["scope"] if intact else None,
                       reasons=["invalid_receipt_carrier"] if bad_carrier else list(result.error_codes),
                       authenticated=False)


def _run(args: argparse.Namespace, started: float) -> tuple[str, dict]:
    if (max_workers := getattr(args, "max_workers", None)) is not None and max_workers < 1:
        raise ValueError("--max-workers must be at least 1")
    if args.command in _CASE_COMMANDS:
        _resolve_case(args)
    if args.command == "doctor":
        return _doctor(started)
    if args.command == "init":
        return _init(args)
    if args.command == "init-policy":
        return _init_policy(args)
    if args.command == "junit-card":
        return _junit_card(args)
    if args.command == "pin":
        return _pin(args)
    if args.command == "sign":
        return _sign(args)
    if args.command == "verify-receipt":
        return _verify(args)
    if args.command == "verify-ledger":
        from .graph import verify_ledger

        options = {}
        if args.checkpoint is not None:
            digest, separator, count = args.checkpoint.rpartition(":")
            if not separator or not count.isascii() or not count.isdecimal():
                raise ValueError("--checkpoint must use sha256:<hex>:<bytes>")
            options = dict(checkpoint_sha256=digest, checkpoint_bytes=int(count))
        result = verify_ledger(args.ledger, **options)
        return ("valid" if result["valid"] else "quarantined"), result
    if args.command == "evaluate":
        return _evaluate_bundle(args)
    if args.command in {"handoff", "review"}:
        return _handoff(args)
    if args.command == "release-check":
        from .release_check import run_release_check

        return run_release_check(
            args, init_fn=_init, ingest_fn=_ingest, sign_fn=_sign,
            handoff_fn=_handoff, resolve_case_fn=_resolve_case,
            candidate_roots_fn=_candidate_roots,
        )
    if args.command == "ingest":
        return _ingest(args)
    if args.command == "inspect":
        return _inspect(args.path)
    if args.command == "impact":
        from .envelope import validate_envelope
        from .graph import Ledger, ReverseIndex, _receipt_metadata
        from .jcs import load_strict_json

        if not args.changed and args.receipt is None:
            raise ValueError("impact requires --changed or --receipt")
        index = ReverseIndex(Ledger.load(args.ledger))
        if args.receipt is None:
            report = index.impact(args.changed)
        else:
            body = load_strict_json(args.receipt.read_bytes())
            if isinstance(body, dict) and "body" in body:
                if not _receipt_metadata(body):
                    raise ValueError("invalid receipt carrier")
                checked = validate_envelope(body["body"], declared_id=body.get("id"))
                if not checked.valid_envelope:
                    raise ValueError(", ".join(checked.error_codes))
                body = body["body"]
            report = index.impact_for_receipt(body)
            if args.changed:
                report = index.impact(args.changed + report.changed)
        return ("needs_review" if report.affected_receipts or report.affected_verdicts
                or report.decisions_needing_review or report.unmatched else "ok"), vars(report)
    from .graph import replay_from_ledger

    policy_bytes, trust = _case_policy_and_trust(args)
    result = replay_from_ledger(
        args.ledger, args.claim.read_bytes(), policy_bytes, trust,
        as_of=args.as_of, artifacts_dir=args.artifacts_dir, sigs_dir=args.sigs_dir,
        append_verdict=args.append, allow_runner_attested=args.allow_runner_attested,
        receipt_entries=_bundle(args.receipts) if args.receipts is not None else None,
        max_workers=args.max_workers)
    return result["decision"], result


def _safe(value: str) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in value)


def _bullet(label: str, values: list[str]) -> None:
    if values:
        print(f"{label}:")
        for item in values:
            print(f"  - {_safe(item)}")


def _cascade(paths: list[list[str]]) -> None:
    tree: dict = {}
    for path in paths:
        branch = tree
        for node in path:
            branch = branch.setdefault(node, {})
    if not tree:
        return
    print("Dependency cascade:")
    pending = [(node, children, "") for node, children in reversed(list(tree.items()))]
    while pending:
        node, children, indent = pending.pop()
        label = node[:node.index("sha256:") + 19] + "…" if "sha256:" in node and len(node) > 40 else node
        print(f"  {indent}{'└─ ' if indent else '- '}{_safe(label)}")
        pending.extend((child, rest, indent + "  ") for child, rest in reversed(list(children.items())))


def _badge(state: str, color: bool) -> str:
    badge = state.upper()
    if color:
        ansi = "32" if _EXIT[state] == 0 else "33" if _EXIT[state] == 1 else "31"
        badge = f"\033[{ansi}m{badge}\033[0m"
    return badge


def _human(command: str, state: str, result: dict, *, color: bool) -> None:
    badge = _badge(state, color)
    if command in {"init", "init-policy"}:
        label = "policy & trust initialized" if command == "init-policy" else "dossier initialized"
        print(f"{badge} · {label} · {result['pinned_policy_digest']}")
        _bullet("Created paths", result["created_paths"])
        print("Next: " + _safe(result["next_command"]))
        return
    if command == "pin":
        detail = ("trust pin updated" if result["applied"] else "trust pin already matches"
                  if not result["changed"] else "trust pin differs; re-run with --confirm to apply")
        print(f"{badge} · {detail}")
        print(f"Trust policy: {_safe(result['trust_path'])}")
        print(f"Consumer policy: {_safe(result['policy_path'])}")
        print(f"Previous: {result['previous_digest'] or '(missing)'}")
        print(f"Computed: {result['computed_digest']}")
        return
    if command == "sign":
        print(f"{badge} · {result['signed_count']} receipt(s) signed in {_safe(result['sigs_dir'])}")
        _bullet("Signature files", result["signature_files"])
        return
    if command == "doctor":
        print(f"{badge}  Python {result['python']} · local checks {result['latency_ms']} ms")
        print("ssh-keygen: " + _safe(result["ssh_keygen"] or "not found (signed receipts cannot be admitted)"))
        if result["openssh_version"]:
            print(_safe(result["openssh_version"]))
        sshsig = result["sshsig_self_test"]
        print("SSHSIG self-test: " + ("not run" if sshsig is None else "passed" if sshsig else "failed"))
        print("POSIX artifact verification: " + ("supported" if result["platform_supported"] else "unsupported"))
        return
    vid = result.get("verdict_id")
    if vid:
        print(f"{badge}  {vid[:19]}…")
        print(f"verdict_id: {vid}")
        print(_safe(result["narrowed_claim"]))
    else:
        print(badge)
    for key in ("receipt_id", "profile", "integrity", "sha256"):
        if result.get(key):
            print(f"{key}: {_safe(str(result[key]))}")
    if result.get("scope"):
        from .jcs import jcs_bytes

        print("scope: " + _safe(jcs_bytes(result["scope"]).decode("utf-8")))
    if result.get("counts"):
        print(", ".join(f"{count} {kind}" for kind, count in result["counts"].items()))
        _bullet("Profiles", result["profiles"])
    if result.get("kind") == "receipt_bundle":
        print(f"{result['count']} receipt(s) in bundle (unauthenticated inspect)")
        for item in result["items"]:
            rid = (item["receipt_id"] or "invalid")[:19]
            print(f"  - [{item['index']}] {item['integrity']} · {item['profile'] or '?'} · {rid}…")
    if "action_authority" in result:
        print("action_authority: none")
    for key, label in (("reasons", "Reasons"), ("open_obligations", "Open obligations"),
                       ("quarantined", "Quarantined"), ("advisory", "Advisory"),
                       ("invalidated_supports", "Invalidated support")):
        _bullet(label, result.get(key, []))
    if command == "impact":
        _bullet("Changed", result["changed"])
        _bullet("Affected receipts", result["affected_receipts"])
        _bullet("Affected verdicts", result["affected_verdicts"])
        _bullet("Unmatched triggers", result["unmatched"])
    if command == "ingest":
        _bullet("Warnings", result.get("warnings", []))
        _bullet("Signing payloads", list(result.get("signing_payloads", {}).values()))
    if command == "verify-ledger" and result["checkpoint_verified"] is not None:
        print("Checkpoint: " + ("verified" if result["checkpoint_verified"] else "not verified"))
    _bullet("External decisions needing review", result.get("decisions_needing_review",
                                                           result.get("re_review_required", [])))
    _cascade(result.get("paths", result.get("impact", {}).get("paths", [])))
    if vid or command in {"impact", "verify-receipt"}:
        if result.get("decisions_needing_review") or result.get("re_review_required"):
            next_check = "Ask the external decision owner to re-review the changed basis."
        elif "policy_digest_mismatch" in result.get("reasons", []):
            next_check = "Supply the protected consumer policy matching the trust pin."
        elif state in {"deny", "defer"}:
            next_check = "Check the listed reasons and supply current, in-scope evidence for open obligations."
        elif command == "verify-receipt":
            next_check = ("Evaluate the receipt against the protected consumer policy." if state == "admissible"
                          else "Check the detached signature, trusted principal, and native artifact bindings.")
        elif command == "impact":
            next_check = "Replay affected claims; if nothing matched, check the exact input ID."
        else:
            next_check = "Use this scoped verdict as evidence only; obtain any action mandate separately."
        print(f"Next: {next_check}")


def _markdown_literal(value: str) -> str:
    from string import punctuation

    # Entities render as text, not Markdown, HTML, autolinks or mentions.
    translation = {ord(char): f"&#{ord(char)};" for char in punctuation}
    return _safe(value).translate(translation)


def _certificate_label(result: dict) -> str:
    verified = result["certificate_verified"]
    return "verified" if verified is True else "FAILED" if verified is False else "n/a"


def _brief_clip(value: str, limit: int) -> str:
    # Every character costs at least one byte after escaping. Do not sanitize
    # an unbounded input just to discard almost all of it.
    raw = _safe(value[:limit + 1]).encode("utf-8")
    if len(raw) <= limit:
        return raw.decode("utf-8")
    return raw[:limit - 3].decode("utf-8", "ignore") + "…"


def _brief_items(values: list, limit: int, render=str, *, item_limit: int = 72) -> str:
    if not values:
        return "none"
    pieces = []
    used = 0
    for index, value in enumerate(values):
        part = (", " if index else "") + _brief_clip(render(value), item_limit)
        size = len(part.encode("utf-8"))
        remaining = len(values) - index - 1
        suffix = f" … (+{remaining} more)" if remaining else ""
        if used + size + len(suffix.encode("utf-8")) > limit:
            return "".join(pieces) + (" " if pieces else "") + f"… (+{remaining + 1} more)"
        pieces.append(part)
        used += size
    return "".join(pieces)


def _short_id(value: str) -> str:
    prefix, _, digest = value.rpartition(":")
    return f"{prefix}:{digest[:12]}…" if prefix else value


def _brief_alternative(row: dict) -> str:
    scope = row["subject"]["scope"]
    name = "/".join(_brief_clip(scope[key], 14) for key in ("domain", "environment", "quantifier"))
    return (f"{name} covered={len(row['obligations'])} open={len(row['open_obligations'])}"
            + (" contested" if row["contested"] else ""))


def _brief_card(result: dict) -> str:
    state = result["decision"]
    subject = result["claim_subject"]
    scope = subject["scope"]
    supports = result["supports"]
    receipts, origins = len(result["critical_receipts"]), len(result["critical_origins"])
    spof = f"receipts={receipts} origins={origins}" if receipts or origins else "none"
    stable = "none"
    if result["stable_until"]:
        next_state = result["next_state"]
        stable = f"{result['stable_until']} -> {next_state['decision']}/{next_state['status']}"
    review_by = result.get("review_by")
    review_reason = result.get("review_by_reason")
    if review_by and review_by != result["stable_until"]:
        stable = f"{stable} | review_by: {review_by} ({review_reason})"
    as_of = result.get("as_of") or result["verdict"]["observed_at"]
    clock_tag = "replay" if result.get("clock_mode", "historical_replay") == "historical_replay" else "pinned"
    reasons = result["reasons"]
    if result["certificate_verified"] is False:
        reasons = [*reasons[:1], *result["certificate_errors"], *reasons[1:]]
        next_check = "Inspect the certificate errors against the cited receipts."
    elif result["re_review_required"]:
        next_check = "Check the changed evidence for the first re-review ID."
    elif result["open_obligations"]:
        next_check = "Check evidence coverage for the first open obligation."
    elif state == "deny":
        next_check = "Inspect the cited counterevidence for the requested scope."
    elif state == "defer":
        next_check = "Check the first reason against the requested scope."
    else:
        next_check = "Check the target scope against this verdict before citing it."

    verified_alts = result.get("verified_alternatives") or []
    if state == "allow":
        say_line = f"say [verified allow]: {_brief_clip(result['narrowed_claim'], 220)}"
    elif verified_alts:
        extra = f" (+{len(verified_alts) - 1} more)" if len(verified_alts) > 1 else ""
        incomplete = " [search incomplete]" if not result.get("alternatives_search_complete", True) else ""
        say_line = f"say [verified allow]: {_brief_clip(verified_alts[0]['sentence'], 190)}{extra}{incomplete}"
    else:
        say_line = "say: none admissible"

    lines = [
        f"ASSERTIDE · {state.upper()} ({result['status']} / {result['validity']})"
        f" | cert: {_certificate_label(result)} | auth: none",
        f"verdict_id: {_safe(result['verdict_id'])} | as_of: {as_of} ({clock_tag}) | stable_until: {stable}",
        f"claim: {result['predicate']} on {_brief_clip(subject['id'], 44)}@{_short_id(subject['snapshot'])}"
        f" ({_brief_clip(scope['domain'], 24)} / {_brief_clip(scope['environment'], 24)} / {scope['quantifier']})",
        say_line,
    ]
    first_gap = result.get("first_gap")
    if state != "allow" and isinstance(first_gap, dict) and first_gap.get("summary"):
        lines.append(f"first_gap: {_brief_clip(first_gap['summary'], 150)}")
    lines.extend([
        f"supports({len(supports)}): {_brief_items(supports, 64, _short_id)}"
        f" | witness({len(result['independence_witness'])}) | spof: {spof}",
        f"open: {_brief_items(result['open_obligations'], 100)} | reasons: {_brief_items(reasons, 140)}",
        f"hygiene: advisory={len(result['advisory'])} quarantined={len(result['quarantined'])}"
        f" re_review={_brief_items(result['re_review_required'], 72)}",
    ])
    next_line = f"next: {next_check}"

    def _remaining_bytes(extra_prefix: str) -> int:
        used = len("\n".join(lines).encode("utf-8")) + 1 + len(next_line.encode("utf-8")) + 1
        return 1535 - used - len(extra_prefix.encode("utf-8")) - 1

    if result["limitations"]:
        prefix = "limits: "
        budget = min(96, _remaining_bytes(prefix))
        if budget >= 20:
            lines.append(prefix + _brief_items(result["limitations"], budget))
    if (undec_cycles := result.get("undecided_cycles")) and not (
            isinstance(first_gap, dict) and first_gap.get("code") == "change_cycle_undecided"):
        prefix = "undec_cycle: "
        budget = min(120, _remaining_bytes(prefix))
        if budget >= 24:
            chain = " -> ".join(_short_id(rid) for rid in undec_cycles[0]["attack_chain"])
            lines.append(prefix + _brief_clip(chain, budget))
    if state == "defer" and isinstance(result.get("defer_guidance"), dict):
        options = [opt for opt in (result["defer_guidance"].get("options") or ())
                   if opt.get("id") != "accept_advisory"]
        if options:
            prefix = "options: "
            budget = _remaining_bytes(prefix)
            if budget >= 24:
                rendered = _brief_items(
                    options, budget,
                    lambda opt: f"{opt['id']} ({opt['label']})", item_limit=min(60, budget),
                )
                lines.append(prefix + rendered)
    lines.append(next_line)
    card = "\n".join(lines)
    assert len(card.encode("utf-8")) + 1 <= 1536  # Include the printed newline.
    return card


def _handoff_card(result: dict, *, markdown: bool, color: bool) -> None:
    from .jcs import jcs_bytes

    literal = _markdown_literal if markdown else _safe

    def field(label: str, value: str) -> None:
        print(f"**{label}:** {literal(value)}" if markdown else f"{label}: {literal(value)}")

    def section(label: str, values: list[str]) -> None:
        if markdown:
            print(f"\n**{label}**")
            for value in values or ["None"]:
                print(f"- {literal(value)}")
        else:
            _bullet(label, values or ["None"])

    state = result["decision"]
    status = f"{result['status']} / {result['validity']}"
    as_of = result.get("as_of") or result["verdict"]["observed_at"]
    clock_mode = result.get("clock_mode", "historical_replay")
    verified_alts = result.get("verified_alternatives") or []
    first_gap = result.get("first_gap")

    if state == "allow":
        verified_summary = result["narrowed_claim"]
    elif verified_alts:
        verified_summary = verified_alts[0]["sentence"] + (
            f" (+{len(verified_alts) - 1} more)" if len(verified_alts) > 1 else ""
        )
    else:
        verified_summary = "None admissible for a narrower comparable scope."

    if markdown:
        print(f"**Decision: {state.upper()}** ({status}) · `as_of: {literal(as_of)}` ({literal(clock_mode)})")
        print(f"**Verified Statement:** {literal(verified_summary)}")
        if state != "allow" and isinstance(first_gap, dict) and first_gap.get("summary"):
            print(f"**First Gap:** {literal(first_gap['summary'])}")
        print(f"**Verdict ID:** {literal(result['verdict_id'])} · **Certificate:** {literal(_certificate_label(result))} · `action_authority: none`")
        if result.get("review_by"):
            print(f"**Review By:** {literal(result['review_by'])} ({literal(result.get('review_by_reason') or 'change')})")
        print("\n<details>\n<summary>Full epistemic dossier &amp; references</summary>\n")
    else:
        print(f"{_badge(state, color)}  {status}")
        field("Verdict ID", result["verdict_id"])
        field("Clock", f"{as_of} ({clock_mode})")
        field("Certificate", _certificate_label(result))
        field("Verified Statement", verified_summary)
        if state != "allow" and isinstance(first_gap, dict) and first_gap.get("summary"):
            field("First Gap", first_gap["summary"])

    if result["certificate_errors"]:
        section("Certificate Errors", result["certificate_errors"])
    section("Scoped Claim", [
        result["narrowed_claim"], jcs_bytes(result["verdict"]["subject"]).decode("utf-8"),
    ])
    if verified_alts:
        section("Verified Narrower Alternatives (Re-evaluated Allow)", [
            f"{row['sentence']} — verdict_id: {row['verdict_id']}; supports: {len(row['supports'])}"
            for row in verified_alts
        ])
    section("Open Obligations", result["open_obligations"])
    section("Limitations & Waivers", result["limitations"])
    if result["assumptions"]:
        section("Assumptions", result["assumptions"])
    section("Reasons", result["reasons"])
    if result.get("undecided_cycles"):
        section("Undecided Appeal Cycles (UNDEC)", [
            f"cycle_nodes: {', '.join(row['cycle_nodes'])} | attack_chain: {' -> '.join(row['attack_chain'])}"
            for row in result["undecided_cycles"]
        ])
    horizon_lines = []
    if result["stable_until"]:
        next_state = result["next_state"]
        reasons_txt = ", ".join(next_state["reasons"])
        horizon_lines.append(
            f"stable_until (verdict): {result['stable_until']} → {next_state['decision']}"
            + (f" ({reasons_txt})" if reasons_txt else "")
        )
    if result.get("claim_stable_until") and result["claim_stable_until"] != result["stable_until"]:
        horizon_lines.append(f"claim_stable_until (statement): {result['claim_stable_until']}")
    if result.get("resilience_stable_until") and result["resilience_stable_until"] != result["stable_until"]:
        r_change = result.get("resilience_next_change") or {}
        tag = "SPOF onset" if r_change.get("spof_onset") else "support change"
        horizon_lines.append(f"resilience_stable_until ({tag}): {result['resilience_stable_until']}")
    if horizon_lines:
        section("Stability Horizons", horizon_lines)
    if result["independence_witness"]:
        section("Independence Witness", result["independence_witness"])
    if result["core_receipts"]:
        section("Load-Bearing Core", result["core_receipts"])
    critical = [f"{key}: {', '.join(result[key])}" for key in ("critical_receipts", "critical_origins") if result[key]]
    if critical:
        section("Critical Cut-Set (SPOF)", critical)
    if state != "allow" and result["undominated_alternatives"]:
        section("Observed Coverage Alternatives (Unverified)", [
            f"{jcs_bytes(row['subject']).decode('utf-8')} — "
            f"covered: {', '.join(row['obligations']) or 'none'}; "
            f"open: {', '.join(row['open_obligations']) or 'none'}"
            + ("; contested" if row["contested"] else "") for row in result["undominated_alternatives"]
        ])
    section("Advisory/Quarantined Evidence", [
        f"{label}: {rid}" for label in ("advisory", "quarantined") for rid in result[label]
    ])
    if state == "defer" and isinstance(result.get("defer_guidance"), dict):
        guidance = result["defer_guidance"]
        section("Defer Options & Impacts", [
            f"[{opt['id']}] {opt['label']} — Impact: {opt['impact']}"
            for opt in guidance.get("options", ())
        ])
    section("External Decisions Needing Review", result["re_review_required"])
    if markdown:
        print("\n</details>\n")
        print(result["gate_separation"])
    else:
        print()
        print("action_authority: none")
        print(result["gate_separation"])


def _json(result: object) -> None:
    from .jcs import jcs_bytes

    sys.stdout.buffer.write(jcs_bytes(result) + b"\n")


def main(argv: list[str] | None = None) -> int:
    started = perf_counter()
    arguments = sys.argv[1:] if argv is None else argv
    json_output = "--json" in arguments
    try:
        version_flags = {"-V", "--version"}
        flags = set(arguments)
        format_flags = {"--json", "--no-color"}
        help_flags = {"-h", "--help"}
        if flags & help_flags and flags <= help_flags | format_flags:
            _show_root_help()
            return 0
        if arguments[:2] == ["ingest", "riskweir-evidence"] and len(arguments) == 3 and arguments[2] in help_flags:
            _show_riskweir_ingest_help()
            return 0
        if flags & version_flags and flags <= version_flags | format_flags:
            from . import __version__

            if json_output:
                _json({"version": __version__})
            else:
                print(f"assertide {__version__}")
            return 0
        args = _parser(arguments).parse_args(arguments)
        if args.version:
            raise ValueError("--version must be used without a subcommand")
        report = args.command in {"handoff", "review", "release-check"}
        json_output = (
            getattr(args, "json", False)
            or (report and args.format == "json")
            or (args.command == "junit-card" and args.format == "json")
        )
        state, result = _run(args, started)
        if json_output:
            _json(result)
        elif args.command == "ingest" and args.out is None and args.append_bundle is None:
            _json(result if args.adapter == "tarebeam-evidence" else result["receipts"])
        elif args.command == "junit-card":
            from .cards import render_card_markdown, render_card_text

            print(render_card_markdown(result) if args.format == "md" else render_card_text(result))
        elif report and args.format == "brief":
            print(_brief_card(result))
        elif report and args.format == "card":
            from .cards import build_review_card, render_card_markdown

            print(render_card_markdown(build_review_card(result)))
        else:
            color = sys.stdout.isatty() and "NO_COLOR" not in os.environ and not getattr(args, "no_color", False)
            if report:
                _handoff_card(result, markdown=args.format == "md", color=color)
            else:
                _human(args.command, state, result, color=color)
    except BrokenPipeError:
        return 3
    except Exception as exc:
        message = _safe(str(exc))
        if json_output:
            try:
                _json({"error": message})
            except BrokenPipeError:
                pass
        else:
            print(f"assertide: {message}. See assertide --help.", file=sys.stderr)
        return 3
    return _EXIT[state]
