"""Offline one-shot release bundle composition (`assertide.release_profile/1`).

Strictly separates mechanism from policy and collection from judgment:
- Reads an external declarative `assertide.release_profile/1` file outside the
  candidate repository and dossier (fail-closed on missing/unknown fields,
  zero hardcoded workflow names or organizational defaults).
- Operates strictly offline on a local bundle directory assembled by an
  external collector; never contacts GitHub or generates signing keys.
- Emits standard `evidence/1` receipts, signs only with explicit caller-supplied
  keys, and delegates final judgment to the standard Assertide `review` engine.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from .jcs import load_strict_json

RELEASE_PROFILE_SCHEMA = "assertide.release_profile/1"
_TOP_REQUIRED = frozenset({"schema", "repo", "snapshot", "workflows"})
_TOP_OPTIONAL = frozenset({"tag", "subject", "as_of", "attestations", "bom", "build_profile"})
_WF_REQUIRED = frozenset({"obligation", "run_file", "expected_workflow", "issuer", "origins"})
_WF_OPTIONAL = frozenset({"release_file", "release_tag_proof_file", "require_explicit_run_state", "build_profile", "build_digest"})
_ATT_REQUIRED = frozenset({"obligation", "artifact_file", "attestation_file", "signer_workflow", "signer_digest", "issuer", "origins"})
_ATT_OPTIONAL = frozenset({"artifact_name", "github_host", "predicate_type", "oidc_issuer", "deny_self_hosted_runners", "build_profile", "build_digest"})
_BOM_REQUIRED = frozenset({"obligation", "bom_file", "artifact_file", "issuer", "origins"})
_BOM_OPTIONAL = frozenset({
    "artifact_name", "checksums_file", "entries_key", "repo_field", "tag_field",
    "commit_field", "artifact_name_field", "artifact_digest_field", "build_profile", "build_digest",
})


def _safe_bundle_path(bundle_dir: Path, rel: object, label: str) -> Path:
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError(f"{label} must be a non-empty relative path")
    candidate = Path(rel)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError(f"{label} must stay inside --bundle-dir: {rel!r}")
    root = bundle_dir.resolve()
    resolved = (root / candidate).resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file() or resolved.is_symlink():
        raise ValueError(f"{label} missing or invalid regular file inside --bundle-dir: {rel}")
    return resolved


def _require_str(obj: dict, key: str, label: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{label}.{key} must be a non-empty string")
    return val.strip()


def _require_origins(obj: dict, label: str) -> list[str]:
    vals = obj.get("origins")
    if not isinstance(vals, list) or not vals or not all(isinstance(x, str) and x.strip() for x in vals):
        raise ValueError(f"{label}.origins must be a non-empty list of strings")
    return [x.strip() for x in vals]


def load_release_profile(path: Path, *, candidate_roots: list[Path]) -> dict:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"--profile must name a regular file: {path}")
    resolved = path.resolve()
    for root in candidate_roots:
        if resolved.is_relative_to(root):
            raise ValueError(f"--profile must live outside the candidate repository and dossier: {path}")
    doc = load_strict_json(path.read_bytes())
    if not isinstance(doc, dict):
        raise ValueError("--profile must contain a JSON object")
    if doc.get("schema") != RELEASE_PROFILE_SCHEMA:
        raise ValueError(f"--profile schema must be {RELEASE_PROFILE_SCHEMA!r}")
    missing = sorted(_TOP_REQUIRED - doc.keys())
    extra = sorted(doc.keys() - (_TOP_REQUIRED | _TOP_OPTIONAL))
    if missing:
        raise ValueError(f"--profile missing required key(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"--profile has unknown key(s): {', '.join(extra)}")
    _require_str(doc, "repo", "profile")
    _require_str(doc, "snapshot", "profile")
    workflows = doc["workflows"]
    if not isinstance(workflows, list) or not workflows:
        raise ValueError("profile.workflows must be a non-empty list")
    for idx, item in enumerate(workflows):
        if not isinstance(item, dict):
            raise ValueError(f"profile.workflows[{idx}] must be an object")
        miss = sorted(_WF_REQUIRED - item.keys())
        ext = sorted(item.keys() - (_WF_REQUIRED | _WF_OPTIONAL))
        if miss or ext:
            raise ValueError(f"profile.workflows[{idx}] invalid keys (missing={miss}, unknown={ext})")
        for k in ("obligation", "run_file", "expected_workflow", "issuer"):
            _require_str(item, k, f"profile.workflows[{idx}]")
        _require_origins(item, f"profile.workflows[{idx}]")
    attestations = doc.get("attestations", [])
    if not isinstance(attestations, list):
        raise ValueError("profile.attestations must be a list")
    for idx, item in enumerate(attestations):
        if not isinstance(item, dict):
            raise ValueError(f"profile.attestations[{idx}] must be an object")
        miss = sorted(_ATT_REQUIRED - item.keys())
        ext = sorted(item.keys() - (_ATT_REQUIRED | _ATT_OPTIONAL))
        if miss or ext:
            raise ValueError(f"profile.attestations[{idx}] invalid keys (missing={miss}, unknown={ext})")
        for k in ("obligation", "artifact_file", "attestation_file", "signer_workflow", "signer_digest", "issuer"):
            _require_str(item, k, f"profile.attestations[{idx}]")
        _require_origins(item, f"profile.attestations[{idx}]")
    if "bom" in doc and doc["bom"] is not None:
        bom = doc["bom"]
        if not isinstance(bom, dict):
            raise ValueError("profile.bom must be an object")
        miss = sorted(_BOM_REQUIRED - bom.keys())
        ext = sorted(bom.keys() - (_BOM_REQUIRED | _BOM_OPTIONAL))
        if miss or ext:
            raise ValueError(f"profile.bom invalid keys (missing={miss}, unknown={ext})")
        for k in ("obligation", "bom_file", "artifact_file", "issuer"):
            _require_str(bom, k, "profile.bom")
        _require_origins(bom, "profile.bom")
    return doc


def parse_issuer_keys(values: list[str] | None) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for raw in values or ():
        issuer, sep, path_str = raw.partition("=")
        if not sep or not issuer.strip() or not path_str.strip():
            raise ValueError("--sign-issuer-key requires ISSUER=KEY_PATH")
        if issuer.strip() in out:
            raise ValueError(f"duplicate --sign-issuer-key for issuer {issuer.strip()!r}")
        out[issuer.strip()] = Path(path_str.strip())
    return out


def run_release_check(args: argparse.Namespace, *, init_fn, ingest_fn, sign_fn, handoff_fn, resolve_case_fn, candidate_roots_fn) -> tuple[str, dict]:
    if not args.bundle_dir.is_dir():
        raise ValueError(f"--bundle-dir must name a directory: {args.bundle_dir}")
    roots = candidate_roots_fn(args.bundle_dir, dossier_paths=(args.out_case, args.bundle_dir))
    profile = load_release_profile(args.profile, candidate_roots=roots)
    repo = profile["repo"].strip()
    tag = profile.get("tag")
    snapshot = args.snapshot or profile["snapshot"].strip()
    subject = args.subject or profile.get("subject") or (f"{repo}@{tag}" if tag else repo)
    as_of = args.as_of or profile.get("as_of")
    if as_of is None and not args.now:
        raise ValueError("--as-of, --now, or profile.as_of is required")

    init_ns = argparse.Namespace(
        out=args.out_case,
        trust_config=args.trust_config,
        subject=subject,
        domain=args.domain,
        environment=args.environment,
        quantifier=args.quantifier,
        snapshot=snapshot,
        git_head=False,
        as_of=as_of,
        now=bool(args.now and as_of is None),
        predicate=None, claim_id=args.claim_id, obligation=None, min_origins=None,
        build_profile=None, allow_scope_inclusion=False, max_skipped=None,
        obligation_profile=None, require_immutable_release=False, same_build_obligation=None,
        min_collected=None, required_case_id=None, issuer=None, origin=None,
        principal=None, key_id=None, profile=None, pubkey=None, runner_attested=False,
    )
    init_fn(init_ns)
    receipts_bundle = args.out_case / "receipts.json"
    default_bp = profile.get("build_profile")

    def base_ingest(adapter: str, item: dict) -> dict:
        return dict(
            adapter=adapter, case=args.out_case, stage=True, allow_advisory=True,
            disable_adapter=[], append_ledger=None, out=None, append_bundle=receipts_bundle,
            subject=None, snapshot=None, domain=None, environment=None, quantifier=None,
            issuer=item["issuer"].strip(), policy_digest=None, observed_at=None,
            origin=[x.strip() for x in item["origins"]],
            valid_until=None, principal=None, runner_attested=args.allow_runner_attested,
            sig=None, sigs_dir=None, trust=None,
            build_profile=item.get("build_profile", default_bp),
            build_digest=item.get("build_digest"),
            artifact_file=None,
        )

    for idx, wf in enumerate(profile["workflows"]):
        run_path = _safe_bundle_path(args.bundle_dir, wf["run_file"], f"workflows[{idx}].run_file")
        rel_path = (_safe_bundle_path(args.bundle_dir, wf["release_file"], f"workflows[{idx}].release_file")
                    if wf.get("release_file") else None)
        tag_path = (_safe_bundle_path(args.bundle_dir, wf["release_tag_proof_file"], f"workflows[{idx}].release_tag_proof_file")
                    if wf.get("release_tag_proof_file") else None)
        ns = argparse.Namespace(
            **base_ingest("gh-actions", wf),
            input=run_path,
            obligation=wf["obligation"].strip(),
            release_json=rel_path,
            release_tag_proof=tag_path,
            expected_workflow=wf["expected_workflow"].strip(),
            strict_run_state=bool(wf.get("require_explicit_run_state", True)),
        )
        ingest_fn(ns)

    for idx, att in enumerate(profile.get("attestations", [])):
        art_path = _safe_bundle_path(args.bundle_dir, att["artifact_file"], f"attestations[{idx}].artifact_file")
        att_path = _safe_bundle_path(args.bundle_dir, att["attestation_file"], f"attestations[{idx}].attestation_file")
        ns = argparse.Namespace(
            **base_ingest("gh-attestation", att),
            input=att_path,
            artifact=art_path,
            artifact_name=att.get("artifact_name"),
            source_repo=repo,
            signer_workflow=att["signer_workflow"].strip(),
            signer_digest=att["signer_digest"].strip(),
            github_host=att.get("github_host", "github.com"),
            predicate_type=att.get("predicate_type", "https://slsa.dev/provenance/v1"),
            cert_oidc_issuer=att.get("oidc_issuer", "https://token.actions.githubusercontent.com"),
            deny_self_hosted_runners=bool(att.get("deny_self_hosted_runners", False)),
            verifier_cmd=None, bundle=None, custom_trusted_root=None, verify_out=None,
            obligation=att["obligation"].strip(),
            execution_digest=None,
        )
        ingest_fn(ns)

    if profile.get("bom") is not None:
        bom = profile["bom"]
        bom_path = _safe_bundle_path(args.bundle_dir, bom["bom_file"], "bom.bom_file")
        art_path = _safe_bundle_path(args.bundle_dir, bom["artifact_file"], "bom.artifact_file")
        chk_path = (_safe_bundle_path(args.bundle_dir, bom["checksums_file"], "bom.checksums_file")
                    if bom.get("checksums_file") else None)
        ns = argparse.Namespace(
            **base_ingest("bom", bom),
            input=bom_path,
            artifact=art_path,
            artifact_name=bom.get("artifact_name"),
            repo=repo,
            tag=tag,
            checksums=chk_path,
            entries_key=bom.get("entries_key", "entries"),
            repo_field=bom.get("repo_field", "repo"),
            tag_field=bom.get("tag_field", "tag"),
            commit_field=bom.get("commit_field", "commit_sha"),
            artifact_name_field=bom.get("artifact_name_field", "artifact"),
            artifact_digest_field=bom.get("artifact_digest_field", "sha256"),
            obligation=bom["obligation"].strip(),
            execution_digest=None,
        )
        ingest_fn(ns)

    issuer_keys = parse_issuer_keys(args.sign_issuer_key)
    if args.sign_key is not None and issuer_keys:
        raise ValueError("use either --sign-key or --sign-issuer-key, not both")
    if args.sign_key is not None:
        sign_fn(argparse.Namespace(
            case=args.out_case, bundle=None, key=args.sign_key, sigs_dir=None, out=None,
            principal=args.sign_principal, in_place=True, issuer=None, only_unsigned=False,
            force=False, max_workers=args.max_workers,
        ))
    else:
        for issuer_name, key_path in issuer_keys.items():
            sign_fn(argparse.Namespace(
                case=args.out_case, bundle=None, key=key_path, sigs_dir=None, out=None,
                principal=None, in_place=True, issuer=issuer_name, only_unsigned=False,
                force=False, max_workers=args.max_workers,
            ))

    review_ns = argparse.Namespace(
        command="review",
        case=args.out_case,
        trust_config=args.trust_config,
        receipts=None, claim=None, policy=None, trust=None, ledger=None,
        artifacts_dir=None, sigs_dir=None,
        as_of=args.as_of,
        max_workers=args.max_workers,
        allow_runner_attested=args.allow_runner_attested,
        append=False,
        format=args.format,
    )
    resolve_case_fn(review_ns)
    return handoff_fn(review_ns)
