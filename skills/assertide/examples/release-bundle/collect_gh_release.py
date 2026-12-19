#!/usr/bin/env python3
"""Standalone external collector for GitHub release evidence bundles.

Clean separation of concerns:
- THIS script performs online `gh` CLI queries and writes immutable local files
  into `--out-dir` according to an external `assertide.release_profile/1` file.
- `assertide release-check` then evaluates that local bundle strictly offline.

Zero organization, repository, or workflow names are hardcoded in this script.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def _run(cmd: list[str]) -> bytes:
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{detail}")
    return proc.stdout


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _find_workflow_run(repo: str, workflow: str, commit_hex: str) -> dict:
    listing = json.loads(_run([
        "gh", "run", "list", "-R", repo, "--workflow", workflow, "--commit", commit_hex,
        "--limit", "1", "--json", "databaseId,headSha,status,conclusion,workflowName,name",
    ]))
    if not listing:
        raise RuntimeError(f"no GitHub Actions run found for {repo} workflow={workflow!r} commit={commit_hex}")
    run_id = str(listing[0]["databaseId"])
    detail = json.loads(_run([
        "gh", "run", "view", run_id, "-R", repo,
        "--json", "databaseId,headSha,status,conclusion,workflowName,name,jobs,attempt",
    ]))
    api_meta = json.loads(_run(["gh", "api", f"repos/{repo}/actions/runs/{run_id}"]))
    if isinstance(api_meta.get("path"), str):
        detail["path"] = api_meta["path"]
    return detail


def _peel_tag(repo: str, tag: str) -> dict:
    ref_obj = json.loads(_run(["gh", "api", f"repos/{repo}/git/ref/tags/{tag}"]))
    observed_oid = ref_obj["object"]["sha"]
    obj_type = ref_obj["object"]["type"]
    peeled = observed_oid
    while obj_type == "tag":
        tag_obj = json.loads(_run(["gh", "api", f"repos/{repo}/git/tags/{peeled}"]))
        peeled = tag_obj["object"]["sha"]
        obj_type = tag_obj["object"]["type"]
    if obj_type != "commit":
        raise RuntimeError(f"tag {tag} on {repo} resolved to {obj_type}, expected commit")
    return {
        "repo": repo,
        "ref": f"refs/tags/{tag}",
        "observed_oid": observed_oid,
        "peeled_commit": peeled,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True, help="External assertide.release_profile/1 JSON")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output bundle directory for offline assertide release-check")
    parser.add_argument("--bom-source", type=Path, help="Optional local BOM file to copy into bundle")
    args = parser.parse_args(argv)

    profile = json.loads(args.profile.read_text(encoding="utf-8"))
    if profile.get("schema") != "assertide.release_profile/1":
        raise SystemExit("expected schema 'assertide.release_profile/1'")
    repo = profile["repo"]
    tag = profile.get("tag")
    commit_hex = profile["snapshot"].rsplit(":", 1)[-1]
    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    release_doc = None
    tag_proof = None
    if tag:
        release_doc = json.loads(_run([
            "gh", "release", "view", tag, "-R", repo,
            "--json", "tagName,targetCommitish,isDraft,isImmutable,assets",
        ]))
        release_doc["repo"] = repo
        tag_proof = _peel_tag(repo, tag)

    for wf in profile["workflows"]:
        run_doc = _find_workflow_run(repo, wf["expected_workflow"], commit_hex)
        _write_json(out_dir / wf["run_file"], run_doc)
        if wf.get("release_file") and release_doc is not None:
            _write_json(out_dir / wf["release_file"], release_doc)
        if wf.get("release_tag_proof_file") and tag_proof is not None:
            _write_json(out_dir / wf["release_tag_proof_file"], tag_proof)

    downloaded: set[str] = set()
    for att in profile.get("attestations", []):
        art_rel = att["artifact_file"]
        art_path = out_dir / art_rel
        art_path.parent.mkdir(parents=True, exist_ok=True)
        if tag and art_rel not in downloaded and not art_path.is_file():
            _run(["gh", "release", "download", tag, "-R", repo, "-p", Path(art_rel).name, "-O", str(art_path)])
            downloaded.add(art_rel)
        signer_uri = att["signer_workflow"]
        if not signer_uri.startswith("https://"):
            host = att.get("github_host", "github.com")
            signer_uri = f"https://{host}/{signer_uri.lstrip('/')}"
        verify_cmd = [
            "gh", "attestation", "verify", str(art_path),
            "--repo", repo,
            "--cert-identity", signer_uri,
            "--signer-digest", att["signer_digest"],
            "--source-digest", commit_hex,
            "--predicate-type", att.get("predicate_type", "https://slsa.dev/provenance/v1"),
            "--cert-oidc-issuer", att.get("oidc_issuer", "https://token.actions.githubusercontent.com"),
            "--format", "json",
        ]
        if att.get("deny_self_hosted_runners"):
            verify_cmd.append("--deny-self-hosted-runners")
        att_raw = _run(verify_cmd)
        att_path = out_dir / att["attestation_file"]
        att_path.parent.mkdir(parents=True, exist_ok=True)
        att_path.write_bytes(att_raw)

    bom = profile.get("bom")
    if bom:
        if args.bom_source:
            dest = out_dir / bom["bom_file"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(args.bom_source.read_bytes())
        if bom.get("checksums_file") and tag:
            chk_path = out_dir / bom["checksums_file"]
            if not chk_path.is_file():
                _run(["gh", "release", "download", tag, "-R", repo, "-p", Path(bom["checksums_file"]).name, "-O", str(chk_path)])

    print(f"Collected offline release bundle in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
