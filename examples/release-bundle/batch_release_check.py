#!/usr/bin/env python3
"""External multi-repo batch runner over `assertide release-check`.

Keeps each repository's dossier, verdict_id, and decision strictly separate
(never synthesizes an aggregate receipt or grants operational release authority).
Zero organization, repository, or workflow names are hardcoded in this script.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSERTIDE_CLI = HERE.parents[1] / "scripts" / "assertide"
COLLECTOR = HERE / "collect_gh_release.py"


def run_batch(
    batch_path: Path,
    *,
    out_root: Path,
    collect: bool = False,
    sign_key: Path | None = None,
    sign_issuer_keys: list[str] | None = None,
    as_of: str | None = None,
    now: bool = False,
) -> tuple[int, dict]:
    doc = json.loads(batch_path.read_text(encoding="utf-8"))
    if doc.get("schema") != "assertide.release_batch/1":
        raise ValueError("expected schema 'assertide.release_batch/1'")
    items = doc.get("releases")
    if not isinstance(items, list) or not items:
        raise ValueError("batch file requires a non-empty 'releases' array")
    default_trust = Path(doc["trust_config"]) if doc.get("trust_config") else None
    default_bom = Path(doc["bom_source"]) if doc.get("bom_source") else None
    out_root.mkdir(parents=True, exist_ok=True)

    rows = []
    worst = 0
    for idx, item in enumerate(items):
        profile_path = Path(item["profile"])
        bundle_dir = Path(item["bundle_dir"])
        trust_path = Path(item["trust_config"]) if item.get("trust_config") else default_trust
        if trust_path is None:
            raise ValueError(f"releases[{idx}] missing trust_config")
        slug = item.get("id") or f"repo-{idx:02d}"
        out_case = out_root / slug
        if collect:
            c_cmd = [sys.executable, "-B", str(COLLECTOR), "--profile", str(profile_path), "--out-dir", str(bundle_dir)]
            bom_src = Path(item["bom_source"]) if item.get("bom_source") else default_bom
            if bom_src is not None:
                c_cmd.extend(["--bom-source", str(bom_src)])
            cp = subprocess.run(c_cmd, capture_output=True, text=True, check=False)
            if cp.returncode != 0:
                worst = max(worst, 3)
                rows.append({
                    "id": slug, "decision": "error", "exit_code": 3,
                    "open_obligations": [], "verdict_id": None,
                    "error": (cp.stderr or cp.stdout).strip()[:240],
                })
                continue

        r_cmd = [
            sys.executable, "-B", str(ASSERTIDE_CLI), "release-check",
            "--profile", str(profile_path),
            "--bundle-dir", str(bundle_dir),
            "--trust-config", str(trust_path),
            "--out-case", str(out_case),
            "--format", "json",
        ]
        if as_of:
            r_cmd.extend(["--as-of", as_of])
        elif now:
            r_cmd.append("--now")
        if sign_key is not None:
            r_cmd.extend(["--sign-key", str(sign_key)])
        for pair in sign_issuer_keys or ():
            r_cmd.extend(["--sign-issuer-key", pair])

        rp = subprocess.run(r_cmd, capture_output=True, text=True, check=False)
        worst = max(worst, rp.returncode if rp.returncode in (0, 1, 2, 3) else 3)
        try:
            verdict = json.loads(rp.stdout)
        except Exception:
            verdict = {}
        rows.append({
            "id": slug,
            "decision": verdict.get("decision", "error"),
            "exit_code": rp.returncode,
            "open_obligations": verdict.get("open_obligations", []),
            "verdict_id": verdict.get("verdict_id"),
            "error": verdict.get("error") or (rp.stderr.strip()[:240] if rp.returncode == 3 else None),
        })

    report = {
        "schema": "assertide.release_batch_summary/1",
        "total": len(rows),
        "counts": {
            "allow": sum(1 for r in rows if r["decision"] == "allow"),
            "defer": sum(1 for r in rows if r["decision"] == "defer"),
            "deny": sum(1 for r in rows if r["decision"] == "deny"),
            "error": sum(1 for r in rows if r["decision"] == "error"),
        },
        "rows": rows,
        "owner_decision": None,
        "action_authority": "none",
    }
    return worst, report


def render_md(report: dict) -> str:
    c = report["counts"]
    lines = [
        f"### Multi-repo release check ({report['total']} repos · allow={c['allow']} · defer={c['defer']} · deny={c['deny']} · error={c['error']})",
        "",
        "| Repo | Decision | Open obligations | Verdict ID |",
        "|---|---|---|---|",
    ]
    for r in report["rows"]:
        open_str = ", ".join(r["open_obligations"]) or "none"
        vid = (r["verdict_id"][:19] + "…") if r.get("verdict_id") else (r.get("error") or "n/a")
        lines.append(f"| {r['id']} | `{r['decision']}` | {open_str} | `{vid}` |")
    lines.append("")
    lines.append("`owner_decision: null` · `action_authority: none` (per-repo dossiers remain independent).")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, required=True, help="External assertide.release_batch/1 JSON")
    parser.add_argument("--out-root", type=Path, required=True, help="Directory for per-repo output dossiers")
    parser.add_argument("--collect", action="store_true", help="Invoke collect_gh_release.py before each offline check")
    parser.add_argument("--sign-key", type=Path)
    parser.add_argument("--sign-issuer-key", action="append", metavar="ISSUER=KEY")
    ts = parser.add_mutually_exclusive_group()
    ts.add_argument("--as-of")
    ts.add_argument("--now", action="store_true")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args(argv)
    code, report = run_batch(
        args.batch, out_root=args.out_root, collect=args.collect,
        sign_key=args.sign_key, sign_issuer_keys=args.sign_issuer_key,
        as_of=args.as_of, now=args.now,
    )
    print(json.dumps(report, indent=2, sort_keys=True) if args.format == "json" else render_md(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
