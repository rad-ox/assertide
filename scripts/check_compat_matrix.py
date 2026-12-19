#!/usr/bin/env python3
"""Generate and verify Assertide's deterministic release compatibility matrix and fixtures.

Usage:
  python3 -B scripts/check_compat_matrix.py --check   # verify docs + fixtures match spec (default)
  python3 -B scripts/check_compat_matrix.py --write   # regenerate docs + fixtures deterministically
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from assertide import evidence_id, jcs_bytes, sha256_bytes, validate_envelope, validate_tarebeam_evidence
from assertide.keelpin import (
    PREDICATE as KEELPIN_PRED_V1,
    PREDICATE_V2 as KEELPIN_PRED_V2,
    PROFILE as KEELPIN_V1,
    PROFILE_V2 as KEELPIN_V2,
    native_problem as keelpin_native_problem,
)
from assertide.riskweir import MEDIA_TYPES as RISKWEIR_MEDIA_TYPES, PREDICATE as RISKWEIR_PRED, PROFILE as RISKWEIR_PROFILE, native_problem as riskweir_native_problem

DOCS_PATH = ROOT / "docs" / "compatibility-matrix.md"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "compat_matrix"
CONSUMER_VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

HEAD = "git:sha1:" + "a" * 40
BASE = "git:sha1:" + "b" * 40
OTHER_HEAD = "git:sha1:" + "c" * 40
OBS = "2026-12-18T09:00:00Z"
NOW = "2026-12-18T10:00:00Z"
UNTIL = "2026-12-25T10:00:00Z"
DRIFT_BEHAVIOR = "dr2b:sha256:08bf2418cca97fefbdf7f0d29719b005a6117989d84358de68bc57570ffbae36"
DRIFT_ASSURANCE = "dr2a:sha256:9b2d53abee432c914a126f5f79a306160b6dd2eebfa9d46e7691f4f29790f0eb"
DRIFT_POLICY = "sha256:823412d1eacb67956220e532959f0104603057c88704863ca38e7cd188fda812"
DRIFT_EXEC = "dr2x:sha256:a402c4336ebfd78227dea06341f394c60ab50d13d841cedf38df329afe4a304e"
PLAIN_EXEC = DRIFT_EXEC.removeprefix("dr2x:")
BUILD_ARTIFACT_BYTES = b"deterministic-release-archive-v0.2.0\n"
SIGNER_WORKFLOW = "https://github.com/rad-ox/assertide/.github/workflows/release.yml@refs/tags/v0.2.0"
SIGNER_DIGEST = "d" * 40
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"


MATRIX_ROWS: tuple[dict[str, Any], ...] = (
    {
        "row_id": "drift-gate-v1",
        "producer": "drift",
        "producer_versions": "v0.15.0 / v0.16.2",
        "profile": "drift.gate@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "task_completed, tests_passed, fix_verified_for_scope (tested_cases/bounded; universal only if scope_restricted != true)",
        "custody_boundary": "Free advisory JSONL (custody: none) -> defer; Enterprise sshsig -> allow",
        "fixtures": ["drift_gate_v1.json"],
    },
    {
        "row_id": "drift-challenge-v1",
        "producer": "drift",
        "producer_versions": "v0.15.0 / v0.16.2",
        "profile": "drift.challenge@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "task_completed (drift.challenge:<behavior>, bounded; fixed-artifact challenge only)",
        "custody_boundary": "Unsigned advisory -> defer; Enterprise sshsig -> allow",
        "fixtures": ["drift_challenge_v1.json"],
    },
    {
        "row_id": "drift-tombstone-v1",
        "producer": "drift",
        "producer_versions": "v0.15.0 / v0.16.2",
        "profile": "drift.tombstone@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "task_completed (drift.tombstone:<env>, bounded; temporal rollout constraints only)",
        "custody_boundary": "Unsigned advisory -> defer; Enterprise sshsig -> allow",
        "fixtures": ["drift_tombstone_v1.json"],
    },
    {
        "row_id": "countergreen-replay-v1",
        "producer": "countergreen",
        "producer_versions": "v0.3.0 (legacy pair)",
        "profile": "countergreen.replay@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "Contests/qualifies task_completed & fix_verified_for_scope (tested_cases/bounded); never discharges obligations; owner_decision: null",
        "custody_boundary": "Unsigned advisory -> ignored; Enterprise sshsig -> contests task_completed (not tests_passed)",
        "fixtures": ["countergreen_replay_v1.json"],
    },
    {
        "row_id": "countergreen-replay-v2",
        "producer": "countergreen",
        "producer_versions": "v0.3.0 (witness/2)",
        "profile": "countergreen.replay@2",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "Contests/qualifies task_completed & fix_verified_for_scope (tested_cases/bounded) with head_result/base_relation/positive_control; owner_decision: null",
        "custody_boundary": "Unsigned advisory -> ignored; Enterprise sshsig -> contests task_completed (not tests_passed)",
        "fixtures": ["countergreen_replay_v2.json"],
    },
    {
        "row_id": "keelpin-compat-v1",
        "producer": "keelpin",
        "producer_versions": "v0.2.0 (python, node, cargo, cli)",
        "profile": "keelpin.compat@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "dependency_compatible_for_scope (tested_cases only; exact locked compare/delete-check matrix; owner_decision: null)",
        "custody_boundary": "Free advisory (custody: none) -> defer; Enterprise sshsig -> allow/deny",
        "fixtures": [
            "keelpin_compat_v1_python.json",
            "keelpin_compat_v1_node.json",
            "keelpin_compat_v1_cargo.json",
            "keelpin_compat_v1_cli.json",
        ],
    },
    {
        "row_id": "keelpin-compat-v2",
        "producer": "keelpin",
        "producer_versions": "v0.2.0 (python, node, cargo, cli)",
        "profile": "keelpin.compat@2",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "workaround_removal_preserves_scope (tested_cases only; exact removal-set binding {A} vs {B} vs {A,B}; owner_decision: null)",
        "custody_boundary": "Free advisory (custody: none) -> defer; Enterprise sshsig -> allow/deny",
        "fixtures": [
            "keelpin_compat_v2_set_a.json",
            "keelpin_compat_v2_set_b.json",
            "keelpin_compat_v2_set_ab_modified.json",
            "keelpin_compat_v2_node.json",
            "keelpin_compat_v2_cargo.json",
            "keelpin_compat_v2_cli.json",
        ],
    },
    {
        "row_id": "riskweir-sequential-v1",
        "producer": "riskweir",
        "producer_versions": "v0.2.0 (R1 M_null/M_fail)",
        "profile": "riskweir.sequential@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "statistical_threshold_crossed_for_scope (statistical only; anchored checkpoint; all_attempted_units vs evaluable_responses_only; owner_decision: null)",
        "custody_boundary": "Free advisory (custody: none) -> defer (producer_advisory_only); Enterprise sshsig -> allow/defer/deny",
        "fixtures": ["riskweir_sequential_v1.json"],
    },
    {
        "row_id": "tarebeam-eval-v1",
        "producer": "tarebeam",
        "producer_versions": "v0.5.0",
        "profile": "tarebeam.eval@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "Advisory bounded (runner, model) evaluation only; trace_integrity != label_reliability; never promoted to allow",
        "custody_boundary": "Always advisory (advisory: true, owner_decision: null, action_authority: none)",
        "fixtures": ["tarebeam_eval_v1.json"],
    },
    {
        "row_id": "github-artifact-attestation-v1",
        "producer": "github_artifact_attestation",
        "producer_versions": "SLSA v1 / gh attestation verify",
        "profile": "ci.gh_attestation@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "build_provenance ONLY (build-only provenance; NEVER satisfies tests_passed/suite_tests or DRIFT obligations alone)",
        "custody_boundary": "Unsigned advisory -> defer; Enterprise sshsig -> covers build_provenance only (leaves suite_tests open)",
        "fixtures": ["gh_attestation_build_only_v1.json"],
    },
    {
        "row_id": "bom-coherence-v1",
        "producer": "release_bom",
        "producer_versions": "offline BOM + SHA256SUMS",
        "profile": "ci.bom_coherence@1",
        "consumer": f"assertide v{CONSUMER_VERSION}",
        "supported_claims": "bom_coherence ONLY (manifest-to-artifact, commit, and checksums consistency; NEVER satisfies suite_tests, DRIFT, or build_provenance)",
        "custody_boundary": "Unsigned advisory -> defer; Enterprise sshsig -> covers bom_coherence only (leaves suite_tests/build_provenance open)",
        "fixtures": ["bom_coherence_v1.json"],
    },
)


def _keelpin_v1_fixture(ecosystem: str, package_manager: str, env_id: str, dependency: str) -> dict[str, Any]:
    lock = {
        "schema": "keelpin.lock/1",
        "dependency": {"name": dependency},
        "ecosystem": ecosystem,
        "package_manager": package_manager,
        "pinned_versions": [{"version": "1.0.0"}, {"version": "1.0.2"}],
    }
    row = {
        "environment": env_id,
        "property_id": "rounding-invariant",
        "status": "preservato",
        "reason": "property_preserved",
        "base": {"version": "1.0.0"},
        "candidate": {"version": "1.0.2"},
    }
    lock_bytes = jcs_bytes(lock)
    lock_digest = sha256_bytes(lock_bytes)
    execution = {"runtime": f"{ecosystem}-pinned", "ecosystem": ecosystem, "package_manager": package_manager}
    limit = f"Applies only to the tested {ecosystem}/{package_manager} matrix."
    report = {
        "schema": "keelpin.compare/1",
        "mode": "compare",
        "owner_decision": None,
        "action_authority": "none",
        "scope": {
            "dependency": dependency,
            "ecosystem": ecosystem,
            "package_manager": package_manager,
            "base_version": "1.0.0",
            "candidate_version": "1.0.2",
            "quantifier": "tested_cases",
            "environments": [env_id],
        },
        "consumer": {"candidate_snapshot": HEAD, "lock_sha256": lock_digest},
        "execution_manifest": execution,
        "completion_state": "completed",
        "limitations": [limit],
        "matrix": [row],
        "summary": {
            "counts": {"preservato": 1, "modificato": 0, "non verificato": 0},
            "total_cells": 1,
            "overall_status": "preservato",
            "removable_on_tested_matrix": None,
        },
        "verifier": {"checked": True, "ok": True, "errors": []},
    }
    report_bytes = jcs_bytes(report)
    body = {
        "schema": "evidence/1",
        "profile": KEELPIN_V1,
        "issuer": "keelpin-ci",
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["runner:keelpin"],
        "assumptions": [],
        "deps": [],
        "subject": {
            "id": dependency,
            "snapshot": HEAD,
            "scope": {"domain": "dependency_compatibility", "environment": env_id, "quantifier": "tested_cases"},
        },
        "context": {"policy": lock_digest, "execution": sha256_bytes(jcs_bytes(execution))},
        "native": [
            {"role": "lock", "media_type": "application/json", "digest": lock_digest},
            {"role": "report", "media_type": "application/json", "digest": sha256_bytes(report_bytes)},
        ],
        "limitations": [limit],
        "result": {
            "mode": "compare",
            "dependency": dependency,
            "ecosystem": ecosystem,
            "package_manager": package_manager,
            "overall_status": "preservato",
            "completion_state": "completed",
            "counts": {"preservato": 1, "modificato": 0, "non verificato": 0},
            "verified_cells": [row],
            "unverified_cells": [],
            "removable_on_tested_matrix": None,
            "owner_decision": None,
            "action_authority": "none",
            "material_limits": [limit],
        },
    }
    return {
        "fixture_kind": "evidence_v1_with_native",
        "producer": "keelpin",
        "producer_version": "0.2.0",
        "ecosystem": ecosystem,
        "package_manager": package_manager,
        "id": evidence_id(body),
        "body": body,
        "native_files": {
            "lock": lock_bytes.decode("utf-8"),
            "report": report_bytes.decode("utf-8"),
        },
    }


def _keelpin_v2_fixture(
    members: list[str],
    *,
    ecosystem: str = "python",
    package_manager: str = "pip",
    env_id: str = "py3-any",
    dependency: str = "invoice-calc",
    status: str = "preservato",
) -> dict[str, Any]:
    """Build a full native-verified keelpin.delete-check/2 + keelpin.compat@2 fixture."""
    members_sorted = sorted(members)
    installer_protocol = {
        "python": "pip_verified_wheels/1",
        "node": "npm_verified_tarballs/1",
        "cargo": "cargo_verified_crates/1",
        "cli": "cli_pinned_binaries/1",
    }[ecosystem]
    target_filename = {
        "python": f"{dependency}-1.0.0-py3-none-any.whl",
        "node": f"{dependency}-1.0.0.tgz",
        "cargo": f"{dependency}-1.0.0.crate",
        "cli": f"{dependency}-1.0.0-linux-x86_64",
    }[ecosystem]
    target_sha = sha256_bytes(f"artifact:{ecosystem}:{dependency}:1.0.0".encode("ascii"))
    fixture_sha = sha256_bytes(f"fixture:{ecosystem}:vat-tie".encode("ascii"))
    tree_sha = sha256_bytes(f"tree:{ecosystem}:{dependency}".encode("ascii"))
    prop = {
        "id": "vat-tie",
        "environments": [env_id],
        "fixture": {"path": "observe.py", "sha256": fixture_sha, "entrypoint": "observe"},
        "inputs": {"amount": "2.225"},
        "comparison": {"mode": "exact_match", "expected": "2.23"},
    }
    workarounds = [
        {
            "id": wid,
            "code_ref": f"consumer_app:{wid}",
            "protected_properties": ["vat-tie"],
            "selectors": {
                "kind": "env_vars",
                "with_workaround": {env_key: "1"},
                "without_workaround": {env_key: "0"},
            },
        }
        for wid, env_key in (("wa-a", "WA_A"), ("wa-b", "WA_B"))
    ]
    lock_doc = {
        "schema": "keelpin.lock/1",
        "ecosystem": ecosystem,
        "package_manager": package_manager,
        "dependency": {"name": dependency},
        "environments": [{"id": env_id, "env_vars": {}}],
        "pinned_versions": [{
            "version": "1.0.0",
            "artifacts": [{"environment": env_id, "filename": target_filename, "sha256": target_sha}],
            "dependencies": [],
        }],
        "properties": [prop],
        "workarounds": workarounds,
    }
    lock_bytes = jcs_bytes(lock_doc)
    lock_digest = sha256_bytes(lock_bytes)

    authority = {"owner_decision": None, "action_authority": "none", "quantifier": "tested_cases"}
    external_plan = {
        "schema": "keelpin.removal-plan/1",
        "removal_sets": [{"members": members_sorted}],
    }
    plan_bytes = jcs_bytes(external_plan)
    plan_source_sha = sha256_bytes(plan_bytes)

    selectors_all = {
        wid: {"kind": "env_vars", "with": {key: {"op": "set", "value": "1"}}, "without": {key: {"op": "set", "value": "0"}}}
        for wid, key in (("wa-a", "WA_A"), ("wa-b", "WA_B"))
    }
    baseline_ctx = sha256_bytes(jcs_bytes(["keelpin.baseline/1", {
        "selectors": {wid: s["with"] for wid, s in selectors_all.items()},
        "environment_vars": {env_id: {}},
        "entrypoints": {},
        "fixture_entrypoints": {"vat-tie": "observe"},
    }]))
    rs_item = {
        "members": members_sorted,
        "label": "+".join(members_sorted),
        "origin": "requested",
        "composition": {},
        "without_snapshot": None,
    }
    request = {
        "schema": "keelpin.removal-plan/1",
        **authority,
        "versions": ["1.0.0"],
        "environments": [env_id],
        "support_versions": ["1.0.0"],
        "selectors": {},
        "property_scope": "protected_properties",
        "declared_support_spec": None,
        "activation_requirement": "observe",
        "control_versions": [],
        "sentinels": [],
        "removal_sets": [rs_item],
    }
    plan_core = {"schema": "keelpin.removal-plan/1", **authority, "baseline_context_digest": baseline_ctx, "request": request}
    plan_doc = {**plan_core, "digest": sha256_bytes(jcs_bytes(plan_core)), "source_sha256": plan_source_sha}

    selected = {wid: selectors_all[wid] for wid in members_sorted}
    recipe = {
        "selectors": selected,
        "patches": [],
        "patch_order": "disjoint",
        "property_entrypoints": {},
        "without_snapshot": None,
    }
    recipe_sha = sha256_bytes(jcs_bytes(["keelpin.removal-recipe/1", recipe]))
    sid = sha256_bytes(jcs_bytes(["keelpin.removal-set/1", members_sorted, recipe_sha, baseline_ctx]))

    protocol = {
        "schema": "keelpin.observation-protocol/1",
        "runtime_version": f"{ecosystem}-pinned",
        "platform": "linux-x86_64",
        "package_manager_version": package_manager,
        "isolation_mode": "disposable_venv",
        "network_access": "blocked",
        "installer_protocol": installer_protocol,
        "runner_sha256": sha256_bytes(f"runner:{ecosystem}".encode("ascii")),
        "repeats": 1,
        "timeout_override": None,
    }
    exec_digest = sha256_bytes(jcs_bytes(protocol))

    empty_diff_sha = sha256_bytes(jcs_bytes([]))
    with_var_core = {
        "role": "with", "variant_tree_sha256": tree_sha,
        "effective_diff_sha256": empty_diff_sha, "recipe_sha256": None, "changed_files": [],
    }
    with_var = {**with_var_core, "variant_id": sha256_bytes(jcs_bytes(["keelpin.variant-tree/1", with_var_core]))}
    without_var_core = {
        "role": "without", "variant_tree_sha256": tree_sha,
        "effective_diff_sha256": empty_diff_sha, "recipe_sha256": recipe_sha, "changed_files": [],
    }
    without_var = {**without_var_core, "variant_id": sha256_bytes(jcs_bytes(["keelpin.variant-tree/1", without_var_core]))}
    variants = sorted([with_var, without_var], key=lambda v: v["variant_id"])

    closure_sha = sha256_bytes(jcs_bytes(sorted([["target", dependency, "1.0.0", target_filename, target_sha, None]], key=jcs_bytes)))
    with_env_map = {"WA_A": "1", "WA_B": "1"}
    without_env_map = {
        "WA_A": "0" if "wa-a" in members_sorted else "1",
        "WA_B": "0" if "wa-b" in members_sorted else "1",
    }
    without_val = "2.23" if status == "preservato" else "2.22"
    obs_with_spec = {
        "variant_id": with_var["variant_id"], "environment": env_id, "property_id": "vat-tie",
        "version": "1.0.0", "protocol_sha256": exec_digest, "fixture_sha256": fixture_sha,
        "inputs_sha256": sha256_bytes(jcs_bytes(prop["inputs"])), "target_sha256": target_sha,
        "environment_sha256": sha256_bytes(jcs_bytes(with_env_map)), "closure_sha256": closure_sha,
        "entrypoint": "observe",
    }
    obs_with_repeats = [{"ok": True, "value": "2.23"}]
    obs_with_id = sha256_bytes(jcs_bytes(["keelpin.observation/1", obs_with_spec, obs_with_repeats]))

    obs_without_spec = {
        **obs_with_spec,
        "variant_id": without_var["variant_id"],
        "environment_sha256": sha256_bytes(jcs_bytes(without_env_map)),
    }
    obs_without_repeats = [{"ok": True, "value": without_val}]
    obs_without_id = sha256_bytes(jcs_bytes(["keelpin.observation/1", obs_without_spec, obs_without_repeats]))

    observations = [
        {"observation_id": obs_with_id, "specification": obs_with_spec, "repeats": obs_with_repeats},
        {"observation_id": obs_without_id, "specification": obs_without_spec, "repeats": obs_without_repeats},
    ]

    coord_tuple = [sid, env_id, "vat-tie", "1.0.0"]
    row = {
        "removal_set_id": sid,
        "version": "1.0.0",
        "environment": env_id,
        "property_id": "vat-tie",
        "status": status,
        "change_kind": "none" if status == "preservato" else "regression",
        "reason": "property_preserved" if status == "preservato" else "property_regressed",
        "with_observation_ref": obs_with_id,
        "without_observation_ref": obs_without_id,
        "with_attempted": True,
        "without_attempted": True,
        "with_observed": True,
        "without_observed": True,
        "with_holds": True,
        "without_holds": status == "preservato",
        "with_value": "2.23",
        "without_value": without_val,
    }
    counts = {name: int(name == status) for name in ("preservato", "modificato", "non verificato")}
    witnessed = status == "modificato"
    activation = {
        "materialization": "verified",
        "delivery": "verified",
        "attribution": "single" if len(members_sorted) == 1 else "joint_only",
        "assessment": "witnessed_by_output_diff" if witnessed else "unobserved_activation",
        "policy_satisfied": True,
        "observations": [{"kind": "output_difference", "coordinate": coord_tuple}] if witnessed else [],
    }
    blocking_witnesses = (
        [{
            "version": "1.0.0", "environment": env_id, "property_id": "vat-tie",
            "inputs": prop["inputs"], "with_observed": "2.23", "without_observed": without_val,
            "reason": "property_regressed",
        }] if witnessed else []
    )
    rs_summary = {
        "removal_set_id": sid,
        "label": rs_item["label"],
        "members": members_sorted,
        "origin": "requested",
        "composition": {"recipe_sha256": recipe_sha},
        "baseline_context_digest": baseline_ctx,
        "without_variant_id": without_var["variant_id"],
        "activation": activation,
        "status": status,
        "preserved_on_tested_matrix": status == "preservato",
        "counts": counts,
        "draft_eligible": status == "preservato",
        "removal_assessment": "not_supported" if witnessed else "preserved_activation_unobserved",
        "blocking_witnesses": blocking_witnesses,
    }
    proposed_drafts = []
    if status == "preservato":
        draft_lock = dict(lock_doc, workarounds=[w for w in workarounds if w["id"] not in members_sorted])
        proposed_drafts.append({
            "removal_set_id": sid,
            "basis_lock_sha256": lock_digest,
            "basis_snapshot": HEAD,
            "without_variant_id": without_var["variant_id"],
            "relationship": "alternative",
            "draft_lock_sha256": sha256_bytes(jcs_bytes(draft_lock)),
            "draft": draft_lock,
            **authority,
        })

    limit = f"Applies only to exact removal set {members_sorted} on {ecosystem}/{package_manager}."
    scope_doc = {
        "dependency": dependency,
        "ecosystem": ecosystem,
        "package_manager": package_manager,
        "quantifier": "tested_cases",
        "declared_support_spec": None,
        "sampling_strategy": {
            "kind": "explicit_pins", "pins": ["1.0.0"], "inventory_digest": None, "exhaustiveness": "not_established",
        },
    }
    coverage_doc = {
        "declared": [coord_tuple],
        "pinned": [coord_tuple],
        "required": [coord_tuple],
        "requested": [coord_tuple],
        "excluded": [],
        "required_but_unsupported": [],
        "controls": [],
        "sentinels": [],
        "executed": [coord_tuple],
        "conclusive": [coord_tuple],
        "unverified": [],
        "required_missing": [],
        "policy_coverage": "complete",
        "counts": {
            "declared": 1, "pinned": 1, "required": 1, "requested": 1, "excluded": 0,
            "executed": 1, "conclusive": 1, "unverified": 0, "required_missing": 0,
        },
    }
    report_core = {
        "schema": "keelpin.delete-check/2",
        "mode": "delete-check",
        **authority,
        "consumer": {
            "snapshot_kind": "git_commit",
            "snapshot": HEAD,
            "snapshot_tree_sha256": tree_sha,
            "lock_sha256": lock_digest,
            "lock_source": "base_commit",
            "oracle_precedes_change": False,
        },
        "scope": scope_doc,
        "plan": plan_doc,
        "coverage": coverage_doc,
        "execution_manifest": protocol,
        "variants": variants,
        "removal_sets": [rs_summary],
        "observations": observations,
        "matrix": [row],
        "activation_control_matrix": [],
        "sentinel_matrix": [],
        "proposed_lock_drafts": proposed_drafts,
        "completion_state": "completed",
        "summary": {"overall_status": status, "check_status": status, "counts": counts, "total_cells": 1},
        "limitations": [limit],
    }
    report_doc = {
        **report_core,
        "evidence_core_digest": sha256_bytes(jcs_bytes(report_core)),
        "execution_diagnostics": {"physical_invocations": 2},
        "verifier": {"checked": True, "ok": True, "errors": []},
    }
    report_bytes = jcs_bytes(report_doc)

    plan_id = sha256_bytes(jcs_bytes([
        "keelpin.plan-identity/1", baseline_ctx, [sid],
        {k: v for k, v in request.items() if k != "removal_sets"},
    ]))
    policy_id = sha256_bytes(jcs_bytes(["keelpin.support-policy/1", ["1.0.0"], "protected_properties"]))
    scope_id = sha256_bytes(jcs_bytes([
        "keelpin.coverage-plan/1", [coord_tuple], [coord_tuple], [coord_tuple], [], [], None,
        scope_doc["sampling_strategy"],
    ]))
    pair_digest = sha256_bytes(jcs_bytes([
        "keelpin.variant-pair/1", recipe_sha, baseline_ctx, prop["fixture"],
        lock_doc["environments"][0], lock_doc["pinned_versions"][0],
    ]))
    coord_str = jcs_bytes([
        sid, env_id, "vat-tie", "1.0.0", pair_digest,
        sha256_bytes(jcs_bytes(prop["comparison"])), sha256_bytes(jcs_bytes(prop["inputs"])),
    ]).decode("utf-8")
    question = [
        "keelpin.matrix-obligation/2", "delete-check", HEAD, tree_sha,
        lock_digest, policy_id, plan_id, scope_id,
        sha256_bytes(jcs_bytes("observe")), sha256_bytes(jcs_bytes([[], [], []])),
        exec_digest, [coord_str],
    ]
    matrix_ob = KEELPIN_V2 + ":" + sha256_bytes(jcs_bytes(question))
    body = {
        "schema": "evidence/1",
        "profile": KEELPIN_V2,
        "issuer": "keelpin-ci",
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["runner:keelpin"],
        "assumptions": [],
        "deps": [],
        "subject": {
            "id": dependency,
            "snapshot": HEAD,
            "scope": {"domain": "dependency_compatibility", "environment": env_id, "quantifier": "tested_cases"},
        },
        "context": {"policy": lock_digest, "execution": exec_digest},
        "native": sorted([
            {"role": "lock", "media_type": "application/json", "digest": lock_digest},
            {"role": "plan", "media_type": "application/json", "digest": plan_source_sha},
            {"role": "report", "media_type": "application/json", "digest": sha256_bytes(report_bytes)},
        ], key=lambda item: (item["role"], item["digest"])),
        "limitations": [limit],
        "result": {
            "mode": "delete-check",
            "predicate": KEELPIN_PRED_V2,
            "ecosystem": ecosystem,
            "package_manager": package_manager,
            "dependency": dependency,
            "plan_identity": plan_id,
            "matrix_obligation": matrix_ob,
            "obligation_spec": question,
            "materialized_variant_manifest_digest": sha256_bytes(jcs_bytes(variants)),
            "coverage": {**coverage_doc["counts"], "policy_coverage": "complete"},
            "removal_sets": [rs_summary],
            "activation_summary": {
                "requirement_satisfied": True,
                "control_cells": 0,
                "unobserved_sets": [] if witnessed else [sid],
            },
            "verified_cells": [row],
            "unverified_cells": [],
            "counts": counts,
            "overall_status": status,
            "check_status": status,
            "completion_state": "completed",
            "material_limits": [limit],
            **authority,
        },
    }
    return {
        "fixture_kind": "evidence_v1_with_native",
        "producer": "keelpin",
        "producer_version": "0.2.0",
        "ecosystem": ecosystem,
        "package_manager": package_manager,
        "removal_set_members": members_sorted,
        "id": evidence_id(body),
        "body": body,
        "native_files": {
            "lock": lock_bytes.decode("utf-8"),
            "plan": plan_bytes.decode("utf-8"),
            "report": report_bytes.decode("utf-8"),
        },
    }


def _riskweir_fixture() -> dict[str, Any]:
    policy = {
        "schema_version": "riskweir.policy/1",
        "family_id": "release-compat-26",
        "family_registry_ref": "registry/compat-26",
        "alpha": 0.05,
        "null_threshold": 0.5,
        "lineage_pin": {"prompt": "compat-pinned-v1"},
        "e_process_rule": {"rule_id": "bernoulli_lr_v1", "alternative_q": 0.1},
        "observation_policy": {
            "claim_scope": "all_attempted_units",
            "on_timeout": "unobservable",
            "on_runner_error": "unobservable",
            "on_scorer_error": "unobservable",
        },
    }
    native_policy = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    policy_digest = sha256_bytes(native_policy)
    head = sha256_bytes(b"compat-riskweir-ledger-head-v0.2.0")
    rule = {
        "rule_id": "bernoulli_lr_v1",
        "alternative_q": 0.1,
        "alpha": 0.05,
        "null_threshold": 0.5,
        "threshold_e": 20,
        "log_threshold": math.log(20),
    }
    sensitivity = {
        "method": "missing_as_failure",
        "unobservable_trials": 0,
        "primary_verdict_m_null": "soglia_superata",
        "prudent_verdict_m_fail": "soglia_superata",
        "verdict_changed": False,
        "claim_limited": False,
        "declared_claim_scope": "all_attempted_units",
        "effective_claim_scope": "all_attempted_units",
    }
    native_verdict = {
        "schema_version": "riskweir.verdict/1",
        "disposition": "ephemeral",
        "verdict": "soglia_superata",
        "family_id": policy["family_id"],
        "family_registry_ref": policy["family_registry_ref"],
        "policy_digest": policy_digest,
        "rule": rule,
        "owner_decision": None,
        "action_authority": "none",
        "stopping": {"first_crossing_step": 9},
        "limitations": ["Native replay assumptions still apply."],
        "ledger": {"head_sequence": 10, "head_hash": head, "chain_valid": True, "admissible_trials": 10},
        "checkpoint": {
            "provided": True,
            "verified": True,
            "anchored_sequence": 10,
            "anchored_hash": head,
        },
        "observation": {"claim_scope": "all_attempted_units"},
        "sensitivity": sensitivity,
        "assignment": {"queued_out_of_order_trials": 0, "expired_missing_units": []},
    }
    ledger_bytes = jcs_bytes({"sequence": 10, "entry_hash": head}) + b"\n"
    cp_bytes = jcs_bytes({
        "schema_version": "riskweir.checkpoint/1",
        "family_id": policy["family_id"],
        "policy_digest": policy_digest,
        "sequence": 10,
        "entry_hash": head,
    })
    policy_file = native_policy + b"\n"
    verdict_bytes = jcs_bytes(native_verdict)
    raw_map = {"policy": policy_file, "verdict": verdict_bytes, "ledger": ledger_bytes, "checkpoint": cp_bytes}
    body = {
        "schema": "evidence/1",
        "profile": RISKWEIR_PROFILE,
        "issuer": "riskweir-ci",
        "observed_at": OBS,
        "valid_until": UNTIL,
        "subject": {
            "id": "compat-model",
            "snapshot": head,
            "scope": {"domain": "sequential-eval", "environment": "ci", "quantifier": "statistical"},
        },
        "context": {"policy": policy_digest, "execution": sha256_bytes(ledger_bytes), "custody": "none"},
        "origins": ["runner:riskweir"],
        "deps": [],
        "native": [
            {"role": role, "media_type": RISKWEIR_MEDIA_TYPES[role], "digest": sha256_bytes(raw)}
            for role, raw in sorted(raw_map.items())
        ],
        "result": {
            "verdict": "soglia_superata",
            "positive_support": True,
            "family_id": policy["family_id"],
            "rule": rule,
            "admissible_trials": 10,
            "first_crossing_step": 9,
            "native_replayed": True,
            "checkpoint_verified": True,
            "ledger_head_anchored": True,
            "owner_decision": None,
            "action_authority": "none",
            "declared_population": "all_attempted_units",
            "effective_population": "all_attempted_units",
            "claim_restricted": False,
            "restriction_reasons": [],
            "missingness_sensitivity": sensitivity,
            "prefix_complete": True,
            "head_anchored": True,
            "custody": "sshsig",
            "advisory": False,
        },
        "assumptions": ["Pinned sampling protocol."],
        "limitations": list(native_verdict["limitations"]),
    }
    return {
        "fixture_kind": "evidence_v1_with_native",
        "producer": "riskweir",
        "producer_version": "0.2.0",
        "id": evidence_id(body),
        "body": body,
        "native_files": {role: raw.decode("utf-8") for role, raw in sorted(raw_map.items())},
    }


def _tarebeam_fixture() -> dict[str, Any]:
    doc = {
        "schema": "evidence/1",
        "profile": "tarebeam.eval@1",
        "engine_version": "0.5.0",
        "canonicalization": "rfc8785-jcs",
        "advisory": True,
        "owner_decision": None,
        "action_authority": "none",
        "source": {
            "receipt_schema": "tarebeam.compare/4",
            "receipt_sha256": "1" * 64,
            "policy_name": "default",
            "policy_sha256": "2" * 64,
            "scope": "three_arm",
            "verdict": "promote_candidate",
            "change_profile": "prompt_edit",
            "exit_code": 0,
        },
        "claim_scope": {
            "runners": ["copilot-cli"],
            "models": ["claude-sonnet"],
            "runner_model_pairs": [{"runner": "copilot-cli", "model": "claude-sonnet"}],
            "coexistence_scope": "isolated",
            "workload_sha256": "3" * 64,
            "stable_skill_payload_sha256": "4" * 64,
            "candidate_skill_payload_sha256": "5" * 64,
            "task_count": 6,
            "negative_case_count": 2,
            "trial_mode": "multi_trial",
            "bounded_to_observed_runners_and_models": True,
            "cannot_generalize_to_untested_runners": True,
        },
        "trace_integrity": {
            "receipt_digest_valid": True,
            "input_digests_valid": True,
            "analysis_replayed": True,
            "experiment_identity_status": "verified",
            "experiment_identity_verified": True,
            "capture_completeness": "complete",
            "provenance_status": "unverified",
            "inputs": [{"role": "base", "sha256": "6" * 64}, {"role": "head", "sha256": "7" * 64}],
            "proves_label_validity": False,
        },
        "label_reliability": {
            "oracle_mode": "executable",
            "oracle_provenance": "trace_observed",
            "oracle_mode_counts": {"executable": 6, "judge": 0, "mixed": 0, "unlabeled": 0},
            "executable_oracle_coverage": {"numerator": 6, "denominator": 6, "rate": 1.0},
            "judge_disagreements": {
                "observed_runs": 6,
                "disagreement_count": 0,
                "disagreement_rate": 0.0,
                "witness_ids": [],
            },
            "trace_integrity_does_not_establish_label_reliability": True,
            "advisory_claim_ceiling": "executable_oracle_verified",
        },
        "diagnostics": {"warnings": []},
        "claim_limits": [
            "Bounded strictly to observed (runner, model) pairs.",
            "Trace integrity does not establish label reliability.",
        ],
    }
    doc["envelope_sha256"] = hashlib.sha256(jcs_bytes(doc)).hexdigest()
    return doc


def _build_all_fixtures() -> dict[str, dict[str, Any]]:
    drift_verdict_bytes = jcs_bytes({"gate": "green", "proof": "verified", "behavior": DRIFT_BEHAVIOR})
    drift_gate_body = {
        "schema": "evidence/1",
        "profile": "drift.gate@1",
        "issuer": "drift.gate",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": DRIFT_EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:runner-1"],
        "deps": [],
        "native": [{"role": "verdict", "media_type": "application/json", "digest": sha256_bytes(drift_verdict_bytes)}],
        "result": {
            "gate": "green",
            "proof": "verified",
            "behavior": DRIFT_BEHAVIOR,
            "assurance": DRIFT_ASSURANCE,
            "requirement": DRIFT_BEHAVIOR,
        },
        "assumptions": ["Deterministic compatibility matrix fixture."],
        "limitations": ["Scope is limited to tested cases."],
    }

    ch_arts = {role: jcs_bytes({"fixture": f"challenge-{role}"}) for role in ("challenge", "commit", "ledger")}
    drift_challenge_body = {
        "schema": "evidence/1",
        "profile": "drift.challenge@1",
        "issuer": "drift.gate",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "bounded"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": PLAIN_EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:runner-1"],
        "deps": [],
        "native": [
            {"role": role, "media_type": "application/json", "digest": sha256_bytes(raw)}
            for role, raw in sorted(ch_arts.items())
        ],
        "result": {
            "behavior": DRIFT_BEHAVIOR,
            "commit_id": sha256_bytes(b"compat-commit"),
            "reveal_id": sha256_bytes(b"compat-reveal"),
            "generator_digest": sha256_bytes(b"compat-generator"),
            "challenge_digest": sha256_bytes(b"compat-challenge"),
            "ledger_head": sha256_bytes(b"compat-ledger"),
            "beacon_id": "compat-beacon",
            "generator_id": "compat-generator",
            "generator_version": "1",
            "round": 2,
            "committed_at_round": 1,
            "attempts": 1,
            "failed_attempts": 0,
            "binding_verified": True,
            "status": "passed",
        },
        "assumptions": [],
        "limitations": [],
    }

    tb_arts = {role: jcs_bytes({"fixture": f"tombstone-{role}"}) for role in ("inventory", "list", "verdict")}
    drift_tombstone_body = {
        "schema": "evidence/1",
        "profile": "drift.tombstone@1",
        "issuer": "drift.gate",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "bounded"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": PLAIN_EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:runner-1"],
        "deps": [],
        "native": [
            {"role": role, "media_type": "application/json", "digest": sha256_bytes(raw)}
            for role, raw in sorted(tb_arts.items())
        ],
        "result": {
            "authority_external": True,
            "rollback_protected": True,
            "checked_at": OBS,
            "observed_window_start": "2026-12-18T08:00:00Z",
            "observed_window_end": OBS,
            "constraints_checked": 1,
            "inventory_epoch": 1,
            "list_epoch": 2,
            "min_list_epoch": 2,
            "must_cease_by_violations": 0,
            "must_not_reappear_violations": 0,
            "environment": "ci",
            "list_head": sha256_bytes(b"compat-list"),
            "target_snapshot": HEAD,
            "status": "compliant",
        },
        "assumptions": [],
        "limitations": [],
    }

    cg_record = jcs_bytes({"schema": "countergreen.record/1", "owner_decision": None})
    cg_receipt = jcs_bytes({"schema": "countergreen.receipt/2", "owner_decision": None})
    cg_v1_body = {
        "schema": "evidence/1",
        "profile": "countergreen.replay@1",
        "issuer": "countergreen-ci",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": PLAIN_EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:countergreen"],
        "deps": [],
        "native": [
            {"role": "receipt", "media_type": "application/json", "digest": sha256_bytes(cg_receipt)},
            {"role": "record", "media_type": "application/json", "digest": sha256_bytes(cg_record)},
        ],
        "result": {
            "base": BASE,
            "completion_state": "completed",
            "replay_status": "variant_survives",
            "semantic_status": "gap_witness",
        },
        "assumptions": [],
        "limitations": ["gap_witness does not prove a defect on HEAD"],
    }

    cg_witness = jcs_bytes({
        "schema": "countergreen.witness/2",
        "owner_decision": None,
        "action_authority": "none",
        "semantic_status": "gap_witness",
    })
    cg_v2_body = {
        "schema": "evidence/1",
        "profile": "countergreen.replay@2",
        "issuer": "countergreen-ci",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": PLAIN_EXEC},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["ci:countergreen"],
        "deps": [],
        "native": [
            {"role": "witness", "media_type": "application/json", "digest": sha256_bytes(cg_witness)},
        ],
        "result": {
            "base": BASE,
            "completion_state": "completed",
            "replay_status": "variant_survives",
            "semantic_status": "gap_witness",
            "head_result": "pass",
            "base_relation": "pass_on_base",
            "positive_control": "passed",
        },
        "assumptions": [],
        "limitations": ["gap_witness does not prove a defect on HEAD"],
    }

    att_json_bytes = jcs_bytes({
        "verified": True,
        "source_repo": "rad-ox/assertide",
        "source_commit": HEAD.removeprefix("git:sha1:"),
        "artifact_digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
    })
    gh_att_body = {
        "schema": "evidence/1",
        "profile": "ci.gh_attestation@1",
        "issuer": "org-attestation",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": sha256_bytes(att_json_bytes)},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["origin:gh-attestation"],
        "deps": [],
        "native": sorted([
            {
                "role": "artifact:release.tar.gz",
                "media_type": "application/octet-stream",
                "digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
            },
            {
                "role": "gh_attestation",
                "media_type": "application/json",
                "digest": sha256_bytes(att_json_bytes),
            },
        ], key=lambda item: (item["role"], item["digest"])),
        "result": {
            "obligation": "build_provenance",
            "artifact_name": "release.tar.gz",
            "artifact_digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
            "build_digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
            "source_repo": "rad-ox/assertide",
            "source_commit": HEAD,
            "signer_workflow": SIGNER_WORKFLOW,
            "signer_digest": SIGNER_DIGEST,
            "predicate_type": SLSA_PREDICATE,
            "oidc_issuer": OIDC_ISSUER,
            "verified_timestamps": 1,
            "verification_source": "gh_cli_verified",
            "outcome": "pass",
        },
        "assumptions": [],
        "limitations": [
            "build_provenance attests artifact build origin only, not suite_tests or DRIFT verification",
        ],
    }

    art_hex = sha256_bytes(BUILD_ARTIFACT_BYTES).removeprefix("sha256:")
    bom_bytes = jcs_bytes({
        "entries": [{
            "repo": "rad-ox/assertide",
            "tag": "v0.2.0",
            "commit_sha": HEAD.removeprefix("git:sha1:"),
            "artifact": "release.tar.gz",
            "sha256": art_hex,
        }],
    })
    checksums_bytes = f"{art_hex}  release.tar.gz\n".encode("utf-8")
    bom_body = {
        "schema": "evidence/1",
        "profile": "ci.bom_coherence@1",
        "issuer": "org-bom",
        "subject": {
            "id": "checkout.total",
            "snapshot": HEAD,
            "scope": {"domain": "checkout", "environment": "ci", "quantifier": "tested_cases"},
        },
        "context": {"policy": DRIFT_POLICY, "execution": sha256_bytes(bom_bytes)},
        "observed_at": OBS,
        "valid_until": UNTIL,
        "origins": ["origin:bom"],
        "deps": [],
        "native": sorted([
            {
                "role": "artifact:release.tar.gz",
                "media_type": "application/octet-stream",
                "digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
            },
            {
                "role": "bom",
                "media_type": "application/json",
                "digest": sha256_bytes(bom_bytes),
            },
            {
                "role": "checksums",
                "media_type": "text/plain",
                "digest": sha256_bytes(checksums_bytes),
            },
        ], key=lambda item: (item["role"], item["digest"])),
        "result": {
            "obligation": "bom_coherence",
            "repo": "rad-ox/assertide",
            "tag": "v0.2.0",
            "bom_commit": HEAD,
            "artifact_name": "release.tar.gz",
            "artifact_digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
            "build_digest": sha256_bytes(BUILD_ARTIFACT_BYTES),
            "checksums_verified": True,
            "outcome": "pass",
        },
        "assumptions": [],
        "limitations": [
            "bom_coherence checks manifest-to-artifact and commit consistency only, not suite_tests, DRIFT, or Sigstore build_provenance",
        ],
    }

    fixtures: dict[str, dict[str, Any]] = {
        "drift_gate_v1.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "drift",
            "producer_version": "0.16.2",
            "id": evidence_id(drift_gate_body),
            "body": drift_gate_body,
            "native_files": {"verdict": drift_verdict_bytes.decode("utf-8")},
        },
        "drift_challenge_v1.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "drift",
            "producer_version": "0.16.2",
            "id": evidence_id(drift_challenge_body),
            "body": drift_challenge_body,
            "native_files": {role: raw.decode("utf-8") for role, raw in sorted(ch_arts.items())},
        },
        "drift_tombstone_v1.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "drift",
            "producer_version": "0.16.2",
            "id": evidence_id(drift_tombstone_body),
            "body": drift_tombstone_body,
            "native_files": {role: raw.decode("utf-8") for role, raw in sorted(tb_arts.items())},
        },
        "countergreen_replay_v1.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "countergreen",
            "producer_version": "0.3.0",
            "id": evidence_id(cg_v1_body),
            "body": cg_v1_body,
            "native_files": {"receipt": cg_receipt.decode("utf-8"), "record": cg_record.decode("utf-8")},
        },
        "countergreen_replay_v2.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "countergreen",
            "producer_version": "0.3.0",
            "id": evidence_id(cg_v2_body),
            "body": cg_v2_body,
            "native_files": {"witness": cg_witness.decode("utf-8")},
        },
        "keelpin_compat_v1_python.json": _keelpin_v1_fixture("python", "pip", "py3-any", "invoice-calc"),
        "keelpin_compat_v1_node.json": _keelpin_v1_fixture("node", "npm", "node20-linux", "money-fmt"),
        "keelpin_compat_v1_cargo.json": _keelpin_v1_fixture("cargo", "cargo", "rust-stable-linux", "decimal-crate"),
        "keelpin_compat_v1_cli.json": _keelpin_v1_fixture("cli", "cli", "linux-x86_64", "jq-pinned"),
        "keelpin_compat_v2_set_a.json": _keelpin_v2_fixture(["wa-a"]),
        "keelpin_compat_v2_set_b.json": _keelpin_v2_fixture(["wa-b"]),
        "keelpin_compat_v2_set_ab_modified.json": _keelpin_v2_fixture(["wa-a", "wa-b"], status="modificato"),
        "keelpin_compat_v2_node.json": _keelpin_v2_fixture(
            ["wa-a"], ecosystem="node", package_manager="npm", env_id="node20-linux", dependency="money-fmt",
        ),
        "keelpin_compat_v2_cargo.json": _keelpin_v2_fixture(
            ["wa-a"], ecosystem="cargo", package_manager="cargo", env_id="rust-stable-linux", dependency="decimal-crate",
        ),
        "keelpin_compat_v2_cli.json": _keelpin_v2_fixture(
            ["wa-a"], ecosystem="cli", package_manager="cli", env_id="linux-x86_64", dependency="jq-pinned",
        ),
        "riskweir_sequential_v1.json": _riskweir_fixture(),
        "tarebeam_eval_v1.json": _tarebeam_fixture(),
        "gh_attestation_build_only_v1.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "github_artifact_attestation",
            "producer_version": "slsa-v1",
            "id": evidence_id(gh_att_body),
            "body": gh_att_body,
            "native_files": {
                "artifact:release.tar.gz": BUILD_ARTIFACT_BYTES.decode("utf-8"),
                "gh_attestation": att_json_bytes.decode("utf-8"),
            },
        },
        "bom_coherence_v1.json": {
            "fixture_kind": "evidence_v1_with_native",
            "producer": "release_bom",
            "producer_version": "offline-bom-v1",
            "id": evidence_id(bom_body),
            "body": bom_body,
            "native_files": {
                "artifact:release.tar.gz": BUILD_ARTIFACT_BYTES.decode("utf-8"),
                "bom": bom_bytes.decode("utf-8"),
                "checksums": checksums_bytes.decode("utf-8"),
            },
        },
    }
    return fixtures


def render_fixtures_and_manifest() -> dict[str, bytes]:
    fixtures = _build_all_fixtures()
    rendered: dict[str, bytes] = {}
    fixture_digests: dict[str, str] = {}
    for name, doc in sorted(fixtures.items()):
        raw = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
        rendered[name] = raw
        fixture_digests[name] = sha256_bytes(raw)
    manifest = {
        "schema": "assertide.compat_matrix/1",
        "consumer": {"tool": "assertide", "version": CONSUMER_VERSION},
        "invariants": {
            "owner_decision": None,
            "action_authority": "none",
            "runtime": "python-3.11-stdlib-only",
        },
        "rows": list(MATRIX_ROWS),
        "fixtures": fixture_digests,
    }
    rendered["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
    return rendered


def render_markdown() -> str:
    lines = [
        "# Assertide Release Compatibility Matrix",
        "",
        "<!-- Generated deterministically by scripts/check_compat_matrix.py — do not hand-edit. -->",
        "",
        f"Deterministic producer/version → consumer/version → supported claim matrix for **Assertide `v{CONSUMER_VERSION}`**.",
        "Every row is backed by canonical fixtures under `tests/fixtures/compat_matrix/` and verified by `tests/test_release_compatibility_matrix.py`.",
        "All verdicts preserve `owner_decision: null`, `action_authority: \"none\"`, and Python 3.11+ stdlib-only offline verification.",
        "",
        "## Producer → Consumer Matrix",
        "",
        "| Producer | Published / Current Version | Profile | Consumer | Supported Claim & Scope | Custody Boundary (Free vs Enterprise) | Fixtures |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in MATRIX_ROWS:
        fx = ", ".join(f"`{name}`" for name in row["fixtures"])
        lines.append(
            f"| `{row['producer']}` | `{row['producer_versions']}` | `{row['profile']}` | "
            f"`{row['consumer']}` | {row['supported_claims']} | {row['custody_boundary']} | {fx} |"
        )
    lines.extend([
        "",
        "## Verified Negative & Boundary Matrix (6 Mandatory Classes)",
        "",
        "| # | Scenario Class | Expected Assertide Outcome | Explicit Verifier Diagnostic (`reasons` / `first_gap`) |",
        "|---:|---|---|---|",
        "| 1 | **Authentic pertinent receipt (`@1` & `@2`) — Free advisory (`custody: \"none\"`) vs Enterprise signed (`sshsig`)** | Free advisory stays `advisory` → `defer`; Enterprise signed yields `allow` + verified certificate (Countergreen contests/qualifies; Tarebeam stays advisory-only). | Free: `producer_advisory_only` / `unsigned_advisory` → `missing_required_obligation`; Enterprise: `requirements_met`, `action_authority: \"none\"`, `owner_decision: null`. |",
        "| 2 | **Keelpin exact removal set vs different set (`@1` & `@2`, `python`/`node`/`cargo`/`cli`)** | `{wa-a}` satisfies `{wa-a}` (`allow`); `{wa-b}` against `{wa-a}` yields `defer`; `{wa-a}+{wa-b}` against `{wa-a, wa-b}` yields `defer`; modified `{wa-a, wa-b}` yields `deny`. | Different/incomplete set: `missing_run_evidence` with `first_gap` naming the exact missing `keelpin.compat@2:sha256:...` obligation; regression: `keelpin_behavior_modified`. |",
        "| 3 | **Authentic receipt for different SHA / build digest / environment / untested `(runner, model)`** | Fails closed (`defer`; Tarebeam reports `claim_scope.in_scope: false`). | `stale_snapshot`, `build_digest_mismatch`, `build_join_mismatch`, `missing_required_obligation`, or `tarebeam_untested_runner_or_model` with concrete `first_gap`. |",
        "| 4 | **Unsupported format or profile (`@99`, unknown schema)** | Never promoted to `allow`: unknown `evidence/1` profiles stay `advisory` (`defer`); invalid Tarebeam / malformed envelopes are `quarantined`. | `advisory_only` / `tarebeam_unsupported_profile` / `missing_required_obligation`. |",
        "| 5 | **Tampered artifact bytes / body ID mismatch / invalid or wrong-key `sshsig` signature** | Tampered bytes or ID mismatch are `quarantined`; invalid/unauthorized signatures are never admitted (`defer`). | `artifact_digest_mismatch`, `tarebeam_digest_mismatch`, `signature_invalid` / `unauthorized_signer`. |",
        "| 6 | **Valid build attestation (`ci.gh_attestation@1`) alone for `tests_passed`** | **NEVER proves test execution** (`defer`, `supports: []` for `suite_tests`; forged `allow` rejected by `check_verdict_certificate`). | Explains exact missing link: `open_obligations: [\"suite_tests\"]` (`missing_required_obligation`), `build_join_mismatch` when `same_build_obligations` binds both, or `missing_constitutive_test_evidence` if `suite_tests` is omitted. |",
        "",
        "## Invariants & Reproducibility",
        "",
        "- **No operational authority:** Every row preserves `owner_decision: null` and `action_authority: \"none\"`.",
        "- **Free vs Enterprise separation:** Free exports (`custody: \"none\"`, `advisory: true`) remain advisory and can never be promoted to `allow`, even if an extra signature is attached.",
        "- **Zero drift guarantee:** `docs/compatibility-matrix.md` and `tests/fixtures/compat_matrix/*` are generated from `scripts/check_compat_matrix.py` and verified byte-for-byte in unit tests and `make export-check`.",
        "",
        "```sh",
        "# Verify docs + canonical fixtures are in sync and pass structural checks",
        "python3 -B scripts/check_compat_matrix.py --check",
        "",
        "# Run the full offline compatibility matrix verification suite",
        "python3 -B -m unittest tests/test_release_compatibility_matrix.py -v",
        "",
        "# Optional live producer interop (0 skips when all 4 sibling checkouts are provided)",
        "DRIFT_REPO=/path/to/drift KEELPIN_REPO=/path/to/keelpin RISKWEIR_REPO=/path/to/riskweir TAREBEAM_REPO=/path/to/tarebeam \\",
        "  python3 -B -m unittest discover -s tests -p 'test_*_evidence_interop.py' -v",
        "```",
        "",
    ])
    return "\n".join(lines)


def validate_generated_fixtures(rendered: dict[str, bytes]) -> list[str]:
    errors: list[str] = []
    manifest = json.loads(rendered["manifest.json"].decode("utf-8"))
    for row in manifest["rows"]:
        for fname in row["fixtures"]:
            if fname not in rendered:
                errors.append(f"missing fixture {fname} referenced by row {row['row_id']}")
                continue
            doc = json.loads(rendered[fname].decode("utf-8"))
            if row["profile"] == "tarebeam.eval@1":
                ok, _, errs = validate_tarebeam_evidence(doc)
                if not ok:
                    errors.append(f"{fname}: invalid tarebeam envelope: {errs}")
            else:
                body = doc["body"]
                checked = validate_envelope(body, declared_id=doc["id"])
                if not (checked.valid_envelope and checked.known_profile):
                    errors.append(f"{fname}: invalid envelope: {checked.errors}")
                if body["profile"] != row["profile"]:
                    errors.append(f"{fname}: profile {body['profile']} != row profile {row['profile']}")
                raw_native = {role: text.encode("utf-8") for role, text in doc["native_files"].items()}
                if row["profile"] in (KEELPIN_V1, KEELPIN_V2):
                    if problem := keelpin_native_problem(body, raw_native):
                        errors.append(f"{fname}: keelpin native_problem={problem}")
                elif row["profile"] == RISKWEIR_PROFILE:
                    if problem := riskweir_native_problem(body, raw_native):
                        errors.append(f"{fname}: riskweir native_problem={problem}")
    return errors


def write_all() -> None:
    rendered = render_fixtures_and_manifest()
    errors = validate_generated_fixtures(rendered)
    if errors:
        raise ValueError("; ".join(errors))
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    expected_names = set(rendered)
    for existing in sorted(FIXTURES_DIR.iterdir()):
        if existing.is_file() and existing.name not in expected_names:
            existing.unlink()
    for name, raw in sorted(rendered.items()):
        (FIXTURES_DIR / name).write_bytes(raw)
    DOCS_PATH.parent.mkdir(parents=True, exist_ok=True)
    DOCS_PATH.write_text(render_markdown(), encoding="utf-8")


def verify_sync() -> list[str]:
    errors: list[str] = []
    rendered = render_fixtures_and_manifest()
    errors.extend(validate_generated_fixtures(rendered))
    expected_md = render_markdown()
    if not DOCS_PATH.is_file():
        errors.append(f"missing {DOCS_PATH.relative_to(ROOT)}")
    elif DOCS_PATH.read_text(encoding="utf-8") != expected_md:
        errors.append(f"{DOCS_PATH.relative_to(ROOT)} is out of sync; run scripts/check_compat_matrix.py --write")
    if not FIXTURES_DIR.is_dir():
        errors.append(f"missing {FIXTURES_DIR.relative_to(ROOT)}")
        return errors
    actual_names = {p.name for p in FIXTURES_DIR.iterdir() if p.is_file()}
    expected_names = set(rendered)
    if extra := sorted(actual_names - expected_names):
        errors.append(f"unexpected fixture files: {extra}")
    for name, expected_bytes in sorted(rendered.items()):
        path = FIXTURES_DIR / name
        if not path.is_file():
            errors.append(f"missing fixture file: {path.relative_to(ROOT)}")
        elif path.read_bytes() != expected_bytes:
            errors.append(f"fixture drift in {path.relative_to(ROOT)}; run scripts/check_compat_matrix.py --write")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify docs and fixtures are in sync (default)")
    mode.add_argument("--write", action="store_true", help="regenerate docs and canonical fixtures")
    args = parser.parse_args(argv)
    try:
        if args.write:
            write_all()
            print(f"Generated {DOCS_PATH.relative_to(ROOT)} and {len(render_fixtures_and_manifest())} files in {FIXTURES_DIR.relative_to(ROOT)}.")
            return 0
        errors = verify_sync()
        if errors:
            for err in errors:
                print(f"compat-matrix check failed: {err}", file=sys.stderr)
            return 1
        print(f"Compatibility matrix verified: {len(MATRIX_ROWS)} rows, {len(render_fixtures_and_manifest())} fixture files in sync.")
        return 0
    except (OSError, ValueError) as exc:
        print(f"compat-matrix error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
