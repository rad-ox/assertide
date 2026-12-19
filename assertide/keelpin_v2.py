"""Independent structural interpretation of the native Keelpin /2 receipt."""

import json
import re
from collections import Counter

from .jcs import SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes


PROFILE = "keelpin.compat@2"
PREDICATE = "workaround_removal_preserves_scope"
STATUSES = ("preservato", "modificato", "non verificato")
AUTHORITY = {"owner_decision": None, "action_authority": "none", "quantifier": "tested_cases"}
PLAN = "keelpin.removal-plan/1"
FIELDS = set("mode predicate ecosystem package_manager dependency plan_identity matrix_obligation obligation_spec "
             "materialized_variant_manifest_digest coverage removal_sets activation_summary verified_cells unverified_cells "
             "overall_status check_status counts completion_state material_limits".split()) | AUTHORITY.keys()
RELATIONS = ("declared", "pinned", "required", "requested", "excluded", "executed", "conclusive", "unverified", "required_missing")
MATRIX_FIELDS = set("removal_set_id version environment property_id status change_kind reason with_observation_ref "
                    "without_observation_ref with_attempted without_attempted with_observed without_observed "
                    "with_holds without_holds with_value without_value".split())
SENSITIVE = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "PRIVATE_KEY", "CREDENTIAL", "AUTH")
RESERVED = frozenset("PATH LANG LC_ALL TZ PYTHONHASHSEED PYTHONDONTWRITEBYTECODE PYTHONUTF8 HOME TMPDIR "
                     "NO_PROXY PIP_NO_INDEX PIP_DISABLE_PIP_VERSION_CHECK ALL_PROXY USERPROFILE APPDATA XDG_CONFIG_HOME".split())
NODE_PREFIXES = ("NODE_", "NPM_", "LD_", "DYLD_", "HTTP_", "HTTPS_")


def _must(condition):
    if not condition:
        raise ValueError("native Keelpin /2 contract mismatch")


def _digest(obj):
    return sha256_bytes(jcs_bytes(obj))


def _sha(value):
    return isinstance(value, str) and re.fullmatch(SHA256_PATTERN, value) is not None


def _text(value):
    return isinstance(value, str) and bool(value)


def _authority(obj):
    return obj.keys() >= AUTHORITY.keys() and all(obj[k] == v for k, v in AUTHORITY.items())


def _coord(row):
    return [row["removal_set_id"], row["environment"], row["property_id"], row["version"]]


def _counts(rows):
    counted = Counter(r["status"] for r in rows)
    return {status: counted[status] for status in STATUSES}


def _overall(counts):
    return STATUSES[1] if counts[STATUSES[1]] else STATUSES[2] if counts[STATUSES[2]] or not counts[STATUSES[0]] else STATUSES[0]


def _versioned_hash(question):
    return PROFILE + ":" + _digest(question)


def _ambient_allowed(key, node):
    upper = key.upper()
    return not any(x in upper for x in SENSITIVE) and (
        not node or upper not in RESERVED and not upper.startswith(NODE_PREFIXES)
    )


def _side_specification(lock, all_selectors, ws, selected, recipe, env, prop, side, sentinel):
    node = lock["ecosystem"] == "node"
    initial = {k: v for k, v in env.get("env_vars", {}).items() if _ambient_allowed(k, node)}
    overlay = {}
    entrypoints = []
    for wid, selector in all_selectors.items():
        state = "without" if side == "without" and wid in selected else "with"
        if selector["kind"] == "entrypoints" and prop["id"] in ws[wid]["protected_properties"]:
            entrypoints.append(selector[state])
        elif selector["kind"] == "env_vars":
            for key, op in selector[state].items():
                _must(re.fullmatch(r"[A-Z_][A-Z0-9_]*", key) and _ambient_allowed(key, node)
                      and key not in RESERVED and not key.startswith((*NODE_PREFIXES, "PYTHON", "PIP_"))
                      and "\0" not in op.get("value", "") and (key not in overlay or overlay[key] == op))
                overlay[key] = op
    for key, op in overlay.items():
        if op["op"] == "set":
            initial[key] = op["value"]
        else:
            initial.pop(key, None)
    override = recipe["property_entrypoints"].get(prop["id"])
    if override is not None:
        entrypoint = override[side]
    else:
        _must(len(entrypoints) <= 1)
        entrypoint = entrypoints[0] if entrypoints else prop["fixture"]["entrypoint"]
    return (sentinel["entrypoint"] if sentinel else entrypoint), _digest(initial)


def _dependency_closure(pin, target, env, name):
    eid = env["id"]
    closure = [["target", name, pin["version"], target["filename"], target["sha256"], None]]
    for role, artifacts in (("transitive", pin.get("dependencies", [])), ("base_env", env.get("base_artifacts", []))):
        closure += [[role, item["name"], item["version"], item["filename"], item["sha256"], item.get("install_path")]
                    for item in artifacts if role == "base_env" or item["environment"] == eid]
    return _digest(sorted(closure, key=jcs_bytes))


def valid_body(body):
    try:
        result, scope = body["result"], body["subject"]["scope"]
        refs = {item["role"]: item for item in body["native"]}
        _must(result.keys() == FIELDS and _authority(result)
              and result["mode"] == "delete-check" and result["predicate"] == PREDICATE
              and all(_text(result[f]) for f in ("dependency", "ecosystem", "package_manager"))
              and scope["domain"] == "dependency_compatibility" and scope["quantifier"] == "tested_cases"
              and _sha(body["context"]["execution"]) and len(refs) == len(body["native"])
              and set(refs) in ({"lock", "report"}, {"lock", "report", "plan"})
              and refs["lock"]["digest"] == body["context"]["policy"]
              and all(item["media_type"] == "application/json" for item in refs.values())
              and result["completion_state"] in ("completed", "partial")
              and result["check_status"] in STATUSES and isinstance(result["material_limits"], list)
              and all(map(_text, result["material_limits"])))
        question = result["obligation_spec"]
        _must(isinstance(question, list) and len(question) == 12
              and question[:3] == ["keelpin.matrix-obligation/2", "delete-check", body["subject"]["snapshot"]]
              and all(_sha(value) for value in question[3:11]) and question[4] == body["context"]["policy"]
              and question[6] == result["plan_identity"] and question[10] == body["context"]["execution"]
              and _versioned_hash(question) == result["matrix_obligation"])
        positive, unresolved = result["verified_cells"], result["unverified_cells"]
        rows = positive + unresolved
        _must(all(isinstance(x, list) for x in (positive, unresolved, question[-1]))
              and all(row.keys() == MATRIX_FIELDS and _sha(row["removal_set_id"]) and all(map(_text, _coord(row)))
                      and _text(row["reason"]) for row in rows)
              and all(row["status"] in STATUSES[:2] for row in positive)
              and all(row["status"] == STATUSES[2] for row in unresolved))
        question_coords = []
        for item in question[-1]:
            coordinate = load_strict_json(item)
            _must(isinstance(coordinate, list) and len(coordinate) == 7 and all(map(_sha, coordinate[4:]))
                  and jcs_bytes(coordinate).decode("utf-8") == item)
            question_coords.append(coordinate[:4])
        _must(question[-1] == sorted(set(question[-1])) and len(rows) == len(set(map(tuple, map(_coord, rows))))
              and sorted(question_coords) == sorted(map(_coord, rows)))
        coverage = result["coverage"]
        groups = result["removal_sets"]
        ks = {g["removal_set_id"] for g in groups}
        _must(coverage.keys() == set(RELATIONS) | {"policy_coverage"}
              and coverage["policy_coverage"] in ("complete", "incomplete")
              and all(type(coverage[key]) is int and 0 <= coverage[key] < 2**53 for key in RELATIONS)
              and coverage["requested"] == len(rows) and coverage["conclusive"] == len(positive)
              and coverage["unverified"] == len(unresolved)
              and groups and len(groups) == len(ks) and all(c[0] in ks for c in question_coords)
              and (result["materialized_variant_manifest_digest"] is None or
                   _sha(result["materialized_variant_manifest_digest"]))
              and result["counts"] == _counts(rows) and all(type(n) is int for n in result["counts"].values())
              and result["overall_status"] == _overall(result["counts"]))
        activation = result["activation_summary"]
        _must(activation.keys() == {"requirement_satisfied", "control_cells", "unobserved_sets"}
              and type(activation["requirement_satisfied"]) is bool and type(activation["control_cells"]) is int
              and 0 <= activation["control_cells"] < 2**53 and set(activation["unobserved_sets"]) <= ks)
        return True
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError):
        return False


def _selectors(request, workarounds):
    result = {}
    overrides = request["selectors"]
    _must(overrides.keys() <= workarounds.keys())
    for wid, item in workarounds.items():
        src = item["selectors"]
        kind = src["kind"]
        if kind == "env_vars":
            sides = {}
            for side in ("with", "without"):
                if wid in overrides:
                    _must(overrides[wid].keys() == {"with", "without"})
                    pairs = overrides[wid][side]
                else:
                    pairs = {key: {"op": "set", "value": v} for key, v in src[side + "_workaround"].items()}
                for op in pairs.values():
                    _must(op == {"op": "unset"} or op == {"op": "keep"} or
                          (op.keys() == {"op", "value"} and op["op"] == "set" and isinstance(op["value"], str)))
                sides[side] = {key: v for key, v in pairs.items() if v["op"] != "keep"}
            result[wid] = {"kind": kind, **sides}
        elif kind == "patch":
            result[wid] = {"kind": kind, "patch": {"path": src["without_patch_path"], "sha256": src["without_patch_sha256"]}}
        else:
            _must(kind == "entrypoints" and wid not in overrides)
            result[wid] = {"kind": kind, "with": src["with_entrypoint"], "without": src["without_entrypoint"]}
    return result


def _declared(plan, lock):
    request = plan["request"]
    _must(plan.keys() == {"schema", "baseline_context_digest", "request", "digest", "source_sha256"} | AUTHORITY.keys()
          and request.keys() == set("schema versions environments support_versions selectors property_scope "
                                    "declared_support_spec activation_requirement control_versions sentinels removal_sets".split())
          | AUTHORITY.keys() and _authority(plan) and _authority(request)
          and request["schema"] == plan["schema"] == PLAN
          and _digest({k: v for k, v in plan.items() if k not in ("digest", "source_sha256")}) == plan["digest"])
    ws = {w["id"]: w for w in lock["workarounds"]}
    ps = {p["id"]: p for p in lock["properties"]}
    es = {e["id"]: e for e in lock["environments"]}
    versions = sorted(pin["version"] for pin in lock["pinned_versions"])
    _must(all(len(rows) == len(index) for rows, index in (
        (lock["workarounds"], ws), (lock["properties"], ps), (lock["environments"], es),
    )) and len(set(versions)) == len(versions))
    for field in ("versions", "control_versions", "support_versions", "environments"):
        _must(request[field] == sorted(set(request[field])) and all(map(_text, request[field])))
    _must(set(request["control_versions"] + request["support_versions"]) <= set(versions)
          and set(request["environments"]) <= es.keys()
          and request["property_scope"] in ("protected_properties", "all_locked_properties")
          and request["activation_requirement"] in ("observe", "require_witness_on_supported_or_control"))
    selectors = _selectors(request, ws)
    baseline = _digest(["keelpin.baseline/1", {
        "selectors": {wid: s["with"] for wid, s in selectors.items() if s["kind"] == "env_vars"},
        "environment_vars": {name: meta.get("env_vars", {}) for name, meta in es.items()},
        "entrypoints": {wid: s["with"] for wid, s in selectors.items() if s["kind"] == "entrypoints"},
        "fixture_entrypoints": {pid: p["fixture"]["entrypoint"] for pid, p in ps.items()},
    }])
    _must(plan["baseline_context_digest"] == baseline)
    entries = {}
    relations = {key: [] for key in ("declared", "required", "requested", "controls", "sentinels", "required_but_unsupported")}
    sentinels = {s["property_id"]: s for s in request["sentinels"]}
    _must(len(sentinels) == len(request["sentinels"]) and sentinels.keys() <= ps.keys())
    for item in request["removal_sets"]:
        members, composition, ref = item["members"], item["composition"], item["without_snapshot"]
        _must(item.keys() == {"members", "label", "origin", "composition", "without_snapshot"}
              and members == sorted(set(members)) and set(members) <= ws.keys() and (members or ref)
              and composition.keys() <= {"patches", "property_entrypoints"}
              and (item["origin"] == "git_ref") == bool(ref) and (not ref or not composition))
        selected = {wid: selectors[wid] for wid in members}
        patches = ([s["patch"] for s in selected.values() if s["kind"] == "patch"] if not ref else [])
        recipe = {
            "selectors": selected, "patches": composition.get("patches", patches),
            "patch_order": "explicit" if "patches" in composition else "disjoint",
            "property_entrypoints": composition.get("property_entrypoints", {}), "without_snapshot": ref,
        }
        recipe_digest = _digest(["keelpin.removal-recipe/1", recipe])
        override_entries = recipe["property_entrypoints"]
        group_baseline = (_digest(["keelpin.group-baseline/1", baseline,
                                  {key: pair["with"] for key, pair in override_entries.items()}])
                          if override_entries else baseline)
        sid = _digest(["keelpin.removal-set/1", members, recipe_digest, group_baseline])
        _must(sid not in entries)
        entries[sid] = item, recipe, recipe_digest, group_baseline
        pids = ps.keys() if ref or request["property_scope"] == "all_locked_properties" else {
            pid for wid in members for pid in ws[wid]["protected_properties"]
        }
        for pid in pids:
            applicable = set(ps[pid]["environments"])
            _must(applicable <= es.keys())
            relations["declared"].extend([sid, eid, pid, v] for eid in applicable for v in versions)
            relations["required"].extend([sid, eid, pid, v] for eid in applicable for v in request["support_versions"])
            for eid in request["environments"]:
                if eid in applicable:
                    selected_coords = [[sid, eid, pid, v] for v in request["versions"]]
                    relations["requested"].extend(selected_coords)
                    relations["controls"].extend([sid, eid, pid, v] for v in request["control_versions"])
                    if pid in sentinels:
                        relations["sentinels"].extend(selected_coords)
                elif set(request["environments"]) != es.keys():
                    relations["required_but_unsupported"].extend([sid, eid, pid, v] for v in request["versions"])
    _must(entries)
    relations["requested"].extend(relations["required_but_unsupported"])
    relations["pinned"] = relations["declared"]
    excluded = set(map(tuple, relations["declared"])) - set(map(tuple, relations["requested"]))
    relations["excluded"] = list(map(list, excluded))
    return entries, {k: sorted(v) for k, v in relations.items()}, ws, es, ps


def _plain(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _interpret(value, comparison):
    mode = comparison["mode"]
    if mode == "exact_match":
        return _plain(value) == _plain(comparison["expected"]), value
    key = {"predicate": "satisfied", "equal_observation": "ok"}[mode]
    if not isinstance(value, dict) or type(value.get(key)) is not bool or "observed" not in value:
        return None, None
    return value[key], value["observed"]


def _classify(comparison, repeats):
    for history in repeats:
        if any(jcs_bytes(rep) != jcs_bytes(history[0]) for rep in history[1:]):
            return (STATUSES[2], "none", "observation_unstable"), [(None, None)] * 2
        raw = history[0]
        if raw["ok"] is not True and raw["error_kind"] != "runtime_exception":
            error = raw["error_kind"]
            return (STATUSES[2], "none", {"timeout": "fixture_timeout", "network_blocked": "network_blocked"}.get(
                error, "fixture_execution_error")), [(None, None)] * 2
    with_raw, without_raw = (h[0] for h in repeats)
    if with_raw["ok"] is not True:
        reason = "baseline_execution_error" if without_raw["ok"] is True else "both_sides_failed"
        return (STATUSES[2], "none", reason), [(None, None)] * 2
    with_state = _interpret(with_raw["value"], comparison)
    if with_state[0] is None:
        return (STATUSES[2], "none", "fixture_execution_error"), [(None, None)] * 2
    if without_raw["ok"] is not True:
        kind = "regression" if with_state[0] else "changed_while_unsatisfied"
        return (STATUSES[1], kind, "candidate_raised_exception"), [
            with_state, (False, {"exception_type": without_raw["error_type"], "message": None}),
        ]
    without_state = _interpret(without_raw["value"], comparison)
    states = with_state, without_state
    a, b = with_state[0], without_state[0]
    same = _plain(with_state[1]) == _plain(without_state[1])
    if a is None:
        return (STATUSES[2], "none", "fixture_execution_error"), [(None, None)] * 2
    if b is None:
        status = STATUSES[2], "none", "fixture_execution_error"
    elif a and b and same:
        status = STATUSES[0], "none", "property_preserved"
    elif a and b and comparison["mode"] == "predicate" and comparison.get("allow_observation_drift"):
        status = STATUSES[0], "none", "property_preserved_within_predicate"
    elif a and b:
        status = STATUSES[1], "behavioral_shift", ("observation_changed" if comparison["mode"] == "equal_observation"
                                                  else "observation_changed_while_predicate_held")
    elif a:
        status = STATUSES[1], "regression", "property_regressed"
    elif b:
        status = STATUSES[1], "improvement", "property_now_satisfied"
    elif same:
        status = STATUSES[2], "none", "baseline_not_demonstrated"
    else:
        status = STATUSES[1], "changed_while_unsatisfied", "observation_changed_baseline_unsatisfied"
    return status, states


def _check_external(raw, request, lock):
    external = load_strict_json(raw)
    default_versions = sorted(p["version"] for p in lock["pinned_versions"])
    _must(external.keys() <= request.keys())
    for key, expected in request.items():
        if key == "removal_sets":
            groups = []
            for item in external[key]:
                members = sorted(item["members"])
                groups.append({"members": members, "label": item.get("label", "+".join(members)),
                               "origin": item.get("origin", "requested"), "composition": item.get("composition", {}),
                               "without_snapshot": item.get("without_snapshot")})
            _must(sorted(map(jcs_bytes, groups)) == sorted(map(jcs_bytes, expected)))
            continue
        default = {
            "schema": PLAN, **AUTHORITY, "versions": sorted(external.get("support_versions", default_versions)),
            "support_versions": default_versions, "control_versions": [],
            "environments": sorted(e["id"] for e in lock["environments"]), "property_scope": "protected_properties",
            "selectors": {}, "declared_support_spec": None, "activation_requirement": "observe", "sentinels": [],
        }[key]
        value = external.get(key, default)
        if key in ("versions", "support_versions", "environments", "control_versions"):
            value = sorted(value)
        elif key == "sentinels":
            value = sorted(value, key=lambda row: row["property_id"])
        _must(jcs_bytes(value) == jcs_bytes(expected))


def _validate_report(report, lock, plan_bytes):
    _must(report["schema"] == "keelpin.delete-check/2" and report["mode"] == "delete-check"
          and lock["schema"] == "keelpin.lock/1" and report["owner_decision"] is None and report["action_authority"] == "none"
          and report["scope"]["quantifier"] == "tested_cases"
          and report["evidence_core_digest"] == _digest({
              k: v for k, v in report.items()
              if k not in {"evidence_core_digest", "verifier", "disposition", "execution_diagnostics"}
          }))
    plan = report["plan"]
    entries, relations, ws, es, ps = _declared(plan, lock)
    request, consumer, coverage = plan["request"], report["consumer"], report["coverage"]
    if plan["source_sha256"] is not None:
        _must(plan_bytes is not None and sha256_bytes(plan_bytes) == plan["source_sha256"])
        _check_external(plan_bytes, request, lock)
    else:
        _must(plan_bytes is None)
    for field, rows in relations.items():
        _must(coverage[field] == rows)
    protocol = report["execution_manifest"]
    expected_installer = {
        "python": "pip_verified_wheels/1",
        "node": "npm_verified_tarballs/1",
        "cargo": "cargo_verified_crates/1",
        "cli": "cli_pinned_binaries/1",
    }.get(lock["ecosystem"])
    _must(protocol["schema"] == "keelpin.observation-protocol/1"
          and expected_installer is not None
          and protocol["installer_protocol"] == expected_installer
          and _sha(protocol["runner_sha256"]) and type(protocol["repeats"]) is int and protocol["repeats"] > 0)
    execution_digest = _digest(protocol)
    _must((consumer["snapshot_kind"] == "directory_tree" and consumer["snapshot"] == consumer["snapshot_tree_sha256"]
           and not consumer["oracle_precedes_change"] and consumer["lock_source"] in ("working_tree", "external_file"))
          or (consumer["snapshot_kind"] == "git_commit"
              and re.fullmatch(r"git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}", consumer["snapshot"])
              and consumer["lock_source"] in ("base_commit", "external_file")))
    scope = report["scope"]
    _must(scope["declared_support_spec"] == request["declared_support_spec"] and
          scope["sampling_strategy"] == {"kind": "explicit_pins", "pins": sorted(p["version"] for p in lock["pinned_versions"]),
                                         "inventory_digest": None, "exhaustiveness": "not_established"}
          and scope["dependency"] == lock["dependency"]["name"]
          and (scope["ecosystem"], scope["package_manager"]) == (lock["ecosystem"], lock["package_manager"]))
    variants = {row["variant_id"]: row for row in report["variants"]}
    _must(len(variants) == len(report["variants"]) and list(variants) == sorted(variants))
    baseline, = [v for v in variants.values() if v["role"] == "with"]
    _must(baseline["variant_tree_sha256"] == consumer["snapshot_tree_sha256"]
          and baseline["effective_diff_sha256"] == _digest([]) and baseline["recipe_sha256"] is None
          and not baseline["changed_files"] and _sha(consumer["snapshot_tree_sha256"]))
    for variant in variants.values():
        _must(variant["role"] in ("with", "without")
              and variant["variant_id"] == _digest(["keelpin.variant-tree/1", {
                  k: v for k, v in variant.items() if k != "variant_id"
              }]) and _sha(variant["variant_tree_sha256"]) and _sha(variant["effective_diff_sha256"]))
    groups = {g["removal_set_id"]: g for g in report["removal_sets"]}
    _must(set(groups) == set(entries) and len(groups) == len(report["removal_sets"]))
    _must(set(variants) == {baseline["variant_id"], *(g["without_variant_id"] for g in groups.values() if g["without_variant_id"])})
    for sid, (item, recipe, recipe_hash, group_baseline) in entries.items():
        group = groups[sid]
        _must(all(group[key] == item[key] for key in ("label", "members", "origin"))
              and group["composition"]["recipe_sha256"] == recipe_hash
              and group["baseline_context_digest"] == group_baseline)
        variant = variants.get(group["without_variant_id"])
        if variant:
            _must(variant["role"] == "without" and variant["recipe_sha256"] == recipe_hash)
            if not (recipe["patches"] or recipe["without_snapshot"]):
                _must(variant["variant_tree_sha256"] == baseline["variant_tree_sha256"]
                      and variant["effective_diff_sha256"] == _digest([]) and not variant["changed_files"])
        else:
            _must(recipe["patches"] or recipe["without_snapshot"])
    _must(consumer["oracle_precedes_change"] is (
        any(item["without_snapshot"] for item, _, _, _ in entries.values())
        and all(groups[sid]["without_variant_id"] for sid, (item, _, _, _) in entries.items() if item["without_snapshot"])
    ))
    observations = {obs["observation_id"]: obs for obs in report["observations"]}
    _must(len(observations) == len(report["observations"]))
    used = set()
    physical = {}
    logical = {"requested": report["matrix"], "controls": report["activation_control_matrix"], "sentinels": report["sentinel_matrix"]}
    sentinel_by_pid = {r["property_id"]: r for r in request["sentinels"]}
    pins = {v["version"]: v for v in lock["pinned_versions"]}
    all_selectors = _selectors(request, ws)
    for field, rows in logical.items():
        _must(list(map(_coord, rows)) == relations[field])
        for row in rows:
            sid, eid, pid, version = _coord(row)
            sentinel = sentinel_by_pid[pid] if field == "sentinels" else None
            _must(row.keys() == MATRIX_FIELDS | ({"sentinel_matched"} if sentinel else set()))
            ids = [row["with_observation_ref"], row["without_observation_ref"]]
            if ids == [None, None]:
                _must(row["status"] == STATUSES[2] and row["change_kind"] == "none" and _text(row["reason"])
                      and not any(row[k] for k in ("with_attempted", "without_attempted", "with_observed", "without_observed"))
                      and all(row[k] is None for k in ("with_holds", "without_holds", "with_value", "without_value")))
            else:
                _must(all(map(_sha, ids)) and row["with_attempted"] is row["without_attempted"] is True)
                _must(_coord(row) not in relations["required_but_unsupported"])
                prop = ps[pid]
                repeats = []
                group = groups[sid]
                item, recipe, _, _ = entries[sid]
                selected_members = [] if item["without_snapshot"] else item["members"]
                pin = pins[version]
                target = next(x for x in pin["artifacts"] if x["environment"] == eid)
                closure = _dependency_closure(pin, target, es[eid], lock["dependency"]["name"])
                for side, oid in zip(("with", "without"), ids):
                    observed = observations[oid]
                    spec, history = observed["specification"], observed["repeats"]
                    entrypoint, env_digest = _side_specification(
                        lock, all_selectors, ws, selected_members, recipe, es[eid], prop, side, sentinel,
                    )
                    _must(len(history) == protocol["repeats"] and _digest(["keelpin.observation/1", spec, history]) == oid
                          and spec["variant_id"] == (baseline["variant_id"] if side == "with" else group["without_variant_id"])
                          and [spec["environment"], spec["property_id"], spec["version"]] == [eid, pid, version]
                          and spec["protocol_sha256"] == execution_digest and spec["fixture_sha256"] == prop["fixture"]["sha256"]
                          and spec["inputs_sha256"] == _digest(prop["inputs"]) and spec["target_sha256"] == target["sha256"]
                          and spec["environment_sha256"] == env_digest and spec["closure_sha256"] == closure
                          and spec["entrypoint"] == entrypoint
                          and all((r.get("ok") is True and r.keys() == {"ok", "value"})
                                  or (r.get("ok") is False and r.keys() == {"ok", "error_kind"}
                                      and r["error_kind"] in ("timeout", "fixture_load_error", "fixture_execution_error",
                                                             "non_canonical_output", "network_blocked"))
                                  or (r.get("ok") is False and r.keys() == {"ok", "error_kind", "error_type"}
                                      and r["error_kind"] == "runtime_exception"
                                      and _text(r["error_type"]) and r["error_type"].isidentifier()
                                      and len(r["error_type"]) <= 120) for r in history)
                          )
                    tree = variants[spec["variant_id"]]["variant_tree_sha256"]
                    key = jcs_bytes([tree, {k: v for k, v in spec.items() if k != "variant_id"}])
                    _must(jcs_bytes(history) == physical.setdefault(key, jcs_bytes(history)))
                    used.add(oid)
                    repeats.append(history)
                comparison = prop["comparison"] if sentinel is None else {
                    "mode": "exact_match", "expected": sentinel["expected_with"],
                }
                status, states = _classify(comparison, repeats)
                _must(status == (row["status"], row["change_kind"], row["reason"]))
                for side, (holds, value) in zip(("with", "without"), states):
                    _must(row[side + "_holds"] is holds and row[side + "_observed"] is (holds is not None)
                          and jcs_bytes(row[side + "_value"]) == jcs_bytes(value))
            if sentinel:
                _must(row["sentinel_matched"] is (row["with_holds"] is True and row["without_observed"]
                      and jcs_bytes(row["without_value"]) == jcs_bytes(sentinel["expected_without"])))
    _must(used == set(observations)
          and len(physical) * protocol["repeats"] == report["execution_diagnostics"]["physical_invocations"])
    return entries, groups, logical, relations, es, ps


def _derive(report, lock, validated):
    entries, groups, matrices, relations, es, props = validated
    coverage, plan = report["coverage"], report["plan"]
    consumer, scope = report["consumer"], report["scope"]
    request = plan["request"]
    matrix, controls, sentinels = (matrices[key] for key in ("requested", "controls", "sentinels"))
    verified = [r for r in matrix if r["status"] != STATUSES[2]]
    unverified = [r for r in matrix if r["status"] == STATUSES[2]]
    executed = [_coord(r) for r in matrix if r["with_attempted"] and r["without_attempted"]]
    conclusive = list(map(_coord, verified))
    missing = list(map(list, sorted(set(map(tuple, relations["required"])) - set(map(tuple, conclusive)))))
    policy_coverage = "complete" if conclusive and not missing and not relations["required_but_unsupported"] else "incomplete"
    census = dict(relations, executed=executed, conclusive=conclusive, unverified=list(map(_coord, unverified)), required_missing=missing)
    _must(all(coverage[k] == val for k, val in census.items()) and coverage["policy_coverage"] == policy_coverage
          and coverage["counts"] == {key: len(census[key]) for key in RELATIONS})
    summaries, expected_drafts = [], []
    for sid, group in groups.items():
        item, recipe, _, _ = entries[sid]
        rows = [r for r in matrix if r["removal_set_id"] == sid]
        checks = [r for r in controls if r["removal_set_id"] == sid]
        probes = [r for r in sentinels if r["removal_set_id"] == sid]
        effects = [r for r in rows if r["with_observed"] and r["without_observed"]
                   and (r["with_holds"] != r["without_holds"] or jcs_bytes(r["with_value"]) != jcs_bytes(r["without_value"]))]
        control_ok = [r for r in checks if r["with_holds"] is True and r["without_holds"] is False
                      and r["status"] == STATUSES[1]]
        sentinel_ok = [r for r in probes if r["sentinel_matched"]]
        control_failed = bool(request["control_versions"]) and (not checks or len(checks) != len(control_ok))
        materialized = bool(group["without_variant_id"])
        require_activation = request["activation_requirement"] != "observe"
        witnessed = bool(effects or control_ok or sentinel_ok)
        passing_policy = not control_failed and (not require_activation or witnessed)
        assessed = ("selector_not_materialized" if not materialized else "control_expectation_failed" if control_failed else
                    "witnessed_by_output_diff" if effects else "witnessed_by_control_pin" if control_ok else
                    "witnessed_by_fixture_sentinel" if sentinel_ok else "unobserved_activation")
        status = _overall(_counts(rows))
        eligible = (status == STATUSES[0] and materialized and passing_policy and bool(item["members"])
                    and not item["without_snapshot"] and not any(c[0] == sid for c in missing)
                    and not any(r["reason"] == "skipped_fail_fast" for r in checks + probes))
        removal = ("not_supported" if status == STATUSES[1] else "not_established" if status == STATUSES[2] else
                   "supported_on_tested_matrix" if witnessed and passing_policy else "preserved_activation_unobserved")
        expected_activation = {
            "materialization": "verified" if materialized else "unverified",
            "delivery": "verified" if any(c[0] == sid for c in executed) else "unverified",
            "attribution": "single" if len(item["members"]) == 1 else "joint_only",
            "assessment": assessed, "policy_satisfied": passing_policy,
            "observations": [{"kind": reason, "coordinate": _coord(r)} for reason, source in (
                ("output_difference", effects), ("positive_control", control_ok), ("fixture_sentinel", sentinel_ok),
            ) for r in source],
        }
        witnesses = [{
            "version": r["version"], "environment": r["environment"], "property_id": r["property_id"],
            "inputs": props[r["property_id"]]["inputs"], "with_observed": r["with_value"],
            "without_observed": r["without_value"], "reason": r["reason"],
        } for r in rows if r["status"] == STATUSES[1]]
        _must(jcs_bytes(group["activation"]) == jcs_bytes(expected_activation) and group["status"] == status
              and group["preserved_on_tested_matrix"] is (status == STATUSES[0]) and group["counts"] == _counts(rows)
              and group["draft_eligible"] is eligible and group["removal_assessment"] == removal
              and jcs_bytes(group["blocking_witnesses"]) == jcs_bytes(witnesses))
        summaries.append((sid, assessed, passing_policy, materialized))
        if eligible:
            draft = dict(lock, workarounds=[w for w in lock["workarounds"] if w["id"] not in item["members"]])
            expected_drafts.append({
                "removal_set_id": sid, "basis_lock_sha256": consumer["lock_sha256"], "basis_snapshot": consumer["snapshot"],
                "without_variant_id": group["without_variant_id"], "relationship": "alternative",
                "draft_lock_sha256": _digest(draft), "draft": draft, **AUTHORITY,
            })
    _must(jcs_bytes(expected_drafts) == jcs_bytes(report["proposed_lock_drafts"]))
    assessment = {
        "requirement_satisfied": all(s[2] for s in summaries), "control_cells": len(controls),
        "unobserved_sets": sorted(s[0] for s in summaries if s[1] == "unobserved_activation"),
    }
    counts = _counts(matrix)
    overall = _overall(counts)
    check = (STATUSES[2] if overall == STATUSES[0] and (policy_coverage != "complete"
             or not assessment["requirement_satisfied"]) else overall)
    summary = report["summary"]
    _must(summary["overall_status"] == overall and summary["check_status"] == check
          and summary["counts"] == counts and summary["total_cells"] == len(matrix))
    skipped = [r for rows in matrices.values() for r in rows if r["reason"] == "skipped_fail_fast"]
    _must(report["completion_state"] == ("partial" if skipped else "completed")
          and (not skipped or overall == STATUSES[1]))
    plan_id = _digest(["keelpin.plan-identity/1", plan["baseline_context_digest"], sorted(entries),
                       {k: v for k, v in request.items() if k != "removal_sets"}])
    policy_id = _digest(["keelpin.support-policy/1", request["support_versions"], request["property_scope"]])
    scope_id = _digest(["keelpin.coverage-plan/1", relations["declared"], relations["required"], relations["requested"],
                        relations["excluded"], relations["required_but_unsupported"], scope["declared_support_spec"],
                        scope["sampling_strategy"]])
    pins = {item["version"]: item for item in lock["pinned_versions"]}
    coords = []
    for sid, eid, pid, version in relations["requested"]:
        prop = props[pid]
        pair = _digest(["keelpin.variant-pair/1", entries[sid][2], entries[sid][3], prop["fixture"],
                        es[eid], pins.get(version)])
        coords.append(jcs_bytes([sid, eid, pid, version, pair, _digest(prop["comparison"]), _digest(prop["inputs"])]).decode("utf-8"))
    question = ["keelpin.matrix-obligation/2", "delete-check", consumer["snapshot"], consumer["snapshot_tree_sha256"],
                consumer["lock_sha256"], policy_id, plan_id, scope_id, _digest(request["activation_requirement"]),
                _digest([relations["controls"], relations["sentinels"], request["sentinels"]]),
                _digest(report["execution_manifest"]), sorted(set(coords))]
    return {
        "mode": "delete-check", "predicate": PREDICATE, "ecosystem": lock["ecosystem"],
        "package_manager": lock["package_manager"], "dependency": lock["dependency"]["name"],
        "plan_identity": plan_id, "matrix_obligation": _versioned_hash(question), "obligation_spec": question,
        "materialized_variant_manifest_digest": _digest(report["variants"]) if all(s[3] for s in summaries) else None,
        "coverage": {**coverage["counts"], "policy_coverage": policy_coverage},
        "removal_sets": report["removal_sets"], "activation_summary": assessment,
        "verified_cells": verified, "unverified_cells": unverified, "counts": counts, "overall_status": overall,
        "check_status": check, "completion_state": report["completion_state"],
        "material_limits": report["limitations"], **AUTHORITY,
    }


def native_problem(body, artifacts):
    try:
        _must(valid_body(body))
        for item in body["native"]:
            _must(sha256_bytes(artifacts[item["role"]]) == item["digest"])
        source = artifacts.get("plan")
        report, lock = (load_strict_json(artifacts[key]) for key in ("report", "lock"))
        derived = _derive(report, lock, _validate_report(report, lock, source))
        _must(body["subject"]["snapshot"] == report["consumer"]["snapshot"]
              and body["subject"]["scope"]["environment"] == ", ".join(report["plan"]["request"]["environments"])
              and body["context"]["policy"] == report["consumer"]["lock_sha256"] == sha256_bytes(artifacts["lock"])
              and body["context"]["execution"] == _digest(report["execution_manifest"])
              and body["limitations"] == report["limitations"] and jcs_bytes(derived) == jcs_bytes(body["result"]))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError, StopIteration):
        return "keelpin_native_projection_mismatch"
    return None


def vote(body):
    result = body["result"]
    if result["overall_status"] == STATUSES[1]:
        state = "keelpin_behavior_modified"
    elif result["completion_state"] != "completed":
        state = "keelpin_incomplete"
    elif result["unverified_cells"]:
        state = "keelpin_not_verified"
    elif result["coverage"]["policy_coverage"] != "complete":
        state = "keelpin_scope_incomplete"
    elif result["materialized_variant_manifest_digest"] is None:
        state = "keelpin_variant_unconfirmed"
    elif not result["activation_summary"]["requirement_satisfied"]:
        state = "keelpin_activation_unconfirmed"
    else:
        state = "supports" if result["check_status"] == STATUSES[0] else "keelpin_not_verified"
    return _versioned_hash(result["obligation_spec"]), state
