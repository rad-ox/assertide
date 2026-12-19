"""Two-column evidence cards ('Puoi dichiarare' / 'Per dichiarare di più manca')."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .adapters import _read_regular_bytes
from .adapters.git_ci import _parse_junit
from .jcs import load_strict_json, sha256_bytes


def _safe(value: str) -> str:
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in value)


def _cell_escape(value: str) -> str:
    return _safe(value).replace("|", "\\|").replace("\n", " ")


def _short_id(value: str) -> str:
    prefix, _, digest = value.rpartition(":")
    return f"{prefix}:{digest[:12]}…" if prefix else value


def _load_optional_plan(plan_path: Path | None) -> dict[str, Any] | None:
    if plan_path is None:
        return None
    raw = _read_regular_bytes(plan_path)
    doc = load_strict_json(raw)
    if not isinstance(doc, dict):
        raise ValueError("plan must be a JSON object")
    if "body" in doc and isinstance(doc["body"], dict):
        doc = doc["body"]
    if doc.get("schema") == "evidence/1" and doc.get("profile") == "ci.execution_plan@1":
        res = doc.get("result")
        if not isinstance(res, dict):
            raise ValueError("invalid ci.execution_plan@1 result")
        return {
            "plan_id": str(res.get("plan_id") or plan_path.name),
            "expected_cases": list(res.get("expected_cases") or ()),
            "expected_groups": list(res.get("expected_groups") or ()),
            "authorized_exclusions": {
                item["case_id"]: item["reason"]
                for item in (res.get("authorized_exclusions") or ())
                if isinstance(item, dict) and "case_id" in item and "reason" in item
            },
            "digest": sha256_bytes(raw),
        }
    expected_cases = doc.get("expected_cases")
    expected_groups = doc.get("expected_groups")
    if not isinstance(expected_cases, list) and not isinstance(expected_groups, list):
        raise ValueError("plan JSON must contain expected_cases or expected_groups")
    exclusions = {}
    for item in (doc.get("authorized_exclusions") or ()):
        if isinstance(item, dict) and isinstance(item.get("case_id"), str) and isinstance(item.get("reason"), str):
            exclusions[item["case_id"]] = item["reason"]
    return {
        "plan_id": str(doc.get("plan_id") or plan_path.name),
        "expected_cases": [str(x) for x in (expected_cases or ())],
        "expected_groups": [str(x) for x in (expected_groups or ())],
        "authorized_exclusions": exclusions,
        "digest": sha256_bytes(raw),
    }


def build_junit_card(
    junit_path: Path,
    *,
    snapshot: str | None = None,
    origins: list[str] | None = None,
    valid_until: str | None = None,
    plan_path: Path | None = None,
    evidence_url: str | None = None,
    subject: str | None = None,
    domain: str | None = None,
    environment: str | None = None,
) -> dict[str, Any]:
    """Generate a two-column advisory claim card directly from a JUnit XML report."""
    raw = _read_regular_bytes(junit_path)
    artifact_digest = sha256_bytes(raw)
    _, res, limitations = _parse_junit(raw, obligation="suite_tests", profile_version=2)
    plan = _load_optional_plan(plan_path)

    collected = res["collected"]
    executed = res["executed"]
    passed = res["passed"]
    failed = res["failed"]
    skipped = res["skipped"]
    flaky = res["flaky"]
    unknown = res["unknown"]
    outcome = res["outcome"]

    terminal_ids = set(res["passed_case_ids"]) | set(res["failed_case_ids"]) | set(res["skipped_case_ids"])
    for att in res["attempts"]:
        label = f"{att['classname']}::{att['name']}" if att["classname"] else att["name"]
        terminal_ids.add(label)

    missing_plan_cases: list[str] = []
    if plan is not None:
        for cid in plan["expected_cases"]:
            if cid not in terminal_ids and cid not in plan["authorized_exclusions"]:
                missing_plan_cases.append(cid)

    origin_list = sorted(set(origins or ()))
    origin_label = ", ".join(origin_list) if origin_list else "non dichiarata (input locale)"
    snapshot_label = _short_id(snapshot) if snapshot else "commit non fissato"
    expiry_label = valid_until if valid_until else "non fissata (solo fotografia puntuale)"
    evidence_ref = evidence_url if evidence_url else f"{junit_path.name} ({_short_id(artifact_digest)})"

    can_claim: list[str] = []
    missing_for_more: list[str] = []

    if outcome == "fail":
        can_claim.append(
            f"Nessuna dichiarazione di suite verde: {failed} caso/i fallito/i su {executed} eseguiti ({collected} raccolti)."
        )
        missing_for_more.append(f"Correzione e riesecuzione verde dei {failed} caso/i fallito/i.")
    elif outcome == "empty":
        can_claim.append("Nessuna dichiarazione di esecuzione: 0 casi raccolti/eseguiti (suite vuota).")
        missing_for_more.append("Almeno un caso eseguito e superato con esito positivo esplicito.")
    else:
        commit_part = f"su questo commit ({snapshot_label})" if snapshot else "nel report JUnit locale"
        if outcome == "pass":
            can_claim.append(f"{executed} casi eseguiti ({passed} superati) {commit_part}.")
        else:
            can_claim.append(
                f"{executed} casi eseguiti ({passed} superati, esito parziale) {commit_part}."
            )
        if skipped > 0:
            can_claim.append(f"{skipped} caso/i saltato/i non eseguiti (non coperti dal pass).")
            missing_for_more.append(f"Esecuzione o esclusione autorizzata per i {skipped} caso/i saltato/i.")
        if flaky > 0:
            can_claim.append(f"{flaky} caso/i flaky/ritentati (non conteggiati come pass puliti).")
            missing_for_more.append(f"Stabilizzazione o policy esplicita (retry_policy) per i {flaky} caso/i flaky.")
        if unknown > 0:
            can_claim.append(f"{unknown} caso/i con esito sconosciuto o anonimo.")
            missing_for_more.append(f"Nome e stato esplicito per i {unknown} caso/i sconosciuti/anonimi.")

    if plan is None:
        missing_for_more.append("Il piano dei casi attesi (ci.execution_plan@1) per dichiarare completa la suite.")
    elif missing_plan_cases:
        listed = ", ".join(missing_plan_cases[:3]) + (
            f" (+{len(missing_plan_cases) - 3})" if len(missing_plan_cases) > 3 else ""
        )
        missing_for_more.append(f"Esito terminale per {len(missing_plan_cases)} caso/i del piano atteso: {listed}.")
    else:
        can_claim.append(f"Tutti i {len(plan['expected_cases'])} casi attesi dal piano ({plan['plan_id']}) hanno esito terminale.")

    can_claim.append("Perimetro limitato ai soli casi testati (tested_cases), in sola modalità locale advisory non firmata.")

    missing_for_more.append("Firma OpenSSH verificata contro una trust policy esterna (receipt autenticato).")
    if not snapshot:
        missing_for_more.append("Pin immutabile del commit Git (--snapshot / --git-head).")
    if len(origin_list) < 2:
        missing_for_more.append("Una seconda origine indipendente per eliminare il singolo punto di guasto (SPOF).")
    if not valid_until:
        missing_for_more.append("Orizzonte di scadenza esplicito (--valid-until) o shift audit per validità temporale.")
    missing_for_more.append("Mandato esterno del proprietario per qualsiasi rilascio o deploy (action_authority: none).")

    # Copy-pasteable release notes sentence.
    if outcome == "fail":
        lead = f"Suite NON verde su questo commit ({snapshot_label}): {failed} caso/i fallito/i su {executed} eseguiti"
        gap_clause = f"per dichiarare passata la suite manca la risoluzione dei {failed} fallimenti"
    elif outcome == "empty":
        lead = f"0 casi eseguiti su questo commit ({snapshot_label})"
        gap_clause = "per dichiarare testata la modifica manca almeno un caso eseguito e superato"
    elif plan is None:
        detail = "" if outcome == "pass" else f" ({passed} superati, {skipped} saltati, {flaky} flaky, {unknown} sconosciuti)"
        lead = f"{executed} casi eseguiti{detail} su questo commit ({snapshot_label})"
        gap_clause = "per dichiarare completa la suite manca il piano dei casi attesi"
    elif missing_plan_cases:
        lead = f"{executed} casi eseguiti ({passed} superati) su questo commit ({snapshot_label})"
        gap_clause = f"per dichiarare completa la suite mancano {len(missing_plan_cases)} casi del piano atteso"
    else:
        lead = f"{executed} casi eseguiti ({passed} superati, piano {plan['plan_id']} coperto) su questo commit ({snapshot_label})"
        gap_clause = "per promuovere la prova da advisory locale manca la firma OpenSSH su trust policy esterna"

    release_notes_sentence = (
        f"{lead}; {gap_clause}. "
        f"Prove: {evidence_ref} · Origine: {origin_label} · Scadenza: {expiry_label} · action_authority: none."
    )

    return {
        "kind": "junit_card",
        "advisory": True,
        "owner_decision": None,
        "action_authority": "none",
        "subject": subject,
        "domain": domain,
        "environment": environment,
        "snapshot": snapshot,
        "junit_path": str(junit_path),
        "artifact_digest": artifact_digest,
        "junit_outcome": outcome,
        "counts": {
            "collected": collected, "executed": executed, "passed": passed,
            "failed": failed, "skipped": skipped, "flaky": flaky, "unknown": unknown,
        },
        "plan_status": (
            "not_provided" if plan is None
            else ("incomplete" if missing_plan_cases else "complete")
        ),
        "missing_plan_cases": missing_plan_cases,
        "can_claim": can_claim,
        "missing_for_more": missing_for_more,
        "release_notes_sentence": release_notes_sentence,
        "evidence_refs": [evidence_ref],
        "origins": origin_list,
        "expiry_horizon": expiry_label,
        "limitations": limitations,
    }


def build_review_card(result: dict[str, Any]) -> dict[str, Any]:
    """Build the two-column 'Puoi dichiarare / Per dichiarare di più manca' card from a review report."""
    decision = result["decision"]
    subject = result["claim_subject"]
    scope = subject["scope"]
    verdict = result["verdict"]
    verdict_id = result["verdict_id"]
    supports = list(result.get("supports") or ())
    origins = list(verdict.get("origins") or ())
    open_obs = list(result.get("open_obligations") or ())
    plan_comp = result.get("plan_completeness") or {"status": "not_provided"}
    stable_until = result.get("stable_until")
    review_by = result.get("review_by")
    expiry_horizon = stable_until or review_by or "nessuna scadenza fissata (valido al solo as_of)"
    snapshot_label = _short_id(subject["snapshot"])
    verified_alts = result.get("verified_alternatives") or []
    first_gap = result.get("first_gap")

    can_claim: list[str] = []
    missing_for_more: list[str] = []

    if decision == "allow":
        can_claim.append(
            f"Dichiarazione verificata (ALLOW, certificato verificato): {result['narrowed_claim']}"
        )
        can_claim.append(
            f"Perimetro esatto: {scope['domain']} / {scope['environment']} / {scope['quantifier']} "
            f"su {subject['id']}@{snapshot_label}."
        )
        if plan_comp.get("status") == "not_provided":
            missing_for_more.append("Il piano dei casi attesi (ci.execution_plan@1) per dichiarare completa la suite.")
        elif plan_comp.get("status") == "complete_unanchored":
            missing_for_more.append("Ancoraggio esterno (anchor_ref) del piano di esecuzione.")
        if scope["quantifier"] != "universal":
            missing_for_more.append(
                f"Prove specifiche di ambito più ampio per estendere oltre '{scope['quantifier']}' o '{scope['environment']}'."
            )
        if result.get("critical_origins"):
            missing_for_more.append(
                f"Un'origine indipendente aggiuntiva per rimuovere il SPOF ({', '.join(result['critical_origins'])})."
            )
        if not stable_until:
            missing_for_more.append("TTL / shift audit esplicito per monitorare la tenuta nel tempo.")
        missing_for_more.append("Mandato esterno del proprietario per azioni operative (action_authority: none).")
    elif decision == "deny":
        can_claim.append(
            f"Dichiarazione REFUTATA (DENY) su {subject['id']}@{snapshot_label}: nessuna affermazione positiva ammissibile."
        )
        if isinstance(first_gap, dict) and first_gap.get("summary"):
            missing_for_more.append(f"Risoluzione del blocco principale: {first_gap['summary']}.")
        for ob in open_obs:
            missing_for_more.append(f"Evidenza verde e autenticata per l'obbligo aperto: {ob}.")
        missing_for_more.append("Riesecuzione completa senza controprove sul commit corrente.")
    else:
        if verified_alts:
            can_claim.append(f"Solo ambito più ristretto verificato (ALLOW): {verified_alts[0]['sentence']}.")
        else:
            can_claim.append(
                f"Dichiarazione sospesa (DEFER) su {subject['id']}@{snapshot_label}: nessuna affermazione positiva ammissibile per il claim richiesto."
            )
        if isinstance(first_gap, dict) and first_gap.get("summary"):
            missing_for_more.append(f"Primo gap bloccante: {first_gap['summary']}.")
        for ob in open_obs:
            missing_for_more.append(f"Evidenza autenticata in-scope per l'obbligo aperto: {ob}.")
        if plan_comp.get("status") == "not_provided":
            missing_for_more.append("Il piano dei casi attesi (ci.execution_plan@1) per dichiarare completa la suite.")
        elif plan_comp.get("status") == "incomplete":
            if plan_comp.get("missing_cases"):
                missing_for_more.append(
                    f"Casi del piano senza esito terminale: {', '.join(plan_comp['missing_cases'][:5])}."
                )
            if plan_comp.get("missing_expected_groups"):
                missing_for_more.append(
                    f"Gruppi del piano non eseguiti: {', '.join(plan_comp['missing_expected_groups'][:5])}."
                )
        if result.get("advisory"):
            missing_for_more.append(
                f"Autenticazione/firma per {len(result['advisory'])} receipt attualmente solo advisory."
            )
        missing_for_more.append("Mandato esterno del proprietario per azioni operative (action_authority: none).")

    origin_label = ", ".join(origins) if origins else "nessuna origine ammessa"
    evidence_refs = [f"verdict:{_short_id(verdict_id)}", *(_short_id(rid) for rid in supports[:3])]
    if len(supports) > 3:
        evidence_refs.append(f"+{len(supports) - 3} altri")

    if decision == "allow":
        gap_part = (
            "per dichiarare completa la suite manca il piano dei casi attesi"
            if plan_comp.get("status") == "not_provided"
            else f"ambito limitato a {scope['environment']}/{scope['quantifier']} (richiede mandato esterno per il rilascio)"
        )
        lead = (
            f"Verdetto ALLOW verificato ({result['predicate']}) su {subject['id']}@{snapshot_label} "
            f"[{scope['domain']}/{scope['environment']}/{scope['quantifier']}]"
        )
    elif decision == "deny":
        lead = f"Verdetto DENY su {subject['id']}@{snapshot_label} ({result['predicate']})"
        gap_part = (
            first_gap["summary"] if isinstance(first_gap, dict) and first_gap.get("summary")
            else "presenti controprove bloccanti"
        )
    else:
        lead = (
            f"Verdetto DEFER su {subject['id']}@{snapshot_label}"
            + (f" (ambito ristretto verificato: {verified_alts[0]['sentence']})" if verified_alts else "")
        )
        gap_part = (
            f"manca: {first_gap['summary']}" if isinstance(first_gap, dict) and first_gap.get("summary")
            else "mancano prove autenticate per chiudere gli obblighi richiesti"
        )

    release_notes_sentence = (
        f"{lead}; {gap_part}. "
        f"Prove: {', '.join(evidence_refs)} · Origine: {origin_label} · "
        f"Scadenza: {expiry_horizon} · action_authority: none."
    )

    return {
        "kind": "review_card",
        "decision": decision,
        "verdict_id": verdict_id,
        "certificate_verified": result.get("certificate_verified"),
        "owner_decision": None,
        "action_authority": "none",
        "can_claim": can_claim,
        "missing_for_more": missing_for_more,
        "release_notes_sentence": release_notes_sentence,
        "evidence_refs": evidence_refs,
        "origins": origins,
        "expiry_horizon": expiry_horizon,
    }


def render_card_markdown(card: dict[str, Any]) -> str:
    """Render a two-column Markdown table + copy-pasteable release notes sentence."""
    left = card["can_claim"]
    right = card["missing_for_more"]
    rows = max(len(left), len(right))
    lines = [
        "### Assertide — Scheda Prove",
        "",
        "| Puoi dichiarare | Per dichiarare di più manca |",
        "|---|---|",
    ]
    for idx in range(rows):
        l_txt = _cell_escape(left[idx]) if idx < len(left) else ""
        r_txt = _cell_escape(right[idx]) if idx < len(right) else ""
        lines.append(f"| {l_txt} | {r_txt} |")
    lines.extend([
        "",
        "**Frase copiabile per le release notes:**",
        "",
        f"> {_safe(card['release_notes_sentence'])}",
        "",
        f"- **Prove:** {_safe(', '.join(card['evidence_refs']))}",
        f"- **Origine:** {_safe(', '.join(card['origins']) if card['origins'] else 'non dichiarata')}",
        f"- **Orizzonte di scadenza:** {_safe(card['expiry_horizon'])}",
        "- **Autorità operativa:** `action_authority: none` (`owner_decision: null`)",
    ])
    return "\n".join(lines)


def render_card_text(card: dict[str, Any]) -> str:
    """Render a plain-text two-section summary + release notes sentence."""
    lines = ["ASSERTIDE · SCHEDA PROVE", "", "Puoi dichiarare:"]
    lines.extend(f"  - {_safe(item)}" for item in card["can_claim"])
    lines.append("")
    lines.append("Per dichiarare di più manca:")
    lines.extend(f"  - {_safe(item)}" for item in card["missing_for_more"])
    lines.extend([
        "",
        "Frase copiabile per le release notes:",
        f"  {_safe(card['release_notes_sentence'])}",
        "",
        f"Prove: {_safe(', '.join(card['evidence_refs']))}",
        f"Origine: {_safe(', '.join(card['origins']) if card['origins'] else 'non dichiarata')}",
        f"Orizzonte di scadenza: {_safe(card['expiry_horizon'])}",
        "action_authority: none · owner_decision: null",
    ])
    return "\n".join(lines)
