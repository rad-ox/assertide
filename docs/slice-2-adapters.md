# Slice 2 — Conformità degli adapter

`assertide/adapters/{__init__,git_ci,drift,countergreen}.py` acquisiscono evidenze native in sola lettura. `assertide/graph.py` valuta applicabilità, conflitti e riesame delle decisioni dipendenti senza riscrivere il ledger. `assertide/cli.py` collega il flusso tramite `ingest` e `handoff`; nessun verdetto o handoff conferisce autorità operativa.

## Prova d’uscita e cut line (§4 della roadmap)

> **Prova d'uscita:** replay paritario dei vettori nativi, percorso positivo con solo Git/CI, input legacy/non autenticato in `advisory`, replay obsoleto respinto e conflitto pertinente propagato a un verdetto dipendente. Mostrare l'handoff con limiti e obblighi aperti, separato da gate e permessi aziendali.
>
> **Cut line:** solo shadow mode, report in sola lettura; adapter opzionali, disattivabili senza modificare gate, branch protection o digest nativi. Nessuna importazione da checkout fratelli.

- [x] Parità sui [vettori sintetici](../evals/vectors/slice2_composite/): digest dei byte originali, JUnit e CI JSON, stati e waiver DRIFT, metadati Countergreen. Le tre coppie statiche hanno restituito `ok: true` (exit 0) con il verificatore reale `cg_verify.py`. Lo stub verifica argomenti e legami tra i file, non la semantica nativa.
- [x] Solo Git/CI, senza `.drift/` o binari dei produttori nel percorso di ricerca: JUnit firmato 12/12 → `allow`, 11/12 → `deny`; dichiarazioni DTD respinte. Gli input legacy/non autenticati restano `advisory` e non sostengono il claim; senza verificatore nativo, vale anche per il chiamante diretto.
- [x] DEBT, WARRANTY, LINEAGE e APPEAL nel dossier: servono due origini distinte; replay obsoleto e parziale non bloccano HEAD. Un gap pertinente al `task_completed` porta il riesame da `allow` a `defer`/`contested`, segnala `dec-enable-rollout` e lascia intatto il prefisso del ledger. Controevidenza da un altro dominio non blocca.
- [x] Il `gap_witness` non blocca né confuta `tests_passed` su HEAD nemmeno quando referenzia direttamente la receipt CI (`countergreen_gap_witness_noted`), mentre contesta correttamente `task_completed` e `fix_verified_for_scope` (`countergreen_gap_witness_conflict`).
- [x] Handoff `text`, `md` e `json`: `action_authority: none`, separazione da gate e permessi, obbligo aperto sotto una policy distinta che lo richiede, limiti e riesame esterno. Markdown senza tag HTML grezzi nel caso provato; JSON identico per `PYTHONHASHSEED=1,2,3`, senza scritture negli input o nel ledger.
- [x] Disattivazione via opzione DRIFT e variabile d’ambiente Countergreen: exit 3 con codice stabile `adapter_disabled`, nessuna modifica dei byte nativi né creazione di output o ledger, Git/CI ancora utilizzabile.
- [x] Nessun import da checkout fratelli nella scansione AST del pacchetto. Nessun marcatore di chiave privata nella scansione dei file regolari del repository; le chiavi Ed25519 utilizzate per firmare esistono solo in directory temporanee e la policy statica contiene solo chiavi pubbliche.

**Nota DRIFT 0.14.1.** Il produttore non emette `ok: true` se un caso richiesto in `results` è `missing`; un caso esente figura in `exempt` e non ha una riga di prova. Il vettore multi-contratto segue questa forma nativa. Un input incoerente derivato in directory temporanea verifica separatamente che `green` non promuova `missing`. La forma DRIFT è stata confrontata con il sorgente 0.14.1; il binario DRIFT non è stato eseguito.

## Risultati locali

Comandi dalla radice con `PYTHONDONTWRITEBYTECODE=1`, Python 3.14.10 e OpenSSH:

| Comando | Esito |
|---|---|
| `python3 -m unittest discover -s tests -p "test_slice2_adapters.py" -v` | Exit 0: **19/19** test superati, 0 failure, 0 errori, 0 skip |
| `python3 -m unittest discover -s tests -p "test_slice1_conformance.py" -v` | Exit 0: **22/22** test superati, 0 failure, 0 errori, 0 skip; incluse le verifiche di import e chiavi |
| `python3 -m unittest discover -s evals/smoke -p "smoke_test.py" -v` | Exit 0: **23/23** test superati, 0 failure, 0 errori, 0 skip |
| `python3 evals/run_spike_bench.py --dry-run` | Exit 0: `freeze_verified: true`, `executed: false`; nessun braccio eseguito |

Tutti i **64/64** test locali (Slice 0 + Slice 1 + Slice 2) risultano verdi, con **0 falsi sigilli**, **0 importazioni da checkout fratelli** e **0 chiavi private** nel repository. La cut line di Slice 2 resta rispettata: sola lettura in shadow mode, nessun gate operativo o modifica a branch protection e `action_authority: "none"`.
