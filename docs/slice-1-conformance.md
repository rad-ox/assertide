# Slice 1 — Conformità locale

**Esito: conforme.** La suite Slice 1 esegue **22/22** test passati (`0` fallimenti,
`0` errori, `0` saltati), con **0/7 falsi sigilli** nei vettori `sshsig`,
propagazione transitiva completa `chiave → receipt → verdetto → decisione`,
salvataggio tramite supporto alternativo e storico immutabile byte-per-byte.

## Superficie e corpus

Verificati `assertide/{jcs,envelope,trust,graph,cli,__main__}.py` e
`scripts/assertide`. L'audit AST dei sette moduli `assertide/*.py` (incluso
`__init__.py`) ammette solo stdlib e import locali, controlla i target degli
export posticipati e non trova percorsi `.drift/` o invocazioni note di DRIFT o
Countergreen. I test CLI del kernel e del ledger partono da una directory
temporanea, con un `PATH` limitato a Python e OpenSSH. I profili sono sintetici:
non attestano l'esito di un verificatore nativo DRIFT o Countergreen.

- **RFC 8785 ed `evidence/1`:** 17 positivi (11 numerici, 2 di ordinamento UTF-16,
  2 di escaping e UTF-8 senza normalizzazione, 2 ID SHA-256 con separazione di
  dominio); 11 negativi (6 di parsing, 5 di envelope). I positivi confrontano i
  byte canonici attesi; gli ID e la grafia numerica sono stati riscontrati con
  ECMAScript/Node e SHA-256, senza usare il codice sotto test come oracolo.
- **Custodia delle chiavi:** Ed25519 ed ECDSA P-256 generate in `/tmp`, con chiavi
  private eliminate dopo la generazione del corpus. Restano solo JSON pubblici,
  artefatti sintetici e firme staccate sul payload ASCII senza newline. La
  scansione a byte dei file regolari del workspace, inclusi `evals/`, `examples/`
  e `tests/`, non trova marcatori PEM di chiavi private; non segue symlink né
  ispeziona metadati VCS.

| Vettore SSHSIG | Esito API e CLI | Codice CLI | Motivo |
|---|---|---:|---|
| `valid_ed25519` | `admissible` | 0 | `signature_verified` |
| `valid_ecdsa` | `admissible` | 0 | `signature_verified` |
| `wrong_namespace` | `quarantined` | 2 | `signature_verification_failed` |
| `wrong_principal` | `quarantined` | 2 | `wrong_principal` |
| `revoked_key` | `quarantined` | 2 | `revoked_key` |
| `tampered_body` | `quarantined` | 2 | `signature_verification_failed` |
| `unsigned_advisory` | `advisory` | 1 | `unsigned_advisory` |
| `unknown_profile_advisory` | `advisory` | 1 | `unknown_profile` |
| `untrusted_issuer` | `quarantined` | 2 | `untrusted_issuer` |

**0/7 falsi sigilli** nei vettori statici negativi o consultivi: nessuno
ammissibile in ingresso, nessun `allow` e nessun supporto citato dal kernel.
Anche i due controlli aggiuntivi (algoritmo escluso e `ssh-keygen` assente)
producono quarantena e `defer`, senza supporti. Un ID dichiarato obsoleto e un
artefatto alterato sono respinti con diagnostiche distinte. Il profilo ignoto
rimane consultivo anche dopo archiviazione e replay.

## Kernel, replay e storico

- Con ricevute realmente firmate e istanti fissati: snapshot errato, prova
  mancante, exit nonzero, zero test, radice transitiva duplicata, cicli diretti
  e indiretti verso il claim, scadenza esclusiva e osservazione futura hanno
  prodotto gli esiti attesi. Lo scope resta `fixture/tested_cases`; la domanda
  di rilascio non amplia lo scope né attribuisce mandato. Il `challenge`
  autorizzato produce `contested`/`defer`, quello non autorizzato è respinto,
  quello fuori dominio non modifica il verdetto.
- `drift.gate@1`: `bound` non sigilla, `green`/`verified` sostiene, `not_green`
  confuta l'obbligo. `countergreen.replay@1`: `gap_witness` non sigilla né
  confuta HEAD. Si tratta di regole del kernel sui profili strutturali.
- Con un `revoke` firmato su R1, viene invalidato anche il supporto derivato
  citato da V1: `allow → defer` e `decisions_needing_review: ["dec-enable-rollout"]`.
  L'append dell'evento e del nuovo verdetto lascia i byte storici invariati.
  La revoca della chiave nella policy esterna identifica R1/V1/D1 e riproduce
  `defer` con richiesta di riesame per D1, senza scrivere nel ledger.
- La revoca della chiave nella policy esterna identifica R1/V1/D1, traccia in
  `impact --changed input:key:<k>` il percorso causale completo
  `input:key:<k> → receipt:R1 → verdict:V1 → decision:dec-enable-rollout`
  (senza scorciatoie che saltino la receipt, mantenendo comunque il fallback
  diretto su ledger parziali privi della receipt) e riproduce `defer` con
  richiesta di riesame per D1, senza scrivere nel ledger.

- Con R1 e R2 firmate e indipendenti e soglia pari a 1, revocare R1 mantiene
  `allow` tramite R2, con `rescued: true` e `rescued_by_alternative_support`.
  R1 compare tra i supporti invalidati; il prefisso JSONL resta byte per byte
  identico e D1 conserva il riferimento al verdetto storico.
- `doctor --json` esce con 0; `evaluate --json` e `replay --json` producono,
  ciascuno, stdout identico con `PYTHONHASHSEED=1,2,3`. Confermati riepiloghi
  TTY e plain con `Next:`, `action_authority: none` e codici 0/1/2 per
  `allow/defer/deny`; policy o trust mancanti chiudono con 3.

## Latenza osservata

Linux x86_64, CPython **3.14.10** (anche lo shebang di `scripts/assertide`
risolve questa versione), OpenSSH **9.6p1**. Mediana di 7 campioni del run
Slice 1, in millisecondi di tempo a parete:

| Operazione | ms |
|---|---:|
| `jcs_dumps` + `evidence_id`, 100 receipt in-process | 37,408 |
| `evaluate_claim`, una receipt, attestazione sintetica del runner senza SSH | 1,084 |
| `ReverseIndex.impact`, 1.000 nodi, indice già costruito | 3,387 |
| `ssh-keygen -Y verify`, una firma Ed25519 | 13,057 |
| `scripts/assertide doctor --json`, nuovo processo Python | 186,182 |

Il massimo di `impact` è **4,193 ms**, oltre 10× sotto la soglia di **50 ms**.
Il grafo lineare raggiunge tutte le 995 receipt e i terminali verdetto e
decisione; la verifica include il percorso completo. L'avvio CLI comprende
lo shebang, l'interprete, gli import e il controllo della versione OpenSSH;
non è una misura a cache disco fredda. Questi sono numeri locali, non SLA.

## Riproduzione e limiti

Comandi eseguiti dalla radice, con scrittura di bytecode disattivata:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p "test_slice1_conformance.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s evals/smoke -p "smoke_test.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 evals/run_spike_bench.py --dry-run
```

Slice 0: **23/23** smoke test (exit 0); dry-run (exit 0) con
`freeze_verified: true` ed `executed: false`. `evals/FREEZE_MANIFEST.json`
invariato (SHA-256 `f8f8fcfeed240b3fb066a13b07cc0d88634bdc1d196c00dca1893c1bcca1d1d8`).
Non è stato rieseguito il confronto completo delle baseline Slice 0.

La cut line resta invariata: validazione sintetica e stato privato locale,
senza adapter produttivi, servizio di trust, gate operativo o mandato esterno.
`action_authority: "none"` anche quando è ammesso il claim ristretto.
