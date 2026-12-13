# Slice 3 — Conformità locale HALF-LIFE

Il profilo `applicability.shift@1` in [`assertide/envelope.py`](../assertide/envelope.py) valida la ricevuta. [`assertide/adapters/shift.py`](../assertide/adapters/shift.py), esposto da `assertide ingest shift`, conserva il digest dei byte dell’audit del monitor esterno. [`assertide/graph.py`](../assertide/graph.py) confronta la misura con la soglia fissata dall’owner e usa l’indice inverso per segnalare le decisioni esterne da riesaminare. [`pyproject.toml`](../pyproject.toml) dichiara Python 3.11+, zero dipendenze Python a runtime e l’entry point `assertide`; [`README.md`](../README.md) e [`SKILL.md`](../SKILL.md) documentano l’uso in sola lettura.

## Evidenze verificate

- Con [sei vettori sintetici](../evals/vectors/slice3_halflife/) e firme OpenSSH Ed25519 reali, la matrice 2×2 conferma che la scadenza TTL e il superamento della soglia sono indipendenti. Con pin valido, `0.12` è ammesso a soglia `0.12` e la stessa ricevuta porta a `defer` a soglia `0.10`, dopo il nuovo pin. Senza `pinned_policy_digest` nella trust policy, il kernel chiude fail-closed (`defer` con `unpinned_applicability_policy`, mai `allow`). Gli audit mancanti, non firmati, scaduti, inconcludenti, con metrica diversa o con byte alterati non soddisfano l’obbligo; popolazione e dominio estranei non invalidano il claim.
- W49 → W50 porta da `allow` a `defer` e segnala `dec-enable-rollout` per riesame. W51, con sostituzione firmata di W50, ripristina `allow` senza riscrivere alcun byte dello storico. L’adapter disattivato non crea output e restituisce `adapter_disabled` (exit 3). L’handoff `text`, `md` e `json` conserva il limite di `covered_share` (copertura del monitoraggio, non probabilità di correttezza) e `action_authority: none`; il JSON è identico con `PYTHONHASHSEED=1,2,3`.

## Risultati locali

Comandi eseguiti dalla radice con `PYTHONDONTWRITEBYTECODE=1`, Python 3.14.10 e OpenSSH:

| Comando | Exit | Eseguiti / superati | Fallimenti / errori / skip |
|---|---:|---:|---:|
| `python3 -m unittest discover -s tests -p "test_slice3_halflife.py" -v` | 0 | **12 / 12** | 0 / 0 / 0 |
| `python3 -m unittest discover -s tests -p "test_slice2_adapters.py" -v` | 0 | **19 / 19** | 0 / 0 / 0 |
| `python3 -m unittest discover -s tests -p "test_slice1_conformance.py" -v` | 0 | **22 / 22** | 0 / 0 / 0 |
| `python3 -m unittest discover -s evals/smoke -p "smoke_test.py" -v` | 0 | **23 / 23** | 0 / 0 / 0 |
| `python3 evals/run_spike_bench.py --dry-run` | 0 | — | `freeze_verified: true`, `executed: false` |

Totale: **76/76** test locali verdi (`0` fallimenti, `0` errori, `0` skip). Nessun marcatore di chiave privata rilevato nei file regolari del repository esaminati. Le chiavi della Slice 3 sono state generate solo in directory temporanee, poi rimosse. La verifica del packaging riguarda metadati e import dell’entry point, non build o installazione.

## Condizioni esterne prima di un pilota o rilascio

Queste prove locali non chiudono i gate esterni previsti prima di un pilota o rilascio: chiusura M4 DRIFT e decisione positiva S4→S5 Countergreen prima del pilota; sperimentazione prospettica in shadow mode su almeno due repository esterni; revisione esterna del gold; verifica T1–T5 e clearance di marchio e namespace prima del lancio pubblico. T1–T5 richiedono funzionamento senza `.drift/`, persona e momento d’uso distinti, routing positivo/negativo e composto, utilità della distribuzione autonoma e manutenzione sostenibile a sorgente unico. Nessun benchmark, pilota o atto operativo è stato eseguito.
