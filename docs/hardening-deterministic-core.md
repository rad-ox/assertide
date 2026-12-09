# Hardening del nucleo deterministico

I test locali verificano che le evidenze giustifichino solo il verdetto previsto, senza conferire autorità operativa (`action_authority: "none"`).

| Pacchetto | Nuovi metodi | Comportamenti verificati |
|---|---:|---|
| 1 — Sicurezza e integrità del verdetto | 6 | Origini fidate anche per gli audit SHIFT, limiti per emittente e indipendenza per obbligo; pin obbligatorio con e senza HALF-LIFE; tipi di prova vincolati; revoche dal ledger e rifiuto della retrodatazione rispetto a eventi o audit successivi. |
| 2 — Grafo, eventi e HALF-LIFE | 7 | Revoca di una contestazione, sostituzioni autenticate, contestazione di audit, riesame di decisioni esterne anche quando il verdetto corrente è positivo. Controesempi e quantificatori rispettano lo scope; la confutazione prevale sullo shift; verifiche su epoca, copertura, test non eseguiti e supporto parziale. |
| 3 — Adapter e integrità del ledger | 4 | Completezza JUnit, exit code e obblighi; declassamento di prove DRIFT in deroga; decisione del proprietario, HEAD e verifica nativa in Countergreen. Catena e checkpoint, ordine A→B→A, isolamento del runner nel replay, limiti numerici e propagazione di `impact`. |
| 4 — Lavoro di verifica e CLI | 2 | Per 20 ricevute firmate duplicate: un solo hash dell'artefatto durante la verifica e una sola invocazione OpenSSH. Attestazioni solo da bundle nuovi, payload di firma, firme per più casi DRIFT ed exit `3` per errori inattesi. |

Slice 1 verifica ora entrambi i vettori SSH positivi con e senza pin e distingue DRIFT `not_green` da una prova `red`. Slice 2 verifica esplicitamente che la firma di una bozza Countergreen non valga per la ricevuta verificata; la firma corretta consente la contestazione. Nessuna modifica al codice di produzione o agli input congelati di Slice 0.

## Verifica locale: prima e dopo

Da 76 a 95 metodi (6 + 7 + 4 + 2 nuovi), senza rimuovere test esistenti. Sono conteggi di test, non percentuali di copertura del codice. Comandi eseguiti dalla radice con `PYTHONDONTWRITEBYTECODE=1`, Python 3.14.10 e OpenSSH.

| Suite | Comando finale | Prima | Dopo |
|---|---|---|---|
| Hardening | `python3 -m unittest discover -s tests -p "test_hardening_regressions.py" -v` | Assente | 19/19 |
| Slice 3 — HALF-LIFE | `python3 -m unittest discover -s tests -p "test_slice3_halflife.py" -v` | 12/12 | 12/12 |
| Slice 2 — Adapter | `python3 -m unittest discover -s tests -p "test_slice2_adapters.py" -v` | 18/19: firma della bozza | 19/19 |
| Slice 1 — Conformità | `python3 -m unittest discover -s tests -p "test_slice1_conformance.py" -v` | 20/22: tre sottocasi falliti in due metodi | 22/22 |
| Slice 0 — Smoke | `python3 -m unittest discover -s evals/smoke -p "smoke_test.py" -v` | 23/23 | 23/23 |

Esito finale: **95/95**, zero fallimenti, errori o test saltati; tutte le suite con exit `0`. `python3 evals/run_spike_bench.py --dry-run` ha restituito exit `0`, `freeze_verified: true` ed `executed: false`, sia prima sia dopo. Le chiavi di prova sono effimere; la scansione dei file regolari del repository non ha trovato marker di chiavi private.

Le prove restano locali: usano input sintetici e firme OpenSSH reali; nella nuova prova del vincolo HEAD è simulato l'esito del verificatore Countergreen. Non sono stati eseguiti benchmark o piloti esterni.
