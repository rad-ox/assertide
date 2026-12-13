# Primitive epistemiche: verifiche e limiti

Il blocco estende il nucleo locale delle slice senza conferire autorità operativa (`action_authority: "none"`).

| # | Capacità e confine della prova |
|---|---|
| 14 | Pre-filtro SSHSIG in sola libreria standard: legge Ed25519 e ECDSA P-256. Armatura malformata, namespace errato, algoritmo vietato e chiave sconosciuta: zero invocazioni di `ssh-keygen`; la firma Ed25519 autentica ne richiede una. |
| 12 | `admit_dossier` ammette una volta; `judge_dossier` rivaluta a più istanti senza filesystem o sottoprocessi. Il JSON canonico coincide con `evaluate_claim` nei casi provati; quattro firme distinte arrivano in parallelo al verificatore reale. |
| 2 | Il packing esatto conserva il testimone con origini disgiunte anche nei due controesempi greedy. Se il budget si esaurisce, l'esito è inconclusivo, non prova d'insufficienza. |
| 8 | Etichettatura grounded `IN/OUT/UNDEC`: un ciclo di revoche resta contestato; una catena di tre eventi può riattivare una contestazione. Il ciclo è sintetico e inserito dopo l'ammissione. |
| 1 | `stable_until` indica il primo cambio della decisione, dello stato, della validità o degli obblighi aperti: salta una scadenza coperta da supporto ridondante e non entra nel sigillo storico. |
| 3 | Le alternative Pareto conservano scope incomparabili (`bounded` e `statistical`); una riga non contestata non nasconde una contestata. |
| 4 | Nucleo sufficiente e tagli unitari (SPOF) per ricevuta e origine. Il checker indipendente è un'API Python, non un comando CLI: non autentica le prove e non accerta la completezza del dossier. |
| 7 | `impact --receipt` usa selettori per trovare verdetti e decisioni esterne da riesaminare anche senza dipendenze esplicite; non modifica il ledger e non autentica la ricevuta. |
| 6 | Oracolo metamorfico: 200 dossier sintetici, seed `20261208`, sette leggi con le rispettive precondizioni. |

Su Python 3.14.10, la mediana di cinque ammissioni per modalità, con quattro firme reali, è stata **107,84 ms** in serie contro **42,65 ms** con quattro worker (**2,53×**). La verifica della concorrenza è separata dalla misura, che non è una garanzia di prestazioni.

L'oracolo sui 200 dossier ha impiegato **3,59 s**: 48 `allow`, 113 `defer`, 39 `deny`. Nessuna violazione nel campione (**1.170 controlli totali**, `violations={}`): 200 verifiche ciascuna per permutazione/duplicazione, rumore non fidato, aggiunta positiva e separazione dell'autorità; 163 rimozioni di supporto citato, 159 ampliamenti possibili dello scope e 48 certificati su `allow`.

## Chiarimenti verificati durante la chiusura

- `check_verdict_certificate` ora ammette `allow` salvati da supporto ridondante dopo la revoca di una ricevuta non citata (mantenendo il blocco su revoca di supporti citati o su `contradicts`) e applica la disgiunzione delle radici **per singolo obbligo** quando `require_independence_per_obligation` è attivo.
- Con `allow_scope_inclusion=false` vale la Legge 2 (§1): **uguaglianza esatta** dello scope (una ricevuta `bounded` ammette solo `bounded`, non `tested_cases` né `universal`); con `allow_scope_inclusion=true` l'ampliamento del quantificatore è strettamente monotono non-escalante.

## Verifica locale

Comandi nella [verifica locale del README](../README.md#local-verification), eseguiti dalla radice con `PYTHONDONTWRITEBYTECODE=1`.

| Suite | Test | Falliti | Errori | Saltati | Uscita |
|---|---:|---:|---:|---:|---:|
| Primitive epistemiche | **12** | 0 | 0 | 0 | 0 |
| Hardening | **19** | 0 | 0 | 0 | 0 |
| Slice 3 — HALF-LIFE | **12** | 0 | 0 | 0 | 0 |
| Slice 2 — Adapter | **19** | 0 | 0 | 0 | 0 |
| Slice 1 — Conformità | **22** | 0 | 0 | 0 | 0 |
| Slice 0 — Smoke | **23** | 0 | 0 | 0 | 0 |

Totale: **107/107** test verdi (`0` falliti, `0` errori, `0` saltati). Il dry-run ha restituito `freeze_verified: true` e `executed: false` (uscita 0). Le chiavi effimere sono state create solo in directory temporanee; la scansione del repository non ha trovato chiavi private SSH in formato armato né file residui delle chiavi generate.
