# Paper

Full draft, IEEE conference format (`main.tex`), 12 pages. Every number comes from a CSV written by a
script in this repository (each section file names its sources in a comment at the top).

| File | Content |
|---|---|
| `sections/intro.tex` | Motivation, research question, five contributions |
| `sections/related.tex` | PQC cost, EV/energy protocols, size-reduction techniques, adaptive and batched PQC, positioning table |
| `sections/model.tex` | Architecture (diagram), trust modes, threat model, invariants I1-I3 |
| `sections/protocol.tex` | Crypto, certificates, handshake (diagram, message sizes), backhaul, invariant enforcement |
| `sections/optimizations.tex` | Caching (revocation semantics), chain optimization, gateway-assisted validation, failover |
| `sections/batch.tex` | Gateway batch signing, per-gateway trust policy, security analysis |
| `sections/adaptive.tex` | Adaptive gateway: levels, link estimation, prediction and choice |
| `sections/method.tex` | Testbed, devices, network model, cited presets, netem validation, experiments |
| `sections/evaluation.tex` | All results: validation, PQC cost, optimizations, scale, security, revocation, failover, batch, adaptive |
| `sections/discussion.tex` | Discussion and limitations |
| `sections/conclusion.tex` | Conclusion and future work |
| `refs.bib` | 38 references, each checked against its source |

## Before submission
1. Fill in author names, emails and the venue's template if it differs.
2. Re-run all experiments on the final code (see the Experiments table in Section VIII) and check every
   number against the new CSVs; seeds are fixed, so they should match.
3. Confirm the "secondary" network-preset sources in the original TRAI/Opensignal reports.
4. Check the venue's page limit and its policy on disclosing AI writing assistance.

## See the PDF
Zip the `paper` folder, then on overleaf.com: **New Project > Upload Project**. Edit in the repository,
not on Overleaf, and push your changes.
