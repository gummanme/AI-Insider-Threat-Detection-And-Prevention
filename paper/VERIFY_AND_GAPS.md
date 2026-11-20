# Manuscript status: IEEE Access submission readiness

Updated 2026-11-17 after the Phase 2 experiments.

## How the paper is built
* Class: IEEE Access template `ieeeaccess.cls` (version 2024-04-29, from ieeeaccess.ieee.org); class, font and logo
  files are in this folder. The earlier IEEEtran draft is in `archive/main_ieeetran_draft.tex`.
* Every result in the text, every table and every data figure is generated:
  `python eval/run_experiments.py` -> `python eval/analyze.py` -> `python eval/policy_replay.py`
  -> `python eval/soc_latency.py` (needs the Docker stack) -> `python eval/make_paper_assets.py`
  which writes `generated/numbers.tex` (macros used in the text), `generated/tab_*.tex` and `figures/*.pdf`.
* Compile: `pdflatex main && bibtex main && pdflatex main && pdflatex main`, or upload this folder to Overleaf.
  **Not compiled yet**: there is no LaTeX installation on the development PC. `python check_manuscript.py` checks
  citations, cross-references, inputs, figures, number macros, braces and environments without LaTeX.

## Done
| Item | Where |
|---|---|
| Phase 2 experiments: 7 detectors/baselines + 2 ablation detectors, 2 protocols, 5 seeds (80 runs) | `results/scores/`, log `results/logs/run_experiments.log` |
| Analysis: PR-AUC, ROC-AUC, P@k/R@k, user-level metrics, bootstrap CIs, fusion variants, ablations, weight grid, delay, chance levels | `results/metrics/phase2.json` |
| Causal graph detector (weekly snapshot graphs; the all-time graph leaked future events) | `eval/detectors.py::gnn_weekly` |
| Random-ranking reference for every metric | `eval/analyze.py` |
| Offline replay of the deployed response policy on detector output | `eval/policy_replay.py`, `results/policy_replay.json` |
| Policy fix found by the replay: `playbook_min_risk` (default 0 = old behavior) + 3 unit tests | `backend/app/domain/iam/policy.py`, `policy_engine.py`, `backend/tests/iam/test_policy_tiers.py` |
| Latency distribution over repeated end-to-end runs | `eval/soc_latency.py`, `results/soc_latency.json` |
| Hardware/software record | `results/hardware.json` |
| Tables (detection x2, user/scenario/delay, flags, ablation, runtime, latency, replay) and figures (architecture, PR curves, weight grid, delay) | `generated/`, `figures/` |
| Results, Discussion, Limitations, Conclusion, Abstract (<= 250 words), contributions, status table | `main.tex` |
| Literature check 2023-2026: added Alkharabsheh et al. 2026 (detection + automated privilege containment) and Cai et al. 2024 (LAN); novelty claim rewritten accordingly | `refs.bib`, Introduction, Related Work |
| DOIs verified against Crossref/publisher for 34 of 51 references | `refs.bib` |

## Needs the authors (cannot be completed without them)
1. Corresponding author name and e-mail (`\corresp`).
2. Funding statement (`\tfootnote`).
3. Biographies for all six authors (photos optional at review).
4. Code availability: repository URL, commit and licence, or "available on request".
5. AI-assisted tools disclosure per the current IEEE policy.
6. Compile once on Overleaf / TeX Live and fix any layout issues (wide tables, float placement).
7. All authors read and approve the final text.

## References still to check by hand
Entries without a DOI: tuor2017deep (venue year: AAAI-17 workshop, arXiv 1710.00811), rashid2016hmm, jiang2019gcn,
freeman2016rba, crosby2009tamper, sommer2010outside, ribeiro2016lime (these have DOIs that could not be fetched
because of rate limits), and NeurIPS/ICLR/arXiv/USENIX entries that have no DOI by design (kipf2017gcn, kipf2016vgae,
hamilton2017inductive, lundberg2017shap, lewis2020rag, edge2024graphrag, malhotra2016lstmencdec,
doshivelez2017rigorous, arp2022dos, efron1993bootstrap). The full text of alkharabsheh2026aibitd could not be retrieved
(publisher returned 403); the Related Work statement about it is based on its abstract and Crossref metadata only.
Read the paper before submission and adjust the comparison if needed.

## Known scientific limitations (stated in the paper)
* Detectors are weak on CERT r4.2 without web data; the paper reports this as a finding.
* Hyperparameters were taken from the original pipeline and not tuned.
* The policy replay re-implements the enforcement bookkeeping offline and assumes no analyst action.
* Enforcement is against the system's own state (mock adapter); real IdP/EDR adapters are stubs.
* Latency is measured on one laptop.
