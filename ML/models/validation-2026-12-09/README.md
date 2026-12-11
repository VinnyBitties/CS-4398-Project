# Sentinel model validation

The website upload pipeline identified all six formats in an isolated smoke test with inert fixtures. The smoke test verified routing and score availability. The benchmark and replay results below measure detection performance where labeled data was available.

| File type | Static analysis | Behavioral validation |
| --- | --- | --- |
| PDF | The deployed EMBER2024 model detected 5,592 of 5,999 malicious-labeled files and flagged 118 of 5,938 benign-labeled files on the frozen temporal test set. | At the current cutoff, the generic model flagged three captures of the same harmless PDF. The stored PDF captures have no verified process attribution. |
| Windows PE | The PE analyzer and static score completed in the upload test. | The attributed behavioral candidate detected 14 of 46 malicious-labeled historical records and flagged 1 of 50 benign-labeled records. It missed both release targets. |
| PowerPoint | The Office static model scored the .pptx upload fixture. This verifies inference. A separately labeled PowerPoint accuracy test was unavailable for this audit. | The stored capture has no verified process attribution. |
| Bash | File detection and rules completed. The retained local benign cohort had 1 medium-severity alert among 123 scripts. The known malicious regression case has a high finding. | The known malicious script's stored capture has no verified process attribution. |
| Python | File detection and rules completed. The retained local benign cohort had 9 medium-severity alerts among 238 scripts. | A labeled attributed behavioral holdout was unavailable. |
| Plain text | Plain text was routed to content rules. | A labeled attributed behavioral holdout was unavailable. |

On the same 96 historical Windows PE records, the combined static and behavioral Extra Trees candidate detected 30 of 46 malicious-labeled records and flagged 2 of 50 benign-labeled records. It also missed both release targets. Historical benchmark labels came from the publishers and were used for retrospective comparison.

The new per-format validator can fit a cutoff using grouped development captures and evaluate it against a separate holdout. It uses reviewed labels, a verified sample-process tree, and a consistent collection profile. The live pipeline continues to display applicable legacy behavioral scores as advisory. PDF behavioral scoring remains unavailable.

- [Frozen PDF test replay and capture inventory](local-model-audit.json)
- [Windows PE behavioral replay](pe-behavioral-historical.json)
- [Windows PE combined replay](pe-static-behavioral-historical.json)
- [Website upload smoke test](website-static-smoke.json)
- [EMBER2024 benchmark](https://github.com/FutureComputing4AI/EMBER2024)
