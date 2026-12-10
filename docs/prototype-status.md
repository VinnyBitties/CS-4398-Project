# Prototype Status and Requirements Traceability

## Reporting basis

This record describes the project state at source revision `388fa2e`. The verification table preserves the original execution dates and environments. Source, executable configuration, schemas, current test inventory, and commands recorded here take precedence over historical prose.

### Status vocabulary

- **Implemented:** code is present and has a concrete execution path.
- **Integrated:** producer and consumer code/contracts are present and exercised at their boundary.
- **Partial:** meaningful implementation exists, but required behavior or evidence is incomplete.
- **Stubbed/configurable:** an adapter or placeholder exists and needs unavailable implementation/configuration.
- **Planned/not present:** required implementation is absent.
- **Not verified:** source or a historical claim exists, but current operational evidence is absent.

## Component maturity

| Component | Status | Evidence of current capability | Primary gap |
| --- | --- | --- | --- |
| Frontend dashboard | Partial | Multi-format submission, auth/guest flow, polling, paged history, static ML scores, behavioral summaries, detailed PE evidence | LLM detail view and accessibility/user evaluation remain |
| Backend API and orchestration | Partial | Express API, sessions, SQLite/PostgreSQL, jobs, signature, file routing, PE/content analysis, static ML, optional service gates | Bundled static models. External services require separate verification. |
| Static malware detection and PE evidence | Implemented | Analyzer, schema 1.2.0, bounded PE evidence, optional reputation/YARA | Code fallback is a mock; project environment uses real analyzer and requires the local Python runtime |
| Static machine learning | Partial | Separate PE/content schemas, trainers, joblib predictors, backend stage, dashboard score view | Bundled PE/content artifacts. `.xls` recall improved on the available split; independent validation remains limited. |
| Behavioral feature extraction and machine learning | Partial | Parser, heuristic, synthetic generation/export/split/training/threshold/evaluation, CLI/HTTP, artifact metadata, tests | The runtime scorer has synthetic evaluation. Native replay is offline and prospective validation is pending. |
| Dynamic sandbox integration | Partial | Backend client/adapter plus FastAPI/KVM/QEMU/Sysmon service source | Sample transfer, EVTX export, containment, cleanup, and live detonation not verified |
| LLM and threat-intelligence integration | Partial | Bounded evidence, demo indicator analysis, optional Groq `openai/gpt-oss-20b` explanation, bridge tests | No ATT&CK mapping, citations, production feed, or provider evaluation |

## Functional requirements

| ID | Requirement | Status | Evidence | Gap or qualification |
| --- | --- | --- | --- | --- |
| FR01 | Accept files through web upload or API. | Implemented | `website/dashboard/home.html`, `website/api.js`, `backend/src/routes/samples.js` | Browser list is a convenience; `file_type` byte detection is authoritative. |
| FR02 | Query file hashes against a known signature database. | Partial | Backend catalog/bulk list; analyzer cache/YARA modules | Default catalog is safe demonstration data; no production feed selected. |
| FR03 | Compute a static ML malicious-probability score. | Partial | PE and content models, backend stage, dashboard score display | Default artifacts are tracked. Office labels are folder-derived; family-independent validation and broader PE evaluation remain needed. |
| FR04 | Detonate unknown binaries in an isolated sandbox. | Partial | Client, pipeline stage, `dynamic_telemetry/api.py`, mock tests | Transfer, EVTX export, live execution, reset, network isolation, and containment unverified. |
| FR05 | Compute a behavioral ML risk score from runtime activity. | Partial | Parser, heuristic/models, synthetic end-to-end test, sandbox adapter | Runtime scoring depends on usable telemetry from the unverified sandbox. Native replay has separate validation evidence. |
| FR06 | Generate an LLM report mapped to MITRE ATT&CK tactics. | Partial | Evidence adapter, demo intelligence, bridge, optional Groq explanation | No ATT&CK mapping, cited claims, production feed, or provider evaluation. |
| FR07 | Display scores, telemetry, and reports in one dashboard. | Partial | Paged history, static ML score, stage state, behavioral summary, signature state, detailed PE viewer, AI explanation | Reports omits file-type and content-analysis rows from its stage summary. |
| FR08 | Log historical scan results for benchmarking and validation. | Implemented | Samples/jobs/results persistence, account scoping, paged API and history UI | No benchmark/export workflow consumes the history. |

## Nonfunctional requirements

| ID | Requirement | Status | Evidence | Gap or qualification |
| --- | --- | --- | --- | --- |
| NFR Safety | Isolate sandbox network/host and restore state. | Not verified | Snapshot/service source exists | No verified transfer, network policy, failure-safe reset, cleanup, or containment. |
| NFR Explainability | Report feature importance and connect explanations to evidence. | Partial | PE facts, heuristic evidence, bounded prompt, optional prose | No trained-model importance or sentence-level citations. |
| NFR Usability | Make the dashboard understandable to non-experts. | Partial | Explicit loading/failure/unavailable states, responsive browser coverage | No accessibility audit or user study; not every stage has a detail renderer. |
| NFR Performance | Return static results in interactive demo time. | Not verified | Timeouts, queue concurrency, bounded static reads | No numeric target, latency benchmark, or load test. |
| NFR Maintainability | Keep a modular Git-based architecture. | Implemented | Separate components/contracts, evidence record, documentation checks, unit/integration tests | Cross-team schemas and deployment definitions still need consolidation. |

## Default runnable demonstration

With optional service variables empty, the backend can:

1. Serve account and dashboard pages.
2. Register/login/logout or operate as a guest.
3. Accept files or URLs and persist scoped scans.
4. Queue jobs and expose status/history.
5. Check the safe local signature catalog.
6. Identify file content from bytes.
7. Run available static analyzers, then score with the matching PE or content model when its artifact is present. Unknown classifications run both `static_analysis` and `content_analysis`.
8. Render history, stage state, static scores, behavioral availability, and PE evidence when available.

This demonstrates orchestration and evidence handling, not detection efficacy.

## Integration state

| Integration | Producer | Consumer | Current evidence | State |
| --- | --- | --- | --- | --- |
| Dashboard → backend API | Browser modules | Express routes | Source plus Node/Playwright tests | Integrated |
| Backend → file/content analyzer | Python standard-library script | Pipeline | Routing/content tests | Integrated |
| Backend → mock PE analyzer | Mock script | Pipeline/dashboard | Default inert path | Integrated |
| Backend → real PE analyzer | PE analyzer | Pipeline/PE viewer | Versioned contract and tests; environment result below | Integrated; current execution may be dependency-limited |
| Static evidence → static ML | PE or file_type/content_analysis report | Separate model and backend stage | Local scoring and schema checks | Integrated; artifact distribution and quality validation remain partial |
| Backend → dynamic service | Client | FastAPI source | Mock boundary tests; no live transfer/export evidence | Partial / Not verified live |
| Dynamic service → behavioral ML | Telemetry/adapter | ML HTTP service | Mock backend tests plus synthetic ML end-to-end test | Partial; no live sandbox evidence |
| Pipeline → threat intelligence | Adapter/bridge | Committed component | Bridge tests, demo lookup, optional provider call | Partial; live provider not verified |
| Backend history → reports page | Paged routes | Reports UI | Node/Playwright tests | Integrated |

## Verification record

The normalized [evidence record](documentation-evidence.json) contains the exact results from this update. A blocked command is not a passing component result, and test inventory is not substituted for execution.

| ID | Command | Current record | Interpretation |
| --- | --- | --- | --- |
| DOC-VER-000 | `python3 -m unittest discover -s tests/documentation -v` | The pre-update documentation suite ran 23 tests and passed; this established that the old checks did not detect the November implementation drift. | Baseline only. |
| DOC-VER-001 | `python3 -m unittest discover -s tests/contribution_tracker -v` | Ran 30 tests; all passed. | Project automation only; not product analysis. |
| DOC-VER-002 | `cd backend && npm test` | Exited 1 before Node tests ran: npm reported 'WSL 1 is not supported. Please upgrade to WSL 2 or above.' and 'Could not determine Node.js install directory'. | Blocked by this platform; no Node assertions ran. |
| DOC-VER-003 | `python3 -m unittest discover -s malware_detection/tests -v` | Discovered six test modules; all six failed to import because pefile is not installed (ModuleNotFoundError: No module named 'pefile'); no assertions ran. | Blocked by a required dependency. |
| DOC-VER-004 | `python3 -B -m unittest discover -s ML -p "test_*.py" -v` | Ran 9 discovered test entries: four synthetic-report tests passed, four modules failed to import because numpy or joblib is not installed, and the end-to-end test failed when split_dataset.py could not import numpy. | Partially executed and dependency-blocked; no model-performance claim. |
| DOC-VER-005 | `cd backend && npm run test:dashboard` | Exited 1 before Playwright ran: npm reported 'WSL 1 is not supported. Please upgrade to WSL 2 or above.' and 'Could not determine Node.js install directory'; browser availability was not reached. | Blocked by Node/npm platform detection before browser validation. |
| DOC-VER-006 | `python3 -m unittest discover -s tests/documentation -v && python3 scripts/update_documentation_forms.py --source-root . --output-dir . --check` | Ran 33 documentation tests; all passed, and generator check validated all eight Word forms. | Content/structure validation; visual Office layout still needs a Word-compatible renderer. |
| STATIC-VER-001 | Train PE model from `ML training data/development` and content model from the Office `train.json` partition | Trained PE from 287 labeled development reports and content from 12,964 records; both joblib artifacts loaded locally. | Artifact generation succeeded; efficacy requires the separate held-out evaluation below. |
| STATIC-VER-002 | `ML/evaluate_static.py` on Office validation/test partitions | Validation selected 0.427; test accuracy 92.6%, ROC-AUC 0.978, malicious recall 91.6%; SHA-256 overlap between partitions was zero. `.xls` test accuracy was 68.0% and malicious recall 40.0%. | Labels are folder-derived and not independently adjudicated; no family grouping; metrics are not external validation. |
| STATIC-VER-003 | Isolated backend upload of an inert PE fixture and benign-labeled `.xls` record | Both requests completed; static ML returned `pe-static-v1` and `content-analysis-static-v3` scores respectively. | Local analyzer/model integration smoke check only; not a malicious-sample or efficacy benchmark. |
| STATIC-VER-004 | Reprocess Office archive with content schema v4 and compare models on the same SHA-deduplicated test split at threshold 0.5 | Overall v3/v4 balanced accuracy: 94.7% / 96.7%; `.xls` malicious recall: 41.1% / 89.1%. `.xls` false alarms: 1 / 12 among 240 benign records. | Same archive informed refinement; labels are folder-derived and split is not grouped by malware family. Results are diagnostic, not independent generalization evidence. |

## Test inventory

- Backend: top-level Node tests for routes, auth, persistence, jobs, signatures, file/content routing, HTTP stages, sandbox/ML, LLM, dashboard data, and PE boundary behavior.
- Dashboard: seven Node data-model tests and eight Playwright browser/inert-backend tests.
- Malware detection: six Python modules covering analyzer behavior, contract, extraction, reputation, YARA, and consumers.
- ML: six modules with 39 tests covering parsing, generation, export, splitting, training, thresholds, metadata, and end-to-end serving.
- Documentation: evidence, Markdown links/current-state, Office structure/content, and cross-format checks.
- Contribution tracker: Git/issue automation tests, separate from product threat intelligence.

No mock, synthetic, or unit test replaces a live sandbox containment review or live provider evaluation.

## Open risks

| ID | Risk | Impact | Response |
| --- | --- | --- | --- |
| RISK-001 | Sandbox source can be mistaken for proven containment. | Critical if real malware is executed. | Use inert fixtures until transfer, export, isolation, reset, cleanup, and handling are independently validated. |
| RISK-002 | Static model quality and optional-stage availability are limited. | `.xls` recall improved on the current split, but corpus labels are folder-derived and family grouping is absent; sandbox, behavioral ML, and LLM are gated. | Seek independently labeled, family-separated validation and verify optional services independently. |
| RISK-003 | Synthetic workflow can be mistaken for real efficacy. | Unsupported accuracy/generalization claims. | Label generated metrics synthetic; add real dataset/model cards, family grouping, thresholds, and reproducible results. |
| RISK-004 | Uploads, telemetry, URLs, indicators, hashes, and accounts may be sensitive. | Local or external disclosure. | Define retention, deletion, access, redaction, and provider-data policies. |
| RISK-005 | Verification may be limited by dependencies, browsers, or unavailable services. | Source presence may be reported as exercised behavior. | Record exact commands and blockers; separate unit/mock results from live checks. |

## Known limitations and technical debt

- Guest scanning remains enabled by default.
- No upload/scan deletion endpoint or retention job exists.
- The queue is single-process; PostgreSQL does not create a distributed worker fleet.
- The default PE analyzer is a mock.
- The two default static ML artifacts are tracked. Processed Office records remain local.
- The Office `.xls` result improved on the current split, but the corpus has no family labels and labels were not independently adjudicated.
- Report history does not fully render every current stage.
- Dynamic constants and service configuration are environment-specific; live safety is unverified.
- Remote-thread telemetry can remain an adapter blind spot.
- The behavioral HTTP scoring workflow has synthetic evaluation. The separate native Sysmon workflow can replay retained capture evidence and still needs prospective validation. See [Native ML Validation](components/native-ml-validation.md).
- LLM output has no citations, ATT&CK mapper, prompt version, production feed, or evaluation.
- No production deployment, TLS, monitoring, backup, disaster recovery, artifact storage, or secrets-management design is supplied.

## Deferred work by priority

1. Validate sandbox sample transfer and EVTX export with inert canaries.
2. Independently validate containment, network policy, reset, cleanup, and handling before real detonation.
3. Improve and independently review static labels/evidence, especially `.xls`, and add family-aware validation where provenance permits.
4. Expand static-model evaluation and record reproducible artifact provenance.
5. Add complete content-analysis and LLM report views plus accessibility/user evaluation.
6. Define cited, versioned LLM/ATT&CK output and provider privacy/cost policy.
7. Add retention/deletion controls and production deployment security.
8. Execute the layered and held-out-family research evaluation.

## Source of truth

The [documentation evidence record](documentation-evidence.json) carries machine-readable status, paths, verification, and risks. [Documentation Index](documentation-index.md) maps audiences to authoritative guides. Exact API and PE report fields remain authoritative in their owning component contracts.
