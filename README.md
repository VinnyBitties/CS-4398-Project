# Coin-Flip Defense: Sentinel

Sentinel is a CS 4398 malware-analysis research prototype. It accepts files or URLs, records each scan, runs the analysis stages enabled for that submission, and exposes progress and stored evidence through an Express API and browser dashboard.

> **Safety warning:** Do not execute real malware with this repository. Use inert fixtures only. Although `dynamic_telemetry/` now contains sandbox-service source, sample transfer, EVTX export, network isolation, reset behavior, cleanup, and live containment have not been independently verified.

## Current prototype

| Area | Status | Current capability |
| --- | --- | --- |
| Frontend dashboard | Partial | Account or guest access, multi-format upload and URL submission, progress, paged history, static ML scores, behavioral summaries, detailed PE evidence, and an optional AI explanation. |
| Backend API and orchestration | Partial | Sessions, uploads, SQLite/PostgreSQL storage, jobs, signatures, byte-based routing, PE/content analysis, PE and non-PE static ML, sandbox and behavioral ML with a local opt-out, and an opt-in LLM stage. |
| Static PE detection | Implemented | Bounded PE metadata, imports, sections, entropy, strings, resources, optional offline reputation and YARA, and report schema 1.2.0. The code falls back to a mock unless the real analyzer is configured. |
| Non-PE content analysis | Implemented | Detects file content and inspects Office, PDF, scripts, source, archives, shortcuts, and web formats for bounded static evidence. |
| Static machine learning | Partial | The scan pipeline uses separate bundled PE and content-analysis joblib models. Office `.xls` detection improved in the latest same-corpus evaluation; independent validation and PE generalization remain limited. |
| Behavioral machine learning | Partial | Heuristic scoring plus a reproducible synthetic-data, split, training, threshold, evaluation, artifact-metadata, CLI, and HTTP workflow. Native Sysmon replay uses a retained, redacted evidence handoff. It is a separate validation workflow. |
| Dynamic analysis | Partial, not safety-verified | FastAPI/KVM/QEMU/Sysmon source and backend integration are present; live detonation, transfer, telemetry export, and containment are unverified. |
| LLM and threat intelligence | Partial | Demo indicator lookup plus an optional Groq explanation using `openai/gpt-oss-20b`; no MITRE ATT&CK mapping, citations, or production intelligence feed. |

See [Prototype Status](docs/prototype-status.md) for requirement-level evidence and verification results.

## Default scan flow

For a file submission, the default pipeline is:

1. `signature` checks the file SHA-256 against the local demonstration catalog.
2. `file_type` identifies content from bytes rather than trusting the extension.
3. PE/DOS files use `static_analysis`; recognized non-PE files use `content_analysis`. Unknown classifications run both `static_analysis` and `content_analysis`.
4. `static_ml` scores the applicable PE or content report when its matching local model artifact is available.
5. `sandbox` runs against the team sandbox VM by default (`SANDBOX_URL=off` skips it) and its usable telemetry is sent to `behavioral_ml`.
6. When `LLM_DIR` is configured, `llm` runs last over bounded earlier-stage evidence and indicators.

URL submissions currently use `signature` and, when configured, `llm`; the backend does not fetch submitted URLs. The two default static ML artifacts are tracked. The processed Office training corpus is ignored and is needed only to retrain the content model.

The dashboard polls stored scan state, loads paged history through `GET /api/samples`, and opens a selected result with `sample_id`. A failed optional stage remains visible without erasing earlier evidence.

## Quick start

### Prerequisites

- Node.js 22 LTS and npm.
- Python 3 for the default file-type/content analyzer and mock PE analyzer.
- Python 3.12 for PE analysis and static ML.

### Run the default local prototype

No `backend/.env` is needed. `start_project.py` creates the local Python runtime
(`ML/.venv-runtime`) on first run and installs the ML, PE analyzer and
content-analysis dependencies into it; the backend uses that runtime automatically.

The checkout includes `ML/models/static_pe.joblib` and
`ML/models/static_content.joblib`. See the [machine-learning guide](docs/components/machine-learning.md) for training data, model provenance, and evaluation limits.

For a local-only demonstration without the team sandbox VM, copy
`backend/.env.example` to `backend/.env` and set `SANDBOX_URL=off`. On Windows,
run the launcher with `py -3.12 start_project.py`.

With Python 3.11 or newer and Node.js 22 LTS (with npm) installed, start the project from the repository root (on macOS the built-in `python3` is 3.9; the launcher finds a newer one, e.g. from `brew install python@3.12`):

```bash
python3 start_project.py
```

On Windows, run `py start_project.py`. The launcher installs backend npm dependencies if needed, starts the API and dashboard, and opens the dashboard in your browser. When sandboxing is enabled and `BEHAVIORAL_ML_URL` points to a local HTTP endpoint, it also starts the behavioral ML service if needed. Press Ctrl+C to stop the services started by the launcher. For a backend-only start, use the same settings and run the following commands.

```bash
cd backend
npm install
npm run dev
```

Open `http://localhost:3000/`. The backend serves `website/` from the same origin, so the session cookie works without separate CORS configuration.

Safe smoke checks:

```bash
curl http://localhost:3000/api/health
curl -F "file=@test/fixtures/sample.bin" "http://localhost:3000/api/samples?wait=true"
curl -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/"}' \
  "http://localhost:3000/api/links?wait=true"
curl "http://localhost:3000/api/samples?limit=20&offset=0"
```

The example configuration uses `malware_detection/analyze.py` for PE evidence and `backend/scripts/content_analyze.py` for file identification and non-PE evidence. Static ML runs only when the matching local model artifact exists. Catalog matches, analyzer findings, and model scores are research evidence, not production threat verdicts.

## Optional analysis paths

The `file_type` stage routes recognized non-PE files to `content_analysis`, while the PE analyzer runs for PE/DOS or unknown fallback input. Unknown classifications run both `static_analysis` and `content_analysis`.

### Richer content analysis

The default content analyzer uses the Python standard library. Optional macro and archive parsers add deeper coverage:

```bash
python -m pip install -r backend/scripts/requirements-content.txt
```

### Behavioral ML

[ML/SYNTHETIC_DATA.md](ML/SYNTHETIC_DATA.md) documents the reproducible synthetic workflow and `ML/predict.py --serve`. Generated labels and metrics are synthetic development evidence, not real-world detection accuracy.

### LLM explanation

Set `LLM_DIR=../llm-threat-intelligence` in `backend/.env` to enable the risk outlook. Install the root Python requirements, add `OPENAI_API_KEY` to `backend/.env`, and restart the backend to generate explanations for new scans using `gpt-6-luna`. The backend uses Groq `openai/gpt-oss-20b` when only `GROQ_API_KEY` is configured. Provider requests include the verdict and summarized observations from completed checks. The report displays a local summary when the key is missing or the provider explanation cannot be used. [OpenAI API keys](https://platform.openai.com/api-keys) · [Groq API keys](https://console.groq.com/keys)

### Dynamic service

`dynamic_telemetry/api.py` is an environment-specific FastAPI/KVM/QEMU prototype. Do not point the backend at it for real malware until the transfer/export behavior and containment controls in [Dynamic Analysis](docs/components/dynamic-analysis.md) have been independently verified.

## Verification

The repository includes documentation integrity, contribution-tracker, backend, dashboard-browser, ML, and malware-detection suites. Recorded results and environment-specific blockers are maintained in [Prototype Status](docs/prototype-status.md#verification-record). A source file or passing mock test is not evidence that a live sandbox or external provider was exercised.

## Repository map

```text
backend/                  Express API, persistence, queue, pipeline, auth, adapters
malware_detection/        Static PE evidence, reputation, YARA, schema and tools
ML/                       Behavioral and static ML training, inference and evaluation
dynamic_telemetry/        Environment-specific KVM/QEMU/Sysmon service prototype
llm-threat-intelligence/  Demo intelligence and optional Groq explanation
website/                  Login, scan center, history, and report views
docs/                     Project, architecture, status, component and operations docs
scripts/                  Contribution tracker and documentation-form generator
tests/                    Project automation and documentation integrity tests
```

## Documentation

- [Project Overview](docs/project-overview.md) — baseline, current scope, requirements, stack, and responsibilities.
- [Architecture](docs/architecture.md) — components, routing, persistence, optional services, and failure behavior.
- [Setup and Operations](docs/setup-and-operations.md) — installation, configuration, startup, testing, safety, and troubleshooting.
- [Prototype Status](docs/prototype-status.md) — maturity, requirement traceability, verification, risks, and deferred work.
- [Documentation Index](docs/documentation-index.md) — authoritative sources and Word-record mapping.
- [Frontend](docs/components/frontend.md)
- [Backend](docs/components/backend.md)
- [Malware Detection](docs/components/malware-detection.md)
- [Machine Learning](docs/components/machine-learning.md)
- [Native ML Validation](docs/components/native-ml-validation.md)
- [Dynamic Analysis](docs/components/dynamic-analysis.md)
- [LLM and Threat Intelligence](docs/components/llm-threat-intelligence.md)

Exact REST fields remain authoritative in the [backend API contract](backend/docs/api-contract.md); exact PE report semantics remain authoritative in the [static analyzer report contract](malware_detection/REPORT_CONTRACT.md).

## Scope and limitations

Sentinel is a capstone research and demonstration system. Real-time antivirus/EDR agents, kernel drivers, automatic remediation, memory forensics, network IDS, a production malware sandbox, and measured real-world detection efficacy remain out of scope for this snapshot.

Uploaded files and scan records also need approved retention, deletion, access, and backup policies before use beyond a disposable local demonstration.
