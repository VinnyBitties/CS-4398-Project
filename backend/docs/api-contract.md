# Sentinel backend API contract (draft for the dashboard)

Status: **current `dev-branch` contract as of 2026-11-19.** The frontend uses
these routes and fields. Product-policy questions that do not change the current
wire format remain under "Open questions".

Base URL in development: `http://localhost:3000/api`

## How a scan works

1. The dashboard submits a file (`POST /samples`) or a link (`POST /links`).
2. The backend stores it, queues a scan job and answers **immediately** with
   `202 Accepted` and a `sample_id`. Nothing has been analyzed yet.
3. The dashboard polls `GET /samples/{sample_id}` until `status` is
   `completed` or `failed`. A 1 to 2 second interval is plenty.
4. Each pipeline stage adds one entry to `results[]` as it starts, and fills
   it in when it finishes, so the dashboard can show progress stage by stage.

For scripts and demos, add `?wait=true` to either submit route: the request is
held until the scan finishes and returns `201 Created` with the final result.
If the scan outlasts 30 seconds it falls back to `202` and polling.

## The sample object

Every route that returns a submission returns this one shape.

| Field | Type | Notes |
|---|---|---|
| `sample_id` | integer | Use this in `GET /samples/{sample_id}`. |
| `submission_type` | `"file"` \| `"link"` | |
| `status` | `"queued"` \| `"running"` \| `"completed"` \| `"failed"` | The scan job as a whole. `completed` means the pipeline ran to the end, **not** that every stage succeeded: check `results[].status`. `failed` means the pipeline itself crashed. |
| `sha256` | string, 64 hex | Of the file's bytes; for a link, of the normalized URL. |
| `original_filename` | string \| null | The name the user uploaded. Null for links. Show this, not the analyzer report's `filename`, which is a random storage name. |
| `submitted_url` | string \| null | Normalized (lowercase host, no `#fragment`). Null for files. |
| `file_size` | integer \| null | Bytes. Null for links. |
| `created_at` | string | ISO 8601 UTC, e.g. `2026-10-06T23:02:13.554Z`. |
| `signature_match` | boolean \| null | **Null until the signature stage finishes.** `true` = known-bad hash, domain or URL. |
| `job` | object \| null | `job_id`, `status`, `attempts`, `error`, `queued_at`, `started_at`, `finished_at`. |
| `results` | array | One entry per stage that has started, in pipeline order. |
| `verdict` | object \| null | The overall result to show. **Null while `status` is `queued` or `running`.** See "The verdict" below. |

Each `results[]` entry:

| Field | Type | Notes |
|---|---|---|
| `stage` | string | See "Stages" below. |
| `status` | `"running"` \| `"complete"` \| `"failed"` | |
| `signature_match` | boolean \| null | Only set on the `signature` stage. |
| `report` | object \| null | The stage's full output. Shape depends on the stage. |
| `error` | object \| null | When `failed`: `{ code, message, details }`. |
| `created_at` | string | When the stage started. |

### The verdict

`verdict` combines the finished stages into one answer, computed by the
backend each time the sample is read (`src/pipeline/verdict.js`):

```json
{
  "level": "suspicious",
  "reasons": [
    { "stage": "content_analysis", "level": "suspicious", "summary": "high-severity findings: Downloads and runs code" }
  ],
  "checked": ["signature", "file_type", "content_analysis"],
  "unavailable": [],
  "advisory": []
}
```

| `level` | Meaning |
|---|---|
| `malicious` | A known-bad signal: signature catalog match, hash reputation match (`static_analysis.hash_reputation`), or the **trained** behavioral classifier flagged it. |
| `suspicious` | A heuristic signal: YARA match, medium/high `content_analysis` findings, a file whose content doesn't match its extension, the heuristic behavioral scorer, or a behavioral `risk_level` of `high`/`critical`. |
| `clean` | Nothing flagged **and** at least one stage that actually looks for malicious content completed (content analysis, YARA, hash reputation, behavioral ML). |
| `unknown` | Nothing flagged, but nothing could clear it either. A signature miss alone gives `unknown`: the catalog is tiny. So does a PE scanned only by the mock analyzer. |

The worst level wins. `reasons[]` is worst first; show `reasons[0].summary`
next to the level and the rest on demand. For `unknown`, `reasons` holds one
entry with `stage: null` explaining why. `checked[]` lists stages that
completed and were considered; `unavailable[]` lists stages that failed (so
the dashboard can say e.g. "sandbox unavailable"); `advisory[]` lists stages
whose scores are shown for review but ignored (`behavioral_ml` when
`BEHAVIORAL_ML_ADVISORY=true`). The `llm` stage is
explanation, not evidence, and is never counted. There is no numeric score:
no stage produces a calibrated one yet except `behavioral_ml`, whose
`risk_score` appears in its reason text.

### Stages

| `stage` | Runs for | Status | `report` shape |
|---|---|---|---|
| `signature` | files, links | **Live** | `{ matched, checked: "sha256"\|"url", match: { type, name, severity, source } \| null }` |
| `file_type` | files | **Live** (off if `CONTENT_ANALYZER_PATH` is empty) | What the file really is, from its bytes, not its name: `{ category, format, description, extension, extension_mismatch, expected_extensions[], is_text, size, truncated, warnings[], risk_level, filename, analyzer_version }`. `category` is `executable`, `installer`, `office`, `pdf`, `script`, `source`, `archive`, `shortcut`, `web` or `unknown`; `format` is e.g. `pe`, `elf`, `docx`, `pptx`, `xls`, `pdf`, `powershell`, `cpp`, `zip`. `warnings[]` (same shape as findings below) flags name tricks: `extension_mismatch` (an .exe named .pdf), `double_extension`, `rtlo_filename`. PEs go to `static_analysis`; detected non-PE formats go to `content_analysis`; the `unknown` category satisfies both predicates. Unknown classifications run both `static_analysis` and `content_analysis`. |
| `static_analysis` | files | **Live** (mock analyzer by default, real one by configuration) | The static analyzer's report, `schema_version` `1.2.0`, defined field by field in `malware_detection/REPORT_CONTRACT.md`. With the default mock, the PE fields are canned values. This is extracted evidence, not a verdict. It runs for PE/DOS, unknown-category input, and missing/failed type output; other detected non-PE categories create no row. |
| `content_analysis` | detected non-PE files, including unknown | **Live** (off if `CONTENT_ANALYZER_PATH` is empty) | `{ analyzer_version, filename, category, format, risk_level: "none"\|"low"\|"medium"\|"high", findings[], indicators: { urls[], domains[], ips[] }, details, tools: { oletools } }`. Each finding is `{ id, severity: "low"\|"medium"\|"high", description, evidence? }`, worst first. Office: macros, auto-run macros, remote templates, external OLE objects, DDE, ActiveX, embedded objects. PDF: auto-run JavaScript, `/Launch`, embedded files, `#`-escaped keywords (looks inside compressed streams). Scripts: download-and-run, encoded/obfuscated commands, Defender tampering, persistence, and a high-severity `shell_fork_bomb` finding for a standalone shell fork bomb. Source code (`.c/.cpp/.h/.cs/.go/.rs/.java`): process injection, embedded shellcode, keylogging, anti-debugging (static only, never compiled). Archives (ZIP, tar, gzip): every file inside is analyzed (up to 3 levels deep), plus zip-bomb, password, path-traversal and double-extension checks; `details.members[]` holds each member's result. Also `.lnk`/`.url` shortcuts, HTML/SVG/HTA, OneNote, RTF, CSV. `risk_level` is the worst finding's severity: evidence, not a verdict. |
| `static_ml` | files | **Live** | Scored report fields are documented below. |
| `sandbox` | files | **On by default (team VM); off when `SANDBOX_URL=off`** | The sandbox's `/detonate` response as-is: `{ job_id, original_filename, timeout_seconds, parse_error, summary: { process_count, network_count, dns_count, file_drops_count, registry_count, remote_thread_count }, telemetry: { processes[], network[], dns[], file_drops[], registry[], remote_threads[] } }`. Links are not detonated. File types the Windows VM can't run (detected `shell`, `elf`, `macho`, `apk`, `text`, and every `source` format) are not sent; the report is `{ status: "skipped", reason: "not_runnable_in_windows_sandbox", format }`, `behavioral_ml` reports `{ status: "unavailable", reason: "not_runnable_in_windows_sandbox" }`, and both are listed in the verdict's `unavailable[]`. The committed service source does not prove working sample transfer, EVTX export, or containment. |
| `behavioral_ml` | files | **Runs with `sandbox`; off when `SANDBOX_URL=off`** | The ML service's score and classification, `{ malicious, risk_score, risk_level, features, evidence[] }`, plus `input_summary` and `adapter_notes[]`. With `BEHAVIORAL_ML_ADVISORY=true`, `advisory_only` marks scores shown for review. Verdicts and signature learning ignore these scores. Detected PDFs report `{ status: "unavailable", reason: "pdf_behavioral_model_unvalidated" }`. Their sandbox telemetry remains available. |
| `llm` | files, links | **Configured when `LLM_DIR` is set** | `{ threat_intel[], prompt, explanation, explanation_status, explanation_error?, indicators[], stages_used[] }`. `indicators[]` is `{ indicator, type: "hash"\|"url"\|"domain"\|"ip" }`; `threat_intel[]` is the component's demo result for each, `{ indicator, type, status, message }`. `explanation_status` is `"generated"` when the optional Groq call succeeds, `"skipped"` without `GROQ_API_KEY`, `"error"` on provider failure or empty output, or `"not_generated"` when the loaded component has no generator. The last three states retain prompt/intelligence output. `stages_used[]` names available earlier reports. No ATT&CK mapping is returned. |

A scored `static_ml` report contains `status: "scored"`, `modality` (`pe`, `content`, `pdf`, or `script`), `risk_score` (the model's class-1 score), `threshold`, `malicious` (score at or above threshold), `risk_level`, `prediction_source: "trained_model"`, `feature_schema_version`, `model` (artifact filename), and `evidence_source`. PDF scoring uses `pdf_bytes`. `findings_used` applies to content and scripts, and `authenticode` applies to PE. The score is shown separately from the aggregate verdict. Shell and Python scripts use rule-based findings when a matching script model is unavailable. Plain text uses content rules.

If evidence is missing or the selected artifact is absent, the report has `status: "unavailable"`, reason `static_evidence_missing` or `model_not_configured`, and null `risk_score` and `malicious`. An incompatible artifact fails the stage.

New stages appear as extra `results[]` entries. Nothing else about the sample
object changes, so a dashboard that renders `results[]` generically picks them
up without a contract change.

## Routes

### `GET /health`

`200` `{ "status": "ok", "service": "sentinel-backend" }`

### `POST /samples`

Submit a file. `multipart/form-data`, one part named **`file`**. Limit: 25 MiB.

```bash
curl -F "file=@suspicious.exe" http://localhost:3000/api/samples
```

`202 Accepted`, `Location: /api/samples/7`:

```json
{
  "sample_id": 7,
  "submission_type": "file",
  "status": "queued",
  "sha256": "2cdb420b7d09618b3cfd735a82bfbdfea451d822e7c47fcf0d39faf059c46b4d",
  "original_filename": "suspicious.exe",
  "submitted_url": null,
  "file_size": 539,
  "created_at": "2026-10-06T23:02:13.201Z",
  "signature_match": null,
  "job": { "job_id": 7, "status": "queued", "attempts": 0, "error": null,
           "queued_at": "2026-10-06T23:02:13.201Z", "started_at": null, "finished_at": null },
  "results": []
}
```

### `POST /links`

Submit a URL. `application/json`. Only absolute `http://` and `https://` URLs,
up to 2048 characters.

```bash
curl -H "Content-Type: application/json" \
     -d '{"url": "https://example.com/download"}' \
     http://localhost:3000/api/links
```

Responds exactly like `POST /samples`, with `submission_type: "link"`.

The backend **does not visit the URL**. A link gets the signature stage and,
when `LLM_DIR` is configured, the LLM/demo-intelligence stage. The current
sandbox stage applies only to files; URL rendering/detonation is not implemented.

### `GET /samples/{sample_id}`

`200` with the sample object. A finished file scan:

```json
{
  "sample_id": 7,
  "submission_type": "file",
  "status": "completed",
  "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
  "original_filename": "eicar.com",
  "submitted_url": null,
  "file_size": 68,
  "created_at": "2026-10-06T23:02:13.201Z",
  "signature_match": true,
  "job": { "job_id": 7, "status": "completed", "attempts": 1, "error": null,
           "queued_at": "2026-10-06T23:02:13.201Z",
           "started_at": "2026-10-06T23:02:13.204Z",
           "finished_at": "2026-10-06T23:02:13.259Z" },
  "results": [
    { "stage": "signature", "status": "complete", "signature_match": true,
      "report": { "matched": true, "checked": "sha256",
                  "match": { "type": "sha256", "name": "EICAR-Test-File",
                             "severity": "test",
                             "source": "EICAR standard antivirus test file (68 bytes)" } },
      "error": null, "created_at": "2026-10-06T23:02:13.205Z" },
    { "stage": "static_analysis", "status": "complete", "signature_match": null,
      "report": { "schema_version": "1.2.0", "...": "see malware_detection/REPORT_CONTRACT.md" },
      "error": null, "created_at": "2026-10-06T23:02:13.207Z" }
  ]
}
```

### `GET /samples?limit=20&offset=0`

Scan history, newest first. `limit` is 1 to 100 (default 20).

```json
{ "total": 42, "limit": 20, "offset": 0, "samples": [ { "...sample object..." } ] }
```

## Accounts and login

Signing in is optional: the dashboard's "No Sign In" mode keeps working.
When someone is signed in, their scans are tied to their account.

| Route | Body | Success | Errors |
|---|---|---|---|
| `POST /auth/register` | `{ "username", "password" }` | `201 { user }`, and signs in | `400 invalid_username`, `400 invalid_password`, `409 username_taken`, `403 registration_closed` |
| `POST /auth/login` | `{ "username", "password" }` | `200 { user }` | `400 missing_credentials`, `401 invalid_credentials`, `429 too_many_attempts` |
| `POST /auth/logout` | none | `204` | |
| `GET /auth/me` | none | `200 { user }` | `401 not_authenticated` (a guest) |

`user` is `{ id, username, created_at }`. Usernames are 3 to 32 characters
(letters, numbers, `.`, `-`, `_`) and are case-insensitive; passwords are 8
to 128 characters.

**How the session works.** Register and login set an `HttpOnly`,
`SameSite=Lax` cookie named `sentinel_session`; the browser sends it with
every later request, so the dashboard never handles a token itself. It
lasts 7 days (`SESSION_TTL_HOURS`) or until logout.

**Calling the API from the pages.** Open the dashboard from the backend,
`http://localhost:3000/`, and plain `fetch("/api/...")` carries the cookie.
If the pages are served from another origin (Live Server on port 5500), use
`fetch("http://localhost:3000/api/...", { credentials: "include" })`; that
origin must be in `CORS_ORIGINS`. Opening the HTML file directly
(`file://`) will not keep you signed in.

**Effect on scans.** A scan submitted while signed in belongs to that user.
`GET /samples` lists the caller's own scans (guests see guest scans), and
`GET /samples/{id}` answers `404` for a scan that belongs to someone else.

## Errors

Every error is JSON: `{ "error": "<code>", "message": "<human readable>" }`.
Branch on `error`, display `message`.

| HTTP | `error` | When |
|---|---|---|
| 400 | `missing_file` | `POST /samples` with no `file` part. |
| 400 | `missing_url` | `POST /links` with no `url` string. |
| 400 | `invalid_url` | Not an absolute http(s) URL. |
| 400 | `url_too_long` | Over 2048 characters. |
| 400 | `invalid_json` | Body is not valid JSON. |
| 404 | `not_found` | Unknown route or `sample_id`. |
| 413 | `upload_rejected` | File over 25 MiB. |
| 500 | `internal_error` | Unexpected; details are in the server log only. |

A stage failing is **not** an HTTP error: the scan still returns 200/201, and
the failure is in that stage's `results[].error`. Stage error codes so far,
all from `static_analysis`: `NONZERO_EXIT` (most often: not a valid PE file;
`error.details.analyzer_error` then holds the analyzer's own
`{ error, message }`, e.g. `PEFormatError`),
`TIMEOUT`, `BAD_JSON`, `UNSUPPORTED_SCHEMA`, `LAUNCH_FAILED`,
`INPUT_NOT_FOUND`. From `sandbox` and `behavioral_ml`: `CONNECTION_FAILED`,
`TIMEOUT`, `BAD_STATUS`, `BAD_JSON`; `TELEMETRY_PARSE_ERROR` (the sandbox ran
but could not read its Sysmon log, so nothing is scored); `BAD_SANDBOX_REPORT`;
and, on `behavioral_ml` only, `NO_SANDBOX_REPORT` (the sandbox stage failed).
From `file_type` and `content_analysis`: `LAUNCH_FAILED` (Python or the
script not found), `TIMEOUT`, `NONZERO_EXIT`, `BAD_JSON`. If `file_type` fails,
`static_analysis` runs for the file as it did before file types existed.

## Reviewed file signatures

`GET /api/auth/me` adds `user.can_review_signatures`. Review access is configured
using `SIGNATURE_REVIEWER_USERNAMES`; it is disabled by default. See
[setup and capture rules](signature-learning.md).

Sample responses add `signature_learning: null` or
`{ candidate_id, status, contributed }`. Status is `pending`, `confirmed`,
`rejected`, or `revoked`; it describes the current review record, not the
scan-time signature verdict. No cross-user evidence is returned with a sample.

The following endpoints require a signed-in designated reviewer (401 for guests,
403 for other users):

| Method and path | Behavior |
|---|---|
| `GET /api/signature-candidates?status=pending&limit=20&offset=0` | List candidates with occurrence counts. Omit status for all. Returns `{ total, limit, offset, candidates }`. |
| `GET /api/signature-candidates/:id?limit=20&offset=0` | Candidate, version, paginated immutable `occurrences` with `evidence`, `occurrence_count`, and review audit history. |
| `POST /api/signature-candidates/:id/review` | JSON `{ action, reason, expected_version }`; returns updated detail. |

Pagination defaults to 20 and is capped at 100. Unknown IDs return 404. Actions:
`confirm`/`reject` for pending candidates, `revoke` for confirmed candidates,
`reopen` for rejected/revoked candidates. Reasons require 1–2000 non-whitespace
characters after trimming; `expected_version` is the version from the detail.
Invalid input returns 400, a stale version or invalid transition returns 409,
and non-JSON review submissions return 415. New evidence also increments the
version, so a reviewer cannot unknowingly approve an out-of-date view.

Confirmed hashes participate in new signature checks immediately. Revocation
removes that learned match immediately; neither action changes old scan results
or overrides a matching curated/imported catalog entry. Candidate-recording
errors fail the job with `SIGNATURE_RECORDING_FAILED` in `job.error`, preserving
completed stage results.

## Open questions

1. **Route names.** `docs/component-plan.example.md` on `main` sketches
   `POST /scans`; this implementation uses `/api/samples` and `/api/links`.
   Renaming is a one-line change on the backend. Which does the dashboard
   want?
2. **Overall verdict.** Drafted by the backend (see "The verdict"). The
   dashboard team should confirm the four levels and the rules, and the ML
   team whether a heuristic `malicious: true` should stay `suspicious`.
3. **Authentication.** Accounts and sessions exist (see "Accounts and
   login"), but signing in is optional. Should scanning require an account
   once the demo is shared beyond localhost?
4. **CORS.** Allowed only for origins in `CORS_ORIGINS` (Live Server's port
   5500 by default). Not needed when the backend serves the pages.
5. **Progress updates.** Polling only. Is that enough, or does the dashboard
   want server-sent events?
6. **Signature match and later stages.** A signature match does not stop the
   pipeline; later stages still run. The verdict is already `malicious` as
   soon as the scan finishes, so short-circuiting would only save time
   (skipping the sandbox). Should a known-bad hash short-circuit?
