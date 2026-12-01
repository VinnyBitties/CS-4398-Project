# Remembering suspicious files

New file scans can save an **unconfirmed finding** after behavioral ML flags a
potential threat or the trained Isolation Forest reports an anomaly. A designated
reviewer must confirm the finding before its SHA-256 becomes an active signature.
An anomaly alone is not proof of malware.

## Enable review access

1. Register the intended reviewer account normally, or use an existing account
   whose ownership you have verified.
2. In `backend/.env`, set `SIGNATURE_REVIEWER_USERNAMES` to its username. Multiple
   usernames are comma-separated and matched case-insensitively:

   ```dotenv
   SIGNATURE_REVIEWER_USERNAMES=Axel,Diego
   ```

3. Restart the backend after installing this change or changing this setting.
   Additive database tables are created automatically. No reviewer is enabled
   when the setting is empty. Allowlisted usernames are reserved against new
   registration; create the account before adding it to the allowlist.
4. Log in and choose **Signature review** in the sidebar, or open
   `http://localhost:3000/dashboard/signatures.html`.

Inspect the score, threshold, anomaly result, model metadata, and event excerpts.
Enter an explanation to confirm or reject a pending finding. Confirmed signatures
can be revoked. Rejected or revoked findings can be explicitly reopened for review.
Each decision records its author, reason, time, and previous/new status.

Confirmations and revocations affect future scans immediately; no restart is
needed for review decisions. They apply to all users sharing the same database.
An identical file matches even if renamed; changing any file content changes its
hash. This does not learn behavioral signatures, recognize related variants,
retrain a model, or insert domains/URLs into the catalog.

## Capture rules and storage

- Only new file scans are considered; there is no historical backfill.
- The signature stage must complete with `matched: false`, and the sandbox and
  behavioral ML stages must complete with usable, nonempty telemetry.
- A classifier or heuristic `malicious: true` decision must carry a valid score,
  source and threshold, with its decision score meeting the threshold. Trained
  classifier results must report a loaded classifier. A trained anomaly must
  report a loaded anomaly model, `anomaly_prediction: "anomaly"`, and a finite
  raw anomaly score. Either trigger suffices.
- Failed, missing, malformed or empty telemetry and explicitly synthetic reports
  are excluded. A model trained on synthetic data is still a trained model; this
  feature does not validate its real-world accuracy.
- One candidate exists per SHA-256. Each qualifying scan adds one immutable
  evidence snapshot; retrying the same scan cannot duplicate or replace it.
  Snapshots include scan/result IDs, model information, decisions, features,
  counts, and up to 50 events per category. No extra binary copy is stored.
- Repeated detections update the last-detected time and version, but never reopen
  a rejected/revoked finding or automatically change its review status.
- The existing catalog and imported hash feed keep priority. Only confirmed
  candidates are queried as an additional signature source. All remaining scan
  stages still run after a signature match.

The three additive tables are `signature_candidates`, `signature_occurrences`,
and `signature_reviews`, with SQLite and PostgreSQL schemas. Review writes and
occurrence recording use transactions. Version checks reject stale reviews with
HTTP 409; refresh and inspect the latest evidence before submitting again.

If recording fails, the job ends as `failed` with `SIGNATURE_RECORDING_FAILED` in
its error message. Completed stage reports remain available. Restore database
availability and resubmit the scan; the failure must not silently lose a finding.

## What ordinary users see

Reports shows the file's current review status separately from its historical
scan-time signature result. Pending findings never set `signature_match: true`.
Confirmation/revocation never rewrites old results. Ordinary users receive only
the candidate ID, status, and whether their scan contributed evidence. They do
not receive other users' filenames, reports, review notes, or detection counts.

Reviewers can inspect cross-user evidence through the restricted review API.
This does not expand their access to the existing `/api/samples/:id` API.
Guest scans can contribute findings, but guests cannot review them.

Current sandbox output does not establish that every event belongs to the
submitted file and run. Evidence is explicitly labeled **telemetry attribution
unverified**. Reviewers must check for stale/system activity; this feature does
not fix sandbox attribution or the models' training data.

## Verification

From the repository root:

```powershell
node --test backend/test/signatureLearning.test.js backend/test/signaturePersistence.test.js
$env:DASHBOARD_BROWSER_PATH = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
npm.cmd --prefix backend run test:dashboard
```

Browser verification uses inert constructed fixtures and isolated storage. The
external sandbox/ML stages are replaced in the test process while the real
upload, hashing, queue, review API, Reports page and reviewer page are exercised.
No executable is detonated. Tests cover pending capture, authorization, privacy,
duplicate scans, concurrent review, review history, exact-file repeat matches,
revoke/reopen/reject, failed persistence, process restart, safe rendering and
mobile layout. This does not verify a live sandbox detonation.

The learning tests also support the backend's `TEST_DATABASE_URL` disposable
PostgreSQL harness (`npm run test:pg` from `backend`). It empties test tables;
never point it at a database containing real accounts or scans. The persistence
and browser tests deliberately use isolated SQLite storage.
