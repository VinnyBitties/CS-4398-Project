# Behavioral and Static Machine Learning

## Purpose and status

`ML/` contains separate behavioral and static paths. Behavioral ML validates sandbox reports and produces a heuristic or trained result. Static ML selects one of two classifiers: PE analyzer evidence or non-PE file-type/content-analysis evidence. The static inference and backend integration are implemented; the behavioral model has a reproducible synthetic workflow.

The behavioral workflow's synthetic records are not malware-detection evidence. The default PE and content joblib models ship with the repository. The processed Office corpus is ignored and is only needed for retraining. The Office `.xls` model was refined with aggregate macro-evidence counts, but evaluation is still limited by folder-derived labels and missing family grouping. PE generalization also needs broader held-out evaluation.

## Source layout

| Path | Responsibility |
| --- | --- |
| `ML/config.py` | Ordered features, feature-schema version, keywords, defaults |
| `ML/report_parser.py` | Validation, normalization, features, heuristic risk/evidence |
| `ML/model_utils.py` | Strict record/label handling, matrices, model schema metadata |
| `ML/synthetic_reports.py` | Deterministic inert sandbox-compatible report generation |
| `ML/build_dataset.py` | Strict manifest-to-JSON records or feature CSV export |
| `ML/split_dataset.py` | Stratified train/validation/test and train-benign partitions |
| `ML/train_classifier.py` | Random Forest training with schema metadata |
| `ML/train_anomaly.py` | Isolation Forest training on explicit benign records |
| `ML/tune_threshold.py` | Validation-only F1 threshold selection |
| `ML/evaluate.py` | Classifier/anomaly metrics from labeled records |
| `ML/predict.py` | Heuristic/model CLI and HTTP inference plus health metadata |
| `ML/test_end_to_end.py` | Generation-to-saved-model HTTP integration test |
| `ML/static_features.py` | Independent PE and content evidence feature extractors |
| `ML/train_static.py` | Trains PE or content joblib classifiers from labeled records |
| `ML/static_predict.py` | Selects the PE or content model for each report |
| `ML/prepare_content_corpus.py` | Builds deduplicated content records from the labeled Office archive |
| `ML/evaluate_static.py` | Validation threshold selection and held-out, per-format evaluation |
| `ML/download_pe_refinement_subset.py` | Selects a fresh PortableApps-focused PE evaluation cohort |
| `ML/build_pe_refinement_training.py` | Adds prior PortableApps validation records to an experimental PE train set |
| `ML/evaluate_pe_static.py` | Validation threshold selection, PE test metrics, and SHA overlap audit |
| `ML/download_official_pe_corpus.py` | Downloads hash-deduplicated PEs from publisher-controlled archives |
| `ML/verify_official_pe_corpus.py` | Checks Authenticode signatures and selects a publisher-balanced benign set |
| `ML/prepare_official_pe_training.py` | Runs the project analyzer and exports signed benign PE records |
| `ML/build_pe_official_training.py` | Combines prior training rows with publisher-signed benign PE records |

Exact commands and cautions are in [ML/SYNTHETIC_DATA.md](../../ML/SYNTHETIC_DATA.md).

## Input contract

The parser accepts a current sandbox shape with nonnegative summary counts and event arrays for processes, files, registry, network, DNS, and remote threads. A documented legacy shape is also normalized.

Missing/unusable telemetry, invalid counts, invalid arrays, or invalid signatures raise errors rather than becoming zero activity. Summary counts are authoritative because event arrays can be abbreviated. The backend's `sandboxToMl.js` maps known producer fields into this contract.

## Feature schema

The ordered features are:

1. `num_processes_created`
2. `num_files_written`
3. `num_registry_keys_set`
4. `num_network_connections`
5. `num_dns_requests`
6. `num_signatures_matched`
7. `max_signature_severity`
8. `has_persistence_signature`
9. `has_network_signature`

`FEATURE_SCHEMA_VERSION` and the ordered names are attached to newly trained estimators. Prediction rejects known incompatible schema/count metadata. Older models can load but report `schema_verified: false`; feature-count equality alone cannot prove semantic compatibility.

## Heuristic and model output

Without a classifier, `risk_score` comes from a deterministic heuristic and `prediction_source` is `heuristic`. This score is not a calibrated probability.

With a classifier, the malicious-class probability is compared with the explicitly supplied threshold and `prediction_source` is `trained_model`. Anomaly output is separate: `anomaly_prediction`/`anomaly_score` do not replace the main risk verdict.

Health and prediction responses include:

- Active threshold and runtime feature schema.
- Classifier/anomaly loaded state and estimator type.
- SHA-256 artifact version for models loaded from disk.
- Recorded schema version and `schema_verified` state.

Local model paths are not exposed.

## Reproducible synthetic workflow

The development path is:

```text
ML/synthetic_reports.py
  → ML/build_dataset.py
  → ML/split_dataset.py
  → train classifier/anomaly
  → ML/tune_threshold.py on validation
  → evaluate untouched synthetic test split
  → ML/predict.py --serve
```

Generation uses inert report strings and a fixed seed. Export rejects invalid reports/labels. Splitting is stratified, rejects duplicate reports/job IDs, and reserves train, validation, and test partitions. Threshold tuning maximizes malicious-class F1 on validation probabilities with deterministic tie-breaking.

The committed end-to-end test is designed to exercise this development workflow, but the current end-to-end test was blocked when `split_dataset.py` could not import NumPy. Synthetic labels/scenarios are invented, some classes intentionally share feature vectors, and metrics are not real-world malware-detection evidence. Real sample-family grouping and temporal/leakage controls remain the team's responsibility.

## HTTP inference

```bash
python ML/predict.py --serve \
  --classifier-model models/random_forest.joblib \
  --anomaly-model models/isolation_forest.joblib \
  --threshold 0.5
```

- `GET /` and `/health` return service/model metadata.
- `POST /`, `/analyze`, and `/analyze-report` accept one report.
- Invalid JSON/report/model input returns JSON with status 400.

The server is a development `ThreadingHTTPServer` with no authentication, TLS, request-size/rate controls, or production lifecycle. Bind it to loopback unless protected by a reviewed deployment boundary.

## Static inference for PE and non-PE

The backend runs `static_ml` after available static evidence. PE/DOS inputs use
the PE report and `STATIC_PE_MODEL`; other formats use `file_type` plus
`content_analysis` and `STATIC_CONTENT_MODEL`. The artifacts have independent
feature contracts and schema checks. Content `risk_level` is validated but
excluded as an ML feature because it is derived from the findings. The content
schema `content-analysis-static-v4` uses explicit features for known finding
IDs plus counts of structured macro auto-execution and suspicious-keyword
evidence. The corpus stores these counts without retaining the extracted macro
strings. Inference remains compatible with v3 artifacts.

Train PE from the development handoff or non-PE records from a JSON array:

```bash
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/train_static.py \
  --handoff-dir "ML training data/development" --out-dir ML/models
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/train_static.py \
  --records "ML training data/content-static/train.json" --out-dir ML/models
```

Prepare the local 600-file, hash-disjoint PE holdout from the existing Thcrull
dataset revision, then run the project's static analyzer over each selected
file. The downloader reads the benign bundles and password-protected malware
archives without executing samples; `7z` is required for the latter. These
artifacts are ignored by Git because they contain real malware samples:

```bash
python3 ML/download_pe_subset.py --dry-run
python3 ML/download_pe_subset.py
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/prepare_pe_evaluation.py
```

This selects 100 benign and 100 malicious validation samples, plus 200 of each
for test, excluding hashes and archive paths in the existing development and
historical-test manifests. It is a same-source holdout, not external or
family-independent validation.

Evaluate PE models with distinct, labeled validation and test JSON arrays in
the same record shape accepted by `train_static.py` (`modality: "pe"`, integer
`label`, and a PE analyzer `report`). Threshold selection uses validation data;
test data is used only for final metrics. Provide training records too to check
for SHA-256 overlap with both evaluation partitions:

```bash
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/evaluate_pe_static.py \
  --model ML/models/static_pe.joblib \
  --train-records "path/to/train.json" \
  --validation-records "path/to/validation.json" \
  --test-records "path/to/untouched-test.json" \
  --out "path/to/pe-evaluation.json"
```

The current PE handoff's historical-test partition has already informed
development and must not be presented as a fresh independent evaluation. The
PE labels are unverified publisher-source categories; a zero SHA overlap does
not establish malware-family independence or label correctness.

The November 30, 2026 same-source PE holdout contained 100 benign and 100
malicious validation records, plus 200 benign and 200 malicious test records.
The 0.5 validation-selected threshold produced 78.5% validation accuracy. On
test it produced 65.8% accuracy, 0.734 ROC-AUC, 85.0% malicious recall, and
61.4% malicious precision. The test confusion matrix was 93 true negatives,
107 false positives, 30 false negatives, and 170 true positives. SHA-256
overlap was zero across the 287 training, 200 validation, and 400 test records.
Validation error review found 24 of 27 benign false positives among the 30
PortableApps records (80%); there were no false positives among 13
Benign-NET-netwindows or 28 PortableAppsInstallers records, and three among 29
SysinternalsSuite records. The PE development handoff contains no
PortableApps records, pointing to a benign-source coverage gap to address
before threshold changes.
Labels remain source-derived and unverified, and no family grouping was
available; treat these as diagnostic same-source results, not an external
effectiveness claim. The local metrics and reports are in the ignored
`ML training data/pe-holdout/` directory.

Reproduce the targeted PortableApps refinement experiment with a fresh cohort:

```bash
python3 ML/download_pe_refinement_subset.py --dry-run
python3 ML/download_pe_refinement_subset.py
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/prepare_pe_evaluation.py \
  --subset-dir "ML training data/pe-refinement"
ML/.venv-runtime/bin/python ML/build_pe_refinement_training.py
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/train_static.py \
  --records "ML training data/pe-refinement/train.json" \
  --out-dir "ML training data/pe-refinement/models"
```

The downloader's selected files and generated models stay in the ignored
`ML training data/pe-refinement/` directory. Evaluate the experimental model
and the current baseline against the same fresh validation/test arrays with
`ML/evaluate_pe_static.py`; include each model's corresponding training JSON in
`--train-records` to audit split overlap. Do not use the earlier PortableApps
validation records as evaluation data after adding them to training.

### PortableApps false-positive refinement experiment

To address the PortableApps false-positive concentration, an experimental
training set adds the 30 PortableApps benign records from the earlier
validation set to the 287 development records. Because those 30 records now
inform training, they are not used for evaluation. A new hash-disjoint cohort
from the same pinned dataset revision was downloaded and analyzed: 30
PortableApps benign and 30 malicious validation records, plus 70 of each for
test. Benign-NET candidates were excluded after their hashes were found in
prior data. All 200 new records analyzed successfully, and SHA-256 overlap
between training, validation, and test was zero.

On the fresh test split, the baseline model at its validation-selected
threshold (0.900385) had 65.0% balanced accuracy, 0.659 ROC-AUC, and 42.9%
malicious recall, with 9 false positives among 70 benign PortableApps files.
The experimental model at its independently validation-selected threshold
(0.688434) had 75.7% balanced accuracy, 0.803 ROC-AUC, and 64.3% malicious
recall, with the same 9/70 benign false positives. At the default 0.5
threshold, false positives fell from 58/70 for the baseline to 30/70 for the
experimental model, while malicious recall was 87.1% and 80.0%, respectively.
These are promising but limited same-source results from a small cohort with
unverified source-derived labels and no family-level separation. The
experimental model remains a local artifact in the ignored refinement
directory; it has not replaced the project's active model. The experiment
files and reports are under `ML training data/pe-refinement/`.

### Publisher-signed benign PE expansion

A separate corpus was collected from Microsoft Sysinternals Nano, the
Notepad++ 8.9.9.1 x64 portable release, and VideoLAN VLC 3.0.24 x64. The
Notepad++ archive matched its release-published SHA-256, and the VLC archive
matched VideoLAN's SHA-256 sidecar. All selected PE files also passed
Authenticode signature and certificate-chain verification for the expected
publisher. After hash deduplication against the existing development and PE
evaluation corpora, 46 files were selected for training: 20 Microsoft, 6
Notepad++, and 20 VideoLAN files. The larger downloaded inventory is not
automatically considered benign training data; signature verification and a
per-publisher cap limit the selected set.

The publisher-expanded training set contained 363 records: the original 287 development
records, 30 PortableApps benign records used in the previous refinement, and
these 46 publisher-signed files. An owner-provided benign record for the
verified Claude installer brought the baseline to 364 rows. The prior baseline
is backed up at `ML training data/pe-official/models/static_pe.pre-portableapps-corpus.joblib`;
the earlier pre-Claude version
is backed up at `ML training data/pe-official/models/static_pe.pre-claude.joblib`;
the original model is at `ML training data/pe-official/models/static_pe.baseline.joblib`.
Experimental artifacts from this sweep stay local. The two default static model files are tracked. The active model was later replaced by
the 384-record refinement described below; its threshold remains 0.5.

For a new comparison, a fresh Thcrull cohort excluded the earlier holdout,
refinement cohort, and signed publisher files. It contains 20 benign and 20
malicious validation records, plus 19 benign PortableApps and 26 malicious
test records. All 85 files analyzed successfully and the SHA-256 overlap
audit across training/validation/test was zero. At the validation-selected
threshold, the existing model reached 53.4% test balanced accuracy, 0.510
ROC-AUC, and 38.5% malicious recall, with 6 false positives among 19 benign
files. The expanded model reached 59.5% balanced accuracy, 0.694 ROC-AUC, and
76.9% malicious recall, with 11/19 benign false positives. At the default 0.5
threshold, the baseline had 16/19 benign false positives and 84.6% malicious
recall; the expanded model had 11/19 and 76.9%, respectively. Those comparison
metrics are for the 363-record model before the Claude record was added. This
remains a prototype result: the fresh test set is small, the benign
false-positive rate is high, labels are source-derived, and sample-family
independence is unknown.

The uploaded `Claude Setup.exe` has SHA-256
`f48c7eed24d9708b49a78fa23a68210fd787a3c97a791ed4a83b6f81bb853889` and a
valid Authenticode signature for Anthropic, PBC. The PE model now uses schema
`pe-static-v2`, adding a `known_benign_publisher` feature. At inference,
`osslsigncode` verifies the uploaded PE signature; only a verified publisher
represented by verified benign PE training records sets this feature. A valid
signature from an unknown publisher does not. If the verifier is missing or
cannot run, scoring continues without this feature. Signature status and signer
are included in the static ML report. Each developer machine needs its own
`osslsigncode` installation; the binary and `backend/.env` are intentionally
not committed.

When `start_project.py` cannot find the configured verifier, it offers an
interactive install through the platform package manager. On Ubuntu/Debian it
uses `apt-get`, on macOS it uses Homebrew, and on Windows it uses WinGet. The
install may request administrator approval. Declining or running without an
interactive terminal leaves the verifier optional; the rest of the scan starts
without publisher evidence. Install manually when preferred:

```bash
# Ubuntu / Debian
sudo apt update && sudo apt install osslsigncode

# macOS with Homebrew
brew install osslsigncode
```

For Windows, the launcher uses WinGet's `MichalTrojnara.osslsigncode` package.
If WinGet is unavailable, download and extract the Windows archive from the
[upstream releases](https://github.com/mtrojnar/osslsigncode/releases), then
add its executable directory to `PATH`. Confirm the command works with
`osslsigncode --version`. The tracked `backend/.env.example` uses
`OSSLSIGNCODE_PATH=osslsigncode`, which resolves through `PATH`; set an absolute
path in the local `backend/.env` if needed. Restart the backend after changing
this setting so the static ML child process inherits it. See the [Ubuntu
package listing](https://packages.ubuntu.com/noble/osslsigncode) and
[Homebrew formula](https://formulae.brew.sh/formula/osslsigncode) for the
package-manager entries.

Adding the Claude report as a benign training record reduced its previous score
from 89.6% to 62.0% before signature features were added. With `pe-static-v2`,
direct inference on that executable scores 34.4%, below the unchanged 50%
threshold. This is a targeted known-publisher example, not an independent
accuracy result. The pre-refinement `pe-static-v2` model was rerun against the existing
45-record test cohort: at 0.5 it had 59.5% balanced accuracy and 76.9%
malicious recall, with 11 false positives among 19 benign files. Validation
selected 0.558, but that threshold is not active. These partitions have already
informed development, so the results are diagnostic rather than fresh efficacy
claims. Signature verification found six signed holdout files (five labeled
benign and one malicious, signed by ASUS); none used a publisher in the benign
training allowlist, so all received a zero `known_benign_publisher` feature.
This is why the signature feature does not alter those holdout metrics. Error
review found that all 11 false positives were labeled-benign PortableApps files,
while all six false negatives were from the malware-samples source. One missed
sample, `AsusUpdateCore.exe`, has a verified ASUS signature despite its
malicious source label. Its local provenance only identifies the dataset's
`malware_samples` archive; the signature and filename alone don't resolve its
label, so it remains unadjudicated and excluded from training.

An error-focused experiment moved the 11 false-positive PortableApps records
into development, producing 375 training rows. On the remaining 34 records (8
benign and 26 malicious), the 364-row baseline had 0 false positives and 6 false
negatives; the experimental model had 1 false positive and 5 false negatives.
Because those 34 records were selected after reviewing the prior errors, this
is a biased diagnostic slice, not a fair model comparison; the experiment did
not replace the active model. The local experiment is under
`ML training data/pe-refinement/portableapps-error-augmented/`.

The pinned source has only seven unused PortableApps archives under 100 MiB.
Getting 35 unused archives requires roughly 4.7 GB of compressed downloads, so
that is not a proportionate next training step for this project. The local error review is
`ML training data/pe-official-evaluation/authenticode-v2-error-review.json`.
Raising the threshold above the prior 62.0% score would lower
malicious recall on the existing validation split from 90% to 65%; the global
threshold remains unchanged. The additional labeled row is stored locally at
`ML training data/pe-official/verified-benign-additions.json`.
Re-evaluation on the already-used cohort selected threshold 0.537, with 82.5%
validation balanced accuracy and 60.2% test balanced accuracy; this is a
diagnostic rerun, not a new independent result. The active artifact retains
0.5.

The new data and result files are ignored by Git and stay under
`ML training data/pe-official/` and `ML training data/pe-official-evaluation/`.
The publisher sources are [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite),
[Notepad++ official releases](https://github.com/notepad-plus-plus/notepad-plus-plus/releases),
and the [VideoLAN release directory](https://download.videolan.org/pub/vlc/last/win64/).

### Official PortableApps refinement

To address the PortableApps false-positive cluster without downloading several
gigabytes from the pinned research dataset, a separate corpus was prepared from
the [official PortableApps app directory](https://portableapps.com/apps). Each
package was downloaded through its official page and matched the SHA-256 shown
there. The package Authenticode status is recorded; 12 of 14 package signatures
verified and two did not. The extracted PE signature status is recorded too.
Unsigned or unverifiable app binaries are labeled from their official package
source. This is distribution provenance, not a guarantee that every app is safe.

The corpus has nine app products for training and five different app products
for benign evaluation. A separate 20-file malicious evaluation cohort was
downloaded from the pinned Thcrull revision, excluding existing project hashes
and archives. The combined evaluation has 25 records (5 benign, 20 malicious)
and no SHA-256 overlap with either model's training set. The experiment adds
nine official-source benign PEs and the 11 consumed false positives to the
prior training set; the 11 old errors are development data and are not reused
in the new evaluation. The resulting training set has 384 rows.

At the unchanged 0.5 threshold, the former active model produced 5 false
positives among 5 benign apps and 4 false negatives among 20 malicious samples
(40.0% balanced accuracy, 80.0% malicious recall, 0.730 ROC-AUC). The refined
model produced 1 false positive and 5 false negatives (77.5% balanced accuracy,
75.0% malicious recall, 0.830 ROC-AUC). This is a useful targeted reduction in
false positives with one additional missed malicious sample. The active
`ML/models/static_pe.joblib` now uses the refined model and still has threshold
0.5; the prior active model is retained in the backup path above. The Claude
installer scores 33.3% with the active model.

Treat this as a small, source-limited prototype comparison: only five benign
apps were held out, malicious labels are inherited from the dataset folder,
and family-level independence is unavailable. The comparison report and
source manifests are local under
`ML training data/portableapps-official/`.

Rebuild and compare this local experiment with:

```bash
OSSLSIGNCODE_PATH=/path/to/osslsigncode PYTHONPATH=ML \
  ML/.venv-runtime/bin/python ML/prepare_portableapps_corpus.py
OSSLSIGNCODE_PATH=/path/to/osslsigncode PYTHONPATH=ML \
  ML/.venv-runtime/bin/python ML/prepare_fresh_pe_malware.py --count 20
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/build_portableapps_refinement.py
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/build_pe_official_training.py \
  --additional-records "ML training data/portableapps-official/benign-development-additions.json" \
  --out "ML training data/portableapps-official/train-experiment.json"
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/train_static.py \
  --records "ML training data/portableapps-official/train-experiment.json" \
  --out-dir "ML training data/portableapps-official/models" --threshold 0.5
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/compare_pe_static_models.py \
  --baseline-model "ML training data/pe-official/models/static_pe.pre-portableapps-corpus.joblib" \
  --candidate-model "ML training data/portableapps-official/models/static_pe.joblib" \
  --evaluation-records "ML training data/portableapps-official/evaluation.json" \
  --baseline-train-records "ML training data/pe-official/train.json" \
  --candidate-train-records "ML training data/portableapps-official/train-experiment.json" \
  --threshold 0.5 --out "ML training data/portableapps-official/comparison.json"
```

Rebuild the publisher corpus locally with `osslsigncode` available on PATH and
Microsoft code-signing roots available through `mscerts`:

```bash
python3 ML/download_official_pe_corpus.py
ML/.venv-runtime/bin/python -m pip install mscerts
python3 ML/verify_official_pe_corpus.py \
  --osslsigncode /path/to/osslsigncode \
  --ca-file "ML/.venv-runtime/lib/python3.12/site-packages/mscerts/cacert.pem"
ML/.venv-runtime/bin/python ML/prepare_official_pe_training.py
ML/.venv-runtime/bin/python ML/build_pe_refinement_training.py
ML/.venv-runtime/bin/python ML/build_pe_official_training.py \
  --additional-records "ML training data/pe-official/verified-benign-additions.json"
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/train_static.py \
  --records "ML training data/pe-official/train.json" \
  --out-dir ML/models --threshold 0.5
```

If the processed Office records are missing, build them from the downloaded
labeled archive (the ZIP is read in place; samples are not executed or
extracted):

```bash
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/prepare_content_corpus.py \
  --archive "/path/to/Malicious MS Office documents dataset.zip" \
  --out-dir "ML training data/content-static-v4" --workers 8
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/train_static.py \
  --records "ML training data/content-static-v4/train.json" \
  --out-dir "ML training data/content-static-v4/models" --threshold 0.5
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/evaluate_static.py \
  --model "ML training data/content-static-v4/models/static_content.joblib" \
  --validation-records "ML training data/content-static-v4/validation.json" \
  --test-records "ML training data/content-static-v4/test.json" \
  --manifest "ML training data/content-static-v4/manifest.csv" \
  --out "ML training data/content-static-v4/evaluation.json"
```

The active artifact was retrained with v4 features at the existing 0.5
threshold after the candidate comparison below. The earlier v3 artifact is
preserved locally as
`ML training data/content-static-v4/models/static_content.baseline-v3.joblib`.
The runtime needs `oletools` installed to populate the detailed macro evidence;
`start_project.py` installs the Office-analysis requirements if `oletools` is
missing.

### Office macro-evidence refinement

The old feature set recorded whether macro auto-execution and suspicious
keywords were present, but discarded the number of distinct evidence items.
In a 40 benign / 40 malicious `.xls` validation sample, malicious records had
291 suspicious-keyword evidence items versus 72 in benign records. Schema v4
adds two aggregate counts for those findings; it does not store the macro
strings.

The regenerated archive produced 18,525 unique records from 18,539 entries,
with 12,963 training records. The committed v4 model was trained from the
preceding processing pass, which retained 18,523 records and 12,962 training
rows; the regenerated split below was used to rescore both artifacts. On the
same 2,788-record test split and at the
unchanged 0.5 threshold, the v3 baseline had 94.8% balanced accuracy and 91.7%
malicious recall. The v4 model had 96.8% balanced accuracy and 97.4%
malicious recall, with 17 benign false alarms versus 9 for v3. On `.xls`,
v3 recall was 41.5% (0 false alarms among 241 benign files); v4 recall was 89.1%
(11 false alarms among 241 benign files). These are encouraging same-corpus
results, not a fresh independent benchmark: labels come from archive folders,
the split is SHA-deduplicated but not malware-family grouped, and the archive
has already informed project development.

The v4 candidate was selected using training and validation data; the test
partition was not used to tune the threshold. Keep 0.5 as the active threshold
for this comparison rather than choosing a new cutoff from the test results.

For comparison, the current v4 model can also be evaluated with the same
validation/test files:

```bash
PYTHONPATH=ML ML/.venv-runtime/bin/python ML/evaluate_static.py \
  --model ML/models/static_content.joblib \
  --validation-records "ML training data/content-static-v4/validation.json" \
  --test-records "ML training data/content-static-v4/test.json" \
  --manifest "ML training data/content-static-v4/manifest.csv" \
  --out "ML training data/content-static-v4/active-evaluation.json"
```

Direct inference returns `status: scored` for both PE and content reports. If
a checkout reports static ML as unavailable, check that the configured model
artifact exists. The default PE and content artifacts are tracked in
`ML/models/`.

## EMBER2024 PDF static model

Detected PDFs use the PDF-specific model at `ML/models/static_pdf.joblib`. `STATIC_PDF_MODEL` can point the backend at a different compatible artifact. The classifier reads at most 25 MiB of the uploaded file and uses the same byte and printable-string features at training and scan time. PDF rule findings remain available alongside the advisory score. The model score represents the classifier output on its benchmark scale.

The training tool uses only `PDF_train.zip` and `PDF_test.zip` from [the pinned EMBER2024 release](https://huggingface.co/datasets/joyce8/EMBER2024/tree/3d23efef7c0f0b702c5024400cfff4c3744a3832). It verifies both archive hashes and streams their JSON feature rows without extracting sample files. It removes duplicate hashes, keeps weeks 0–41 for training and 42–51 for threshold selection, and evaluates the frozen model on weeks 52–63. The feature contract follows the [EMBER2024 extractor](https://github.com/FutureComputing4AI/EMBER2024/tree/0ef753e81d98bf209f71b03cd331dfc190b5b54d).

With those two archives saved under `ML/models/pdf-static/ember2024`, train from the repository root using new output paths:

```powershell
.\.venv\Scripts\python.exe -B .\ML\train_pdf_static.py --dataset-dir .\ML\models\pdf-static\ember2024 --artifact .\ML\models\static_pdf.joblib --report .\ML\models\pdf-static\benchmark.json
```

The local benchmark fit 41,693 records and selected a 21.6% cutoff on validation. On 11,937 eligible official test records it detected 5,592 of 5,999 malicious-labeled PDFs and flagged 118 of 5,938 benign-labeled PDFs. The resulting rates were 93.2% recall and 2.0% false positives. These are benchmark results for this artifact and cutoff. Deployment-specific accuracy needs an independently labeled sample of PDFs representative of Sentinel uploads.

## Standalone shell and Python models

Sentinel applies shell or Python rules when it recognizes the script format, including files saved with `.txt` that have a recognized interpreter line. Plain text uses content rules and keeps standalone shell fork-bomb findings. Shell, Python, and plain text stay outside the Office model's scope.

Train one candidate per language using a JSON array of independently labeled Sentinel reports. Each row carries `sha256`, `software_group`, `split` (`train`, `validation`, or `test`), `label` (0 for benign or 1 for malicious), and the `file_type` and `content_analysis` report objects from a static scan. Keep repeated hashes out of the dataset and group variants of the same project or malware family in one split. The trainer selects the cutoff on validation and reports the candidate and rule-only baseline on the same test split.

To create those reports from a local, independently labeled collection, make a JSON index with `sha256`, `software_group`, `split`, `label`, and `sample_path` for each file. Relative sample paths are resolved from the index directory. An optional `filename` preserves the original extension when inputs are stored under hash names. The preparation command checks each file against its labeled hash, runs static analysis, and exports measurements and rule IDs. Both classes are required in every split of the combined manifest.

```powershell
.\.venv\Scripts\python.exe -B .\ML\prepare_script_manifest.py --format shell --index path\to\labeled-shell-index.json --baseline .\ML\models\script-static\data\benign-shell-reports.json --output path\to\shell-reports.json
```

```powershell
.\.venv\Scripts\python.exe -B .\ML\train_script_static.py --format shell --manifest path\to\shell-reports.json --artifact .\ML\models\static_shell.joblib --report .\ML\models\shell-evaluation.json
```

Use `--format python` with a separate Python manifest and output paths. Candidate training leaves deployment to an explicit configuration choice. Set `STATIC_SHELL_MODEL` or `STATIC_PYTHON_MODEL` after reviewing the corresponding held-out metrics. Runtime scores are advisory, with rule findings displayed separately.

The signature stage can load independently reviewed malicious hashes with `SIGNATURE_HASHLIST_PATH`. Exact matches apply to known files and keep working if those files are renamed. Measuring detection of unfamiliar scripts requires held-out static reports from both classes.

## Tests

The behavioral and native validation tests include:

- `ML/test_report_parser.py`
- `ML/test_build_dataset.py`
- `ML/test_synthetic_reports.py`
- `ML/test_training.py`
- `ML/test_prediction_metadata.py`
- `ML/test_end_to_end.py`
- `ML/test_validate_native.py`

Run:

```bash
python3 -B -m unittest discover -s ML -p "test_*.py" -v
```

The end-to-end test generates 300 synthetic reports in a temporary directory, exports/splits, trains both model types, tunes the classifier threshold, evaluates the synthetic test partition, starts the actual HTTP process, verifies artifact/schema metadata, compares CLI/HTTP output, and rejects empty telemetry. It does not call the backend or live sandbox.

Fresh 2026-11-19 results appear in [Prototype Status](../prototype-status.md#verification-record).

## Security and quality

- Joblib can execute code while loading; use only trusted artifacts with provenance and hashes.
- Reports can contain sensitive paths, commands, domains, IPs, registry values, and identifiers.
- Synthetic development data must remain clearly labeled.
- Real evaluation needs licensed data, deduplication, family-aware/temporal separation, immutable test data, calibrated thresholds, and confidence intervals as appropriate.
- `health.status: ok` means the service runs; inspect model metadata to learn whether trained models are loaded.

## Known limitations

- No model/dataset card or external benchmark for static malware detection.
- The processed Office training records and experimental artifacts stay local.
- Office `.xls` detection is weak and family-independent validation is unavailable.
- No held-out-family result.
- Static production calibration and feature-importance export remain open. The separate [native validation workflow](native-ml-validation.md) fits and evaluates a calibrator for the Sysmon candidate.
- PE evaluation currently covers a SHA-disjoint subset from the same source as
  training; no independent external or family-held-out PE evaluation exists.
- Random record splitting cannot establish independence between related real samples/families.
- Live behavioral input depends on a sandbox whose transfer/export/containment path is unverified.

## Next work

1. Create real dataset/model cards with licenses, counts, families, hashes, and split policy.
2. Add family-aware/temporal leakage controls and immutable evaluation artifacts.
3. Improve Office `.xls` evidence and labels; validate PE using a held-out cohort.
4. Add model cards, versioned artifact handling, and feature importance.
5. Harden/authenticate the behavioral service and verify it with inert live sandbox output.

## Related documentation

- [Synthetic workflow](../../ML/SYNTHETIC_DATA.md)
- [Dynamic analysis](dynamic-analysis.md)
- [Backend](backend.md)
- [Architecture](../architecture.md)
- [Prototype Status](../prototype-status.md)
