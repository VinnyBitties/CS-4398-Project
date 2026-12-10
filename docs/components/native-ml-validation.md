# Native ML validation

The native candidate uses the retained `targets` feature contract. It combines
PE evidence with attributed Sysmon observations from the first 30 seconds after
verified launch. The same extractor replays the development and evaluation
reports. The hosted CAPE model uses different measurements and needs its own
validation.

## Freeze the candidate

From the repository root, use the interpreter with the project's ML
requirements installed. These PowerShell commands use the local virtual
environment.

```powershell
.venv/Scripts/python.exe -B ML/validate_native.py fit --artifact ML/models/native-validation/candidate.joblib --out ML/models/native-validation/development.json
.venv/Scripts/python.exe -B ML/validate_native.py evaluate --historical --artifact ML/models/native-validation/candidate.joblib --out ML/models/native-validation/historical.json
```

Training uses the 287 development records and their publisher labels.
Development evaluation uses grouped outer folds. Within each outer training
fold, a sigmoid calibrator learns from grouped out-of-fold scores. The alert
threshold uses only development predictions. Preserve the candidate and its
SHA-256 when collecting the final evaluation. Use only trusted joblib artifacts.

The provisional targets are a 1% false-alarm rate and 90% malware detection.
Set them with `--target-fpr` and `--target-recall` before freezing if the
application calls for a different operating point.

To freeze the Extra Trees candidate, add `--estimator extra-trees` and use new
artifact and report paths. The default remains the original random forest so
existing results can be reproduced. Compare candidates within development and
freeze the choice before evaluating on fresh files.

## Run the fresh evaluation

Keep a representative prospective sample of uploads and retain all eligible
attempts, including unsuccessful measurements. Document label evidence and
review labels independently of predictions. Use verified vendor provenance
for legitimate files and analyst-confirmed labels for malicious files. Include
signed installers and ordinary Windows applications. Assign stable software
groups so variants of an application or family share an identifier across all
cohorts. Record the ChatGPT installer as a separate regression case because its
results have already been examined.

The manifest is a JSON object with a `records` array. Each record has these
fields.

| Field | Meaning |
| --- | --- |
| `sample_sha256` | Lowercase SHA-256 of the submitted file |
| `software_group` | Canonical application or malware-family group, using the same grouping as development and history |
| `label` | Integer 0 for benign or 1 for malicious |
| `label_evidence` | Reference to the evidence supporting the label |
| `label_reviewer` | Identifier for the reviewer who verified it independently of the scores |
| `subgroup` | Review category such as `signed_installer` |
| `run_id` | Saved capture UUID, when available |
| `native_input_path` | Path to the saved native input relative to the manifest, or null when the measurement failed |

The saved native input uses the `cfd-unified-input-v1` envelope with matching
sample and run identifiers. See the [recorded handoff](../../ML%20training%20data/README.md)
for the retained evidence format.

The handoff verifier checks exact file bytes. On Windows, use a Git archive made with
`git -c core.autocrlf=false archive` or a checkout that preserves LF line endings. CRLF conversion
changes the expected checksums.

```powershell
.venv/Scripts/python.exe -B ML/validate_native.py evaluate --fresh-manifest path/to/manifest.json --artifact ML/models/native-validation/candidate.joblib --out ML/models/native-validation/fresh.json
```

The report gives coverage, false alarms, and detection rates by file and
subgroup. Its one-sided bounds use software groups as the statistical units.
A benign group has a false alarm if any scored file is flagged. A malicious
group counts as detected if every file in that group is flagged. Unscored
malicious files reduce end-to-end detection. Review the coverage and subgroup
results alongside the bounds.

Use the reported calibration bins to compare mean scores with observed
malicious fractions. Review Brier score and log loss against the raw model and
the development prevalence baseline. A case-control test with an artificially
balanced class mix can measure false alarms and recall. A probability shown
to users needs calibration evidence from a population representative of real
uploads, including the prevalence of malicious files.

Treat the replay of the 96 historical, publisher-labeled records as a
retrospective check. A passing fresh report still needs review of provenance,
coverage, installer performance, and the calibration curve before the
dashboard can use a validated risk label. The validation command does not
deploy a model.
