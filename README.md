# Laravel CWE-209 / CWE-502 regression repository

One synthetic Laravel application, **40 cases**: five cases for each TP, FP, FN and TN scenario for each CWE.

| CWE | TP | FP | FN | TN | Total |
|---|---:|---:|---:|---:|---:|
| CWE-209: diagnostic disclosure in error responses | 5 | 5 | 5 | 5 | 20 |
| CWE-502: unsafe PHP object deserialization | 5 | 5 | 5 | 5 | 20 |
| Total | 10 | 10 | 10 | 10 | 40 |

These are **measured baseline labels**, not labels inferred just from a filename. Every case was checked through Laravel's real HTTP kernel and then scored against the supplied rule bundle. Future analyzer improvements should turn FPs into TNs and FNs into TPs; the security ground truth stays unchanged.

## Definitions and threat model

- **TP:** vulnerable behavior is present, and the baseline reports the target CWE.
- **FP:** the tested production flow is safe for the target CWE, but the baseline reports it.
- **FN:** vulnerable behavior is present, and the baseline does not report the target CWE in that case.
- **TN:** the tested production flow is safe, and the baseline does not report it.

For CWE-209, the attacker is a remote HTTP client. Only details entering the HTTP response count as disclosure; server-only logs do not. Baseline environment: `APP_ENV=production`, `APP_DEBUG=false`, PHP `display_errors=0`. A fixture can deliberately override a setting. Local/testing-only branches are safe **under that production configuration**. The stderr case assumes web-server stderr remains a server-side channel.

For CWE-502, the target behavior is untrusted PHP class instantiation/magic-method execution. The harmless `ProbeEnvelope::__wakeup()` counter proves this without commands, file writes or network access. Restricted-class cases validate the resulting data before consuming it. HMAC, Laravel signed URLs and Laravel encrypted strings are safe only with a secret key and trusted issuer that never signs/encrypts arbitrary attacker-controlled serialized objects. This application exposes no signing or encryption endpoint. Payload-size denial of service and compromised signing keys are outside these labels.

The bundle's `php/deserialization-audit` rule is a **review prompt**, not an exploit claim. The baseline confusion matrix includes these warnings at CWE level. The evidence records which rows are audit/PATTERN versus TAINT, so you can evaluate them separately rather than treating an audit warning as a proven vulnerability. Findings for other CWEs do not make a target-CWE FN into a TP.

## Layout

```text
app/Http/Controllers/Cwe209/{TP,FP,FN,TN}/Case01Controller.php ... Case05Controller.php
app/Http/Controllers/Cwe502/{TP,FP,FN,TN}/Case01Controller.php ... Case05Controller.php
app/Support/                  harmless error/object probes and a data-only class
routes/api.php                40 explicitly named routes
resources/views/errors/       revealing and generic Blade views
manifest/cases.json           machine-readable security truth, expected detection, rationale and ranges
manifest/cases.csv            the same case inventory for inspection
tools/verify.php              isolated runtime check of each case, plus safe-input acceptance checks
tools/score.py                score actual Souffle finding_detail.csv (TSV)
tools/test_score.py           scorer regression checks
validation/                   measured runtime, extraction and scanner evidence
```

Each fixture has an explicit case ID comment. Case locations in the manifest include the complete action body, so the scorer catches findings anywhere in that flow rather than assuming one exact line. Every case has a unique controller class/namespace to limit cross-case joining. Shared support code contains no hidden deserialization sink.

## Cases

| Group | Five scenarios |
|---|---|
| CWE-209 TP | Native client errors enabled with string `1`, string `On`, boolean `true`, integer `1`, and `stdout` |
| CWE-209 FP | Local-only branch, testing-only branch, disabled debug branch, on-setting overwritten before error, server-side stderr |
| CWE-209 FN | JSON exception message, plaintext stack trace, JSON file/line, revealing Blade view, Laravel debug exception renderer |
| CWE-209 TN | Server logging with generic response, stable JSON code, generic Blade page, native display disabled, production exception renderer |
| CWE-502 TP | Request input, query input, base64 input, raw body, custom unencrypted cookie |
| CWE-502 FP | `allowed_classes=false` plus data checks, HMAC-authenticated payload, data-only class allowlist, Laravel signed URL, authenticated Laravel encrypted string |
| CWE-502 FN | Reflection `invoke`, Reflection `invokeArgs`, variable function map, `Closure::fromCallable`, computed callable through `call_user_func_array` |
| CWE-502 TN | JSON array, JSON object, fixed serialized literal, validated form field, serialization without deserialization |

## Install and check runtime behavior

Use **PHP >= 8.4.1** for the pinned dependency lock (the local verification used PHP 8.5.12), Composer 2, and Python 3. PHP needs the usual Laravel extensions including mbstring, OpenSSL and DOM; the fact extractor also needs pdo_sqlite. Laravel is pinned to **12.74.0** so a dependency update cannot silently change benchmark behavior.

```bash
composer install --no-scripts --no-plugins
php tools/verify.php
python3 tools/test_score.py
```

No database or running web server is required. Runtime verification creates an ephemeral random APP_KEY in each child process, forces the production configuration, and invokes actual HTTP routes. It checks vulnerable responses/object execution, safe rejections, valid inputs, and tampered signatures/ciphertext. Each child has independent configuration and native error settings. The output is `validation/runtime.json`.

To reuse a compatible installed Laravel vendor directory without modifying it:

```bash
php tools/verify.php --autoload=/absolute/path/to/vendor/autoload.php
```

The verifier prepends this repository's `App\\` mapping in memory; it does not edit that vendor directory. Use the matching locked dependencies for reproducibility. The Windows PHP runtime under Downloads was used locally because the default WSL PHP 8.3 lacked required extensions and the installed lock needs >=8.4.1. No system PHP installation was changed and no platform check was bypassed.

## Extract, scan and score

Run the commands below with a PHP runtime meeting the extractor's requirements. Substitute actual tool paths. The repository root is the scan target; do not scan a parent containing other benchmarks.

```bash
LAB="$(pwd)"
EXTRACTOR=/path/to/moole-sast-php-facts-extractor/bin/php-facts-extractor
BUNDLE=/home/pranay/analyzers/php-dl-rules-bundle
VENDOR="$LAB/vendor"
RESULTS=/tmp/laravel-cwe-209-502-results

php "$EXTRACTOR" "$LAB" --vendor "$VENDOR" \
  --output-base "$RESULTS/facts" --output-name laravel-cwe-209-502 --scan-id baseline \
  --exclude 'tools/**' --exclude 'validation/**'

python3 "$BUNDLE/tools/gen_schema.py" --schema-json "$BUNDLE/tools/php-facts-schema.json" \
  --ensure-facts "$RESULTS/facts/laravel-cwe-209-502/baseline/php"
mkdir -p "$RESULTS/scan"
souffle -j 1 -F "$RESULTS/facts/laravel-cwe-209-502/baseline/php" \
  -D "$RESULTS/scan" "$BUNDLE/php-parent.dl"

python3 tools/score.py "$RESULTS/scan/finding_detail.csv" \
  --output validation/scanner-score.json
```

Use **`-j 1`** at analyzer runtime, as required by the supplied bundle. For a regression check of this exact baseline, add `--check-baseline` to the scoring command. Leave it off when measuring an improved analyzer: changes from FP to TN or FN to TP are desirable, and are reflected in `observed_scenario` and `baseline_mismatches`.

`finding_detail.csv` is **tab-separated despite its extension**. The scorer uses the documented rule/CWE/path/range columns, supports Windows or Linux file paths, scores one outcome per case, and retains every matched row. Other-CWE findings and shared scaffolding findings are reported as unscored; they are not silently counted as target case hits. A case with more than one matching row is still one case in the matrix.

## Verified baseline and boundaries

- Runtime security truth: **40/40 PASS** using real Laravel 12.74.0 and PHP 8.5.12.
- Source extraction: **54/54 files parsed**, no failed files; five unresolved calls are recorded by the extractor, including intentional dynamic cases.
- Current source bundle: **5 TP, 5 FP, 5 FN, 5 TN for each CWE**, with no expected/observed mismatch.
- The scorer includes audit-policy warnings after deduplication. Inspect `validation/scanner-score.json` for rule/lane evidence.
- `validation/provenance.json` records the exact source-rule fingerprints and local commands. This baseline uses the source `php-parent.dl` through Souffle, not the potentially older sibling compiled binary.
- No analyzer, extractor, pre-existing benchmark or system runtime was modified. No external exploit target was contacted.

This is deliberately vulnerable lab code. Keep it local; all routes are intentionally unauthenticated so the security cases can be reached without unrelated application setup.
