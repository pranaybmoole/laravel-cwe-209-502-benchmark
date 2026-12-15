#!/usr/bin/env python3
"""Score real deduplicated finding_detail.csv TSV rows against security ground truth."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path


def score(cases, findings):
    results = []
    for case in cases:
        matches = [row for row in findings if len(row) >= 11
                   and row[1] == case['cwe']
                   and ('/' + row[5].replace('\\', '/')).endswith('/' + case['file'])
                   and case['start_line'] <= int(row[6]) <= case['end_line']]
        reported = bool(matches)
        actual = ('TP' if reported else 'FN') if case['vulnerable'] else ('FP' if reported else 'TN')
        results.append({**case, 'observed_reported': reported, 'observed_scenario': actual,
                        'baseline_matches': reported == case['expected_reported'],
                        'matching_findings': [{'rule': row[0], 'lane': row[3], 'line': int(row[6])} for row in matches]})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('findings', type=Path, help='Deduplicated Souffle finding_detail.csv (TSV)')
    parser.add_argument('--output', type=Path, default=Path('validation/scanner-score.json'))
    parser.add_argument('--check-baseline', action='store_true', help='Fail when observed reporting differs from the expected baseline')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / 'manifest/cases.json').read_text(encoding='utf-8'))
    with args.findings.open(encoding='utf-8-sig', newline='') as source:
        findings = list(csv.reader(source, delimiter='\t'))
    for line, row in enumerate(findings, 1):
        if len(row) < 11:
            raise SystemExit(f'Invalid finding_detail.csv row {line}: expected at least 11 tab-separated columns')
        try:
            int(row[6])
        except ValueError:
            raise SystemExit(f'Invalid startLine at row {line}: {row[6]!r}')
    results = score(manifest['cases'], findings)
    per_cwe = {cwe: dict(Counter(x['observed_scenario'] for x in results if x['cwe'] == cwe))
               for cwe in ['CWE-209', 'CWE-502']}
    mismatch = [x['id'] for x in results if not x['baseline_matches']]
    matched = sum(len(x['matching_findings']) for x in results)
    report = {'source': str(args.findings), 'cases_scored': len(results),
              'reporting_scope': 'CWE-level, includes audit-policy warnings after deduplication',
              'per_cwe': per_cwe, 'baseline_mismatches': mismatch,
              'matching_finding_rows': matched,
              'unscored_rows': len(findings) - matched, 'cases': results}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(json.dumps({k: v for k, v in report.items() if k != 'cases'}, indent=2))
    return int(args.check_baseline and bool(mismatch))


if __name__ == '__main__':
    raise SystemExit(main())
