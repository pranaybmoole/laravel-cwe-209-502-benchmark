"""Check classification, CWE isolation, Windows paths, line ranges and audit warnings."""
from score import score

def test_score():
    cases = [dict(id=label, cwe='CWE-209', file=label+'.php', start_line=5, end_line=20,
                  vulnerable=label in ['TP','FN'], expected_reported=label in ['TP','FP'])
             for label in ['TP','FP','FN','TN']]
    def row(path, cwe='CWE-209', line='10'):
        return ['php/error-display',cwe,'warning','PATTERN','1',path,line,'1',line,'5','example']
    findings = [row('C:\\repo\\TP.php'),row('/repo/FP.php'),row('/repo/FN.php','CWE-502'),row('TN.php',line='2')]
    results=score(cases,findings)
    assert [x['observed_scenario'] for x in results] == ['TP','FP','FN','TN']
    assert all(x['baseline_matches'] for x in results)
    assert results[1]['matching_findings'][0]['lane']=='PATTERN'

if __name__ == '__main__':
    test_score()
    print('PASS: scorer classification and matching checks')
