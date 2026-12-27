from pathlib import Path
import json,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from release_integrity import verify_analysis_metrics,ROOT
b=json.loads((ROOT/'tests/qa-capture-baseline-rc133.json').read_text());n=sum(x['count'] for x in b.values())
local={'captures':len(b),'frames':n,'filterQueries':14,'comparisons':28*n,'roundtrip':sum(min(3,x['count']) for x in b.values()),'skipped':0,'warmHits':1,'exportBytes':1,'cancellation':True}
browser={'imports':3,'appendedFrames':18,'filterChecks':8,'filteredExportFrames':4,'fullExportFrames':18,'reimportedFrames':4,'annotationPreserved':True,'navigation':True,'faults':0}
def check(m,web):
    return verify_analysis_metrics(('PASS QA analysis workflow ' if web else 'PASS QA analysis ')+json.dumps(m),browser=web)
for web,m in [(False,local),(True,browser)]:
    assert check(m,web)==m
    for key in m:
        invalid={**m};del invalid[key]
        try:check(invalid,web)
        except ValueError:pass
        else:raise AssertionError('Accepted missing '+key)
    try:verify_analysis_metrics('PASS',browser=web)
    except ValueError:pass
    else:raise AssertionError('Accepted absent QA evidence')
print('PASS analysis gate rejects missing comparisons, export, cache, cancellation and browser workflow evidence')
