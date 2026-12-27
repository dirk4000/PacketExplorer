"""Reject green-looking coverage reports missing their capture/error evidence."""
from pathlib import Path
import json,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from release_integrity import verify_qa_metrics,ROOT
baseline=json.loads((ROOT/'tests/qa-capture-baseline-rc133.json').read_text())
expected=dict(captures=len(baseline),decodedFrames=sum(x['count'] for x in baseline.values()))
local={**expected,'nativeProtocolLabels':35,'selectedFrames':100,'detailViews':800,'fieldsCompared':1,'byteRanges':1,'detailSearches':1,'injectedCaughtErrorDetected':True}
browser={**expected,'physical':100,'virtual':1,'sdus':1,'searches':1,'faults':0}
def check(m,web=False):
    return verify_qa_metrics(('PASS QA real W2UI ' if web else 'PASS QA corpus ')+json.dumps(m),browser=web)
def reject(m,web=False):
    try:check(m,web)
    except ValueError:return
    raise AssertionError('Accepted insufficient QA evidence')
assert check(local)==local and check(browser,True)==browser
for k,v in [('captures',94),('decodedFrames',1),('detailViews',799),('injectedCaughtErrorDetected',False),('selectedFrames',1)]:
    reject({**local,k:v})
for k,v in [('captures',94),('decodedFrames',1),('physical',1),('virtual',0),('sdus',0),('searches',0),('faults',1)]:
    reject({**browser,k:v},True)
for web in (False,True):
    try:verify_qa_metrics('PASS',browser=web)
    except ValueError:pass
    else:raise AssertionError('Accepted missing coverage evidence')
print('PASS QA gate rejects missing corpus, incomplete selection matrix and caught failures')
