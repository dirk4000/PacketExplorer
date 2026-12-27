from pathlib import Path
import json,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from release_integrity import verify_live_metrics
good={'secondsRequested':45,'secondsMeasured':45.03,'frames':22500,'matched':11250,'samples':20,'byteExact':True,'faults':0}
def check(m,seconds=45):return verify_live_metrics('PASS QA live soak '+json.dumps(m),seconds)
assert check(good)==good
for k,v in [('secondsMeasured',30),('frames',10),('matched',0),('samples',0),('byteExact',False),('faults',1),('secondsRequested',30)]:
    try:check({**good,k:v})
    except ValueError:pass
    else:raise AssertionError(k)
try:verify_live_metrics('PASS')
except ValueError:pass
else:raise AssertionError('missing evidence')
print('PASS RC136 live gate rejects early stop, partial preview, missing samples and non-exact download')
