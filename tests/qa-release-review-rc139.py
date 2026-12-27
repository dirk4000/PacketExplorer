"""Synthetic gate unit tests: never use these generated reports as release evidence."""
from pathlib import Path
import base64,copy,gzip,hashlib,json,re,subprocess,sys,tempfile,zipfile
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'))
from release_review import browser_evidence,reference_evidence,review,REFERENCE_NAMES,REF_ERRORS
from release_integrity import build_identity,sha
identity=build_identity();required=['synthetic-browser-command']
def reject(fn,phrase):
    try:fn()
    except (ValueError,KeyError) as e:assert phrase in str(e),e
    else:raise AssertionError('Expected rejection: '+phrase)
with tempfile.TemporaryDirectory() as td:
    d=Path(td);archive=d/'browser.zip';base={**identity,'suite':'full','requested':required,'results':[{'name':required[0],'status':'PASS','exit_code':0,'log':'test.log'}],'setup':[{'name':n,'status':'PASS','exit_code':0,'log':str(i)+'.log'} for i,n in enumerate(['chromium-preflight','setup-w2ui-assets'])],'not_run':[],'counts':{'PASS':1,'FAIL':0,'TIMEOUT':0,'ERROR':0}}
    def write(summary,files=None):
        with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('summary.json',json.dumps(summary))
            for row in summary['results']+summary['setup']:z.writestr(row['log'],'synthetic test log')
            for n,v in (files or {}).items():z.writestr(n,json.dumps(v))
    write(base);assert browser_evidence(archive,identity,required)['status']=='PASS'
    write({**base,'suite':'focused'});reject(lambda:browser_evidence(archive,identity,required),'full suite')
    write({**base,'coverage':{'status':'PASS'}});reject(lambda:browser_evidence(archive,identity,required),'Uninstrumented')
    write(base);reject(lambda:browser_evidence(archive,identity,required,instrumented=True),'Incomplete coverage')
    # Generate a deliberately synthetic bitmap over the real source (not execution evidence).
    sections={}
    for m in re.finditer(r'<script(?: id="(core|jsDissectorCore|luaPort|luaIR|luaWorker)"| type="(module)")(?: type="text/plain")?>([\s\S]*?)</script>',(root/'index.html').read_text(encoding='utf-8')):
        name=m.group(1) or m.group(2);source=m.group(3);n=len(source.encode('utf-16-le'))//2
        encoded=base64.b64encode(gzip.compress(bytes([1])*n)).decode()
        sections[name]={'sha256':sha(source.encode()),'observed':encoded,'hit':encoded}
    snapshot={'snapshots':[{'sections':sections,'scripts':1,'exact':6,'partial':0}],'errors':[]}
    runs=[{'command':required[0],'runtime':'chromium','status':'PASS','snapshot':'coverage-001.json'}]
    evidence={'identity.json':identity,'runs.json':runs,'coverage-001.json':snapshot}
    for n,v in evidence.items():(d/n).write_text(json.dumps(v),encoding='utf-8')
    subprocess.run(['node','--expose-internals',str(root/'tools/coverage-report.mjs'),str(d)],check=True,capture_output=True,timeout=60)
    c=json.loads((d/'coverage.json').read_text());evidence['coverage.json']=c;evidence['coverage-run.log']='synthetic mapper log'
    summary={**base,'coverage':{'status':'PASS','commands':1,'log':'coverage-run.log'}}
    write(summary,evidence);assert browser_evidence(archive,identity,required,instrumented=True)['coverage_commands']==1
    bad=copy.deepcopy(evidence);bad['coverage.json']['total']['statements']['hit']-=1
    write(summary,bad);reject(lambda:browser_evidence(archive,identity,required,instrumented=True),'recomputation mismatch')
    bad=copy.deepcopy(evidence);bad['coverage-001.json']['errors']=['coverage transport disconnected']
    write(summary,bad);reject(lambda:browser_evidence(archive,identity,required,instrumented=True),'invalid coverage snapshot')
    # Strict reference corpus: synthetic per-field totals for testing verification only.
    ref=d/'reference';ref.mkdir();baseline=json.loads((root/'tests/qa-capture-baseline-rc133.json').read_text());rows=[]
    for name in REFERENCE_NAMES:
        count=baseline['tests/fixtures/'+name]['count'];digest=sha((root/'tests/fixtures'/name).read_bytes());totals={k:0 for k in REF_ERRORS};totals.update(matched=count*2,frames=count)
        fields={'frame.len':{k:0 for k in REF_ERRORS if k!='frameCountMismatch'},'frame.cap_len':{k:0 for k in REF_ERRORS if k!='frameCountMismatch'}}
        for v in fields.values():v['matched']=count
        detail={'build':identity['build'],'sha256':digest,'frameCount':count,'scope':'physical frames parsed','wire':{'limited':False,'issueCount':0},'reference':{'status':'compared','version':'synthetic tshark','unsupported':[],'totals':totals,'fields':fields}}
        (ref/(name+'.json')).write_text(json.dumps(detail))
        rows.append({'capture':name,'sha256':digest,'frames':count,'wireIssues':0,'reference':'compared','totals':totals,'unsupported':[],'exit':0})
    ref_summary={**identity,'status':'PASS','captures':rows}
    def write_ref(r):(ref/'reference-summary.json').write_text(json.dumps(r))
    write_ref(ref_summary);assert reference_evidence(ref,identity)['captures']==6
    write_ref({**ref_summary,'captures':rows[:-1]});reject(lambda:reference_evidence(ref,identity),'corpus incomplete')
    write_ref({**ref_summary,'status':'PENDING','captures':[],'reason':'No tshark'});assert reference_evidence(ref,identity)['status']=='PENDING'
    write_ref(ref_summary);p=ref/(REFERENCE_NAMES[0]+'.json');detail=json.loads(p.read_text());detail['reference']['totals']['referenceOnly']=1;p.write_text(json.dumps(detail))
    reject(lambda:reference_evidence(ref,identity),'Incomplete reference')
    # Synthetic known TRDP difference exercises independent adjudication recheck.
    write_ref(ref_summary)
    detail['reference']['totals']['referenceOnly']=0
    (ref/(REFERENCE_NAMES[0]+'.json')).write_text(json.dumps(detail))
    p=ref/'continuous-trdp.pcap.json';d=json.loads(p.read_text());r=d['reference']
    r['version']='TShark (Wireshark) 4.6.3 (synthetic)';r['trdpReferenceField']='trdp.ver';r['totals']['mismatch']=1
    r['fields']['trdp.version']={k:0 for k in REF_ERRORS if k!='frameCountMismatch'};r['fields']['trdp.version']['matched']=0;r['fields']['trdp.version']['mismatch']=1
    r['issues']=[{'frame':1,'field':'trdp.version','kind':'mismatch','actual':256,'reference':'0x0000'}]
    p.write_text(json.dumps(d));capture=root/'tests/fixtures/continuous-trdp.pcap'
    result=subprocess.run(['node',str(root/'tools/validate-capture.mjs'),str(capture),'--recheck-reference',str(p)],check=True,capture_output=True)
    r.update(json.loads(result.stdout));assert r['unresolved']['mismatch']==0
    p.write_text(json.dumps(d));rows[2].update(totals=r['totals'],unresolved=r['unresolved'],adjudications=1);write_ref(ref_summary)
    assert reference_evidence(ref,identity)['adjudicated']==1
    r['adjudications'][0]['reason']='invented';p.write_text(json.dumps(d))
    reject(lambda:reference_evidence(ref,identity),'adjudication mismatch')
    assert review()['automated_external']=='PENDING' and review()['publication']=='NOT_AUTHORIZED'
print('PASS RC139 external release gates: strict full normal run, snapshot recomputation, changed coverage, failed/partial reference, pending and no publication')
