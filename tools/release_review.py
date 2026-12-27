"""Review exact-build external evidence; do not publish or approve legal/hardware gates."""
from pathlib import Path
import argparse, datetime, json, shutil, subprocess, sys, tempfile, zipfile
from collections import Counter
from release_integrity import ROOT, build_identity, sha, safe_name, verify_browser_report
from chromium_test_runner import suite, NON_BROWSER_TESTS

REFERENCE_NAMES=('opcua-services.pcap','opcua-midstream.pcap','continuous-trdp.pcap','s7comm.pcap','communication-analysis.pcap','industrial-timing.pcap')
METRICS=('statements','functions','explicitArms')
SECTIONS=('core','jsDissectorCore','luaPort','luaIR','luaWorker','module')
REF_ERRORS=('mismatch','referenceOnly','packetExplorerOnly','ambiguous','invalid','frameCountMismatch')

def read_json(z,name,limit=8*1024*1024):
    if z.getinfo(name).file_size>limit:raise ValueError('Oversized evidence: '+name)
    return json.loads(z.read(name))

def checked_archive(path):
    z=zipfile.ZipFile(path);infos=z.infolist();names=z.namelist()
    if len(names)>2000 or len(set(names))!=len(names) or len({n.casefold() for n in names})!=len(names) or not all(safe_name(n) and '/' not in n for n in names) or sum(i.file_size for i in infos)>128*1024*1024:
        z.close();raise ValueError('Invalid evidence archive inventory')
    return z

def identity_check(row,identity):
    if any(row.get(k)!=v for k,v in identity.items()):raise ValueError('Evidence build or test-suite hash mismatch')

def browser_evidence(path,identity,required,*,instrumented=False):
    evidence=verify_browser_report(path,identity,required)
    with checked_archive(path) as z:
        summary=read_json(z,'summary.json')
        if summary.get('suite')!='full' or summary.get('requested')!=list(required):raise ValueError('Complete ordered full suite required')
        logs=[r['log'] for r in summary['results']+summary['setup']]
        if len(set(logs))!=len(logs):raise ValueError('Duplicate browser log path')
        if not instrumented:
            if 'coverage' in summary:raise ValueError('Uninstrumented full run required for performance evidence')
            return evidence
        want=[c for c in required if c.split()[0] not in NON_BROWSER_TESTS]
        coverage=summary.get('coverage',{})
        if coverage.get('status')!='PASS' or coverage.get('commands')!=len(want) or coverage.get('log') not in z.namelist():raise ValueError('Incomplete coverage command evidence')
        identity_check(read_json(z,'identity.json'),identity)
        runs=read_json(z,'runs.json')
        if not isinstance(runs,list) or [r.get('command') for r in runs]!=want or any(r.get('status')!='PASS' or r.get('runtime')!='chromium' for r in runs):raise ValueError('Incomplete coverage inventory')
        snapshots=[r.get('snapshot') for r in runs]
        if len(set(snapshots))!=len(snapshots) or any(not isinstance(n,str) or not safe_name(n) or '/' in n or not n.startswith('coverage-') or not n.endswith('.json') for n in snapshots):raise ValueError('Invalid coverage snapshot inventory')
        submitted=read_json(z,'coverage.json')
        if submitted.get('build')!=identity['build'] or submitted.get('indexSha256')!=identity['index_sha256'] or submitted.get('testSuiteSha256')!=identity['test_suite_sha256'] or submitted.get('commands')!=want or submitted.get('runs')!=len(want) or not str(submitted.get('scope','')).startswith('Chromium main-page execution'):
            raise ValueError('Coverage report identity or scope mismatch')
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)
            for n in snapshots:
                obj=read_json(z,n)
                if obj.get('errors')!=[] or not obj.get('snapshots'):raise ValueError('Empty or invalid coverage snapshot: '+n)
                (out/n).write_text(json.dumps(obj),encoding='utf-8')
            (out/'identity.json').write_text(json.dumps(identity),encoding='utf-8')
            (out/'runs.json').write_text(json.dumps(runs),encoding='utf-8')
            # Rebuild the AST counts from submitted V8 bitsets, validating exact source hashes.
            proc=subprocess.run(['node','--expose-internals',str(ROOT/'tools/coverage-report.mjs'),str(out)],cwd=ROOT,capture_output=True,timeout=300)
            if proc.returncode:raise ValueError('Coverage recomputation failed: '+proc.stderr.decode(errors='replace')[-500:])
            computed=json.loads((out/'coverage.json').read_text(encoding='utf-8'))
        for key in ('total','sections','areas','commands','runs','mappedScripts','exactSections','uniqueLines'):
            if submitted.get(key)!=computed.get(key):raise ValueError('Coverage recomputation mismatch: '+key)
        if set(computed['sections'])!=set(SECTIONS) or computed['total']['statements']['hit']<=0 or computed['sections']['module']['statements']['hit']<=0:raise ValueError('No real application module coverage')
        return {**evidence,'coverage_commands':len(want),'coverage':computed['total'],'module':computed['sections']['module'],'scope':computed['scope']}

def reference_evidence(directory,identity):
    directory=Path(directory)
    report=json.loads((directory/'reference-summary.json').read_text(encoding='utf-8'));identity_check(report,identity)
    if report.get('status')=='PENDING' and report.get('captures')==[]:return {'status':'PENDING','reason':report.get('reason','Reference executable not available')}
    if report.get('status')!='PASS':raise ValueError('Reference comparison not passed: '+str(report.get('status')))
    rows=report.get('captures',[])
    if not isinstance(rows,list) or [r.get('capture') for r in rows]!=list(REFERENCE_NAMES):raise ValueError('Reference corpus incomplete')
    baseline=json.loads((ROOT/'tests/qa-capture-baseline-rc133.json').read_text(encoding='utf-8'));total=0;versions=set();adjudicated=0
    for row in rows:
        name=row['capture'];path=ROOT/'tests/fixtures'/name;expected=baseline['tests/fixtures/'+name]['count']
        detail=json.loads((directory/(name+'.json')).read_text(encoding='utf-8'));ref=detail['reference'];counts=ref['totals']
        if detail.get('build')!=identity['build'] or detail.get('sha256')!=sha(path.read_bytes()) or detail.get('frameCount')!=expected or detail.get('scope')!='physical frames parsed' or detail['wire'].get('limited') is not False or detail['wire'].get('issueCount')!=0:raise ValueError('Reference capture identity or wire failure: '+name)
        if row.get('exit')!=0 or row.get('reference')!='compared' or row.get('sha256')!=detail['sha256'] or row.get('frames')!=expected or row.get('wireIssues')!=0 or row.get('totals')!=counts or row.get('unsupported')!=[] or ref.get('unsupported')!=[] or ref.get('status')!='compared' or counts.get('frames')!=expected or any(ref.get('unresolved',counts).get(k)!=0 for k in REF_ERRORS) or type(counts.get('matched')) is not int or counts['matched']<2*expected or not ref.get('version'):raise ValueError('Incomplete reference field comparison: '+name)
        # Reconcile the per-field summary with totals; preserve every difference.
        for key in ('matched','mismatch','referenceOnly','packetExplorerOnly','ambiguous','invalid'):
            if sum(v.get(key,0) for v in ref.get('fields',{}).values())!=counts[key]:raise ValueError('Reference field totals mismatch: '+name)
        if any(counts.get(k)!=0 for k in REF_ERRORS) or ref.get('adjudications'):
            # Recompute the narrow exceptions against the shipped bytes, not just
            # trust a modified PASS summary. Raw problems must all be represented.
            raw=ref.get('issues',[]);kind_counts=Counter(x.get('kind') for x in raw)
            if counts.get('frameCountMismatch') or any(kind_counts[k]!=counts[k] for k in REF_ERRORS):raise ValueError('Incomplete raw reference difference inventory: '+name)
            if len({(x.get('frame'),x.get('field')) for x in raw})!=len(raw):raise ValueError('Duplicate reference difference: '+name)
            result=subprocess.run(['node',str(ROOT/'tools/validate-capture.mjs'),str(path),'--recheck-reference',str(directory/(name+'.json'))],capture_output=True,timeout=60)
            if result.returncode:raise ValueError('Reference adjudication recheck failed: '+name)
            computed=json.loads(result.stdout)
            if computed.get('unresolved')!=ref.get('unresolved') or computed.get('adjudications')!=ref.get('adjudications') or row.get('unresolved')!=computed['unresolved'] or row.get('adjudications')!=len(computed['adjudications']):raise ValueError('Reference adjudication mismatch: '+name)
            adjudicated+=len(computed['adjudications'])
        total+=counts['matched'];versions.add(ref['version'])
    return {'status':'PASS','captures':len(rows),'matched':total,'adjudicated':adjudicated,'versions':sorted(versions)}

def review(normal=None,coverage=None,reference=None):
    identity=build_identity();report={**identity,'gates':{},'publication':'NOT_AUTHORIZED'}
    for key,path,verify in [('browser',normal,lambda p:browser_evidence(p,identity,suite(True))),('coverage',coverage,lambda p:browser_evidence(p,identity,suite(True),instrumented=True)),('reference',reference,lambda p:reference_evidence(p,identity))]:
        if path is None:report['gates'][key]={'status':'PENDING','reason':'Evidence not supplied'};continue
        try:report['gates'][key]=verify(path)
        except Exception as e:report['gates'][key]={'status':'FAIL','reason':str(e)}
    report['automated_external']='PASS' if all(g['status']=='PASS' for g in report['gates'].values()) else 'FAIL' if any(g['status']=='FAIL' for g in report['gates'].values()) else 'PENDING'
    report['manual_gates']=['Local exact-build qualification','Copyright holder and distribution rights','Third-party notices/provenance','Representative hardware/live WSS resource and visual review','Explicit owner publication approval']
    return report

def collect(install,tshark=None,assets=None,soak_seconds=45):
    # All generated files stay below reports/ and are excluded from release/source digests.
    base=ROOT/'reports'/('release-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f'));base.mkdir(parents=True)
    def run(label,extra):
        folder=base/label;folder.mkdir()
        cmd=[sys.executable,str(ROOT/'tools/chromium_test_runner.py'),'--reports-dir',str(folder),'--full','--timeout','900','--soak-seconds',str(soak_seconds),*extra]
        if assets:cmd+=['--assets',str(assets.resolve())]
        print('=== '+label+' ===',flush=True);code=subprocess.call(cmd,cwd=ROOT)
        archives=list(folder.glob('PacketExplorer-Chromium-Report-*.zip'))
        return code,archives[0] if len(archives)==1 else None
    normal_code,normal=run('normal',['--install'] if install else [])
    coverage_code,coverage=(None,None) if normal_code else run('coverage',['--coverage'])
    ref=base/'reference';cmd=[sys.executable,str(ROOT/'tools/reference_corpus.py'),'--out',str(ref)]
    if tshark:cmd+=['--tshark',tshark]
    ref_code=subprocess.call(cmd,cwd=ROOT)
    result=review(normal,coverage,ref if (ref/'reference-summary.json').exists() else None)
    result['collector_exit_codes']={'normal':normal_code,'coverage':coverage_code,'reference':ref_code}
    (base/'release-review.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    archive=base.parent/('PacketExplorer-Release-Review-'+base.name[8:]+'.zip')
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED) as z:
        z.write(base/'release-review.json','release-review.json')
        for label,p in [('normal',normal),('coverage',coverage)]:
            if p:z.write(p,label+'.zip')
        if ref.is_dir():
            for p in sorted(ref.glob('*.json')):z.write(p,'reference/'+p.name)
    print(json.dumps(result,indent=2));print('Send report:',archive,flush=True)
    return 0 if result['automated_external']=='PASS' else 1

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--collect',action='store_true');a.add_argument('--install',action='store_true');a.add_argument('--assets',type=Path);a.add_argument('--tshark');a.add_argument('--soak-seconds',type=int,default=45);a.add_argument('--browser-report',type=Path);a.add_argument('--coverage-report',type=Path);a.add_argument('--reference-dir',type=Path);args=a.parse_args()
    if not 45<=args.soak_seconds<=1800:a.error('--soak-seconds must be 45..1800')
    if args.collect:return collect(args.install,args.tshark,args.assets,args.soak_seconds)
    result=review(args.browser_report,args.coverage_report,args.reference_dir);print(json.dumps(result,indent=2));return 0 if result['automated_external']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
