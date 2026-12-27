#!/usr/bin/env python3
"""Run local RC qualification; separately verify an exact-build Chromium report.
No network downloads, installation, publication or license approval. Logs stay
in the chosen output directory; the JSON summary contains counts and digests.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse, ast, ctypes, ctypes.util, datetime, json, os, platform, re, shlex, shutil, subprocess, sys, time
from release_integrity import ROOT, build_identity, verify_browser_report, verify_qa_metrics, verify_analysis_metrics
from chromium_test_runner import suite, run_one

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out',type=Path,required=True);parser.add_argument('--jobs',type=int,default=4);parser.add_argument('--browser-report',type=Path);parser.add_argument('--require-browser',action='store_true');a=parser.parse_args()
    if not 1<=a.jobs<=16:parser.error('--jobs must be 1..16')
    out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    identity=build_identity();report={**identity,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'python':platform.python_version(),'node':None,'checks':[],'browser':{'status':'PENDING','reason':'Exact-build Chromium report not supplied'},'release_status':'NOT_QUALIFIED','publication_gates':['Owner-approved license and dependency notices','Independent protocol/reference validation','Representative long live capture, browser memory/CPU, WSS and hardware acceptance','Real browser/dependency and visual review']}
    def run(argv,name,num):
        r=run_one(argv,name,out,240,num);print(r['status'],name,flush=True);return r
    def blocked(name,reason):return {'name':name,'status':'BLOCKED','reason':reason}
    node=shutil.which('node');cmds=re.findall(r'^\s*- run: (node .*)$',(ROOT/'.github/workflows/test.yml').read_text(),re.M)
    if node:
        report['node']=subprocess.check_output([node,'--version'],text=True).strip()
        with ThreadPoolExecutor(max_workers=a.jobs) as pool:
            report['checks'].extend(pool.map(lambda x:run([node,*shlex.split(x[1])[1:]],x[1],x[0]),enumerate(cmds,1)))
    else:report['checks'].extend(blocked(c,'Node.js not installed') for c in cmds)
    module=(ROOT/'index.html').read_text(encoding='utf-8').split('<script type="module">')[1].split('</script>')[0];(out/'module.mjs').write_text(module,encoding='utf-8')
    if node:report['checks'].append(run([node,'--check',str(out/'module.mjs')],'Application module syntax',900))
    else:report['checks'].append(blocked('Application module syntax','Node.js not installed'))
    try:
        py=[p for d in ('tools','tests','examples') for p in (ROOT/d).rglob('*.py')]+list(ROOT.glob('*.py'))
        for p in py:ast.parse(p.read_text(encoding='utf-8'),filename=str(p.relative_to(ROOT)))
        report['checks'].append({'name':'Python syntax','status':'PASS','files':len(py)})
    except Exception as e:report['checks'].append({'name':'Python syntax','status':'FAIL','reason':str(e)})
    try:lib=ctypes.CDLL(ctypes.util.find_library('lua5.4') or 'liblua5.4.so.0')
    except OSError:lib=None
    for i,name in enumerate(('tests/lua-shim.py','tests/syslog-text-native-lua.py'),901):
        report['checks'].append(run([sys.executable,name],name,i) if lib else blocked(name,'Native liblua5.4 not installed'))
    report['checks'].append(run([sys.executable,'tests/release-integrity-rc129.py'],'Release ZIP and browser-report integrity',905))
    report['checks'].append(run([sys.executable,'tests/qa-gate-rc133.py'],'Reject incomplete QA evidence',906))
    report['checks'].append(run([sys.executable,'tests/qa-gate-rc134.py'],'Reject incomplete analysis evidence',907))
    report['checks'].append(run([sys.executable,'tests/qa-live-gate-rc136.py'],'Reject incomplete timed live evidence',908))
    report['checks'].append(run([sys.executable,'tests/qa-release-review-rc139.py'],'Strict external release evidence and fail-closed review',909))
    if shutil.which('pandoc'):
        build=run([sys.executable,'tools/build_github_pages.py','--out',str(out/'pages')],'GitHub Pages review build',903);report['checks'].append(build)
        if build['status']=='PASS':report['checks'].append(run([sys.executable,'tests/docs-rc91.py',str(out/'pages')],'Pages links and exact content',904))
        else:report['checks'].append(blocked('Pages links and exact content','Pages build failed'))
    else:report['checks'].extend([blocked('GitHub Pages review build','Pandoc missing'),blocked('Pages links and exact content','Pandoc missing')])
    if a.browser_report:
        try:report['browser']=verify_browser_report(a.browser_report,identity,suite(True))
        except Exception as e:report['browser']={'status':'FAIL','reason':str(e)}
    try:
        corpus=next(x for x in report['checks'] if x['name']=='node tests/qa-detail-corpus-rc133.mjs')
        if corpus['status']!='PASS': raise ValueError('QA corpus command did not pass')
        report['qa_coverage']=verify_qa_metrics((out/corpus['log']).read_text(encoding='utf-8'))
        report['checks'].append({'name':'QA corpus evidence and caught-error negative test','status':'PASS'})
    except Exception as e:
        report['checks'].append({'name':'QA corpus evidence and caught-error negative test','status':'FAIL','reason':str(e)})
    try:
        analysis=next(x for x in report['checks'] if x['name']=='node tests/qa-analysis-corpus-rc134.mjs')
        if analysis['status']!='PASS': raise ValueError('QA analysis command did not pass')
        report['qa_analysis']=verify_analysis_metrics((out/analysis['log']).read_text(encoding='utf-8'))
        report['checks'].append({'name':'QA analysis coverage evidence','status':'PASS'})
    except Exception as e:
        report['checks'].append({'name':'QA analysis coverage evidence','status':'FAIL','reason':str(e)})
    try:
        wire=next(x for x in report['checks'] if x['name']=='node tests/qa-wire-corpus-rc135.mjs')
        if wire['status']!='PASS':raise ValueError('Wire corpus command did not pass')
        lines=[l[len('QA wire corpus '):] for l in (out/wire['log']).read_text(encoding='utf-8').splitlines() if l.startswith('QA wire corpus ')]
        if len(lines)!=1:raise ValueError('Missing wire corpus evidence')
        w=json.loads(lines[0]);baseline=json.loads((ROOT/'tests/qa-capture-baseline-rc133.json').read_text())
        if w['captures']!=len(baseline) or w['frames']!=sum(x['count'] for x in baseline.values()) or w['issues']!=0 or w['failures'] or w['checked']!=sum(w['fields'].values()) or w['checked']<100000 or w['covered']<70:raise ValueError('Incomplete wire corpus evidence')
        report['qa_wire']=w;report['checks'].append({'name':'QA independent wire corpus evidence','status':'PASS'})
    except Exception as e:
        report['checks'].append({'name':'QA independent wire corpus evidence','status':'FAIL','reason':str(e)})
    try:
        cases={
            'qa-storage-failures-rc136':('PASS RC136 storage failures ',{'scenarios':20,'multiChunkFingerprint':True}),
            'qa-malformed-capture-rc136':('PASS RC136 malformed captures ',{'validFormats':5,'prefixes':1277,'livePrefixes':1277,'rejected':48}),
            'qa-filter-failures-rc136':('PASS RC136 filter failures ',{'invalid':28,'cycles':300,'comparisons':45750}),
            'qa-tcp-permutations-rc136':('PASS RC136 TCP permutations ',{'permutations':96,'checks':1155}),
            'qa-stream-stress-rc136':('PASS RC136 stream stress ',{'batches':120,'frames':120000,'parts':7800,'byteExact':True})}
        evidence={}
        for name,(prefix,want) in cases.items():
            row=next(x for x in report['checks'] if x['name']==f'node tests/{name}.mjs')
            if row['status']!='PASS':raise ValueError(name+' failed')
            lines=[l[len(prefix):] for l in (out/row['log']).read_text(encoding='utf-8').splitlines() if l.startswith(prefix)]
            if len(lines)!=1:raise ValueError(name+' missing coverage evidence')
            m=json.loads(lines[0])
            if any(m.get(k)!=v for k,v in want.items()):raise ValueError(name+' incomplete coverage')
            if name=='qa-stream-stress-rc136' and not (0<m['peakRetained']<=65536 and 0<m['peakReader']<=16384):raise ValueError('Stress cache bound violated')
            evidence[name]=m
        report['qa_stress']=evidence;report['checks'].append({'name':'QA RC136 fault and stress evidence','status':'PASS'})
    except Exception as e:
        report['checks'].append({'name':'QA RC136 fault and stress evidence','status':'FAIL','reason':str(e)})
    report['counts']={s:sum(r['status']==s for r in report['checks']) for s in sorted({r['status'] for r in report['checks']})}
    report['local_status']='PASS' if all(r['status']=='PASS' for r in report['checks']) else 'FAIL' if any(r['status'] in {'FAIL','ERROR','TIMEOUT'} for r in report['checks']) else 'BLOCKED'
    (out/'qualification.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('Local qualification:',report['local_status'],report['counts'],'Browser:',report['browser']['status'],'Public release:',report['release_status'],flush=True)
    return 0 if report['local_status']=='PASS' and report['browser']['status']!='FAIL' and (not a.require_browser or report['browser']['status']=='PASS') else 1
if __name__=='__main__':raise SystemExit(main())
