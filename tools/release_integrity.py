"""Deterministic source / test-suite identity and release ZIP integrity helpers."""
from pathlib import Path, PurePosixPath
import hashlib, json, re, zipfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'MANIFEST.sha256'
IGNORE_DIRS = {'.git','__pycache__','.venv','.chromium-venv','node_modules','reports','screenshots','upstream-w2ui','.pytest_cache'}

def sha(data): return hashlib.sha256(data).hexdigest()

def suite_digest(root=ROOT):
    paths = [root/'.gitattributes', root/'shim.lua', root/'PacketExplorer-WebSocket-Server.py']
    for sub in ('tests','examples','tools','src','.github/workflows'):
        paths.extend(p for p in (root/sub).rglob('*') if p.is_file() and not p.is_symlink() and not set(p.relative_to(root).parts)&IGNORE_DIRS and not p.is_relative_to(root/'tests/results') and p.suffix not in {'.pyc','.log'})
    h=hashlib.sha256()
    for p in sorted(paths, key=lambda x:x.relative_to(root).as_posix()):
        h.update(p.relative_to(root).as_posix().encode('utf-8')+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()

def build_identity(root=ROOT):
    html=(root/'index.html').read_bytes(); m=re.search(rb'data-build="([^"]+)"',html)
    if not m: raise ValueError('Missing application build marker')
    return {'build':m.group(1).decode('ascii'),'index_sha256':sha(html),'test_suite_sha256':suite_digest(root)}

def package_paths(root):
    allowed_dirs={'.github','dist','docs','examples','tests','tools','src'}
    for p in sorted(root.rglob('*'),key=lambda x:x.relative_to(root).as_posix()):
        if not p.is_file(): continue
        rel=p.relative_to(root)
        if set(rel.parts)&IGNORE_DIRS or p.suffix in {'.pyc','.log'} or rel.as_posix()==MANIFEST: continue
        if len(rel.parts)==1 and (p.suffix.lower() not in {'.html','.md','.py','.lua','.txt','.cmd','.json'} and p.name not in {'.gitignore','.gitattributes'}): continue
        if len(rel.parts)>1 and rel.parts[0] not in allowed_dirs: continue
        if p.is_symlink() or any(q.is_symlink() for q in p.parents if q!=root and q.is_relative_to(root)): raise ValueError('Symlink in release input: '+str(rel))
        yield p,rel.as_posix()

def safe_name(name):
    p=PurePosixPath(name)
    return bool(name) and not p.is_absolute() and p.as_posix()==name and not {'..','.'}.intersection(p.parts) and '\\' not in name and ':' not in name and '\n' not in name

def verify_zip(path):
    with zipfile.ZipFile(path) as z:
        infos=z.infolist(); names=[i.filename for i in infos]
        if len(infos)>10000 or sum(i.file_size for i in infos)>128*1024*1024: raise ValueError('Archive limits exceeded')
        if len(set(names))!=len(names) or len({n.casefold() for n in names})!=len(names) or any(not safe_name(n) for n in names): raise ValueError('Duplicate or invalid archive path')
        if any((i.external_attr>>16)&0o170000==0o120000 for i in infos): raise ValueError('Archive symlink forbidden')
        if MANIFEST not in names: raise ValueError('Missing manifest')
        records={}
        for line in z.read(MANIFEST).decode('utf-8').splitlines():
            m=re.fullmatch(r'([0-9a-f]{64})  (.+)',line)
            if not m or not safe_name(m[2]) or m[2] in records: raise ValueError('Invalid manifest entry')
            records[m[2]]=m[1]
        if set(records)!=set(names)-{MANIFEST}: raise ValueError('Manifest file list mismatch')
        for name,digest in records.items():
            if sha(z.read(name))!=digest: raise ValueError('Hash mismatch: '+name)
        if 'index.html' not in records: raise ValueError('Missing application')
        return {'files':len(records),'index_sha256':records['index.html'],'zip_sha256':sha(Path(path).read_bytes())}

QA_BROWSER = 'tests/qa-detail-corpus-rc133-browser.py'
def verify_qa_metrics(log, *, browser=False, root=ROOT):
    prefix='PASS QA real W2UI ' if browser else 'PASS QA corpus '
    lines=[line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
    if len(lines)!=1: raise ValueError('Missing or duplicate QA corpus evidence')
    metrics=json.loads(lines[0])
    baseline=json.loads((root/'tests/qa-capture-baseline-rc133.json').read_text(encoding='utf-8'))
    if metrics.get('captures')!=len(baseline) or metrics.get('decodedFrames')!=sum(x['count'] for x in baseline.values()):
        raise ValueError('QA capture inventory or frame count mismatch')
    positive=lambda key: type(metrics.get(key)) is int and metrics[key]>0
    if browser:
        if metrics.get('faults')!=0 or not all(positive(k) for k in ('physical','virtual','sdus','searches')) or metrics['physical']<len(baseline):
            raise ValueError('Incomplete real-W2UI QA coverage or caught detail fault')
    else:
        if not all(positive(k) for k in ('nativeProtocolLabels','selectedFrames','detailViews','fieldsCompared','byteRanges','detailSearches')) or metrics['selectedFrames']<len(baseline) or metrics['detailViews']!=metrics['selectedFrames']*8 or metrics['injectedCaughtErrorDetected'] is not True:
            raise ValueError('Incomplete local QA coverage or caught-error negative test absent')
    return metrics

QA_ANALYSIS_BROWSER = 'tests/qa-analysis-workflow-rc134-browser.py'
def verify_analysis_metrics(log, *, browser=False, root=ROOT):
    prefix='PASS QA analysis workflow ' if browser else 'PASS QA analysis '
    lines=[line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
    if len(lines)!=1: raise ValueError('Missing or duplicate analysis QA evidence')
    m=json.loads(lines[0])
    if browser:
        expected={'imports':3,'appendedFrames':18,'filterChecks':8,'filteredExportFrames':4,'fullExportFrames':18,'reimportedFrames':4,'annotationPreserved':True,'navigation':True,'faults':0}
        if m!=expected: raise ValueError('Incomplete browser workflow evidence')
    else:
        baseline=json.loads((root/'tests/qa-capture-baseline-rc133.json').read_text(encoding='utf-8'))
        n=sum(x['count'] for x in baseline.values())
        if m.get('captures')!=len(baseline) or m.get('frames')!=n or m.get('filterQueries')!=14 or m.get('comparisons')!=n*28 or m.get('roundtrip')!=sum(min(3,x['count']) for x in baseline.values()) or m.get('skipped')!=0 or m.get('cancellation') is not True:
            raise ValueError('Incomplete analysis QA coverage')
        if any(type(m.get(k)) is not int or m[k]<=0 for k in ('warmHits','exportBytes')): raise ValueError('Missing warm-cache or export evidence')
    return m

QA_LIVE_BROWSER = 'tests/qa-live-soak-rc136-browser.py'
def verify_live_metrics(log, seconds=45):
    prefix='PASS QA live soak '
    matches=[x[len(prefix):] for x in log.splitlines() if x.startswith(prefix)]
    if len(matches)!=1: raise ValueError('Missing or duplicate timed live evidence')
    m=json.loads(matches[0])
    if type(seconds) is not int or not 45<=seconds<=1800 or m.get('secondsRequested')!=seconds or not isinstance(m.get('secondsMeasured'),(int,float)) or not seconds-0.1<=m['secondsMeasured'] or m.get('frames')!=seconds*500 or m.get('matched')!=seconds*250 or m.get('byteExact') is not True or m.get('faults')!=0 or type(m.get('samples')) is not int or m['samples']<=0:
        raise ValueError('Incomplete timed live coverage or byte mismatch')
    return m

def verify_browser_report(path, identity, required):
    """Structural checks; a supplied report is evidence, not a signed attestation."""
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if len(names)>10000 or len(set(names))!=len(names) or any(not safe_name(n) for n in names): raise ValueError('Invalid browser report archive')
        info=z.getinfo('summary.json')
        if info.file_size>2*1024*1024: raise ValueError('Browser summary too large')
        r=json.loads(z.read(info))
        for key,value in identity.items():
            if r.get(key)!=value: raise ValueError('Browser report identity mismatch: '+key)
        requested=r.get('requested',[]); results=r.get('results',[]); setup=r.get('setup',[])
        if not isinstance(requested,list) or len(requested)!=len(set(requested)) or not set(required)<=set(requested): raise ValueError('Browser report does not cover required suite')
        if r.get('interrupted') or r.get('not_run')!=[] or len(results)!=len(requested) or {x.get('name') for x in results}!=set(requested): raise ValueError('Browser report incomplete')
        if not {'chromium-preflight','setup-w2ui-assets'}<={x.get('name') for x in setup}: raise ValueError('Browser setup evidence missing')
        for row in setup+results:
            if row.get('status')!='PASS' or row.get('exit_code')!=0 or row.get('log') not in names: raise ValueError('Browser test/setup not passed: '+str(row.get('name')))
        if r.get('counts')!={'PASS':len(results),'FAIL':0,'TIMEOUT':0,'ERROR':0}: raise ValueError('Browser counts inconsistent')
        result={'status':'PASS','tests':len(results),'setup':len(setup),'platform':str(r.get('platform','unknown'))[:180],'report_sha256':sha(Path(path).read_bytes())}
        if QA_BROWSER in required:
            qa=next(x for x in results if x.get('name')==QA_BROWSER)
            if z.getinfo(qa['log']).file_size>2*1024*1024: raise ValueError('QA browser log too large')
            result['qa_coverage']=verify_qa_metrics(z.read(qa['log']).decode('utf-8'),browser=True)
        if QA_ANALYSIS_BROWSER in required:
            qa=next(x for x in results if x.get('name')==QA_ANALYSIS_BROWSER)
            if z.getinfo(qa['log']).file_size>2*1024*1024: raise ValueError('QA workflow log too large')
            result['qa_analysis']=verify_analysis_metrics(z.read(qa['log']).decode('utf-8'),browser=True)
        if QA_LIVE_BROWSER in required:
            qa=next(x for x in results if x.get('name')==QA_LIVE_BROWSER)
            if z.getinfo(qa['log']).file_size>2*1024*1024: raise ValueError('Live soak log too large')
            result['qa_live']=verify_live_metrics(z.read(qa['log']).decode('utf-8'),r.get('soak_seconds',45))
        return result
