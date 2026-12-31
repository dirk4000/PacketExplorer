"""Exercise the actual packaging / qualification identity checks."""
from pathlib import Path
import json, sys, tempfile, zipfile
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'))
from release_integrity import verify_zip, verify_browser_report, build_identity, suite_digest, MANIFEST
from package_release import package

def rejects(fn, phrase):
    try:fn()
    except (ValueError, KeyError) as e:assert phrase in str(e),e
    else:raise AssertionError('Expected rejection: '+phrase)

with tempfile.TemporaryDirectory() as tmp:
    t=Path(tmp);src=t/'source';src.mkdir();(src/'index.html').write_text('<html data-build="0.13.0-rc.129">test</html>');(src/'README.md').write_text('Synthetic');(src/'reports').mkdir();(src/'reports/private.txt').write_text('Excluded');(src/'tests').mkdir();(src/'tests/test.txt').write_text('fixture')
    a=t/'a.zip';b=t/'b.zip';r=package(src,a);assert r['files']==3;assert package(src,b)==r;assert a.read_bytes()==b.read_bytes()
    broken=t/'broken.zip';with_data=[]
    with zipfile.ZipFile(a) as z:with_data=[(n,z.read(n)) for n in z.namelist()]
    with zipfile.ZipFile(broken,'w') as z:
        for n,data in with_data:z.writestr(n,b'changed' if n=='README.md' else data)
    rejects(lambda:verify_zip(broken),'Hash mismatch')
    incomplete=t/'missing.zip'
    with zipfile.ZipFile(incomplete,'w') as z:
        for n,data in with_data:
            if n!='README.md':z.writestr(n,data)
    rejects(lambda:verify_zip(incomplete),'Manifest file list mismatch')
    suite_inputs = {
        '.gitattributes': 'src/** -text',
        '.github/workflows/test.yml': 'name: Smoke',
        '.github/workflows/reference-validation.yml': 'name: Reference',
        'shim.lua': '-- shim',
        'PacketExplorer-WebSocket-Server.py': '# capture server',
        'src/build-manifest.json': '{"core":["core/example.js"]}',
        'src/core/example.js': '// application source',
        'tools/build.mjs': '// builder',
        'tests/test.txt': 'fixture',
    }
    for name, content in suite_inputs.items():
        path = src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
    baseline = suite_digest(src)
    runtime_report = src / 'tests/results/runtime.json'
    runtime_report.parent.mkdir()
    for content in ('first', 'second'):
        runtime_report.write_text(content, encoding='utf-8')
        assert suite_digest(src) == baseline
    for name, content in suite_inputs.items():
        path = src / name
        path.write_text(content + '\nchanged', encoding='utf-8')
        assert suite_digest(src) != baseline, name
        path.write_text(content, encoding='utf-8')
        assert suite_digest(src) == baseline, name
    # Structure and identity only; synthetic test reports are not release evidence.
    identity=build_identity();browser=t/'browser.zip';required=['one','two'];mk=lambda name:{'name':name,'status':'PASS','exit_code':0,'log':name+'.log'}
    base={**identity,'requested':required,'results':[mk(n) for n in required],'setup':[mk('chromium-preflight'),mk('setup-w2ui-assets')],'not_run':[],'counts':{'PASS':2,'FAIL':0,'TIMEOUT':0,'ERROR':0}}
    def write(report):
        with zipfile.ZipFile(browser,'w') as z:
            z.writestr('summary.json',json.dumps(report))
            for row in report['results']+report['setup']:z.writestr(row['log'],'synthetic test log')
    write(base);assert verify_browser_report(browser,identity,required)['tests']==2
    for key in identity:
        write({**base,key:'stale'});rejects(lambda:verify_browser_report(browser,identity,required),'identity mismatch')
    write({**base,'requested':['one']});rejects(lambda:verify_browser_report(browser,identity,required),'required suite')
    write({**base,'not_run':['two']});rejects(lambda:verify_browser_report(browser,identity,required),'incomplete')
    write({**base,'setup':[]});rejects(lambda:verify_browser_report(browser,identity,required),'setup evidence')
    write({**base,'results':[mk('one'),{**mk('two'),'status':'FAIL','exit_code':1}]});rejects(lambda:verify_browser_report(browser,identity,required),'not passed')
print('PASS deterministic ZIP, manifest mismatch, excluded reports, stale/partial/failed browser report rejection')
