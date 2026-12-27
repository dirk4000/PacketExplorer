"""Opt-in real Chromium/W2UI load, scoped-filter, legacy and virtual SDU benchmark."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import argparse, tempfile, json, sys, time
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'tools'))
from generate_sdu_benchmark import generate
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--counts',type=int,nargs='+',default=[100000,300000]);a.add_argument('--sdus',type=int,default=4);a.add_argument('--html',type=Path,default=root/'index.html');a.add_argument('--repeat',action='store_true');args=a.parse_args()
source=args.html.read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.sduBench={get busy(){return busy},get count(){return packets.length},get plugins(){return plugins},get stats(){return perfStats},cache:()=>typeof psSduCacheStats==='function'?psSduCacheStats():null,memory:()=>columnMemory(packetStores,packets.length),setup:()=>{decodeSettings.preview=false;decodeSettings.workers=2},filter:async(q,scope=true,rows=false)=>{config.sduScope=scope;config.sduRows=rows;$('filter').value=q;await applyFilter();return {filter:JSON.parse(JSON.stringify(perfStats.filter)),sdus:grid.records.filter(r=>String(r.recid).startsWith('sdu_')).length,rows:grid.records.length}}};
</script></body></html>""")
with tempfile.TemporaryDirectory() as td,sync_playwright() as pw:
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium/chromium').exists() or Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        for n in args.counts:
            fixture=Path(td)/f'sdu-{n}.pcap';expected=generate(fixture,n,args.sdus,repeat=args.repeat)
            p=b.new_page(viewport={'width':1360,'height':900});p.set_default_timeout(180000);errors=[]
            p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
            p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
            p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'));p.route('https://**',lambda r:r.abort())
            p.goto('http://localhost/');p.wait_for_function('window.sduBench');p.evaluate('sduBench.setup()')
            p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#jsInput').set_input_files(str(root/'examples/js/sdu-performance.js'))
            p.wait_for_function('!sduBench.busy&&sduBench.plugins.some(x=>x.name==="sdu-performance.js")')
            p.locator('#pluginList .pluginRow').filter(has_text='sdu-performance.js').locator('input').check();p.wait_for_function('!sduBench.busy')
            p.evaluate('document.getElementById("settingsDialog").close()')
            cdp=p.context.new_cdp_session(p)
            def heap():
                cdp.send('HeapProfiler.collectGarbage')
                return cdp.send('Runtime.getHeapUsage')
            before=heap();start=time.perf_counter();p.locator('#captureInput').set_input_files(str(fixture))
            p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
            p.wait_for_function(f'!sduBench.busy&&sduBench.count==={n}',timeout=240000)
            load_ms=(time.perf_counter()-start)*1000;load=p.evaluate('JSON.parse(JSON.stringify(sduBench.stats))');indexed=heap()
            q='js.sduperf.id == 1 && js.sduperf.value == 1';results=[]
            for name,query,scope,rows,want in [('normal','udp.dstport == 9999',True,False,expected['normal_matches']),('scoped-cold',q,True,False,expected['correct_matches']),('scoped-warm',q,True,False,expected['correct_matches']),('legacy',q,False,False,expected['legacy_matches']),('scoped-rows',q,True,True,expected['correct_matches'])]:
                result=p.evaluate('([q,s,r])=>sduBench.filter(q,s,r)',[query,scope,rows]);assert result['filter']['matches']==want,(name,result,want)
                if rows:assert result['sdus']==want,(name,result,want)
                if name=='scoped-warm' and 'SDU bitmap (warm)' in source:assert result['filter']['mode']=='SDU bitmap (warm)',result
                results.append(dict(name=name,**result,heap=heap(),cache=p.evaluate('sduBench.cache()')))
            assert not errors,errors;print(json.dumps(dict(chromium=b.version,expected=expected,load_wall_ms=load_ms,load=load,heap_before=before,heap_indexed=indexed,column_store=p.evaluate('sduBench.memory()'),trials=results),indent=2),flush=True);p.close()
    finally:b.close()
