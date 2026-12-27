from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,tempfile
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get jsProject(){return jsProject},get luaIR(){return luaIR},get notes(){return unifiedNotes},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,buildPluginDebug,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,get registry(){return registry},coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/plugins';cap=pdir.parent/'examples/integration/telemetry-modular.pcap'
 # Load capture first, then activate original Lua and migrate in the actual dialog.
 p.locator('#captureInput').set_input_files(str(cap));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===20',timeout=35000)
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files(str(d/'lib.binary.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===1 && testPS.plugins[0].module')
 p.locator('#luaInput').set_input_files(str(d/'telemetry-modular.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
 module=p.locator('#pluginList .pluginRow').filter(has_text='lib.binary.lua');entry=p.locator('#pluginList .pluginRow').filter(has_text='telemetry-modular.lua')
 module.locator('input').check();p.wait_for_function('!testPS.busy && testPS.plugins[0].enabled');entry.locator('input').check();p.wait_for_function('!testPS.busy && !!testPS.luaIR')
 def snapshot(prefix):
  return p.evaluate("""prefix=>testPS.packets.map(p=>({frame:p.id,transport:p.f.tcp?'tcp':'udp',fields:Object.fromEntries(['kind','flags','ready','seq','value','short'].filter(k=>p.f[prefix+k]!==undefined).map(k=>[k,p.f[prefix+k]]))}))""",prefix)
 lua=snapshot('psdemo.');assert len(lua)==20
 for row in lua:
  i=(row['frame']-1)%10
  expected={'short':'Expected at least 8 bytes'} if i==7 else {'kind':1,'flags':i%2,'ready':bool(i%2),'seq':100+i,'value':10+i*.5}
  assert row['fields']==expected,(row,expected)
 entry.get_by_role('button',name='Convert to JS …').click();p.wait_for_function('document.getElementById("luaPortDialog").open');assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text(),p.locator('#luaPortSummary').inner_text()
 code=p.locator('#luaPortCode').input_value();assert code==(pdir.parent/'examples/js/ported-telemetry-modular.js').read_text(encoding='utf-8');assert 'Original Lua module: lib.binary.lua' in code
 with p.expect_download() as dl:p.locator('#luaPortDownload').click()
 with tempfile.TemporaryDirectory() as td:
  dst=Path(td)/'telemetry-modular.js';dl.value.save_as(dst);p.locator('#luaPortClose').click();entry.locator('input').uncheck();p.wait_for_function('!testPS.busy && !testPS.luaIR');module.locator('input').uncheck();p.wait_for_function('!testPS.busy');p.locator('#jsInput').set_input_files(str(dst));p.wait_for_function('!testPS.busy && testPS.plugins.length===3');p.locator('#pluginList .pluginRow').filter(has_text='telemetry-modular.js').locator('input').check();p.wait_for_function('!testPS.busy && testPS.jsProject.active.size===1')
 js=snapshot('js.psdemo.');assert lua==js,(lua,js)
 diag=p.evaluate('testPS.buildPluginDebug().plugins.find(x=>x.name==="telemetry-modular.js")');assert diag['matching']==20 and diag['decoded']==20 and diag['errors']==0,diag
 assert {x['transport'] for x in diag['routes']}=={'udp','tcp'},diag
 p.evaluate('document.getElementById("settingsDialog").close()');p.evaluate('testPS.analysisFilter("js.psdemo.seq == 100")');p.wait_for_function('!testPS.busy && testPS.view.length===2');assert p.evaluate('testPS.view.map(p=>p.id)')==[1,11]
 assert not errors,errors
 (pdir/'results/rc43-modular-integration.json').write_text(json.dumps({'frames':20,'tcp':10,'udp':10,'lua':lua,'js':js,'routes':diag['routes'],'verified':True},indent=2)+'\n')
 print('PASS modular original Lua, actual UI conversion with library, unchanged JS import, 20 TCP/UDP frames, fields, diagnostics and filter');b.close()
