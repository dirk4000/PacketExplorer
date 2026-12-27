from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,tempfile
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get jsProject(){return jsProject},get luaIR(){return luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/plugins'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files(str(d/'enum-mapping.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===1')
 p.locator('#pluginList .pluginRow').filter(has_text='enum-mapping.lua').get_by_role('button',name='Convert to JS …').click()
 p.wait_for_function('document.getElementById("luaPortDialog").open');assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text();assert 'new Map' in p.locator('#luaPortCode').input_value()
 with p.expect_download() as dl: p.locator('#luaPortDownload').click()
 downloaded=dl.value; assert downloaded.suggested_filename=='enum-mapping.js'
 tmp=tempfile.TemporaryDirectory();out=Path(tmp.name)/downloaded.suggested_filename;downloaded.save_as(out);p.locator('#luaPortClose').click();p.locator('#jsInput').set_input_files(str(out));p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
 assert p.evaluate('testPS.plugins.every(p=>!p.enabled)')
 p.locator('#pluginList .pluginRow').filter(has_text='enum-mapping.js').locator('input').check();p.wait_for_function('!testPS.busy && testPS.jsProject.active.size===1')
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files(str(d/'enum-mapping.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length>0',timeout=35000)
 assert p.evaluate('testPS.packets.some(x=>x.f["js.enumdemo.state.label"]==="Running")')
 p.evaluate('(q)=>testPS.analysisFilter(q)','js.enumdemo.state.label == "Running"');p.wait_for_function('!testPS.busy && testPS.view.length>0');print('PASS migrated enum filter',flush=True)
 # RC54: classic TCP warning is non-blocking, and TvbRange aliases / lexical names survive actual UI conversion.
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 demo=pdir.parent/'examples/classic-scope'
 p.locator('#luaInput').set_input_files(str(demo/'classic-scope.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===3')
 p.locator('#pluginList .pluginRow').filter(has_text='classic-scope.lua').get_by_role('button',name='Convert to JS …').click()
 assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text()
 generated=p.locator('#luaPortCode').input_value();assert generated==(demo/'classic-scope.js').read_text(encoding='utf-8')
 assert 'TCP segment mode preserved' in generated and 'return false; // Lua return 0' in generated
 assert 'Incomplete Lua migration' not in generated
 with p.expect_download() as dl: p.locator('#luaPortDownload').click()
 scope_js=Path(tmp.name)/'classic-scope.js';dl.value.save_as(scope_js);p.locator('#luaPortClose').click()
 p.locator('#jsInput').set_input_files(str(scope_js));p.wait_for_function('!testPS.busy && testPS.plugins.length===4')
 p.locator('#pluginList .pluginRow').filter(has_text='classic-scope.js').locator('input').check();p.wait_for_function('!testPS.busy && testPS.jsProject.active.size===2')
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files(str(demo/'classic-scope.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
 p.wait_for_function('!testPS.busy && testPS.packets.some(x=>x.f["js.classic_scope.captured"]===7)',timeout=35000)
 assert p.evaluate('testPS.packets.some(x=>x.f["js.classic_scope.last"]===51 && x.f["js.classic_scope.current"]===99)')
 print('PASS classic TCP conversion and captured lexical bindings',flush=True)
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginEditorNew').click();p.locator('#pluginEditorCode').fill('bad @ lua');p.locator('#pluginEditorConvert').click();assert 'unresolved issue' in p.locator('#luaPortSummary').inner_text();assert 'bad @ lua' in p.locator('#luaPortCode').input_value();assert not errors,errors;print('PASS migration preview, download, trust opt-in, filter, unresolved-source retention',flush=True);b.close()
