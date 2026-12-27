from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,sys
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={dissectorProfileReport,get luaIR(){return luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,selectPacket,get detailGroups(){return detailGroups},get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/plugins'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files(str(d/'compat-generated.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===1')
 p.locator('#pluginList .pluginRow').filter(has_text='compat-generated.lua').locator('input').check();p.wait_for_function('!testPS.busy && testPS.luaIR!==null')
 p.evaluate('document.getElementById("dissectorProfileEnabled").click()')
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files(str(d/'compat-generated.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===2',timeout=35000)
 assert p.evaluate('testPS.packets[0].f["generateddemo.derived"]===42 && testPS.packets[1].f["generateddemo.derived"]===20 && !testPS.packets.some(p=>p.luaError)')
 p.evaluate('testPS.selectPacket(1)');p.wait_for_function('testPS.detailGroups.some(g=>g.fields.some(f=>f.key.includes("[Derived (calculated)]") && f.off===-1 && f.len===0))')
 p.evaluate('testPS.analysisFilter("generateddemo.derived == 42")');p.wait_for_function('testPS.view.length===1 && testPS.view[0].id===1')
 rows=p.evaluate('testPS.dissectorProfileReport().rows')
 assert len(rows)==1 and rows[0]['calls']==2 and rows[0]['decoded']==2 and rows[0]['engine'].startswith('Lua / '),rows
 # Replace the plugin with a deliberately excessive loop; real IR budget errors must be counted.
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.evaluate('document.getElementById("dissectorProfileReset").click()')
 code=b"local p=Proto('budgetdemo','Budget demo'); local f=ProtoField.uint32('budgetdemo.sum','Sum'); p.fields={f}; function p.dissector(buf,pinfo,tree) while true do end end; DissectorTable.get('udp.port'):add(32007,p)"
 p.locator('#luaInput').set_input_files({'name':'compat-generated.lua','mimeType':'text/plain','buffer':code});p.wait_for_function('!testPS.busy && !testPS.plugins[0].enabled')
 p.locator('#pluginList .pluginRow').locator('input').check();p.wait_for_function('!testPS.busy && testPS.luaIR!==null')
 rows=p.evaluate('testPS.dissectorProfileReport().rows')
 assert len(rows)==1 and rows[0]['calls']==2 and rows[0]['errors']==2 and rows[0]['budgetErrors']==2,rows
 assert not any('wasmoon' in u for u in requests),requests;assert not errors,errors;print('PASS Lua profiling + budget errors, generated field, plugin import, bidirectional UDP, no byte range, numeric filter (W2UI testdouble)',flush=True);b.close()
