from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,re,sys
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get luaIR(){return luaIR},get actualWorker(){return !!worker&&!luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,selectPacket,get detailGroups(){return detailGroups},get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/plugins'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files(str(d/'compat-generated.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===1')
 p.locator('#pluginList .pluginRow').filter(has_text='compat-generated.lua').locator('input').check();p.wait_for_function('!testPS.busy && testPS.luaIR!==null')
 assert p.evaluate('testPS.luaIR.packetBudget')==32768
 p.locator('#luaBudget').select_option('131072');p.wait_for_function('!testPS.busy && testPS.luaIR?.packetBudget===131072')
 # The bundled runtime must pass the real Lua 5.4 self-test and activate a worker.
 p.locator('#luaEngine').select_option('wasm')
 def checkpoint(label,source,state,worker):
  try:p.wait_for_function('''([source,state,worker])=>!testPS.busy && document.getElementById("wasmoonTestStatus").dataset.state===state && document.getElementById("wasmoonTestStatus").textContent.includes(source) && testPS.actualWorker===worker && (state==="pass"?document.getElementById("luaStatus").textContent.includes("decoded via Wasmoon"):document.getElementById("luaStatus").textContent.includes("FAIL"))''',arg=[source,state,worker],timeout=70000)
  except Exception:
   print('FAIL checkpoint',label,p.locator('#wasmoonTestStatus').text_content(),p.locator('#luaStatus').text_content(),p.locator('#wasmoonAssetStatus').text_content(),flush=True);raise
  print(label, p.locator('#wasmoonTestStatus').text_content(),p.locator('#luaStatus').text_content(),flush=True)
 checkpoint('bundled','bundled','pass',True)
 assert 'decoded via Wasmoon' in p.locator('#luaStatus').text_content()
 # Runtime controls are inside a collapsed <details>; open it before real user clicks.
 advanced=p.locator('details.pluginFold').filter(has=p.get_by_text('Advanced runtime options',exact=True))
 if not advanced.evaluate('e=>e.open'):advanced.locator('summary').click()
 assert p.locator('#wasmoonCDN').is_visible()
 p.context.set_offline(True)
 p.locator('#wasmoonCDN').click()
 checkpoint('offline CDN','cdn','fail',False)
 assert 'Wasmoon JavaScript load' in p.locator('#wasmoonTestStatus').text_content()
 assert 'FAIL' in p.locator('#luaStatus').text_content()
 p.context.set_offline(False)
 # The old fake LuaFactory cannot pass verifyWasmoonProbe. Explicitly require rejection.
 fake=b"self.wasmoon={LuaFactory:class{async createEngine(){return {global:{set(){},get(){return ()=>({})}},async doString(){}}}}};"
 def local_assets(js,wasm):
  p.locator('#wasmoonInput').set_input_files([{'name':'index.js','mimeType':'text/javascript','buffer':js},{'name':'glue.wasm','mimeType':'application/wasm','buffer':wasm}])
 local_assets(fake,b'fake')
 checkpoint('invalid local pair','local','fail',False)
 assert 'Local files selected' in p.locator('#wasmoonAssetStatus').text_content()
 # Upload the authentic embedded assets as actual files to exercise the local Blob path.
 def asset(id):
  return base64.b64decode(re.search(r'<script id="'+id+r'"[^>]*>(.*?)</script>',html,re.S).group(1).strip(),validate=True)
 local_assets(asset('wasmoonEmbeddedJS'),asset('wasmoonEmbeddedWASM'))
 checkpoint('authentic local pair','local','pass',True)
 assert 'local' in p.locator('#wasmoonTestStatus').text_content()
 assert 'decoded via Wasmoon' in p.locator('#luaStatus').text_content()
 p.locator('#luaEngine').select_option('ir')
 p.wait_for_function('!testPS.busy && !testPS.actualWorker && testPS.luaIR?.packetBudget===131072',timeout=35000)
 assert not errors,errors
 print('PASS browser: budget UI, bundled probe, blocked CDN, rejected fake assets, authentic local Blob runtime, return to IR',flush=True)
 b.close()
