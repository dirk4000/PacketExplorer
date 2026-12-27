from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get actualWorker(){return !!worker&&!luaIR},get ir(){return !!luaIR},get packets(){return packets},get busy(){return busy},get view(){return view},analysisFilter,selectPacket,changePlugins,get plugins(){return plugins}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)

 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!testPS.busy && document.getElementById("wasmoonTestStatus").dataset.state==="pass"',timeout=35000)
 assert not p.evaluate('testPS.actualWorker'), 'No plugins yet, isolated probe must not become the app runtime'
 p.locator('#luaEngine').select_option('ir');p.wait_for_function('!testPS.busy')
 p.locator('#luaCode').evaluate('(e,s)=>e.value=s',(pdir.parent/'examples/plugins/telemetry.lua').read_text(encoding='utf-8'))
 p.locator('#activateLua').evaluate('(e)=>e.click()');p.wait_for_function('!testPS.busy && testPS.ir',timeout=35000)
 p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!testPS.busy && testPS.actualWorker',timeout=35000)
 p.locator('#cancelSettings').click()
 p.locator('#captureInput').set_input_files(str(pdir.parent/'examples/plugins/telemetry.pcap'))
 p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').evaluate('(e)=>e.click()')
 p.wait_for_function('!testPS.busy && testPS.packets.length===10',timeout=35000)
 assert p.evaluate('testPS.packets.map(p=>p.f["psdemo.seq"]??null)') == [100,101,102,103,104,105,106,None,108,109]
 p.evaluate('testPS.selectPacket(1)')
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginTabDebug').click()
 p.locator('#luaDebuggerOpen').click();p.wait_for_function('document.getElementById("luaDebuggerStatus").textContent.includes("Step 1")',timeout=20000)
 assert p.locator('#pluginDebuggerTitle').inner_text()=='Wasmoon Lua Debugger'
 p.locator('#luaDebuggerInto').click();p.locator('#luaDebuggerClose').click()
 p.locator('#cancelSettings').click()

 p.evaluate('testPS.analysisFilter("psdemo.seq == 104")');p.wait_for_function('!testPS.busy && testPS.view.length===1')
 p.locator('#luaEngine').evaluate('(e)=>{e.value="ir";e.dispatchEvent(new Event("change"))}');p.wait_for_function('!testPS.busy && testPS.ir && !testPS.actualWorker',timeout=35000)
 assert p.evaluate('testPS.packets[0].f["psdemo.seq"]')==100
 code=(pdir.parent/'examples/js/power-debug.js').read_text(encoding='utf-8')
 p.evaluate('(code)=>testPS.changePlugins(()=>testPS.plugins.push({id:"test71",kind:"js",name:"power-debug.js",code,enabled:true}))',code)
 p.wait_for_function('!testPS.busy && testPS.packets[0].f["js.powerdebug.sequence"]===100',timeout=35000)
 p.evaluate('testPS.selectPacket(1)')
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginTabDebug').click()
 p.locator('#jsDebuggerOpen').click();p.wait_for_function('document.getElementById("luaDebuggerStatus").textContent.includes("Step 1")',timeout=20000)
 assert p.locator('#pluginDebuggerTitle').inner_text()=='JavaScript Checkpoint Debugger'
 p.locator('#luaDebuggerInto').click();p.locator('#luaDebuggerClose').click()

 assert not errors,errors
 print('PASS Chromium: engine selection without/with plugins, real bundled Wasmoon with network blocked, telemetry indexing/filter, return to IR',flush=True);b.close()
