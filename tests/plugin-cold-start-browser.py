"""Persisted Lua and JavaScript plugins must start after all analyzer state is initialized."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import base64, json
pdir=Path(__file__).resolve().parent
root=pdir.parent
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.startupTest={get luaIR(){return luaIR},get jsProject(){return jsProject},get packets(){return packets},get busy(){return busy},get coRun(){return coRun},get coGroups(){return coGroups}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode())
entries=[{'id':'testlua','kind':'lua','module':False,'name':'telemetry.lua','enabled':True,'code':(root/'examples/plugins/telemetry.lua').read_text(encoding='utf-8')}, {'id':'testjs','kind':'js','name':'telemetry.js','enabled':True,'code':(root/'examples/js/telemetry.js').read_text(encoding='utf-8')}]
storage=json.dumps({'PacketScope.plugins.v1':json.dumps(entries)}).replace('<','\\u003c')
html=html.replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:'+storage+',getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
    browser=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    p=browser.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.route('https://**',lambda r:r.abort());p.on('dialog',lambda d:d.accept())
    p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.startupTest',timeout=12000)
    assert p.evaluate('!startupTest.busy && startupTest.luaIR!==null && startupTest.jsProject.active.size===1'),p.locator('#luaStatus').inner_text()
    assert p.evaluate('startupTest.coRun>0 && startupTest.coGroups.length===0')
    assert 'before initialization' not in p.locator('#luaStatus').inner_text()
    for path,count,expr in [('examples/plugins/telemetry.pcap',10,'startupTest.packets.filter(p=>p.f["psdemo.seq"]!==undefined).length===9'),('examples/js/dissectors.pcap',12,'startupTest.packets.some(p=>p.f["js.telemetry.speed"]!==undefined)')]:
        p.locator('#captureInput').set_input_files(str(root/path));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function(f'!startupTest.busy && startupTest.packets.length==={count}',timeout=35000);assert p.evaluate(expr),expr
    p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginTabDebug').click();p.locator('#pluginDebug').evaluate('(e)=>e.open=true');p.locator('#pluginDebugScan').click();assert 'before initialization' not in p.locator('#pluginDebugText').inner_text();assert 'Active JS' in p.locator('#pluginDebugText').inner_text();assert not errors,errors
    print('PASS cold startup with persisted Lua + JS, capture imports after startup, active routes and diagnostics',flush=True);browser.close()
