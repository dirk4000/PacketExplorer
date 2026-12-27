"""Exercise the builder with a test double; not an actual W2UI integration test."""
from pathlib import Path
import sys
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'))
from build_offline import build
mock=b'''/* w2ui 2.0.0 TEST DOUBLE */
export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
s=(root/'index.html').read_text(encoding='utf-8');html=build(s,mock,b'/* test stylesheet */ body { color: black; }',b'Test-only synthetic notice')
assert 'const PS_OFFLINE_BUILD=true;' in html and 'id="w2uiLicense"' in html
try:build(s,mock,b'.a { background:url(https://example.test/a.png); }',b'Test');raise AssertionError('external CSS accepted')
except ValueError:pass
html=html.replace('</script></body></html>','\nwindow.offlineTest={get packets(){return packets},get busy(){return busy},get view(){return view},activateRuntime};\n</script></body></html>')
html=html.replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page();net=[];errors=[]
 p.route('http**',lambda r:(net.append(r.request.url),r.abort()));p.on('pageerror',lambda e:errors.append(str(e)));p.set_content(html,wait_until='commit');p.wait_for_function('window.offlineTest',timeout=15000)
 assert p.locator('#luaEngine option[value=wasm]').evaluate('(e)=>e.disabled'), p.locator('#luaEngine').evaluate('(e)=>e.outerHTML');p.evaluate('offlineTest.activateRuntime()');assert 'unavailable' in p.locator('#luaStatus').inner_text();p.locator('#captureInput').set_input_files(str(root/'tests/fixtures/preview-http.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!offlineTest.busy && offlineTest.packets.length===17',timeout=30000);assert not net and not errors,(net,errors);b.close()
print('PASS offline assembly, 17-packet import, no external HTTP(S) requests, Wasmoon blocked (W2UI test double; set_content)')
