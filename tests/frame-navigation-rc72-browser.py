from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get packets(){return packets},get busy(){return busy},get view(){return view},get selected(){return selected},get frameContext(){return frameContext},analysisFilter};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)




 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'opcua-midstream.pcap'))
 p.wait_for_function('!document.getElementById("scopeLoad").disabled')
 p.locator('#scopeLoad').click()
 p.wait_for_function('!testPS.busy && testPS.packets.length===4',timeout=35000)
 p.evaluate('testPS.analysisFilter("frame.number == 1")')
 p.wait_for_function('!testPS.busy && testPS.view.length===1')
 original=p.locator('#filter').input_value()
 p.locator('#gotoFrame').click()
 p.locator('#gotoFrameNumber').fill('4')
 p.locator('#gotoFrameSubmit').click()
 p.wait_for_function('testPS.selected===4 && testPS.frameContext?.rows.length===4')
 assert p.locator('#filter').input_value()==original
 p.locator('#frameContextBadge').click()
 p.wait_for_function('testPS.frameContext===null && testPS.view.length===1')
 assert p.locator('#filter').input_value()==original
 assert not errors,errors
 print('PASS Chromium with W2UI adapter: frame jump, context, restore and filter preservation',flush=True)
 b.close()
