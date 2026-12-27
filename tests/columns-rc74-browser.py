from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get busy(){return busy},get packets(){return packets},get draft(){return draft},get config(){return config},get grid(){return settingsGrid},openSettings,profile};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)





 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'opcua-midstream.pcap'))
 p.wait_for_function('!document.getElementById("scopeLoad").disabled')
 p.locator('#scopeLoad').click()
 p.wait_for_function('!testPS.busy && testPS.packets.length===4',timeout=35000)
 original=p.evaluate('testPS.profile().columns.map(x=>x.field)')
 p.evaluate('testPS.openSettings("columns")')
 p.wait_for_function('document.getElementById("columnSearch")')
 assert p.locator('#columnAvailable').locator('option').count()<=200
 assert p.locator('#columnCommit').is_disabled()
 p.locator('#columnSearch').fill('zz_no_such_name')
 assert p.locator('#columnAvailable').locator('option').count()==0
 p.locator('#columnCategory').select_option('OPC UA')
 field='opcua.parameters.nodes_to_write[0].data_value.value.value'
 p.locator('#columnSearch').fill(field)
 assert p.locator('#columnAvailable').input_value()==field
 p.locator('#columnTitle').fill('Write value')
 p.locator('#columnWidth').fill('130')
 p.locator('#columnCommit').click()
 assert p.evaluate('testPS.draft.profiles.find(p=>p.id===testPS.draft.active).columns.at(-1).field')==field
 p.locator('#columnUp').click()
 assert p.evaluate('testPS.draft.profiles.find(p=>p.id===testPS.draft.active).columns.at(-2).field')==field
 p.locator('#columnTitle').fill('UA write')
 p.locator('#columnCommit').click()
 assert p.evaluate('testPS.draft.profiles.find(p=>p.id===testPS.draft.active).columns.at(-2).label')=='UA write'
 p.locator('#cancelSettings').click()
 assert p.evaluate('testPS.profile().columns.map(x=>x.field)')==original
 p.evaluate('testPS.openSettings("columns")')
 p.locator('#columnSearch').fill(field)
 p.locator('#columnCommit').click()
 p.locator('#saveSettings').click()
 p.wait_for_function('!document.getElementById("settingsDialog").open')
 assert p.evaluate('testPS.profile().columns.at(-1).field')==field
 assert not errors,errors
 print('PASS Chromium with W2UI adapter: searchable field list, protocol category, add/edit/reorder, cancel and persist',flush=True)
 b.close()
