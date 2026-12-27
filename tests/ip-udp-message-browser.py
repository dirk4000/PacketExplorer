from pathlib import Path
from playwright.sync_api import sync_playwright
import base64

pdir=Path(__file__).resolve().parent
html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get grid(){return grid},get detailGrid(){return detailGrid},get jsProject(){return jsProject},get luaIR(){return luaIR},get plugins(){return plugins},get packets(){return packets},get unified(){return unifiedRows},get view(){return view},get busy(){return busy},analysisFilter};\n</script></body></html>')
mock='''export class w2grid {
 constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}
 render(x){this.box=typeof x==='string'?document.querySelector(x):x;this.refresh()}
 refresh(){if(!this.box)return;const t=document.createElement('table');t.style.width='100%';const body=t.createTBody();for(const r of this.records){const tr=body.insertRow();tr.setAttribute('recid',r.recid);for(const c of this.columns||[]){const td=tr.insertCell();td.innerHTML=String(c.render?.(r)??r[c.field]??'')}tr.onclick=()=>{const done=[];this.onClick?.({detail:{recid:r.recid},done:fn=>done.push(fn)});this.select(r.recid);for(const fn of done)queueMicrotask(fn)};}this.box.replaceChildren(t)}
 resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}
 get(id,idx=false){const i=this.records.findIndex(r=>String(r.recid)===String(id));return idx?i:this.records[i]}
 scrollIntoView(i){this.box?.querySelectorAll('tr')[i]?.scrollIntoView({block:'nearest'})}initColumnOnOff(){}localSort(){}
}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
d=pdir.parent/'examples/reassembly'
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
 for mode in ['lua','js']:
  p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(20000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda a:a.accept());p.route('https://**',lambda r:r.abort())
  p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS')
  p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
  p.locator('#luaInput' if mode=='lua' else '#jsInput').set_input_files(str(d/f'ip-fragmented-udp.{mode}'));p.wait_for_function('!testPS.busy && testPS.plugins.length===1')
  p.locator('#pluginList .pluginRow input').check();p.wait_for_function('!testPS.busy && '+('testPS.luaIR!==null' if mode=='lua' else 'testPS.jsProject.active.size===1'))
  p.evaluate('document.getElementById("settingsDialog").close()')
  p.locator('#captureInput').set_input_files(str(d/'ip-fragmented-udp.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===8',timeout=35000)
  app=p.locator('#grid tr[recid^="msg_"]');assert app.count()==1 and 'MYPROTO' in app.inner_text(),app.all_inner_texts()
  app.click();key=('myproto' if mode=='lua' else 'js.myproto')+'.span'
  p.wait_for_function('(k)=>testPS.detailGrid.records.some(r=>r.rawKey==="reassembled."+k&&r.off===6&&r.len===4)',arg=key)
  rid=p.evaluate('(k)=>testPS.detailGrid.records.find(r=>r.rawKey==="reassembled."+k).recid',key)
  p.locator(f'#tree tr[recid="{rid}"]').click()
  p.wait_for_function("document.querySelectorAll('#hex .marked').length===8")
  assert p.evaluate('[...new Set([...document.querySelectorAll("#hex .marked")].map(e=>Number(e.dataset.offset)))].sort((a,b)=>a-b)')==[6,7,8,9]
  assert 'Spanning chunk' in p.locator('#tree').inner_text()
  if mode=='lua':
   p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginTabDebug').click()
   p.locator('#luaDebuggerOpen').click();p.wait_for_function("document.getElementById('luaDebuggerStatus').textContent.includes('datagram · myproto · 24 bytes · Step 1')")
   assert 'tvb' in p.locator('#luaDebuggerVariables').inner_text()
   # The debugger's separate memory panel uses reassembled UDP payload offsets,
   # not original-frame/IP-header offsets.
   mem=p.locator('#luaDebuggerMemoryHex')
   assert 'Payload · 24 bytes' in p.locator('#luaDebuggerMemoryLabel').inner_text()
   assert [mem.locator(f'[data-memory-offset="{i}"]').first.inner_text() for i in range(6,10)]==['11','22','33','44']
   p.locator('#luaDebuggerVariables button[title="Watch memory: tvb"]').click()
   assert p.locator('#luaDebuggerMemorySelect').input_value()=='v:tvb'
   assert mem.locator('.range').count()==48
   p.locator('#luaDebuggerMemoryOffset').fill('0x6');p.locator('#luaDebuggerMemoryGo').click()
   assert '0x6 = 0x11 (17)' in p.locator('#luaDebuggerMemoryStatus').inner_text()
   assert mem.locator('.cursor').count()==2
   p.locator('#luaDebuggerSource button[title="Toggle breakpoint at line 14"]').click()
   p.locator('#luaDebuggerContinue').click();p.wait_for_function("document.getElementById('luaDebuggerStatus').textContent.includes('ip-fragmented-udp.lua:14')")
   assert 'chunk' in p.locator('#luaDebuggerVariables').inner_text()
   p.locator('#luaDebuggerOutput summary').click()
   assert '287454020' in p.locator('#luaDebuggerResult').inner_text()
   p.locator('#luaDebuggerBack').click();assert 'ip-fragmented-udp.lua:13' in p.locator('#luaDebuggerStatus').inner_text()
   p.locator('#luaDebuggerClear').click();p.locator('#luaDebuggerClose').click()
   p.evaluate('document.getElementById("settingsDialog").close()')
   print('PASS Lua debugger: reconstructed message, source breakpoint, original variables and step back',flush=True)
  p.locator('#grid tr[recid="1"]').click()
  p.wait_for_function('(k)=>testPS.detailGrid.records.some(r=>r.rawKey===k&&r.off===34&&r.len===4)',arg=key)
  rid=p.evaluate('(k)=>testPS.detailGrid.records.find(r=>r.rawKey===k).recid',key)
  p.locator(f'#tree tr[recid="{rid}"]').click()
  assert p.evaluate('[...new Set([...document.querySelectorAll("#hex .marked")].map(e=>Number(e.dataset.offset)))].sort((a,b)=>a-b)')==[34,35,36,37]
  p.evaluate('(q)=>testPS.analysisFilter(q)',key+' == 0x11223344');p.wait_for_function('testPS.view.length===3')
  assert not errors,errors;print('PASS '+mode+' browser DOM: IP-reassembled UDP row, nested tree, cross-fragment marks, ordinary UDP marks and filter',flush=True);p.close()
 b.close()
