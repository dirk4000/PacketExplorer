from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get jsProject(){return jsProject},get plugins(){return plugins},get packets(){return packets},get unified(){return unifiedRows},unifiedSelect,analysisFilter,get view(){return view},get busy(){return busy}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/reassembly'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#jsInput').set_input_files([str(d/n) for n in ['media-udp.js','media-tcp.js']]);p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
 for name in ['media-udp.js','media-tcp.js']:
  p.locator('#pluginList .pluginRow').filter(has_text=name).locator('input').check();p.wait_for_function('!testPS.busy')
 assert p.evaluate('testPS.jsProject.active.size===2'),p.locator('#pluginRegistration').inner_text()
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files([str(d/'media-udp.pcap'),str(d/'media-tcp.pcap')])
 p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===19',timeout=35000)
 rows=p.evaluate('testPS.unified.map(x=>({id:x.id,kind:x.kind,protocol:x.protocol,frames:x.frames,frame:x.frame,fields:x.fields}))')
 print(json.dumps(rows,indent=2),flush=True)
 exp=json.loads((d/'expected.json').read_text(encoding='utf-8'))
 for typ,kind,offset in [('udp','UDP Message',0),('tcp','TCP PDU',11)]:
  actual=sorted([r for r in rows if r['kind']==kind],key=lambda r:(r['frame'],r['id']))
  assert len(actual)==2,actual
  for r,e in zip(actual,exp[typ]):
   assert r['frames']==[x+offset for x in e['frames']],(r,e)
   k='js.media_'+typ+'.'
   assert r['fields'][k+'bmp.width']==e['width']
   assert r['fields'][k+'snd.sample']==e['samples']
   assert r['fields'][k+'status']=='decoded'
   p.locator('#unifiedOpen').evaluate('(e)=>e.click()')
   p.evaluate('id=>testPS.unifiedSelect(id)',r['id'])
   p.wait_for_function('document.querySelector("#unifiedTree [data-key]")')
   assert 'BMP chunk' in p.locator('#unifiedTree').inner_text()
   with p.expect_download() as di:p.locator('#unifiedExport').click()
   assert Path(di.value.path()).read_bytes().hex()==e['hex']
   p.evaluate('document.getElementById("unifiedDialog").close()')
 for q,count in [('udp.reassembly.status == "incomplete"',2),('udp.reassembly.status == "conflict"',2),('reassembled.js.media_udp.bmp.width == 2',1),('pdu.js.media_tcp.snd.sample == -1000',1)]:
  p.evaluate('(q)=>testPS.analysisFilter(q)',q);p.wait_for_function(f'!testPS.busy && testPS.view.length==={count}');print('PASS',q,flush=True)
 assert not errors,errors
 print('PASS 4 binary messages, byte-exact exports, hierarchical trees, UDP loss/conflict, TCP retransmission, display filters',flush=True)
 b.close()
