from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get packets(){return packets},get unified(){return unifiedRows},get txRows(){return txRows},get busy(){return busy},get view(){return view},get grid(){return grid},get detailGroups(){return detailGroups},analysisFilter,selectPacket,selectApplicationMessage,unifiedBinary,txSelect};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)


 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'s7comm.pcap'))
 p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
 p.wait_for_function('!testPS.busy && testPS.packets.length===16',timeout=35000)
 rows=p.evaluate("testPS.unified.map(r=>({id:r.id,kind:r.kind,frames:r.frames,fields:r.fields,protocol:r.protocol}))")
 assert [max(r['frames']) for r in rows]==[1,2,3,4,7,8,9,9,10,11,12,12,13,14,15,16]
 assert [r['id'] for r in rows]==list(range(1,17))
 read=next(r for r in rows if r['frames']==[8]);p.evaluate('(id)=>testPS.selectApplicationMessage(id)',read['id'])
 p.wait_for_function("testPS.detailGroups.some(g=>g.fields.some(f=>f.rawKey==='pdu.s7comm.data_items[1].return_code'))")
 codes=p.evaluate("testPS.detailGroups.flatMap(g=>g.fields).filter(f=>f.rawKey?.endsWith('return_code')).map(f=>[f.rawKey,f.v,f.off,f.len])")
 assert codes==[['pdu.s7comm.data_items[0].return_code',255,21,1],['pdu.s7comm.data_items[1].return_code',255,27,1]],codes
 # Exercise the actual lower-left Protocol Fields selection, not just row indexing.
 p.evaluate('testPS.selectPacket(9)')
 p.wait_for_function("testPS.detailGroups.filter(g=>g.name==='S7comm').length===2")
 fields=p.evaluate("testPS.detailGroups.filter(g=>g.name==='S7comm').map(g=>g.fields.find(f=>f.key==='s7comm.pdu_ref'))")
 assert [(f['v'],f['off'],f['len']) for f in fields]==[(3,65,2),(4,102,2)],fields
 pair=[r for r in rows if r['frames']==[9] and r['fields'].get('s7comm.pdu_ref') in (3,4)]
 assert [r['fields']['s7comm.pdu_ref'] for r in pair]==[3,4],pair
 for r in pair:
  p.evaluate('(id)=>testPS.selectApplicationMessage(id)',r['id'])
  p.wait_for_function("(ref)=>testPS.detailGroups.some(g=>g.fields.some(f=>f.rawKey==='pdu.s7comm.pdu_ref'&&f.v===ref&&f.off===11&&f.len===2))",arg=r['fields']['s7comm.pdu_ref'])
 msg=next(r for r in rows if r['kind']=='S7 Message');assert msg['frames']==[11,12],msg
 assert msg['fields']['s7comm.data_items[0].uint16']==4660
 assert p.evaluate("testPS.txRows.filter(r=>r.protocol==='S7comm').map(r=>r.status)")==['Matched','Matched','Matched','Matched','Matched','Timeout','Orphan']
 p.evaluate('(id)=>testPS.selectApplicationMessage(id)',msg['id'])
 p.wait_for_function("document.getElementById('hexTitle').textContent.startsWith('Message bytes') && testPS.detailGroups.some(g=>g.fields.some(f=>f.rawKey==='reassembled.s7comm.data_items[0].uint16' && f.off===18 && f.len===2))")
 p.evaluate("testPS.analysisFilter('s7comm.data_items[0].uint16 == 4660')")
 p.wait_for_function('!testPS.busy && testPS.view.length===2')
 p.evaluate("testPS.analysisFilter('s7comm.db == 100')");p.wait_for_function('!testPS.busy && testPS.view.length===4')
 p.evaluate("testPS.analysisFilter('')");p.wait_for_function('!testPS.busy && testPS.view.length===16')
 p.locator('#txOpen').evaluate('(e)=>e.click()')
 p.locator('#txProtocol').select_option('S7comm')
 p.evaluate('testPS.txSelect(5)')
 assert 'Header error' in p.locator('#txDetail').inner_text()
 assert not errors,errors
 print('PASS Chromium with W2UI test double: actual S7 capture import, unified TCP/COTP, precise message field range, canonical filters and transaction dialog')
 b.close()
