from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,sys,tempfile
import argparse
parser=argparse.ArgumentParser()
parser.add_argument('mode',choices=['js','lua','converted'],nargs='?',default='js')
parser.add_argument('--real',action='store_true',help='Use actual W2UI instead of the lightweight rendering test double')
parser.add_argument('--offline-html',type=Path)
parser.add_argument('--browser',choices=['chromium','chrome','msedge'],default='chromium')
args=parser.parse_args();mode=args.mode
real=args.real or bool(args.offline_html)
engine="js" if mode=="converted" else mode
pdir=Path(__file__).resolve().parent;html=(args.offline_html or pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get jsProject(){return jsProject},get luaIR(){return luaIR},get grid(){return grid},selectPacket,get plugins(){return plugins},get packets(){return packets},get unified(){return unifiedRows},unifiedSelect,analysisFilter,get view(){return view},get busy(){return busy}};\n</script></body></html>')
# The mock only validates the browser DOM and app callbacks. --real is the W2UI release gate.
mock='''export class w2grid {
 constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}
 render(x){this.box=typeof x==='string'?document.querySelector(x):x;this.refresh()}
 refresh(){if(!this.box)return;const t=document.createElement('table');t.style.width='100%';const body=t.createTBody();for(const r of this.records){const tr=body.insertRow();tr.setAttribute('recid',r.recid);for(const c of this.columns||[]){const td=tr.insertCell();td.innerHTML=String(c.render?.(r)??r[c.field]??'')}tr.onclick=()=>{const done=[];this.onClick?.({detail:{recid:r.recid},done:fn=>done.push(fn)});this.select(r.recid);for(const fn of done)queueMicrotask(fn)};}this.box.replaceChildren(t)}
 resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}
 get(id,idx=false){const i=this.records.findIndex(r=>String(r.recid)===String(id));return idx?i:this.records[i]}
 scrollIntoView(i){this.box?.querySelectorAll('tr')[i]?.scrollIntoView({block:'nearest'})}initColumnOnOff(){}localSort(){}
}'''
if not real:
 html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with tempfile.TemporaryDirectory() as td, sync_playwright() as pw:
 opts={'channel':args.browser} if args.browser!='chromium' else ({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {})
 b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(20000);requests=[];errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
 if real:
  path=Path(td)/'index.html';path.write_text(html,encoding='utf-8')
  if args.offline_html:
   assert 'const PS_OFFLINE_BUILD=true;' in html
   p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()))
  p.goto(path.as_uri())
 else:
  p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()))
  p.set_content(html,wait_until='commit',timeout=15000)
 p.wait_for_function('window.testPS',timeout=30000)
 d=pdir.parent/'examples/reassembly'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 if mode=='converted':
  p.locator('#luaInput').set_input_files([str(d/('media-'+n+'.lua')) for n in ['udp','tcp']]);p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
  with tempfile.TemporaryDirectory() as tmp:
   outputs=[]
   for n in ['udp','tcp']:
    p.locator('#pluginList .pluginRow').filter(has_text='media-'+n+'.lua').get_by_role('button',name='Convert to JS …').click()
    p.wait_for_function('document.getElementById("luaPortDialog").open')
    assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text(),p.locator('#luaPortSummary').inner_text()
    expected=(d/('media-'+n+'.js')).read_text(encoding='utf-8')
    assert p.locator('#luaPortCode').input_value()==expected
    with p.expect_download() as di:p.locator('#luaPortDownload').click()
    dest=Path(tmp)/('media-'+n+'.js');di.value.save_as(dest);assert dest.read_text(encoding='utf-8')==expected;outputs.append(str(dest));p.locator('#luaPortClose').click()
   p.locator('#jsInput').set_input_files(outputs);p.wait_for_function('!testPS.busy && testPS.plugins.length===4')
 else:
  p.locator('#'+engine+'Input').set_input_files([str(d/('media-'+n+'.'+engine)) for n in ['udp','tcp']]);p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
 for name in ['media-udp.'+engine,'media-tcp.'+engine]:
  p.locator('#pluginList .pluginRow').filter(has_text=name).locator('input').check();p.wait_for_function('!testPS.busy')
 assert p.evaluate('testPS.jsProject.active.size===2' if engine=='js' else 'testPS.luaIR?.routeInfo.length===2'),p.locator('#pluginRegistration').inner_text()
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files([str(d/'media-udp.pcap'),str(d/'media-tcp.pcap')])
 p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===19',timeout=35000)
 rows=p.evaluate('testPS.unified.map(x=>({id:x.id,kind:x.kind,protocol:x.protocol,frames:x.frames,frame:x.frame,fields:x.fields}))')
 print(json.dumps(rows,indent=2),flush=True)
 assert p.evaluate('testPS.grid.records.length')==23
 ids=p.evaluate('testPS.grid.records.map(r=>r.recid)')
 assert [x for x in ids if isinstance(x,int)]==list(range(1,20))
 assert p.evaluate("testPS.grid.records.filter(r=>String(r.recid).startsWith('msg_')).every(r=>testPS.grid.columns.some(c=>c.render(r)==='MEDIA'))")
 p.locator('#messageRowsToggle').uncheck()
 assert p.evaluate('testPS.grid.records.length')==19
 p.locator('#messageRowsToggle').check()
 assert p.evaluate('testPS.grid.records.length')==23
 exp=json.loads((d/'expected.json').read_text(encoding='utf-8'))
 for typ,kind,offset in [('udp','UDP Message',0),('tcp','TCP PDU',11)]:
  actual=sorted([r for r in rows if r['kind']==kind],key=lambda r:(r['frame'],r['id']))
  assert len(actual)==2,actual
  for r,e in zip(actual,exp[typ]):
   assert r['frames']==[x+offset for x in e['frames']],(r,e)
   k=('js.' if engine=='js' else '')+'media_'+typ+'.'
   assert r['fields'][k+'bmp.width']==e['width']
   assert r['fields'][k+'snd.sample']==e['samples']
   if engine=='js':assert r['fields'][k+'status']=='decoded'
   # Real UI click, not a call to selectPacket()/selectApplicationMessage().
   recid=f"msg_{r['id']}"
   p.evaluate('id=>{const g=testPS.grid;const i=g.get(id,true);if(Number.isInteger(i)&&i>=0)g.scrollIntoView?.(i)}',recid)
   p.locator('#grid').get_by_text(f"↳ M{r['id']}",exact=True).first.click()
   p.wait_for_function("document.getElementById('hexTitle').textContent.startsWith('Message bytes') && document.querySelectorAll('#hex [data-offset]').length > 0 && document.querySelector('#tree').innerText.includes('Application · MEDIA')")
   tree=p.locator('#tree');assert p.locator('#detailSearch').input_value()==''
   # The grid is virtualized; use its actual field search to inspect rows below the fold.
   for chunk in ['BMP chunk','SND chunk']:
    p.locator('#detailSearch').fill(chunk);tree.get_by_text(chunk,exact=False).first.wait_for()
   p.locator('#detailSearch').fill('BMP width')
   widthrow=tree.locator('tr').filter(has_text='BMP width').first
   assert str(e['width']) in widthrow.inner_text(),widthrow.inner_text()
   widthrow.click();p.wait_for_function("document.querySelectorAll('#hex .marked').length===8")
   assert sorted(set(p.locator('#hex .marked').evaluate_all('nodes=>nodes.map(n=>Number(n.dataset.offset))')))==[26,27,28,29]
   if real:
    # W2UI's default Delete shortcut opens a modal for selected rows.
    # The protocol detail grid is read-only and must retain the byte selection.
    before_delete=tree.locator('tr[recid]').count()
    p.locator('#grid_packetDetails_focus').focus()
    p.keyboard.press('Delete')
    assert not tree.locator('.w2ui-message').count()
    assert tree.locator('tr[recid]').count()==before_delete
    assert sorted(set(p.locator('#hex .marked').evaluate_all('nodes=>nodes.map(n=>Number(n.dataset.offset))')))==[26,27,28,29]
   p.locator('#detailSearch').fill('')
   # Read the hex pane DOM, keeping the first occurrence of each offset (before its ASCII twin).
   actual_hex=p.locator('#hex').evaluate("el=>{const m=new Map();for(const n of el.querySelectorAll('[data-offset]'))if(!m.has(n.dataset.offset))m.set(n.dataset.offset,n.textContent);return [...m.entries()].sort((a,b)=>Number(a[0])-Number(b[0])).map(x=>x[1]).join('')}")
   assert actual_hex==e['hex'],(r,actual_hex)

   p.locator('#unifiedOpen').evaluate('(e)=>e.click()')
   p.evaluate('id=>testPS.unifiedSelect(id)',r['id'])
   p.wait_for_function('document.querySelector("#unifiedTree [data-key]")')
   assert 'BMP chunk' in p.locator('#unifiedTree').inner_text()
   with p.expect_download() as di:p.locator('#unifiedExport').click()
   assert Path(di.value.path()).read_bytes().hex()==e['hex']
   p.evaluate('document.getElementById("unifiedDialog").close()')
 for q,count in [('udp.reassembly.status == "incomplete"',2),('udp.reassembly.status == "conflict"',2),('reassembled.'+('js.' if engine=='js' else '')+'media_udp.bmp.width == 2',1),('pdu.'+('js.' if engine=='js' else '')+'media_tcp.snd.sample == -1000',1)]:
  p.evaluate('(q)=>testPS.analysisFilter(q)',q);p.wait_for_function(f'!testPS.busy && testPS.view.length==={count}');print('PASS',q,flush=True)
 assert not errors,errors
 if args.offline_html:assert not requests,requests
 print('PASS', 'actual W2UI' if real else 'DOM-rendering test double', mode, '4 binary messages, byte-exact exports, hierarchical trees, UDP loss/conflict, TCP retransmission, display filters',flush=True)
 b.close()
