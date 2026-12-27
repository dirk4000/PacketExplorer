from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,tempfile
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get jsProject(){return jsProject},get luaIR(){return luaIR},get notes(){return unifiedNotes},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,buildPluginDebug,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,get registry(){return registry},coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/integration'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files(str(d/'chunked-telemetry.lua'));p.wait_for_function('!testPS.busy && testPS.plugins.length===1')
 p.locator('#pluginList .pluginRow').filter(has_text='chunked-telemetry.lua').locator('input').check();p.wait_for_function('!testPS.busy && !!testPS.luaIR')
 assert p.evaluate('testPS.luaIR.framing(42000,32142).bits===16')
 assert p.evaluate('testPS.luaFields.filter(([k])=>k.startsWith("ctelemetry.")).length')==17
 assert p.evaluate('testPS.luaFields.some(([k,v])=>k==="ctelemetry"&&v==="Protocol: ctelemetry")')
 assert p.evaluate('testPS.registry.known.has("pdu.ctelemetry.sample.raw")')
 # Real Settings export and save after activation (dialog draft predates import).
 with p.expect_download() as di:p.locator('#exportSettings').click()
 exported=json.loads(di.value.path().read_text(encoding='utf-8'));assert exported['knownLua']['ctelemetry']=='Protocol: ctelemetry'
 p.locator('#saveSettings').click();p.wait_for_function('!document.getElementById("settingsDialog").open && !testPS.busy')
 assert p.evaluate('JSON.parse(localStorage.getItem("PacketScope.settings.v2")).knownLua.ctelemetry==="Protocol: ctelemetry"')
 p.locator('#captureInput').set_input_files(str(d/'chunked-telemetry.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===15',timeout=35000)
 def snapshot(prefix):
  return p.evaluate("""prefix=>testPS.unified.filter(r=>r.kind==='TCP PDU').map(r=>({frame:r.frame,frames:r.frames,length:r.length,fields:Object.fromEntries(Object.entries(r.fields).filter(([k])=>k.startsWith(prefix+'.')&&!k.endsWith('.status')).map(([k,v])=>[k.slice(prefix.length+1),v]))}))""",prefix)
 lua=snapshot('ctelemetry');print('Lua rows:',json.dumps(lua),flush=True)
 expected=json.loads((d/'expected.json').read_text(encoding='utf-8'));assert len(lua)==len(expected),lua
 for ex in expected:
  row=next(r for r in lua if r['fields'].get('txid')==ex['txid'] and r['fields'].get('kind')==ex['kind'])
  for k,v in ex.items():
   if k=='pdu_hex':continue
   assert (row[k] if k in ['frames','length'] else row['fields'].get(k))==v,(k,v,row)
 assert all(r['fields'].get('valid') is True for r in lua if 'malformed' not in r['fields'])
 assert not any(r['fields'].get('txid')==9999 for r in lua)
 assert p.evaluate('testPS.notes.some(n=>n.text.includes("Incomplete message"))')
 def tree_snapshot():
  p.wait_for_function('document.querySelectorAll("#unifiedTree [data-depth]").length > 0')
  return p.evaluate('''()=>Array.from(document.querySelectorAll('#unifiedTree [data-depth]'),e=>({depth:+e.dataset.depth,key:e.dataset.key.replace(/^js\\./,''),off:+e.dataset.offset,len:+e.dataset.length,text:e.firstChild.firstChild.textContent}))''')
 p.locator('#unifiedOpen').evaluate('(e)=>e.click()')
 p.evaluate('testPS.unifiedSelect(1)');lua_tree=tree_snapshot();assert any(x['depth']>=3 for x in lua_tree),lua_tree
 p.locator('#unifiedClose').click()
 diag=p.evaluate('testPS.buildPluginDebug().plugins.find(x=>x.name==="chunked-telemetry.lua")');assert diag['matching']==15 and diag['decoded']==4 and diag['errors']==0,diag
 def filt(q,ids):
  p.evaluate('(q)=>testPS.analysisFilter(q)',q);p.wait_for_function('!testPS.busy');actual=p.evaluate('testPS.view.map(p=>p.id)');assert actual==ids,(q,actual,ids)
 filt('pdu.ctelemetry.sample.raw == -12',[6]);filt('pdu.ctelemetry.malformed',[10]);filt('pdu.ctelemetry.txid == 9999',[]);filt('',list(range(1,16)))
 # Actual conversion UI, exported JS unchanged, then enable it with Lua disabled.
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#pluginList .pluginRow').filter(has_text='chunked-telemetry.lua').get_by_role('button',name='Convert to JS …').click();p.wait_for_function('document.getElementById("luaPortDialog").open')
 assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text(),p.locator('#luaPortSummary').inner_text()
 code=p.locator('#luaPortCode').input_value();assert 'framing:' in code and 'Incomplete Lua migration' not in code
 assert code==(d/'chunked-telemetry.js').read_text(encoding='utf-8')
 with p.expect_download() as dl:p.locator('#luaPortDownload').click()
 with tempfile.TemporaryDirectory() as td:
  dst=Path(td)/'chunked-telemetry.js';dl.value.save_as(dst);assert dst.read_text(encoding='utf-8')==code
  p.locator('#luaPortClose').click();p.locator('#pluginList .pluginRow').filter(has_text='chunked-telemetry.lua').locator('input').uncheck();p.wait_for_function('!testPS.busy && !testPS.luaIR')
  p.locator('#jsInput').set_input_files(str(dst));p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
  p.locator('#pluginList .pluginRow').filter(has_text='chunked-telemetry.js').locator('input').check();p.wait_for_function('!testPS.busy && testPS.jsProject.active.size===1')
 p.evaluate('document.getElementById("settingsDialog").close()')
 js=snapshot('js.ctelemetry');print('JS rows:',json.dumps(js),flush=True);assert lua==js,(lua,js)
 assert p.evaluate('testPS.jsProject.active.get("ctelemetry").fields.length')==17
 assert p.evaluate('testPS.registry.known.has("pdu.js.ctelemetry.sample.raw")')
 assert p.evaluate('testPS.packets.every(p=>p.f["pdu.ctelemetry.txid"]===undefined)')
 # Exercise the actual Reassembly dialog and export reconstructed bytes for every PDU.
 p.locator('#unifiedOpen').evaluate('(e)=>e.click()')
 p.evaluate('testPS.unifiedSelect(1)');js_tree=tree_snapshot();assert js_tree==lua_tree,(lua_tree,js_tree)
 raw=p.locator('#unifiedTree [data-key="js.ctelemetry.sample.raw"]').first
 off=int(raw.get_attribute('data-offset'));length=int(raw.get_attribute('data-length'));raw.locator('button').click();assert p.locator('#unifiedTreeBytes').inner_text().endswith(bytes.fromhex(expected[0]['pdu_hex'])[off:off+length].hex(' '))
 p.locator('#unifiedTree details').first.locator('summary').first.click();assert not p.locator('#unifiedTree details').first.evaluate('(e)=>e.open')
 for i,row in enumerate(js,1):
  ex=next(x for x in expected if x['txid']==row['fields']['txid'] and x['kind']==row['fields']['kind'])
  p.evaluate('(id)=>testPS.unifiedSelect(id)',i)
  assert json.loads(p.locator('#unifiedDetail').inner_text())['frames']==ex['frames']
  with p.expect_download() as downloaded:p.locator('#unifiedExport').click()
  assert downloaded.value.path().read_bytes().hex()==ex['pdu_hex']
 p.locator('#unifiedClose').click()
 filt('pdu.js.ctelemetry.sample.raw == -12',[6]);filt('pdu.js.ctelemetry.sample.value >= 100',[15]);filt('pdu.js.ctelemetry.chunk.type.label == "Samples"',[6,9,10,15]);filt('pdu.js.ctelemetry.malformed',[10]);filt('pdu.js.ctelemetry.txid == 9999',[])
 assert not errors,errors
 (pdir/'results/rc44-chunked-tree-integration.json').write_text(json.dumps({'frames':15,'pdus':len(lua),'registeredFields':17,'lua':lua,'js':js,'browser':'Chromium with W2UI testdouble','conversion':'unmodified UI export','verified':True,'byteExactPduExports':5,'treeNodesFirstPdu':len(js_tree),'treeEquality':True},indent=2)+'\n')
 print('PASS: capture import, original Lua, UI conversion/export, JS import, automatic reassembly after plugin switch, full PDU field equality and display filters',flush=True);b.close()
