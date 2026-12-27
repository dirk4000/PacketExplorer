from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,selectPacket,get detailGroups(){return detailGroups},get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)

 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'opcua-services.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===12',timeout=35000)
 print(p.evaluate('testPS.unified.filter(r=>r.kind==="OPC UA Message").map(r=>r.fields)'),flush=True)
 assert p.evaluate('testPS.unified.filter(r=>r.kind==="OPC UA Message").length===4')
 def filt(expr,n):
  p.evaluate('(expr)=>testPS.analysisFilter(expr)',expr);p.wait_for_function(f'testPS.view.length==={n}');assert not errors,errors
 filt('opcua.parameters.nodes_to_write[0].data_value.value.value == 42.5',1)
 p.evaluate('()=>testPS.selectPacket(testPS.view[0].id)');p.wait_for_function('testPS.detailGroups.some(g=>g.name.includes("WriteRequest")&&g.fields.some(f=>(f.rawKey??f.key).includes("nodes_to_write[0].data_value.value.value")&&f.v===42.5))')
 n=p.evaluate('testPS.packets.filter(p=>p.f.tcp&&p.payloadEnd>p.payload).length');filt('tcp.payload',n)
 filt('tcp.payload contains "OPN"',2);filt('tcp.payload contains 4f:50:4e',2);filt('tcp.payload contains 0x4f504e',2);filt('tcp.payload contains "unlikely-no-such-payload"',0)
 filt('tcp.payload contains "OPN" && tcp',2)
 # Replace capture with a UDP fixture and use the exact bytes from its first payload.
 p.locator('#captureInput').set_input_files(str(pdir.parent/'examples'/'plugins'/'field-string.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===3',timeout=35000)
 filt('udp.payload',3);filt('udp.payload contains "Temp"',1);filt('udp.payload contains 00:68',1);filt('tcp.payload',0)
 filt('udp.payload && !udp.payload contains "Temp"',2)
 print('PASS indexed OPC UA fields/detail view; TCP/UDP raw-byte/text/boolean display filters',flush=True);b.close()
