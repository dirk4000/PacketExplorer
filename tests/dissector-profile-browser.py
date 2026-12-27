from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,struct,tempfile,time
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={dissectorProfileReport,renderDissectorProfile,get stats(){return perfStats},addCaptures,setup(){decodeSettings.preview=false;decodeSettings.workers=2},get jsProject(){return jsProject},get luaIR(){return luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with tempfile.TemporaryDirectory() as td, sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(30000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS');p.evaluate('testPS.setup()')
 code="""register({id:'parallel',transport:'udp',ports:[32000],workerSafe:true,fields:['frame','sp','dp','seq'],decode(v,e,m){e(0,m.frame);e(1,m.srcPort);e(2,m.dstPort);e(3,v.getUint32(0));}});"""
 worker=Path(td)/'parallel.js';worker.write_text(code)
 failure=Path(td)/'broken.js';failure.write_text("if(typeof document==='undefined')throw Error('worker init probe');register({id:'broken',transport:'udp',ports:[32001],workerSafe:true,fields:['n'],decode(v,e){e(0,123)}})")
 main=Path(td)/'main.js';main.write_text("register({id:'main',transport:'udp',ports:[33000],fields:['n'],decode(v,e){e(0,42)}})")
 def enable(path):
  p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#jsInput').set_input_files(str(path));p.wait_for_function('!testPS.busy');p.locator('#pluginList .pluginRow').filter(has_text=path.name).locator('input').check();p.wait_for_function('!testPS.busy');p.evaluate('document.getElementById("settingsDialog").close()')
 enable(worker);enable(main)
 assert p.evaluate('testPS.dissectorProfileReport().rows.length')==0
 p.evaluate('document.getElementById("dissectorProfileEnabled").click()')
 assert p.evaluate('testPS.dissectorProfileReport().enabled')
 def pcap(n,port):
  frame=bytearray(110);frame[12:14]=b'\x08\x00';frame[14]=0x45;struct.pack_into('!H',frame,16,96);frame[22:24]=b'\x40\x11';frame[26:34]=bytes([10,0,0,1,10,0,0,2]);buf=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i in range(n):
   sp,dp=(port,40000) if i%2 else (40000,port);struct.pack_into('!HHHHI',frame,34,sp,dp,76,0,i);buf+=struct.pack('<IIII',1700000000,i,len(frame),len(frame))+frame
  return base64.b64encode(buf).decode()
 def load(n,port,name):
  return p.evaluate("""async ([b,name])=>{const a=Uint8Array.from(atob(b),x=>x.charCodeAt(0));return await testPS.addCaptures([new File([a],name)])}""",[pcap(n,port),name])
 n=10000
 for j in range(2):
  assert load(n,32000,'parallel'+str(j)+'.pcap')['added']==n
  assert p.evaluate('testPS.stats.load.parallel.jsPackets')==n
  assert p.evaluate('testPS.stats.load.parallel.fallbacks')==0
  assert p.evaluate('([n,j])=>testPS.packets.slice(j*n).every((p,i)=>p.f["js.parallel.frame"]===j*n+i+1&&p.f["js.parallel.seq"]===i&&p.f["js.parallel.sp"]===(i%2?32000:40000)&&p.f["js.parallel.dp"]===(i%2?40000:32000)&&p.f["js.parallel.status"]==="decoded")',[n,j])
 rows=p.evaluate('testPS.dissectorProfileReport().rows')
 assert len(rows)==1 and rows[0]['engine']=='JavaScript / Worker' and rows[0]['calls']==20000 and rows[0]['decoded']==20000,rows
 assert rows[0]['errors']==0 and rows[0]['totalMs']>=0
 assert load(5,33000,'main.pcap')['added']==5
 rows=p.evaluate('testPS.dissectorProfileReport().rows')
 assert any(r['engine']=='JavaScript / Main' and r['calls']==5 and r['decoded']==5 for r in rows),rows
 p.evaluate('document.getElementById("dissectorProfileEnabled").click()')
 assert load(5,33000,'off.pcap')['added']==5
 assert p.evaluate('testPS.dissectorProfileReport().rows')==rows
 p.evaluate('testPS.renderDissectorProfile()')
 assert 'JavaScript / Worker' in p.locator('#dissectorProfileTable').text_content()
 with p.expect_download() as dl:
  p.evaluate('document.getElementById("dissectorProfileExport").click()')
 assert dl.value.suggested_filename=='packetexplorer-dissector-performance.json'
 p.evaluate('document.getElementById("dissectorProfileReset").click()')
 assert p.evaluate('testPS.dissectorProfileReport().rows.length')==0
 # A worker-only registration failure must not silently retry the affected decoder on the main thread.
 enable(failure)
 assert load(n,32001,'failed.pcap')['added']==n
 assert p.evaluate('testPS.stats.load.parallel.fallbacks')==2
 assert p.evaluate('testPS.packets.slice(-10000).every(p=>p.f["js.broken.status"]==="error"&&p.f["js.broken.n"]===undefined&&p.f["js.broken.error"].includes("worker init probe")&&p.f.udp)')
 assert not errors,errors
 print('PASS profile worker counts, main path, off, reset, export; 20,000 worker-decoded frames across two captures, ordered global frame IDs and both port directions; 10,000 native fallback frames with explicit JS worker error and no main-thread retry',flush=True);b.close()
