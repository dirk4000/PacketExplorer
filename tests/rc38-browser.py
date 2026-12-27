from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,struct,tempfile,time
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get stats(){return perfStats},workers(n){decodeSettings.workers=n},indexUnified, get captures(){return captures},addCaptures,setup(){decodeSettings.preview=false;decodeSettings.workers=2},get jsProject(){return jsProject},get luaIR(){return luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with tempfile.TemporaryDirectory() as td, sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(30000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS');p.evaluate('testPS.setup()')

 def enable(path):
  p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#jsInput').set_input_files(str(path));p.wait_for_function('!testPS.busy');p.locator('#pluginList .pluginRow').filter(has_text=path.name).locator('input').check();p.wait_for_function('!testPS.busy');p.evaluate('document.getElementById("settingsDialog").close()')
 def pcap(n):
  frame=bytearray(110);frame[12:14]=b'\x08\x00';frame[14]=0x45;struct.pack_into('!H',frame,16,96);frame[22:24]=b'\x40\x11';frame[26:34]=bytes([10,0,0,1,10,0,0,2]);buf=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i in range(n):
   port=32000 if i%3 else 32100;sp,dp=(port,40000) if i%2 else (40000,port);struct.pack_into('!HHHHI',frame,34,sp,dp,76,0,i);buf+=struct.pack('<IIII',1700000000,i,len(frame),len(frame))+frame
  return base64.b64encode(buf).decode()
 def load(data,name):
  return p.evaluate("""async ([b,name])=>{const a=Uint8Array.from(atob(b),x=>x.charCodeAt(0));return await testPS.addCaptures([new File([a],name)])}""",[data,name])
 n=10000
 for j in range(2): assert load(pcap(n),'udp'+str(j)+'.pcap')['added']==n
 path=Path(td)/'parallel.js';path.write_text("register({id:'reindex',transport:'udp',ports:[32000],workerSafe:true,fields:['frame','seq','repeat'],decode(v,e,m){e(0,m.frame);e(1,v.getUint32(0));e(2,1);e(2,2)}})")
 enable(path)
 st=p.evaluate('testPS.stats.jsReindex');print('REINDEX',st,flush=True);assert st['workers']==2 and st['packets']==13332 and st['errors']==0,st
 assert p.evaluate('testPS.packets.every((p,i)=>{const j=i%10000;return j%3?p.f["js.reindex.frame"]===i+1&&p.f["js.reindex.seq"]===j&&String(p.f["js.reindex.repeat"])==="1,2":p.f["js.reindex.seq"]===undefined})')
 # Worker-only initialization failure during a reindex must not retry on the page.
 broken=Path(td)/'broken-reindex.js';broken.write_text("if(typeof document==='undefined')throw Error('reindex init probe');register({id:'brokenreindex',transport:'udp',ports:[32100],workerSafe:true,fields:['n'],decode(v,e){e(0,123)}})")
 enable(broken)
 st=p.evaluate('testPS.stats.jsReindex');assert st['errors']==20000,st
 assert p.evaluate('testPS.packets.every((p,i)=>{const pre=(i%10000)%3?"js.reindex":"js.brokenreindex";return p.f[pre+".status"]==="error"&&p.f[pre+".error"].includes("reindex init probe")&&p.f["js.brokenreindex.n"]===undefined&&p.f.udp})')
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginList .pluginRow').filter(has_text=broken.name).locator('input').uncheck();p.wait_for_function('!testPS.busy');p.evaluate('document.getElementById("settingsDialog").close()')
 assert p.evaluate('testPS.packets.every((p,i)=>{const j=i%10000;return p.f["js.brokenreindex.status"]===undefined&&(j%3?p.f["js.reindex.frame"]===i+1:p.f["js.reindex.frame"]===undefined)})')
 print('PASS loaded capture reindex worker failure, no page retry, recovery after disable',flush=True)
 # Native and static custom framing in workers; dynamic JS framing still executed on page.
 for name in ['length-framed.js','custom-framing.js']: enable(pdir.parent/'examples/js'/name)
 for name in ['dissectors.pcap']:
  assert load(base64.b64encode((pdir.parent/'examples/js'/name).read_bytes()).decode(),name)['added']==12
 st=p.evaluate('testPS.stats.analysis.tcpWorkers');print('TCP',st,flush=True);assert st['jobs']>=3 and st['pdus']>=3 and st['fallbacks']==0,st
 snap='JSON.stringify(testPS.unified.map(r=>({kind:r.kind,protocol:r.protocol,frame:r.frame,frames:r.frames,length:r.length,fields:r.fields,info:r.info})))'
 worker=p.evaluate(snap);p.evaluate('testPS.workers(1)');p.evaluate('testPS.indexUnified()');serial=p.evaluate(snap);assert worker==serial,(worker,serial)
 assert not errors,errors;print('PASS reindex 20,000 loaded frames (sparse routes, two captures, repeated fields), parallel TCP and serial equality',flush=True);b.close()
