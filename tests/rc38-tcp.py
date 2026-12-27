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

 # Multiple independent streams, all packets for one direction stay in one task.
 path=Path(td)/'fixed.js';path.write_text("register({id:'fixedtcp',transport:'tcp',ports:[32080],framing:{type:'fixed',size:512},fields:['seq'],decode(v,e){e(0,v.getUint32(0))}})");enable(path)
 def tcp(sp,seq,payload,flags=0x18):
  ip=struct.pack('!BBHHHBBH4s4s',0x45,0,40+len(payload),1,0,64,6,0,b'\x0a\0\0\1',b'\x0a\0\0\2')
  return bytes.fromhex('0200000000020200000000010800')+ip+struct.pack('!HHIIBBHHH',sp,32080,seq&0xffffffff,0,0x50,flags,4096,0,0)+payload
 frames=[];flows=8;num=1000
 for j in range(flows):
  seq=0xffffff00 if j==0 else 100
  frames.append(tcp(40000+j,seq,b'',2));seq+=1
  for i in range(num):
   payload=struct.pack('!I',j*num+i)+bytes([i%256])*508
   # Out of order first few; exact retransmission later.
   first=tcp(40000+j,seq,payload[:200]);second=tcp(40000+j,seq+200,payload[200:]);frames.extend([second,first] if i%50==0 else [first,second])
   if i%100==0:frames.append(first)
   seq+=512
 # Gap and conflicting duplicate each must retain prior behavior.
 frames.extend([tcp(41000,100,b'',2),tcp(41000,101,b'a'*100),tcp(41000,202,b'b'*412),tcp(41001,100,b'',2),tcp(41001,101,b'a'*512),tcp(41001,101,b'b'*512)])
 buf=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
 for i,f in enumerate(frames):buf+=struct.pack('<IIII',1700000000+i//100000,i%100000,len(f),len(f))+f
 assert load(base64.b64encode(buf).decode(),'tcp-many.pcap')['added']==len(frames)
 snap='JSON.stringify(testPS.unified.map(r=>({kind:r.kind,protocol:r.protocol,frame:r.frame,frames:r.frames,length:r.length,fields:r.fields,info:r.info})))'
 worker=p.evaluate(snap);assert len(json.loads(worker))==flows*num
 assert p.evaluate('testPS.unified.every((r,i)=>r.fields["js.fixedtcp.seq"]===i)')
 results=[]
 for workers in [1,2,2,1]:
  p.evaluate('testPS.workers('+str(workers)+')');row=p.evaluate('async ()=>{const t=performance.now();await testPS.indexUnified();return {ms:performance.now()-t,analysis:testPS.stats.analysis}}');row['workers']=workers;results.append(row);assert p.evaluate(snap)==worker;print('TCP BENCH',workers,row['ms'],row['analysis']['tcpWorkers'],flush=True)
 assert all(r['analysis']['tcpWorkers']['jobs']==10 and r['analysis']['tcpWorkers']['fallbacks']==0 for r in results if r['workers']==2),results
 assert not errors,errors;(pdir/'results/rc38-tcp.json').write_text(json.dumps({'frames':len(frames),'pdus':flows*num,'bytes':len(buf),'runs':results},indent=2)+'\n');print('PASS many streams, out of order, exact overlap, sequence wraparound, gap, conflicting overlap; worker/serial output identical',flush=True);b.close()
