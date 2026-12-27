from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,struct,tempfile,time
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get stats(){return perfStats},get luaStatus(){return document.getElementById("luaStatus").textContent},setup(){decodeSettings.preview=false;decodeSettings.workers=2},get jsProject(){return jsProject},get luaIR(){return luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with tempfile.TemporaryDirectory() as td, sync_playwright() as pw:
 path=Path(td)/'bench.pcap';n=380000
 frame=bytearray(510);frame[12:14]=b'\x08\x00';frame[14]=0x45;struct.pack_into('!H',frame,16,496);frame[22:24]=b'\x40\x11';frame[26:34]=bytes([10,0,0,1,10,0,0,2]);struct.pack_into('!HHHH',frame,34,40000,32074,476,0)
 with path.open('wb') as f:
  f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i in range(n):
   struct.pack_into('!IhHi',frame,42,i,123,3,i*2);f.write(struct.pack('<IIII',1700000000+i//10000,i%10000*100,len(frame),len(frame)));f.write(frame)
 # Fresh page/context per run; measure the entire PCAP import (not plugin registration).
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);results=[]
 lua=(pdir/'fixtures/engine-bench.lua').read_text(encoding='utf-8');js=(pdir/'fixtures/engine-bench.js').read_text(encoding='utf-8')
 # Runtime loop over 16 signed 16-bit samples; all samples in PCAP are zero.
 (Path(td)/'loop.lua').write_text(lua.replace(' if buf:len()<12 then return end',' if buf:len()<44 then return end\n local sum=0\n for i=12,42,2 do sum=sum+buf(i,2):int() end').replace('tree:add(f.counter,buf(8,4))','tree:add(f.counter,nil,sum)'))
 (Path(td)/'loop.js').write_text(js.replace('v.byteLength<12','v.byteLength<44').replace('e(3,v.getInt32(8));','let sum=0;for(let i=12;i<=42;i+=2)sum+=v.getInt16(i);e(3,sum);'))
 cases=[('none',None,None),('js_fixed','js',pdir/'fixtures/engine-bench.js'),('lua_fixed','lua',pdir/'fixtures/engine-bench.lua'),('js_loop16','js',Path(td)/'loop.js'),('lua_loop16','lua',Path(td)/'loop.lua')]
 for name,kind,plugin in cases:
  ctx=b.new_context(viewport={'width':1360,'height':800});p=ctx.new_page();p.set_default_timeout(120000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000);p.evaluate('testPS.setup()')
  if plugin:
   p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#'+kind+'Input').set_input_files(str(plugin));p.wait_for_function('!testPS.busy && testPS.plugins.length===1');p.locator('#pluginList .pluginRow').locator('input').check();p.wait_for_function('!testPS.busy && '+('testPS.jsProject.active.size===1' if kind=='js' else 'testPS.luaIR!==null'));p.evaluate('document.getElementById("settingsDialog").close()')
  p.locator('#captureInput').set_input_files(str(path));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function(f'!testPS.busy && testPS.packets.length==={n}',timeout=180000)
  stats=p.evaluate('JSON.parse(JSON.stringify(testPS.stats.load))');assert stats['parallel']['fallbacks']==0,stats;assert stats['parallel']['workers']==2,stats
  if plugin:
   prefix='js.bench.' if kind=='js' else 'bench.'
   assert p.evaluate('([pre,loop])=>testPS.packets.every((p,i)=>p.f[pre+"sequence"]===i&&p.f[pre+"speed"]===123&&p.f[pre+"flags"]===3&&p.f[pre+"counter"]===(loop?0:i*2)&&!p.luaError&&(pre!=="js.bench."||p.f[pre+"status"]==="decoded"))',[prefix,'loop16' in name]),name
  assert not errors,errors
  row={'case':name,'n':n,'bytes':path.stat().st_size,'load':stats,'luaStatus':p.evaluate('testPS.luaStatus') if kind=='lua' else None,'engine':p.evaluate('testPS.luaIR.nativeInfo[0].engine') if kind=='lua' else kind};results.append(row);print(json.dumps(row),flush=True);(pdir/'results/engine-import-comparison.json').write_text(json.dumps(results,indent=2)+'\n');ctx.close()
 b.close()
