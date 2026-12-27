from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,tempfile
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get jsProject(){return jsProject},get luaIR(){return luaIR},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,registry,coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/plugins'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files([str(d/'enum-mapping.lua'),str(d/'field-array.lua'),str(d/'compat-gmatch.lua')]);p.wait_for_function('!testPS.busy && testPS.plugins.length===3')
 p.locator('#jsInput').set_input_files(str(pdir.parent/'examples/js/ported-compat-generated.js'));p.wait_for_function('!testPS.busy && testPS.plugins.length===4')
 assert p.locator('#pluginTabGeneral').get_attribute('aria-selected')=='true' and p.locator('#pluginList').is_visible()
 assert not p.locator('#pluginRegistration').is_visible() and not p.locator('#pluginPrintText').is_visible()
 p.locator('#pluginTabStatus').click()
 assert p.locator('#pluginRegistration').is_visible() and p.locator('#pluginRoutes').is_visible() and not p.locator('#pluginList').is_visible()
 p.locator('#pluginTabDebug').click()
 assert p.locator('#pluginPrintText').is_visible() and p.locator('#pluginPrintEnabled').is_visible() and not p.locator('#pluginRegistration').is_visible()
 p.locator('#pluginPrintEnabled').check();p.locator('#pluginPrintEnabled').uncheck()
 p.locator('#pluginTabDebug').press('ArrowLeft');assert p.locator('#pluginTabStatus').get_attribute('aria-selected')=='true'
 p.locator('#pluginTabStatus').press('Home');assert p.locator('#pluginList').is_visible() and p.locator('#pluginTabGeneral').get_attribute('aria-selected')=='true'
 assert p.locator('#pluginList .pluginRow').count()==4
 print('PASS General / Status / Debug layout, visibility, keyboard navigation and retained plugin list',flush=True)
 for w in [1360,1000,665]:
  p.set_viewport_size({'width':w,'height':800});p.wait_for_timeout(100)
  info=p.locator('#pluginList .pluginRow').evaluate_all('(rs)=>rs.map(r=>{const b=r.getBoundingClientRect(),s=r.querySelector(".pluginSize"),a=r.querySelector(".pluginActions");return {left:b.left,right:b.right,size:s.getBoundingClientRect().right,align:getComputedStyle(s).textAlign,display:getComputedStyle(a).display,width:r.clientWidth,scroll:r.scrollWidth}})')
  assert all(x['align']=='right' for x in info),info
  assert max(x['size'] for x in info)-min(x['size'] for x in info)<1,info
  assert all(x['scroll']<=x['width']+1 for x in info),info
  print('PASS plugin size alignment',w,info,flush=True)
 p.set_viewport_size({'width':1360,'height':800});p.locator('#pluginList .pluginRow').filter(has_text='compat-gmatch.lua').get_by_role('button',name='Convert to JS …').click();assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text();assert 'indexOf' in p.locator('#luaPortCode').input_value();assert not errors,errors
 with p.expect_download() as dl: p.locator('#luaPortDownload').click()
 tmp=tempfile.TemporaryDirectory();out=Path(tmp.name)/dl.value.suggested_filename;dl.value.save_as(out)
 p.locator('#luaPortClose').click();p.locator('#jsInput').set_input_files(str(out));p.wait_for_function('!testPS.busy && testPS.plugins.length===5')
 p.locator('#pluginList .pluginRow').filter(has_text='compat-gmatch.js').locator('input').check();p.wait_for_function('!testPS.busy && testPS.jsProject.active.size===1')
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files(str(d/'compat-gmatch.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===3',timeout=35000)
 assert p.evaluate('testPS.packets[0].f["js.tabdemo.count"]===3 && testPS.packets[0].f["js.tabdemo.text"]==="[a][][b]" && testPS.packets[1].f["js.tabdemo.text"]==="[x][y]"')
 p.evaluate('testPS.analysisFilter("js.tabdemo.count == 3")');p.wait_for_function('testPS.view.length===1');assert not errors,errors;print('PASS migrated gmatch fixture, exact values and filter',flush=True)
 b.close()
