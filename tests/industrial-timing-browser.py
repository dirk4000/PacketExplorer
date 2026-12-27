from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get timingModel(){return timingModel},get timingSelected(){return timingSelected},get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,indexUnified,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,get registry(){return registry},coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,selectPacket,get detailGroups(){return detailGroups},get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)



 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'industrial-timing.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===24',timeout=35000)
 p.locator('#timingOpen').evaluate('(e)=>e.click()')
 p.wait_for_function('!testPS.busy && testPS.timingModel?.rows?.length===6',timeout=35000)
 p.locator('#timingNominal').fill('1');p.locator('#timingRecalc').click()
 p.wait_for_function('!testPS.busy && testPS.timingModel.rows.every(r=>r.nominal===1)',timeout=35000)
 p.evaluate("window.grids.ps_timing.onClick({recid:1})")
 p.wait_for_function('testPS.timingSelected?.protocol==="TRDP"')
 assert p.evaluate("testPS.timingSelected.unobserved")==0
 p.locator('#timingMode').select_option('histInterval')
 assert p.locator('#timingPlot').is_visible()
 p.locator('#timingFilterIssues').click();p.wait_for_function('!testPS.busy && testPS.view.length>0 && testPS.view.length<24')
 assert not errors,errors
 print('PASS Chromium with W2UI adapter: timing snapshot, nominal, statistics, histogram and packet filter',flush=True);b.close()
