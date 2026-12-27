from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json,tempfile
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={selectPacket,columnValue,fieldSnapshot,get detailGroups(){return detailGroups},get jsProject(){return jsProject},get luaIR(){return luaIR},get notes(){return unifiedNotes},get plugins(){return plugins},get luaFields(){return [...luaFields]},reloadPlugins,buildPluginDebug,get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,get registry(){return registry},coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(10000);requests=[];p.route('https://**',lambda r:(requests.append(r.request.url),r.abort()));errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)
 d=pdir.parent/'examples/integration';name='syslog-text'
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 p.locator('#luaInput').set_input_files(str(d/(name+'.lua')));p.wait_for_function('!testPS.busy && testPS.plugins.length===1')
 entry=p.locator('#pluginList .pluginRow').filter(has_text=name+'.lua')
 entry.locator('input').check();p.wait_for_function('!testPS.busy && !!testPS.luaIR')
 p.evaluate('document.getElementById("settingsDialog").close()')
 p.locator('#captureInput').set_input_files(str(d/(name+'.pcap')));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===8',timeout=35000)
 def snapshot(prefix):
  return p.evaluate("""prefix=>testPS.packets.map(p=>({frame:p.id,columns:[testPS.columnValue(p,'@protocol',testPS.registry,()=>''),testPS.columnValue(p,'@info',testPS.registry,()=>'')],fields:Object.fromEntries(Object.keys(testPS.fieldSnapshot(p.f)).filter(k=>k.startsWith(prefix+'syslog9999.')&&!k.endsWith('.status')).map(k=>[k.slice(prefix.length),p.f[k]]))}))""",prefix)
 lua=snapshot(''); assert lua[0]['fields']['syslog9999.attr_count']==3, lua[0];assert lua[0]['columns']==['SYSLOG9999','INFO    device= motor  ; temp= 42 ; state= ready  '],lua[0]
 p.evaluate('testPS.selectPacket(1)');p.wait_for_function('testPS.detailGroups.some(g=>g.name==="Lua · SYSLOG9999")')
 lua_tree=p.evaluate('testPS.detailGroups.find(g=>g.name==="Lua · SYSLOG9999").fields.filter(f=>f.tree)');assert any('Message' in f['key'] for f in lua_tree),lua_tree
 p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
 with tempfile.TemporaryDirectory() as td:
  entry.get_by_role('button',name='Convert to JS …').click();p.wait_for_function('document.getElementById("luaPortDialog").open')
  assert 'Supported subset translated' in p.locator('#luaPortSummary').inner_text(),p.locator('#luaPortSummary').inner_text()
  assert p.locator('#luaPortCode').input_value()==(d/(name+'.js')).read_text(encoding='utf-8')
  with p.expect_download() as dl:p.locator('#luaPortDownload').click()
  dest=Path(td)/(name+'.js');dl.value.save_as(dest);p.locator('#luaPortClose').click();entry.locator('input').uncheck();p.wait_for_function('!testPS.busy')
  p.locator('#jsInput').set_input_files(str(dest));p.wait_for_function('!testPS.busy && testPS.plugins.length===2')
  p.locator('#pluginList .pluginRow').filter(has_text=name+'.js').locator('input').check();p.wait_for_function('!testPS.busy && testPS.jsProject.active.size===1')
 js=snapshot('js.')
 # Existing unframed IR indexes last occurrence; JS indexes all repeated values.
 normalized=[{**row,'fields':{k:v[-1] if isinstance(v,list) else v for k,v in row['fields'].items()}} for row in js]
 assert lua==normalized,[(x,y) for x,y in zip(lua,normalized) if x!=y]
 assert js[0]['fields']['syslog9999.value']==['motor','42','ready'],js[0];assert js[5]['columns'][1].__len__()==120
 p.evaluate('document.getElementById("settingsDialog").close()')
 for q,ids in [('js.syslog9999.attr_count == 3',[1,7]),('js.syslog9999.value == "motor"',[1]),('js.syslog9999.value == "ready"',[1])]:
  p.evaluate('(q)=>testPS.analysisFilter(q)',q);p.wait_for_function('!testPS.busy');assert p.evaluate('testPS.view.map(p=>p.id)')==ids,(q,p.evaluate('testPS.view.map(p=>p.id)'))
 p.evaluate('testPS.analysisFilter("")');p.wait_for_function('!testPS.busy');p.evaluate('testPS.selectPacket(1)');p.wait_for_function('testPS.detailGroups.some(g=>g.name.startsWith("JavaScript · "))')
 js_tree=p.evaluate('testPS.detailGroups.find(g=>g.name.startsWith("JavaScript · ")).fields')
 def norm(tree):
  return [{k:(v.removeprefix('js.') if k=='rawKey' else v) for k,v in f.items() if k in ('key','rawKey','v','depth','off','len')} for f in tree]
 # Compare every protocol field; separately require the JS engine's generated status metadata.
 status=[f for f in js_tree if f.get('rawKey')=='js.syslog9999.status']
 assert len(status)==1 and status[0]['v']=='decoded' and status[0]['off']==-1 and status[0]['len']==0,status
 assert norm(lua_tree)==norm([f for f in js_tree if f.get('rawKey')!='js.syslog9999.status']),(lua_tree,js_tree)
 assert not errors,errors
 (pdir/'results/rc46-syslog-browser.json').write_text(json.dumps({'frames':8,'lua':lua,'js':js,'lua_tree':lua_tree,'js_tree':js_tree,'verified':True},indent=2)+'\n')
 print('PASS browser: 8 packets, actual Lua import and UI conversion, unmodified JS import, columns, last-value field equivalence, all repeated JS values, filters, selected detail tree');b.close()
