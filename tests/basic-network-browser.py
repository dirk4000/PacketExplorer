from pathlib import Path
from playwright.sync_api import sync_playwright
import base64,json
pdir=Path(__file__).resolve().parent;html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.testPS={get packets(){return packets},get config(){return config},profile,get tlDomain(){return tlDomain},get tlSeries(){return tlSeries},get dashDomain(){return dashDomain},get ctCursors(){return ctCursors},ctZoomRange,tlOpen,get unified(){return unifiedRows},get igmpRows(){return igmpRows},igmpSelect,unifiedSelect,analysisFilter,indexUnified,compareSamples,discoverSyncSources,get models(){return [...syncModels]},get proposal(){return syncProposal},get pairs(){return syncPairs},syncFit,syncKey,syncCorrection,ctStamp,ctDomain, get ctView(){return ctModel},get view(){return view},get busy(){return busy},get findings(){return anRows},get counts(){return anCounts},get shown(){return anShown},get flagged(){return anFlagged},get ct(){return ctModel},anSelect,anBaseline,anAnalyze,anSample,AN_DEFAULT,get registry(){return registry},coGroup,CO_DEFAULT,get groups(){return coGroups},get coShown(){return coShown},coSelect,selectPacket,get detailGroups(){return detailGroups},get coSettings(){return coSettings}};\n</script></body></html>')
mock='''export class w2grid {constructor(o){Object.assign(this,o);this.last={};this.sel=[];this.records=o.records||[];this.sortData=[];window.grids??={};window.grids[this.name]=this}render(x){this.box=typeof x==='string'?document.querySelector(x):x}refresh(){}resize(){}destroy(){delete window.grids[this.name]}selectNone(){this.sel=[]}select(x){this.sel=[x]}getSelection(){return this.sel}get(id){return this.records.find(r=>r.recid===id)}scrollIntoView(){}initColumnOnOff(){}localSort(){}}'''
html=html.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(7000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:(errors.append(str(e)),print('PAGE ERROR',e,flush=True)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit',timeout=15000);p.wait_for_function('window.testPS',timeout=12000)

 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'basic-network.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===17',timeout=35000)
 def filt(expr,n):
  p.evaluate('(expr)=>testPS.analysisFilter(expr)',expr);p.wait_for_function(f'!testPS.busy && testPS.view.length==={n}');assert not errors,errors
 # UDP reply (2), completed TCP DNS PDU (14), partial malformed UDP reply (15).
 # The old test counted only directly decoded packets and missed the canonical PDU alias.
 filt('dns.answers[1].address == "192.168.1.11"',3)
 assert p.evaluate('testPS.view.map(p=>p.id)')==[2,14,15]
 filt('pdu.dns.answers[1].address == "192.168.1.11"',1)
 assert p.evaluate('testPS.view.map(p=>p.id)')==[14]
 filt('dhcp.option.router == 10.0.0.254',2)
 filt('dhcp.options[6].value == "1234"',1)
 filt('dns.response_in == 2',1);filt('dns.response_to == 1',1)
 filt('dhcpv6.iaaddr.ip == "2001:db8::100"',1)
 filt('arp.isprobe',1);filt('igmp.group_records[1].sources[0] == 10.0.0.2',1)
 filt('icmpv6.nd.ns.target_address == "2001:db8::100"',1);filt('mld',1);filt('lldp',1);filt('llmnr',1)
 filt('pdu.dns.answers[1].address == "192.168.1.11"',1)
 assert p.evaluate('testPS.registry.known.has("dns.answers[1].address")')
 p.evaluate('()=>testPS.selectPacket(2)');p.wait_for_function('testPS.detailGroups.some(g=>g.name==="DNS"&&g.fields.some(f=>f.key==="dns.answers[1].address"&&f.v==="192.168.1.11"))')
 assert p.evaluate('!testPS.detailGroups.some(g=>g.name==="DNS"&&g.fields.some(f=>f.key==="dns.a"))')
 print('PASS 17 basic protocol frames in Chromium, display filters, indexed detail fields and split TCP DNS',flush=True)
 p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'basic-syslog.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===3')
 filt('syslog',0)
 p.evaluate('async()=>{testPS.config.analysis.syslog=true;await testPS.indexUnified()}');filt('syslog.level <= 3',1);filt('syslog.msg contains "ready"',1)
 p.evaluate('async()=>{testPS.config.analysis.syslog=false;await testPS.indexUnified()}');filt('syslog',0)
 print('PASS optional Syslog analysis, filters and removal when disabled',flush=True);b.close()
