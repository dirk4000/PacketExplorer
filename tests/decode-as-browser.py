"""Exercise Settings → Decode As, live decoder, worker and TCP reassembly."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from tempfile import TemporaryDirectory
import base64,struct
root=Path(__file__).resolve().parents[1]
mock=(root/'tests/browser.py').read_text(encoding='utf-8').split("mock='''",1)[1].split("'''",1)[0]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '''\nwindow.testPS={get busy(){return busy},get packets(){return packets},get config(){return config},get view(){return view},get unified(){return unifiedRows},get stats(){return perfStats},selectPacket,get detailGroups(){return detailGroups},setup(){decodeSettings.preview=false;decodeSettings.workers=2}};\n</script></body></html>''').replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
def frames(name):
 b=(root/'tests/fixtures'/name).read_bytes();at=24
 while at<len(b):
  _,_,n,_=struct.unpack_from('<IIII',b,at);yield bytearray(b[at+16:at+16+n]);at+=16+n
def remap(f,old,new):
 assert f[12:14]==b'\x08\x00' and f[14]==0x45
 for o in [34,36]:
  if struct.unpack_from('!H',f,o)[0]==old:struct.pack_into('!H',f,o,new)
 return f
with TemporaryDirectory() as td,sync_playwright() as pw:
 f=Path(td)/'alternate.pcap';base=[remap(x,53,15353) for x in list(frames('basic-network.pcap'))[:2]]+[remap(x,502,1502) for x in list(frames('industrial.pcap'))[8:11]]+[remap(x,4840,14840) for x in frames('opcua-services.pcap')];pad=bytearray(600);pad[12:14]=b'\x08\x00';pad[14]=0x45;struct.pack_into('!H',pad,16,len(pad)-14);pad[22:24]=b'\x40\x11';pad[26:34]=bytes([10,1,1,1,10,1,1,2]);struct.pack_into('!HHHH',pad,34,40000,32000,len(pad)-34,0)
 with f.open('wb') as out:
  out.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i,x in enumerate(base+[pad]*1000):out.write(struct.pack('<IIII',1700000050+i//1000,i%1000*1000,len(x),len(x)));out.write(x)
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(10000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.testPS');p.evaluate('testPS.setup()')
 p.locator('#captureInput').set_input_files(str(f));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===1017',timeout=30000);assert p.evaluate('!testPS.packets[0].f.dns && testPS.stats.load.parallel.workers===2')
 p.locator('#settings').click();p.locator('[data-tab="decodeAs"]').click()
 for i,(trans,port,proto) in enumerate([('udp',15353,'DNS'),('tcp',1502,'MODBUS'),('tcp',14840,'OPC UA')],1):
  p.get_by_role('button',name='＋ Add mapping').click();p.get_by_label(f'Transport {i}',exact=True).select_option(trans);p.get_by_label(f'Port {i}',exact=True).fill(str(port));p.get_by_label(f'Protocol {i}',exact=True).select_option(proto)
 p.locator('#saveSettings').click();p.wait_for_function('!testPS.busy && testPS.packets.length===1017 && testPS.packets[0].f.dns===true',timeout=30000)
 assert p.evaluate('testPS.packets[0].f["udp.dstport"]===15353 && testPS.packets[1].f["udp.srcport"]===15353 && testPS.packets.some(p=>p.f["modbus.regval_uint16"]!==undefined) && testPS.packets.some(p=>p.f["opcua.value"]===42.5) && testPS.unified.some(r=>r.fields["modbus.reference_num"]===16)')
 assert p.evaluate('testPS.stats.load.parallel.workers===2 && testPS.stats.load.parallel.fallbacks===0');assert p.evaluate('JSON.parse(localStorage.getItem("PacketScope.settings.v2")).decodeAs.length===3')
 assert p.evaluate('testPS.packets[0].f["decode_as.side"]==="destination" && testPS.packets[1].f["decode_as.side"]==="source" && testPS.packets[0].f["decode_as.status"]==="decoded" && testPS.packets[1].f["decode_as.status"]==="decoded"');
 p.locator('#filter').fill('decode_as.side == "source" && dns');p.locator('#apply').click();p.wait_for_function('testPS.view.length===1 && testPS.view[0].f["udp.srcport"]===15353');
 p.evaluate('testPS.selectPacket(1)');p.wait_for_function('testPS.detailGroups.some(g=>g.name==="DNS")');p.locator('#filter').fill('dns && udp.port == 15353');p.locator('#apply').click();p.wait_for_function('testPS.view.length===2');p.locator('#settings').click();p.locator('[data-tab="decodeAs"]').click();p.get_by_role('button',name='Reset to automatic').click();p.locator('#saveSettings').click();p.wait_for_function('!testPS.busy && testPS.packets.length===1017 && !testPS.packets[0].f.dns',timeout=30000);assert p.evaluate('testPS.config.decodeAs.length===0');assert not errors,errors;print('PASS Decode As Settings, worker, re-decode loaded captures, DNS filter/detail, Modbus and OPC UA reassembly, persistent settings, reset');b.close()
