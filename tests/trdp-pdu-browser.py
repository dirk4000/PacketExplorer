"""TRDP XML fields in application PDU namespace (normal UDP, IP reassembly)."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from zipfile import ZipFile
from tempfile import TemporaryDirectory
import base64,struct
root=Path(__file__).resolve().parents[1]
mock=(root/'tests/browser.py').read_text(encoding='utf-8').split("mock='''",1)[1].split("'''",1)[0]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '''\nwindow.testPS={get busy(){return busy},get packets(){return packets},get view(){return view},get config(){return config},get stats(){return perfStats},async xml(code){await changePlugins(()=>{plugins=code?[{id:'trdp-demo',name:'trdp-project.xml',kind:'xml',enabled:true,code}]:[]})},async fast(){config.analysis.enabled=false;await indexUnified();await applyFilter()},setup(){decodeSettings.preview=false;decodeSettings.workers=2}};\n</script></body></html>''').replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with ZipFile(root/'examples/demo-bundle.zip') as z:
 xml=z.read('plugins/trdp-project.xml').decode();demo=z.read('captures/PacketScope-TRDP-Analysis-Demo.pcap')
# First example frame plus the same UDP PD fragmented into two IPv4 packets.
n=struct.unpack_from('<I',demo,32)[0];frame=demo[40:40+n];assert frame[12:14]==b'\x08\x00' and frame[14]==0x45
raw=struct.unpack_from('!H',frame,90)[0];value=raw*.1
payload=frame[34:]
def frag(offset,end,more):
 f=bytearray(frame[:34]+payload[offset:end]);struct.pack_into('!H',f,16,len(f)-14);struct.pack_into('!H',f,18,0x1234);struct.pack_into('!H',f,20,(0x2000 if more else 0)|(offset//8));return bytes(f)
# Incomplete datagram with intact TRDP header but missing dataset bytes.
frames=[(frame,len(frame)),(frame[:-5],len(frame)),(frag(0,32,True),66),(frag(32,len(payload),False),34+len(payload)-32)]
with TemporaryDirectory() as td,sync_playwright() as pw:
 f=Path(td)/'trdp.pcap';f.write_bytes(demo);g=Path(td)/'fragments.pcap'
 with g.open('wb') as out:
  out.write(demo[:24]);
  for i,(data,wirelen) in enumerate(frames):out.write(struct.pack('<IIII',1700000050,i*1000,len(data),wirelen));out.write(data)
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(10000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.testPS');p.evaluate('testPS.setup()');p.evaluate('code=>testPS.xml(code)',xml)
 def load(file,append=False):
  with p.expect_file_chooser() as fc:p.locator('#append' if append else '#open').evaluate('(e)=>e.click()')
  fc.value.set_files(str(file));p.wait_for_function('document.getElementById("scopeDialog").open && !document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!testPS.busy && !document.getElementById("scopeDialog").open')
 def filt(expr):
  p.locator('#filter').fill(expr);p.locator('#apply').click();p.wait_for_function('!testPS.busy && document.getElementById("filter").className==="valid"');return p.evaluate('testPS.view.map(p=>p.id)')
 k='trdp.data.c1001.speed';q='pdu.'+k
 load(f);a=filt(k);c=filt(q);assert a and a==c,(a,c)
 assert filt(k+' >= 0')==filt(q+' >= 0');assert filt(k+'.raw >= 0')==filt(q+'.raw >= 0')
 assert p.evaluate('(k)=>testPS.packets.filter(p=>p.f[k]!==undefined).every(p=>p.f[k]===p.f["pdu."+k] && p.f[k+".raw"]===p.f["pdu."+k+".raw"])',k)
 print('PASS demo TRDP XML: identical frame IDs, scaled/raw values, numeric and existence filters:',len(a),flush=True)
 p.locator('#filter').fill('');p.locator('#apply').click();p.wait_for_function('!testPS.busy');load(g);p.wait_for_function('testPS.packets.length===4');
 vals=p.evaluate('(k)=>testPS.packets.map(p=>[p.f[k]??null,p.f["pdu."+k]??null,p.f["reassembled."+k]??null])',k);assert vals==[[value,value,None],[None,None,None],[None,None,None],[None,value,value]],(vals,value)
 assert filt(q)==[1,4];assert filt(q+'.raw == '+str(raw))==[1,4]
 print('PASS complete UDP and reconstructed IPv4 completion frame; truncated and first fragment excluded',flush=True)
 p.evaluate('testPS.xml(null)');assert p.evaluate('(k)=>testPS.packets.every(p=>p.f[k]===undefined && p.f["pdu."+k]===undefined)',k)
 p.evaluate('code=>testPS.xml(code)',xml);assert filt(q)==[1,4]
 p.evaluate('testPS.fast()');assert filt(q)==[1]
 print('PASS plugin disable/re-enable and fast mode: only complete unfragmented UDP PD remains',flush=True)
 assert not errors,errors;b.close()
