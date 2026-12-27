"""RC23: real browser Blob retention and WebSocket limit/drain; W2UI test double."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
import base64, struct, threading
root=Path(__file__).resolve().parents[1]
raw=(root/'tests/fixtures/preview-http.pcap').read_bytes()
assert raw[:4]==b'\xd4\xc3\xb2\xa1'
records=[]; pos=24
while pos<len(raw):
 cap=struct.unpack_from('<I',raw,pos+8)[0]; records.append(raw[pos:pos+16+cap]);pos+=16+cap
frame=bytearray(512);frame[12:14]=b'\x08\x00';frame[14]=0x45;struct.pack_into('!H',frame,16,498);frame[22:24]=b'\x40\x11';frame[26:34]=bytes([10,0,0,1,10,0,0,2]);struct.pack_into('!HHHH',frame,34,40000,514,478,0)
def batch(start,count):return b''.join(struct.pack('<IIII',1700000000+i//10000,i%10000*100,len(frame),len(frame))+frame for i in range(start,start+count))
part1=raw[:24]+batch(0,5000);part2=batch(5000,2000);sent=threading.Event()
def handler(ws):
 if ws.request.path=='/limit':ws.send(raw);return
 for at in range(0,len(part1),65536):ws.send(part1[at:at+65536])
 if not sent.wait(20):return
 for at in range(0,len(part2),65536):ws.send(part2[at:at+65536])
mock=(root/'tests/browser.py').read_text(encoding='utf-8').split("mock='''",1)[1].split("'''",1)[0]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.liveTest={get packets(){return packets},get captures(){return captures},get busy(){return busy},get socket(){return liveSocket},get buffer(){return liveBuffer},get loading(){return liveLoading},get cursor(){return liveCursor},CaptureStreamBuffer};\n</script></body></html>').replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)}}});</script><script id="core">')
with serve(handler,'127.0.0.1',0) as server,sync_playwright() as pw:
 threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]; b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
 def connect(path,limit=None):
  p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/{path}');p.locator('#liveAppend').check()
  if limit:p.locator('#liveRecordLimit').evaluate('(e,n)=>{e.add(new Option(String(n),String(n)));e.value=String(n)}',limit)
  p.locator('#liveConnect').click();p.locator('#liveHide').click()
 connect('normal');p.wait_for_function('!liveTest.busy&&!liveTest.loading&&liveTest.cursor.records===5000',timeout=30000)
 assert p.evaluate('liveTest.buffer.releasedBytes===1048576 && liveTest.buffer.parts[1]===null')
 sent.set();p.wait_for_function('!liveTest.socket&&!liveTest.busy&&!liveTest.loading&&liveTest.cursor.records===7000',timeout=30000)
 assert p.evaluate('liveTest.buffer.releasedBytes===2097152 && liveTest.captures.length===1')
 p.locator('#liveOpen').evaluate('(e)=>e.click()')
 with p.expect_download() as di:p.locator('#liveSave').click()
 assert Path(di.value.path()).read_bytes()==part1+part2
 p.locator('#liveHide').click();print('PASS two committed blocks released; 7,000 packets, byte-exact download',flush=True)
 connect('limit',5);p.wait_for_function('!liveTest.socket&&!liveTest.busy&&!liveTest.loading&&liveTest.cursor.records===5',timeout=30000)
 assert p.evaluate('liveTest.buffer.records===5 && liveTest.packets.length===7005 && liveTest.buffer.error.includes("Packet limit")')
 p.locator('#liveOpen').evaluate('(e)=>e.click()')
 with p.expect_download() as di:p.locator('#liveSave').click()
 assert Path(di.value.path()).read_bytes()==raw[:24]+b''.join(records[:5]);assert not errors,errors
 print('PASS packet cap, complete prefix drained and byte-exact, error state retained',flush=True);b.close();server.shutdown()
