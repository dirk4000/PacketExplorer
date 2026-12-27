"""Local real WebSocket source test (W2UI stub)."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
import base64,struct,threading,time
pdir=Path(__file__).resolve().parent
raw=(pdir/'fixtures'/'preview-http.pcap').read_bytes()
assert raw[:4]==b'\xd4\xc3\xb2\xa1'
def block(t,b,le='<'):
    b+=b'\0'*(-len(b)%4);n=12+len(b);return struct.pack(le+'II',t,n)+b+struct.pack(le+'I',n)
def section(le):return block(0x0a0d0d0a,struct.pack(le+'IHHq',0x1a2b3c4d,1,0,-1),le)+block(1,struct.pack(le+'HHI',1,0,65535),le)
ng=section('<');p=24;packets=[]
while p<len(raw):
    sec,us,cap,n=struct.unpack_from('<IIII',raw,p);frame=raw[p+16:p+16+cap];ts=sec*1000000+us;packets.append((p+16+cap,ts,frame,n));p+=16+cap
for i,(_,ts,frame,n) in enumerate(packets):
    if i==8:ng+=section('>')
    le='<' if i<8 else '>';ng+=block(6,struct.pack(le+'IIIII',0,ts>>32,ts&0xffffffff,len(frame),n)+frame,le)
release=threading.Event()
def emit(ws,b):
    p=0;i=0; sizes=[1,2,7,13,31,100,3,111,1024]
    while p<len(b):
        n=sizes[i%len(sizes)];ws.send(b[p:p+n]);p+=n;i+=1

def handler(ws):
    path=ws.request.path
    if path=='/snapshot':
        cut=packets[4][0];emit(ws,raw[:cut+5]);release.wait(15);emit(ws,raw[cut+5:]);ws.close()
    elif path=='/stop':
        emit(ws,raw[:packets[1][0]+7]);
        try:ws.recv(timeout=10)
        except Exception:pass
    elif path=='/ng':emit(ws,ng+b'\x06\0');ws.close()
    elif path=='/bad':emit(ws,raw);ws.send('wrong type');time.sleep(.2)
    else:emit(ws,raw);ws.close()
source=(pdir/'browser.py').read_text(encoding='utf-8');mock=source.split("mock='''",1)[1].split("'''",1)[0]
html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.liveTest={get packets(){return packets},get captures(){return captures},get busy(){return busy},get socket(){return liveSocket},get buffer(){return liveBuffer}, CaptureStreamBuffer};\n</script></body></html>').replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with serve(handler,'127.0.0.1',0) as server,sync_playwright() as pw:
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True);p.set_default_timeout(12000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
    def connect(path,auto=False):
        p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/{path}');p.locator('#liveAuto').set_checked(auto);p.locator('#liveConnect').click()
    def load(count):
        p.wait_for_function('document.getElementById("scopeDialog").open && !document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function(f'!liveTest.busy && liveTest.packets.length==={count}',timeout=35000)
    connect('snapshot');p.wait_for_function('liveTest.buffer?.records===5 && liveTest.buffer.size-liveTest.buffer.complete===5');p.locator('#liveSnapshot').click();load(5);assert p.evaluate('!!liveTest.socket');release.set();p.wait_for_function('!liveTest.socket && liveTest.buffer.records===17');p.locator('#liveOpen').evaluate('(e)=>e.click()');
    with p.expect_download() as di:p.locator('#liveSave').click()
    assert Path(di.value.path()).read_bytes()==raw;p.locator('#liveImport').click();load(22);assert p.evaluate('liveTest.captures.length===2');print('PCAP: snapshot 5, final 17, byte-exact download',flush=True)
    connect('ng',True);load(39);assert p.evaluate('liveTest.buffer.size-liveTest.buffer.complete===2 && liveTest.buffer.records===17');assert p.evaluate('liveTest.packets.slice(22).every((p,i)=>p.f["frame.len"]===liveTest.packets[i+5].f["frame.len"] && Math.abs(p.ts-liveTest.packets[i+5].ts)<1e-6)');print('PCAPNG: 17 packets, mixed endian sections, 2 trailing bytes excluded',flush=True)
    connect('bad');p.wait_for_function('!liveTest.socket && liveTest.buffer.records===17');assert 'Text messages' in p.locator('#liveInfo').inner_text();p.locator('#liveHide').click();
    assert p.evaluate('''()=>{const C=liveTest.CaptureStreamBuffer,b=new C(24,32);try{b.append(new Uint8Array(25));return false}catch(e){return b.size===0&&b.error.includes('limit')}}''');assert not errors,errors;print('Text rejected; buffer limit enforced',flush=True)
    connect('stop');p.wait_for_function('liveTest.buffer?.records===2 && liveTest.buffer.size-liveTest.buffer.complete===7');p.locator('#liveStop').click();p.wait_for_function('!liveTest.socket');p.locator('#liveImport').click();load(41);assert p.evaluate('liveTest.captures.length===4');print('Manual stop: two complete packets loaded',flush=True)
    assert p.evaluate('''async raw=>{const C=liveTest.CaptureStreamBuffer,b=new C(100000,32);for(const x of raw)b.append(Uint8Array.of(x));const f=b.file('test');return b.records===17 && b.complete===raw.length && JSON.stringify([...new Uint8Array(await f.arrayBuffer())])===JSON.stringify(raw)}''',list(raw));assert not errors,errors;print('One-byte messages and cross-buffer headers passed; no page errors',flush=True);b.close();server.shutdown()
