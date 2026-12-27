"""Real WebSocket, staged chunk appends, no import time dialog (W2UI stub)."""
from pathlib import Path
# Reuse fixture and mocked browser setup from source test, not its execution.
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8')
exec(source[:source.index('with serve(handler,')])
# PCAPNG splits in the middle of sections, including an IDB with custom resolution.
ng2=bytearray(); cuts=[]
for i,(_,ts,frame,n) in enumerate(packets):
    le='<' if i<8 else '>'
    if i in (0,8):
        # Use a declared section length; the original bytes must be preserved.
        ng2+=block(0x0a0d0d0a,struct.pack(le+'IHHq',0x1a2b3c4d,1,0,123456),le)
        ng2+=block(1,struct.pack(le+'HHI',1,0,65535),le)
        # interface 1: nanosecond timestamps
        ng2+=block(1,struct.pack(le+'HHIHHB',1,0,65535,9,1,9)+b'\0'*3+struct.pack(le+'HH',0,0),le)
    ts*=1000
    ng2+=block(6,struct.pack(le+'IIIII',1,ts>>32,ts&0xffffffff,len(frame),n)+frame,le)
    if i in (4,10):cuts.append(len(ng2))
release1=threading.Event();release2=threading.Event()
def append_handler(ws):
    if ws.request.path=='/pcap':
        cut=packets[4][0];emit(ws,raw[:cut+5]);release1.wait(15);emit(ws,raw[cut+5:]);ws.close()
    else:
        a,c=cuts;emit(ws,ng2[:a+5]);release1.wait(15);emit(ws,ng2[a+5:c+7]);release2.wait(15);emit(ws,ng2[c+7:]+b'\x06\0');ws.close()
html=html.replace('CaptureStreamBuffer};','CaptureStreamBuffer,get appended(){return liveCursor.records},get chunks(){return liveChunkNo},get failed(){return liveFailed},get view(){return view}};')
with serve(append_handler,'127.0.0.1',0) as server,sync_playwright() as pw:
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True);p.set_default_timeout(12000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
    def connect(path):
        p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/{path}');p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.locator('#liveConnect').click();p.locator('#liveHide').click()
    def wait(n,total,chunks):
        try: p.wait_for_function(f'!liveTest.busy && liveTest.appended==={n} && liveTest.packets.length==={total} && liveTest.chunks==={chunks}',timeout=7000)
        except Exception:
            print(p.evaluate("({n:liveTest.packets.length,c:liveTest.captures.map(c=>[c.count,c.source.size,c.liveMeta?.offset]),a:liveTest.appended,ch:liveTest.chunks,failed:liveTest.failed,info:document.getElementById('liveInfo').textContent,errors:document.getElementById('liveCounts').textContent})"),errors,flush=True);raise
        assert not p.locator('#scopeDialog').evaluate('(e)=>e.open')
        assert not p.evaluate('liveTest.failed')
    connect('pcap');wait(5,5,1)
    assert p.evaluate('!!liveTest.socket');assert p.locator('#liveBadge').is_visible()
    # Display filter still active for subsequent chunks; not a model filter.
    p.locator('#filter').fill('tcp');p.locator('#apply').click();p.wait_for_function('liveTest.view.length===5')
    release1.set();wait(17,17,2);assert p.evaluate('liveTest.view.length===16 && liveTest.captures.map(c=>c.count).join(",")==="17"')
    assert p.evaluate('liveTest.packets.every((p,i)=>p.id===i+1&&p.f["frame.source_number"]===i+1&&p.file===0)');assert p.locator('#filter').input_value()=='tcp'
    p.locator('#liveOpen').evaluate('(e)=>e.click()');assert p.locator('#liveSnapshot').is_disabled() and p.locator('#liveImport').is_disabled()
    with p.expect_download() as di:p.locator('#liveSave').click()
    assert Path(di.value.path()).read_bytes()==raw;p.locator('#liveHide').click()
    print('PCAP live: 5 + 12 packets, no time dialog, display filter retained, byte-exact save',flush=True)
    release1.clear();connect('ng');wait(5,22,1);release1.set();wait(11,28,2);release2.set();wait(17,34,3)
    assert p.evaluate('liveTest.captures.map(c=>c.count).join(",")==="17,17"')
    assert p.evaluate('liveTest.packets.slice(17).every((p,i)=>p.f["frame.len"]===liveTest.packets[i].f["frame.len"] && Math.abs(p.ts-liveTest.packets[i].ts)<1e-6)')
    assert p.evaluate('liveTest.buffer.size-liveTest.buffer.complete===2')
    assert p.evaluate('liveTest.packets.slice(17).every((p,i)=>p.interfaceKey===(i<8?"0:1":"1:1")&&p.f["frame.source_number"]===i+1&&p.file===1)')
    assert p.evaluate('async a=>JSON.stringify([...new Uint8Array(await liveTest.captures[1].source.arrayBuffer())])===JSON.stringify(a)',list(ng2))
    print('PCAPNG live: 5 + 6 + 6 packets, two endian sections, IDB 1 with nanosecond timestamps, incomplete tail excluded',flush=True)
    # Normal file load still opens Time Explorer.
    p.locator('#captureInput').set_input_files(str(pdir/'fixtures'/'preview-http.pcap'))
    p.wait_for_function('document.getElementById("scopeDialog").open && !document.getElementById("scopeLoad").disabled')
    p.locator('#scopeCancel').click();assert not errors,errors
    print('Normal file Time Explorer preserved; zero page errors',flush=True);b.close();server.shutdown()
