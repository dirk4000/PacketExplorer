"""Real WebSocket, bounded batches and pending/final analysis; W2UI test double."""
from pathlib import Path
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8')
exec(source[:source.index('with serve(handler,')])
eth=bytes.fromhex('020000000002020000000001')
A=bytes([10,1,1,1]);B=bytes([10,1,1,2])
payload=b'abcdefghijklmnopqrstuvwx'
udp=struct.pack('!HHHH',32001,32002,8+len(payload),0)+payload
def v4(off,more,data,ident):
    return eth+b'\x08\x00'+struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(data),ident,(0x2000 if more else 0)|(off//8),64,17,0,A,B)+data
ordinary=v4(0,False,udp,0x5555)
def records(frames,start):
    return b''.join(struct.pack('<IIII',1700000060+(start+i)//1000,(start+i)%1000*1000,len(f),len(f))+f for i,f in enumerate(frames))
first=[ordinary]*1000+[v4(0,True,udp[:16],0x1234)]
second=[ordinary]*200+[v4(16,False,udp[16:],0x1234)]
third=[ordinary]*25000
part1=raw[:24]+records(first,0)
part2=records(second,len(first))
part3=records(third,len(first)+len(second))
expected=part1+part2+part3
send2=threading.Event();send3=threading.Event()
def stream(ws):
    for i in range(0,len(part1),65536):ws.send(part1[i:i+65536])
    if not send2.wait(30):return
    for i in range(0,len(part2),65536):ws.send(part2[i:i+65536])
    if not send3.wait(30):return
    for i in range(0,len(part3),65536):ws.send(part3[i:i+65536])
    ws.close()
html=html.replace('CaptureStreamBuffer};','''CaptureStreamBuffer,get cursor(){return liveCursor},get loading(){return liveLoading},get pending(){return livePending()},get analysis(){return liveAnalysis},get ip(){return ipGroups},get chunks(){return liveChunkNo},get failed(){return liveFailed},get batches(){return rc89TestBatches},cooldown(){liveAnalysis.nextAt=performance.now()+15000}};
const rc89TestBatches=[],rc89TestLoad=loadCaptureFiles;
loadCaptureFiles=async(files,opts)=>{const r=await rc89TestLoad(files,opts);if(opts?.live&&r)rc89TestBatches.push(r.added);return r};''')
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    p=b.new_page(accept_downloads=True);p.set_default_timeout(30000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
    p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture');p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.select_option('#liveAnalysisMode','adaptive');p.locator('#liveConnect').click();p.locator('#liveHide').click()
    p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.cursor.records==={len(first)}')
    assert p.evaluate('liveTest.ip.length===1&&liveTest.ip[0].status==="Incomplete"')
    # Deterministic cooldown independent of CI machine performance.
    p.evaluate('liveTest.cooldown()');p.locator('#filter').fill('udp.srcport == ');send2.set()
    p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.cursor.records==={len(first)+len(second)}')
    assert p.evaluate('liveTest.analysis.pending&&liveTest.ip[0].status==="Incomplete"')
    assert 'analysis pending' in p.locator('#liveBadge').inner_text();assert p.locator('#filter').input_value()=='udp.srcport == '
    send3.set()
    total=len(first)+len(second)+len(third)
    p.wait_for_function(f'!liveTest.socket&&!liveTest.busy&&!liveTest.loading&&!liveTest.pending&&liveTest.cursor.records==={total}',timeout=90000)
    assert p.evaluate(f'liveTest.analysis.analyzed==={total}&&liveTest.packets.length==={total}&&!liveTest.failed&&liveTest.captures.length===1')
    assert p.evaluate('liveTest.ip.length===1&&liveTest.ip[0].status==="Complete"')
    assert p.evaluate('liveTest.batches.every(n=>n<=8192)&&liveTest.batches.length>=5')
    assert p.locator('#filter').input_value()=='udp.srcport == '
    p.locator('#liveOpen').evaluate('(e)=>e.click()')
    with p.expect_download() as di:p.locator('#liveSave').click()
    assert Path(di.value.path()).read_bytes()==expected;assert not errors,errors
    print('PASS real WebSocket bounded batch drain, adaptive stale IP snapshot and final IP reassembly, preserved draft, original byte-exact download',flush=True)
    b.close();server.shutdown()
