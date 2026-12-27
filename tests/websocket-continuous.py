"""One logical live capture: application and IP reassembly, pause, charts and raw bytes."""
from pathlib import Path
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8')
exec(source[:source.index('with serve(handler,')])
# Fragmented IPv4 UDP and IPv6 UDP. Both datagrams split after 16 bytes.
eth=bytes.fromhex('020000000002020000000001')
A=bytes([10,1,1,1]);B=bytes([10,1,1,2]);payload=b'abcdefghijklmnopqrstuvwx'
udp=struct.pack('!HHHH',32001,32002,8+len(payload),0)+payload
v4=lambda off,more,data:eth+b'\x08\x00'+struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(data),0x1234,(0x2000 if more else 0)|(off//8),64,17,0,A,B)+data
v6=lambda off,more,data:eth+b'\x86\xdd'+struct.pack('!IHBB16s16s',0x60000000,8+len(data),44,64,bytes.fromhex('20010db8000000000000000000000001'),bytes.fromhex('20010db8000000000000000000000002'))+struct.pack('!BBHI',17,0,off|int(more),0x12345678)+data
# minimal valid TRDP PD from shipped demo; two consecutive publisher frames
trdp=Path(__file__).with_name('fixtures')/'continuous-trdp.pcap'
if not trdp.exists():raise RuntimeError('Missing TRDP test fixture')
t=trdp.read_bytes();i=24;tf=[]
while i<len(t):
 sec,us,cap,n=struct.unpack_from('<IIII',t,i);tf.append(t[i+16:i+16+cap]);i+=16+cap
# first two demo frames may be different publishers; select same source/ComID and consecutive seq.
from collections import defaultdict
g=defaultdict(list)
for f in tf:
 if len(f)>=54:g[(f[26:34],f[50:54])].append(f)
# TRDP sequence at UDP payload offset 0; ComID offset 8 (Ethernet/IP/UDP 42 bytes)
pair=next((x[:2] for x in g.values() if len(x)>1 and int.from_bytes(x[1][42:46],'big')-int.from_bytes(x[0][42:46],'big')==1),None)
assert pair
frames1=[p[2] for p in packets[:5]]+[v4(0,True,udp[:16]),v6(0,True,udp[:16]),pair[0]]
frames2=[p[2] for p in packets[5:]]+[v4(16,False,udp[16:]),v6(16,False,udp[16:]),pair[1]]
def records(frames,start):
 return b''.join(struct.pack('<IIII',1700000060,(start+i)*1000,len(f),len(f))+f for i,f in enumerate(frames))
part1=raw[:24]+records(frames1,0);part2=records(frames2,len(frames1));expected=part1+part2
send2=threading.Event();close=threading.Event()
def stream(ws):
 emit(ws,part1);send2.wait(10);emit(ws,part2);close.wait(10);ws.close()
html=html.replace('CaptureStreamBuffer};','CaptureStreamBuffer,get appended(){return liveCursor.records},get failed(){return liveFailed},get loading(){return liveLoading},get unified(){return unifiedRows},get ip(){return ipGroups},get trdp(){return trdpAnalysisRows},get timeline(){return tlSeries},get model(){return ctModel},get view(){return view},get domain(){return ctDomain()},profile,tlOpen,rawBytes};')
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
 threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True);p.set_default_timeout(12000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
 p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture');p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.locator('#liveConnect').click();p.locator('#liveHide').click()
 p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.appended==={len(frames1)}');assert p.evaluate('liveTest.ip.length===2&&liveTest.ip.every(g=>g.status==="Incomplete")')
 # pause actual load while reception progresses, then resume while timeline is open
 p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#livePause').check();send2.set();p.wait_for_function(f'liveTest.buffer.records==={len(frames1)+len(frames2)}');p.wait_for_timeout(1300);assert p.evaluate(f'liveTest.packets.length==={len(frames1)}');p.locator('#liveHide').click()
 p.locator('#ctOpen').evaluate('(e)=>e.click()');p.wait_for_function('liveTest.model && !document.getElementById("ctApply").disabled')
 p.locator('#ctLivePause').click();p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.appended==={len(frames1)+len(frames2)}',timeout=20000)
 assert p.evaluate('liveTest.captures.length===1 && liveTest.packets.every((p,i)=>p.id===i+1&&p.file===0&&p.f["frame.source_number"]===i+1)')
 assert p.evaluate('liveTest.ip.length===2 && liveTest.ip.every(g=>g.status==="Complete" && g.parts.length===2)')
 assert p.evaluate('liveTest.unified.some(r=>r.kind==="HTTP Body"&&new TextDecoder().decode(r.appData)==="Wikipedia") && liveTest.unified.some(r=>r.kind==="WebSocket Message"&&r.fields["websocket.text"]==="Hello")')
 print('TRDP',p.evaluate('liveTest.trdp.map(r=>({comid:r.comid,ids:r.ids,cycles:r.cycleStats}))'),flush=True)
 assert p.evaluate('liveTest.trdp.some(r=>r.ids.length===2&&r.cycleStats.n===1)')
 assert p.evaluate('liveTest.model.matched===liveTest.packets.length')
 assert p.evaluate('!liveTest.failed')
 assert p.evaluate('''async expected=>{const c=liveTest.captures[0];return JSON.stringify([...new Uint8Array(await c.source.arrayBuffer())])===JSON.stringify(expected)&&await Promise.all(liveTest.packets.map(async p=>{const x=await liveTest.rawBytes(c,p.off,p.cap);return x.every((v,i)=>v===expected[p.off+i])})).then(x=>x.every(Boolean))}''',list(expected))
 close.set();p.wait_for_function('!liveTest.socket');assert not errors,errors
 print('Single capture, continuous frames, IPv4/IPv6 completed across chunks, HTTP/WebSocket rebuilt, TRDP cycle, pause/resume, open timeline and byte-exact raw data passed',flush=True);b.close();server.shutdown()
