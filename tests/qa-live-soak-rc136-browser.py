"""Real W2UI + real localhost WebSocket, timed receive and exact final capture.
Default 45 seconds; optional longer run on target hardware. No speed/heap claims."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
import argparse, hashlib, json, struct, threading, time
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--seconds',type=int,default=45);args=a.parse_args()
if not 45<=args.seconds<=1800:a.error('--seconds must be 45..1800')
rate=500;total=rate*args.seconds
header=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
def record(i):
    payload=struct.pack('<III',i,i^0x31415926,i^0x27182818)
    udp=struct.pack('!HHHH',32001,32002 if i%2 else 32003,20,0)+payload
    frame=bytes.fromhex('0200000000020200000000010800')+struct.pack('!BBHHHBBH4s4s',0x45,0,40,i&65535,0,64,17,0,bytes([10,1,1,1]),bytes([10,1,1,2]))+udp
    return struct.pack('<IIII',1700000000+i//1000,(i%1000)*1000,len(frame),len(frame))+frame
sent={'count':0,'sha':None,'seconds':0};finished=threading.Event()
def stream(ws):
    digest=hashlib.sha256(header);start=time.monotonic()
    try:
        ws.send(header)
        for sec in range(args.seconds):
            data=b''.join(record(sec*rate+j) for j in range(rate));digest.update(data)
            # Fragment arbitrary capture records at WebSocket boundaries.
            for k in range(0,len(data),8191):ws.send(data[k:k+8191])
            sent['count']+=rate;time.sleep(max(0,start+sec+1-time.monotonic()))
        sent['sha']=digest.hexdigest();sent['seconds']=time.monotonic()-start;ws.close()
    finally:finished.set()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.qa136={filter:analysisFilter,get state(){return {busy,loading:liveLoading,pending:livePending(),socket:!!liveSocket,failed:liveFailed,records:liveCursor.records,n:packets.length,view:view.length,captures:captures.length,analyzed:liveAnalysis?.analyzed||0,detailFaults:detailDiagnostics.count,resources:psCurrentResources()} }};
</script></body></html>""")
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(accept_downloads=True,viewport={'width':1440,'height':900});p.set_default_timeout(30000)
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.qa136')
        p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture')
        p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.select_option('#liveAnalysisMode','adaptive');p.select_option('#liveRecordLimit','1000000');p.select_option('#liveLimit','256');p.locator('#liveConnect').click();p.locator('#liveHide').click()
        p.wait_for_function('!qa136.state.busy&&!qa136.state.loading&&qa136.state.records>=500',timeout=90000)
        assert p.evaluate('qa136.filter("udp.dstport == 32002")')
        # A draft must remain independent of live committed filtering.
        p.locator('#filter').fill('udp.dstport == ')
        samples=[];deadline=time.monotonic()+args.seconds+180
        while not finished.is_set() and time.monotonic()<deadline:
            p.wait_for_timeout(1000);s=p.evaluate('qa136.state');r=s['resources']
            assert not s['failed'] and s['detailFaults']==0 and not errors,(s,errors)
            assert r['replay']['estimatedBytes']<=r['replay']['limitBytes']
            if r['receive']:assert r['receive']['allocatedReceiveBytes']<=r['receive']['limit']+1048576
            samples.append({'records':s['records'],'receive':r['receive']['allocatedReceiveBytes'] if r['receive'] else 0,'heap':r['heapSample']})
        assert finished.is_set() and sent['count']==total and sent['sha'] and sent['seconds']>=args.seconds-0.1,sent
        p.wait_for_function('(n)=>{const s=qa136.state;return !s.socket&&!s.busy&&!s.loading&&!s.pending&&s.records===n}',arg=total,timeout=180000)
        s=p.evaluate('qa136.state');assert s['n']==total and s['view']==total//2 and s['captures']==1 and s['analyzed']==total and not s['failed'],s
        assert p.locator('#filter').input_value()=='udp.dstport == '
        p.locator('#liveOpen').evaluate('(e)=>e.click()')
        with p.expect_download(timeout=60000) as di:p.locator('#liveSave').click()
        digest=hashlib.sha256(Path(di.value.path()).read_bytes()).hexdigest();assert digest==sent['sha']
        assert not errors and s['detailFaults']==0 and samples,(errors,s)
        print('PASS QA live soak '+json.dumps({'secondsRequested':args.seconds,'secondsMeasured':round(sent['seconds'],3),'frames':total,'matched':total//2,'samples':len(samples),'byteExact':True,'faults':0,'peakReceiveBytes':max(x['receive'] for x in samples),'heapSamples':sum(x['heap'] is not None for x in samples)}),flush=True)
    finally:b.close();server.shutdown()
