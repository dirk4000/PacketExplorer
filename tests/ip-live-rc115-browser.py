"""Actual WebSocket + W2UI benchmark. Timing is diagnostic; exact work counts are gates."""
import argparse, struct, threading, json
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--groups',type=int,default=4096);args=a.parse_args()
assert 1<=args.groups<=10000
eth=bytes.fromhex('0200000000020200000000010800');src,dst=bytes([10,0,0,1]),bytes([10,0,0,2])
udp=struct.pack('!HHHH',40000,32080,32,0)+bytes(range(24))
def checksum(h):
    s=sum(struct.unpack('!%dH'%(len(h)//2),h))
    while s>>16:s=(s&65535)+(s>>16)
    return ~s&65535
def frag(ident,off,data,more,i):
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(data),ident,off//8|(0x2000 if more else 0),64,17,0,src,dst)
    h=h[:10]+struct.pack('!H',checksum(h))+h[12:];f=eth+h+data
    return struct.pack('<IIII',1700000000+i//1000,i%1000*1000,len(f),len(f))+f
initial=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i in range(args.groups):
    initial+=frag(i+1,0,udp[:16],True,2*i)+frag(i+1,16,udp[16:],False,2*i+1)
initial+=frag(60000,0,udp[:16],True,args.groups*2)
last=frag(60000,16,udp[16:],False,args.groups*2+1)
gate=threading.Event()
def stream(ws):
    for i in range(0,len(initial),65536):ws.send(bytes(initial[i:i+65536]))
    if gate.wait(120):ws.send(last)
    ws.close()
html=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
html=html.replace('</script></body></html>',"""
window.ip115={get count(){return liveCursor.records},get busy(){return busy||liveLoading},get pending(){return livePending()},get failed(){return liveFailed},get connected(){return !!liveSocket},get groups(){return ipGroups.length},get complete(){return ipGroups.filter(g=>g.status==='Complete').length},get work(){return perfStats.ipReassembly},get load(){return perfStats.load},get cache(){return perfStats.analysis?.ipDatagramCache}};
</script></body></html>""")
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':900})
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=html,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.ip115')
        p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture')
        p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.select_option('#liveAnalysisMode','every')
        p.locator('#liveConnect').click();p.locator('#liveHide').click()
        p.wait_for_function(f'!ip115.busy&&!ip115.pending&&ip115.count==={args.groups*2+1}',timeout=90000)
        assert not p.evaluate('ip115.failed');assert p.evaluate('ip115.complete')==args.groups
        before=p.evaluate('({work:ip115.work,load:ip115.load,cache:ip115.cache})')
        gate.set()
        p.wait_for_function(f'!ip115.connected&&!ip115.busy&&!ip115.pending&&ip115.count==={args.groups*2+2}',timeout=90000)
        assert not p.evaluate('ip115.failed');assert p.evaluate('ip115.complete')==args.groups+1
        after=p.evaluate('({work:ip115.work,load:ip115.load,cache:ip115.cache})')
        assert after['work']['analyzedFragments']==2,after
        assert after['work']['resumedGroups']==1 and after['work']['reusedGroups']==args.groups,after
        assert after['cache']['estimatedBytes']<=after['cache']['limitBytes'],after
        assert after['cache']['hits']-before['cache']['hits']>=args.groups,(before,after)
        assert not errors,errors
        print(json.dumps({'groups':args.groups,'before':before,'after':after}))
        print('PASS actual WebSocket + W2UI selective late IP replay and bounded wire cache')
    finally:
        gate.set();b.close()
