"""Actual WebSocket + real W2UI: late fragment, stable selection and conflict invalidation."""
import argparse, struct, threading
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
raw=(root/'tests/fixtures/rc113/late-reassembly.pcap').read_bytes()
ends=[0];at=24
while at<len(raw):
    at+=16+struct.unpack_from('<I',raw,at+8)[0];ends.append(at)
phases=[4,7,8,10,11];gates=[threading.Event() for _ in phases[1:]]
def stream(ws):
    at=0
    for i,n in enumerate(phases):
        if i and not gates[i-1].wait(60):return
        ws.send(raw[at:ends[n]]);at=ends[n]
    ws.close()
src=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
src=src.replace('</script></body></html>',"""
let rc113PreviousSelection=null;window.rc113={get busy(){return busy||liveLoading},get pending(){return livePending()},get count(){return liveCursor.records},get failed(){return liveFailed},get open(){return !!liveSocket},get messages(){return unifiedRows.filter(r=>r.kind==='OPC UA Message').map(r=>({id:r.id,frame:r.frame,request:r.uaRequest}))},get view(){return view.map(p=>p.id)},get selected(){return selectedMessage?{id:selectedMessage.id,frame:selectedMessage.frame,request:selectedMessage.uaRequest,frames:[...selectedMessage.frames],body:Array.from(selectedMessage.appData||[])}:null},remember(){rc113PreviousSelection=selectedMessage},get rebound(){return !!selectedMessage&&selectedMessage!==rc113PreviousSelection&&selectedMessage===unifiedRows[selectedMessage.id-1]},select:async id=>{config.messageRows=true;await selectApplicationMessage(id)},analysisFilter};
</script></body></html>""")
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':900})
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=src,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.rc113')
        p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture')
        p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.select_option('#liveAnalysisMode','every')
        p.locator('#liveConnect').click();p.locator('#liveHide').click()
        def wait(n,m):
            p.wait_for_function(f'!rc113.busy&&!rc113.pending&&rc113.count==={n}',timeout=45000)
            assert not p.evaluate('rc113.failed')
            assert len(p.evaluate('rc113.messages'))==m
        wait(4,1)
        p.evaluate('rc113.select(rc113.messages[0].id)')
        gates[0].set();wait(7,3)
        assert p.evaluate('rc113.selected.request===rc113.messages[0].request')
        p.evaluate('rc113.select(rc113.messages[1].id)');old=p.evaluate('rc113.selected')
        assert (old['frame'],old['request'])==(7,3),old
        p.evaluate('rc113.remember()')
        gates[1].set();wait(8,4)
        after=p.evaluate('rc113.selected')
        # Completion-frame numbering: the late PDU completes in frame 8, not
        # before this message. Preserve ID *and* exact content; rebind to the
        # fresh current-snapshot object, not the stale pre-rebuild selection.
        assert after==old,(old,after)
        assert p.evaluate('rc113.rebound'), 'selection not rebound to current snapshot object'
        assert p.evaluate('rc113.messages.map(r=>r.request)')==[1,3,4,2]
        assert p.evaluate('rc113.messages.map(r=>r.frame)')==sorted(p.evaluate('rc113.messages.map(r=>r.frame)'))

        q='tcp.dstport == 4840 && opcua.node_id contains "ABC" && opcua.value contains "02"'
        assert p.evaluate('(q)=>rc113.analysisFilter(q)',q)
        assert p.evaluate('rc113.view')==[8]
        gates[2].set();wait(10,4);assert p.evaluate('rc113.view')==[8]
        gates[3].set();wait(11,0);assert p.evaluate('rc113.view')==[];assert p.evaluate('rc113.selected') is None
        assert not errors,errors
        print('PASS actual WebSocket + W2UI late fragment, message selection rebind, duplicate and conflict invalidation')
    finally:
        for gate in gates:gate.set()
        b.close()
