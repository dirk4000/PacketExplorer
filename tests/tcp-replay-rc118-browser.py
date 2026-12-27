"""Actual live WebSocket/W2UI gate: unchanged TCP directions, retransmit and conflict."""
import argparse, threading, json
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--flows',type=int,default=64);a.add_argument('--cache-entries',type=int,default=2048);args=a.parse_args();target=min(args.flows,args.cache_entries)
assert 2<=args.flows<=256 and 2<=args.cache_entries<=2048
from generate_live_replay_rc126 import build
initial,late,conflict=build(args.flows)
gates=[threading.Event(),threading.Event()]
def stream(ws):
    ws.send(bytes(initial))
    if not gates[0].wait(120):return
    ws.send(late)
    if not gates[1].wait(120):return
    ws.send(conflict);ws.close()
html=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
html=html.replace('</script></body></html>',"""
window.tcp118={setCapacity(n){psTcpReplayCache.maxEntries=n},get count(){return liveCursor.records},get busy(){return busy||liveLoading},get pending(){return livePending()},get failed(){return liveFailed},get connected(){return !!liveSocket},get messages(){return unifiedRows.filter(r=>r.kind==='OPC UA Message').length},get txSummary(){return {total:txRows.length,dns:txRows.filter(r=>r.protocol==='DNS').length,late:txRows.filter(r=>r.protocol==='DNS'&&r.status==='Late').length,ua:txRows.filter(r=>r.protocol.startsWith('OPC UA')).length}},get txParity(){const ends=new Map();for(const p of packets)if(Number.isFinite(p.ts))ends.set(p.file,Math.max(ends.get(p.file)??-Infinity,p.ts));const shape=rs=>JSON.stringify(rs.map(r=>[r.id,r.protocol,r.key,r.status,r.request?.frame,r.response?.frame,r.latency,!!r.ambiguous]));return !txError&&shape(txRows)===shape(transactionMatch(txMessages([]),[],ends,txSettings.timeout,txSettings.uaPlain))},get cache(){return psTcpReplayCache.stats()},get analysis(){return perfStats.analysis}};
</script></body></html>""")
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':900})
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=html,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.tcp118');p.evaluate('n=>tcp118.setCapacity(n)',args.cache_entries)
        p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture')
        p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.select_option('#liveAnalysisMode','every')
        p.locator('#liveConnect').click();p.locator('#liveHide').click()
        def wait(n,m):
            p.wait_for_function(f'!tcp118.busy&&!tcp118.pending&&tcp118.count==={n}',timeout=90000)
            assert not p.evaluate('tcp118.failed')
            assert p.evaluate('tcp118.messages')==m
            assert p.evaluate('tcp118.txParity')
            tx=p.evaluate('tcp118.txSummary');assert tx['total']==args.flows and tx['dns']==args.flows and tx['ua']==0,tx
            stats=p.evaluate('({cache:tcp118.cache,analysis:tcp118.analysis})')
            assert stats['cache']['estimatedBytes']<=stats['cache']['limitBytes']
            return stats
        first=wait(args.flows*5,args.flows*4)
        assert first['cache']['entries']==target,first
        assert first['cache']['nativeEntries']==target,first
        assert first['analysis']['transportWork']['mode']=='full',first
        txfirst=first['analysis']['transactionWork'];assert txfirst['scannedEvents']==args.flows and txfirst['matchedEvents']==txfirst['scannedEvents'],txfirst
        ua=first['analysis']['uaServiceReplayCache'];assert ua['decodes']==4 and ua['entries']==4 and ua['hits']==args.flows*4-4,ua
        gates[0].set();second=wait(args.flows*5+2,args.flows*4)
        assert second['cache']['hits']-first['cache']['hits']>=target-1,(first,second)
        assert second['cache']['nativeHits']-first['cache']['nativeHits']>=target-1,(first,second)
        txsecond=second['analysis']['transactionWork'];assert txsecond['reusedEvents']==args.flows and txsecond['matchedEvents']==1,txsecond
        assert p.evaluate('tcp118.txSummary.late')==1
        work=second['analysis']['transportWork'];assert work['mode']=='append' and work['reusedFrames']>=args.flows*5 and work['scannedFrames']<=2,work
        ua=second['analysis']['uaServiceReplayCache'];assert ua['decodes']==4 and ua['hits']-first['analysis']['uaServiceReplayCache']['hits']>=args.flows*4,ua
        gates[1].set();third=wait(args.flows*5+3,(args.flows-1)*4)
        assert third['cache']['hits']-second['cache']['hits']>=target-1,(second,third)
        assert third['cache']['nativeHits']-second['cache']['nativeHits']>=target-1,(second,third)
        txthird=third['analysis']['transactionWork'];assert txthird['reusedEvents']==args.flows+1 and txthird['matchedEvents']==0,txthird
        assert p.evaluate('tcp118.txSummary.late')==1
        work=third['analysis']['transportWork'];assert work['mode']=='append' and work['reusedFrames']>=args.flows*5+2 and work['scannedFrames']<=1,work
        ua=third['analysis']['uaServiceReplayCache'];assert ua['decodes']==4 and ua['hits']-second['analysis']['uaServiceReplayCache']['hits']>=(args.flows-1)*4 and ua['estimatedBytes']<=ua['limitBytes'],ua
        if target<args.flows:
            assert first['cache']['scanSkipped']>=args.flows-target,first
            assert third['cache']['evictions']==0,third
            print('PASS RC125 capacity-limited WebSocket scan protection',flush=True)
        assert not errors,errors
        print(json.dumps({'first':first,'duplicate':second,'conflict':third}))
        print('PASS RC126 real WebSocket TCP cache, strict overlap invalidation, default UA policy and late DNS response')
    finally:
        for gate in gates:gate.set()
        b.close()
