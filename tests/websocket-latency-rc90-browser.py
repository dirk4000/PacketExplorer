"""Real WebSocket low-latency mode, live filter application and browser timing (W2UI test double)."""
from pathlib import Path
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8')
exec(source[:source.index('with serve(handler,')])
first=threading.Event();second=threading.Event()
cut=packets[3][0];cut2=packets[7][0]
def stream(ws):
    # Header plus deliberately incomplete record, then complete it.
    ws.send(raw[:cut+5]);
    if not first.wait(25):return
    ws.send(raw[cut+5:cut2]);
    if not second.wait(25):return
    ws.send(raw[cut2:]);ws.close()
html=html.replace('CaptureStreamBuffer};','''CaptureStreamBuffer,get appended(){return liveCursor.records},get loading(){return liveLoading},get pending(){return livePending()},get failed(){return liveFailed},get latency(){return liveLatency},get analysis(){return liveAnalysis},get query(){return profile().query},get view(){return view},get perf(){return perfStats}};''')
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
    exe=Path('/usr/lib/chromium/chromium')
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if exe.exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    p=b.new_page(accept_downloads=True);p.set_default_timeout(30000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
    p.locator('#liveOpen').evaluate('(e)=>e.click()');assert p.locator('#liveInterval').input_value()=='100';p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture');p.locator('#liveAppend').check();p.select_option('#liveAnalysisMode','adaptive');p.locator('#liveConnect').click();p.locator('#liveHide').click()
    p.wait_for_function('!liveTest.busy&&!liveTest.loading&&liveTest.appended===4');assert p.evaluate('liveTest.analysis.fast && liveTest.perf.load.unifiedDeferred && liveTest.latency.last.records===4')
    p.locator('#filter').fill('frame.number >= 2');p.locator('#apply').click();p.wait_for_function('liveTest.query==="frame.number >= 2"&&liveTest.view.length===3&&!!liveTest.latency.manual');assert p.evaluate('liveTest.latency.manual.total>=liveTest.latency.manual.queue')
    p.locator('#filter').fill('frame.number >= ');first.set();p.wait_for_function('!liveTest.busy&&!liveTest.loading&&liveTest.appended===8');assert p.locator('#filter').input_value()=='frame.number >= ';assert p.evaluate('liveTest.view.length===7')
    p.locator('#liveOpen').evaluate('(e)=>e.click()');assert 'P95' in p.locator('#liveTiming').inner_text();assert 'Last Apply' in p.locator('#liveTimingStages').inner_text() or 'last Apply' in p.locator('#liveTimingStages').inner_text();p.locator('#liveHide').click()
    second.set();p.wait_for_function('!liveTest.socket&&!liveTest.busy&&!liveTest.loading&&!liveTest.pending&&liveTest.appended===17');assert p.evaluate('!liveTest.failed&&liveTest.analysis.analyzed===17&&liveTest.view.length===16&&liveTest.latency.summary().runs>=3&&liveTest.latency.oldest(performance.now())===null')
    print('Browser-side timing samples (not W2UI paint or remote clock):',p.evaluate('liveTest.latency.summary()'),flush=True)
    p.locator('#liveOpen').evaluate('(e)=>e.click()');
    with p.expect_download() as di:p.locator('#liveSave').click()
    assert Path(di.value.path()).read_bytes()==raw;assert not errors,errors;print('PASS real WebSocket low-latency update, manual filter timing, draft preservation, final catch-up and exact raw download',flush=True);b.close();server.shutdown()
