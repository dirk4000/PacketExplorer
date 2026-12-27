"""Verify live input/caret, committed query and Apply during actual WebSocket append."""
from pathlib import Path
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8')
exec(source[:source.index('with serve(handler,')])
events=[threading.Event() for _ in range(3)]
cuts=[0,packets[3][0],packets[7][0],packets[11][0],len(raw)]
def stream(ws):
    for i in range(4):
        if i:events[i-1].wait(15)
        emit(ws,raw[cuts[i]:cuts[i+1]])
    ws.close()
html=html.replace('CaptureStreamBuffer};','CaptureStreamBuffer,get appended(){return liveCursor.records},get loading(){return liveLoading},get failed(){return liveFailed},get view(){return view},get query(){return profile().query}};')
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(12000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
    def wait(n):
        p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.appended==={n}',timeout=20000)
        assert not p.evaluate('liveTest.failed')
    p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture');p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.locator('#liveConnect').click();p.locator('#liveHide').click();wait(4)
    f=p.locator('#filter')
    f.fill('frame.number <= 2');p.locator('#apply').click();p.wait_for_function("liveTest.query==='frame.number <= 2' && liveTest.view.length===2")
    f.fill('frame.number == ');f.evaluate('(e)=>{e.focus();e.setSelectionRange(9,9)}')
    events[0].set();wait(8)
    assert f.input_value()=='frame.number == '
    assert f.evaluate('(e)=>e.selectionStart===9&&e.selectionEnd===9&&document.activeElement===e')
    assert p.evaluate("liveTest.query==='frame.number <= 2'&&liveTest.view.length===2")
    f.fill('frame.number >= 9');events[1].set();wait(12)
    assert f.input_value()=='frame.number >= 9'
    assert p.evaluate("liveTest.query==='frame.number <= 2'&&liveTest.view.length===2")
    # Submit the valid draft while importing the final batch; continue typing immediately.
    p.evaluate("""()=>{window.appliedInBatch=false;const o=new MutationObserver(()=>{
      if(!document.body.classList.contains('live-import-busy'))return;
      o.disconnect();const f=document.getElementById('filter'),a=document.getElementById('apply');
      if(!a.disabled){window.appliedInBatch=true;a.click()}
      f.value='frame.number > ';f.dispatchEvent(new Event('input',{bubbles:true}));f.focus();
    });o.observe(document.body,{attributes:true,attributeFilter:['class']})}""")
    events[2].set();wait(17)
    assert p.evaluate("window.appliedInBatch&&liveTest.query==='frame.number >= 9'&&liveTest.view.length===9")
    assert f.input_value()=='frame.number > '
    assert not errors,errors
    print('PASS: real WebSocket staged chunks, partial/valid drafts, focus/caret, queued Apply and continued typing',flush=True)
    b.close();server.shutdown()
