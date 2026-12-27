"""Live toolbar state and scroll preservation with a scrollable W2UI test double."""
from pathlib import Path
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8')
exec(source[:source.index('with serve(handler,')])
release1=threading.Event();release2=threading.Event();release3=threading.Event()
def stream(ws):
    cut1,cut2=packets[4][0],packets[10][0]
    emit(ws,raw[:cut1]);release1.wait(15);emit(ws,raw[cut1:cut2]);release2.wait(15);emit(ws,raw[cut2:]);release3.wait(15);ws.close()
html=html.replace('CaptureStreamBuffer};','CaptureStreamBuffer,get appended(){return liveCursor.records},get loading(){return liveLoading},get failed(){return liveFailed},setBusy,grid};')
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
    threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(12000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
    def wait(n):
        p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.appended==={n}');assert not p.evaluate('liveTest.failed')
    p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture');p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.locator('#liveConnect').click();p.locator('#liveHide').click();wait(5)
    assert p.locator('#liveLed').get_attribute('data-state')=='connected'
    p.locator('#packetAutoScroll').click();assert p.locator('#packetAutoScroll').get_attribute('aria-pressed')=='false';assert not p.locator('#liveFollow').is_checked()
    p.evaluate('''()=>{const g=liveTest.grid,d=document.createElement('div');d.id='grid_packets_records';d.style.cssText='height:70px;width:160px;overflow:auto';d.innerHTML='<div style="height:2000px;width:1000px"></div>';document.getElementById('grid').append(d);d.scrollTop=111;d.scrollLeft=37;g.last.vscroll={};g.refresh=()=>{d.scrollTop=0;d.scrollLeft=0;window.refreshCount=(window.refreshCount||0)+1};g.get=(id,index)=>index?g.records.findIndex(r=>r.recid===id):g.records.find(r=>r.recid===id);g.scrollIntoView=(row)=>{window.followed=row;d.scrollTop=999};window.buttonStates=[];const o=new MutationObserver(()=>{buttonStates.push([getComputedStyle(document.getElementById('open')).opacity,getComputedStyle(document.getElementById('apply')).opacity,document.getElementById('liveLed').dataset.state])});o.observe(document.getElementById('open'),{attributes:true,attributeFilter:['disabled']});o.observe(document.getElementById('apply'),{attributes:true,attributeFilter:['disabled']})}''')
    release1.set();wait(11)
    assert p.evaluate('document.getElementById("grid_packets_records").scrollTop===111 && document.getElementById("grid_packets_records").scrollLeft===37 && liveTest.grid.last.vscroll.scrollTop===111 && window.followed===undefined')
    assert p.evaluate('refreshCount===1')
    assert p.evaluate('buttonStates.length>0&&buttonStates.every(s=>s[0]==="1"&&s[1]==="1"&&s[2]==="connected")')
    p.locator('#packetAutoScroll').click();assert p.locator('#liveFollow').is_checked();release2.set();wait(17)
    assert p.evaluate('refreshCount===2&&Number.isInteger(window.followed)')
    release3.set();p.wait_for_function('!liveTest.socket');assert p.locator('#liveLed').get_attribute('data-state')=='disconnected';assert not p.locator('#packetAutoScroll').is_visible()
    p.evaluate('liveTest.setBusy(true)');assert p.locator('#apply').is_disabled();p.wait_for_function("getComputedStyle(document.getElementById('apply')).opacity==='0.55'");p.evaluate('liveTest.setBusy(false)');assert p.locator('#apply').is_enabled()
    assert not errors,errors;print('PASS: stable Open/Apply during live imports, connected/disconnected LED, auto-scroll toggle, horizontal/vertical position, one bulk refresh per chunk, ordinary busy styling unchanged');b.close();server.shutdown()
