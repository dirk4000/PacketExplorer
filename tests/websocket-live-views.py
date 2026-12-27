"""Live signal/dashboard refresh, capture workspace and annotations."""
from pathlib import Path
source=Path(__file__).with_name('websocket-source.py').read_text(encoding='utf-8');exec(source[:source.index('with serve(handler,')])
events=[threading.Event() for _ in range(3)]
cuts=[0,packets[3][0],packets[7][0],packets[11][0],len(raw)]
def stream(ws):
 for i in range(4):
  if i:events[i-1].wait(15)
  emit(ws,raw[cuts[i]:cuts[i+1]])
 ws.close()
html=html.replace('CaptureStreamBuffer};','CaptureStreamBuffer,get appended(){return liveCursor.records},get loading(){return liveLoading},get failed(){return liveFailed},get signals(){return tlSeries},get charts(){return dashSeries},get signalRange(){return tlDomain},get chartRange(){return dashDomain},get ref(){return referenceFrame},profile,tlDef,changeAnnotation,setReference};')
with serve(stream,'127.0.0.1',0) as server,sync_playwright() as pw:
 threading.Thread(target=server.serve_forever,daemon=True).start();port=server.socket.getsockname()[1]
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(accept_downloads=True);p.set_default_timeout(12000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.liveTest')
 def wait(n):p.wait_for_function(f'!liveTest.busy&&!liveTest.loading&&liveTest.appended==={n}',timeout=20000);assert p.evaluate('!liveTest.failed')
 p.locator('#liveOpen').evaluate('(e)=>e.click()');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{port}/capture');p.locator('#liveAppend').check();p.select_option('#liveInterval','1000');p.locator('#liveConnect').click();p.locator('#liveHide').click();wait(4)
 p.evaluate('''async()=>{liveTest.profile().timeline=[liveTest.tlDef("frame.len")];liveTest.profile().dashboard=[{field:"frame.len",label:"Length",unit:"B",low:"",high:"",mode:"line"}];await liveTest.changeAnnotation(liveTest.packets[0],"comment","first live packet");await liveTest.setReference(liveTest.packets[0])}''')
 p.locator('#timeline').evaluate('(e)=>e.click()');assert p.evaluate('liveTest.signals[0].points.length===4');events[0].set();wait(8);assert p.evaluate('liveTest.signals[0].points.length===8 && liveTest.signalRange[1]>=0.0069');p.locator('#tlClose').click()
 p.locator('#dashboard').evaluate('(e)=>e.click()');assert p.evaluate('liveTest.charts[0].points.length===8');events[1].set();wait(12);assert p.evaluate('liveTest.charts[0].points.length===12 && liveTest.chartRange[1]>=0.0109')
 p.locator('#dashLivePause').click();events[2].set();wait(17);assert p.evaluate('liveTest.charts[0].points.length===17 && liveTest.ref.id===1');p.locator('#dashClose').click()
 # Workspace uses one original, concatenated PCAP; metadata/annotations must restore.
 with p.expect_download() as di:p.locator('#workspaceExport').evaluate('(e)=>e.click()')
 import tempfile,zipfile,io,json
 zbytes=Path(di.value.path()).read_bytes();z=zipfile.ZipFile(io.BytesIO(zbytes));m=json.loads(z.read('manifest.json'));cap=[e for e in m['entries'] if e['kind']=='capture'];assert len(cap)==1 and z.read(cap[0]['path'])==raw;assert m['workspace']['captures'][0]['annotations'][0]['comment']=='first live packet'
 with tempfile.NamedTemporaryFile(suffix='.zip') as tmp:
  tmp.write(zbytes);tmp.flush();p2=b.new_page();p2.set_default_timeout(12000);p2.route('https://**',lambda r:r.abort());p2.on('pageerror',lambda e:errors.append(str(e)));p2.on('dialog',lambda d:d.accept());p2.set_content(html,wait_until='commit');p2.wait_for_function('window.liveTest');p2.locator('#bundleInput').set_input_files(tmp.name);p2.wait_for_function('document.getElementById("bundleDialog").open');p2.locator('#bundleApply').click();p2.wait_for_function('!liveTest.busy&&liveTest.captures.length===1&&liveTest.packets.length===17&&liveTest.ref?.id===1');assert p2.evaluate('liveTest.packets[0].f["frame.comment"]==="first live packet"')
 assert not errors,errors;print('Open signal and dashboard redraw, final flush while paused, live workspace byte-exact and reference/comment restored',flush=True);b.close();server.shutdown()
