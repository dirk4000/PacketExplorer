"""Real W2UI release gate. No mock or fallback. Run for each browser/origin."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
import argparse
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--offline-html',type=Path);a.add_argument('--origin',choices=['file','localhost'],default='localhost');a.add_argument('--browser',choices=['chromium','chrome','msedge'],default='chromium');a.add_argument('--screenshot',type=Path);args=a.parse_args();source=args.offline_html or root/'index.html'
html=source.read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.realSmoke={get packets(){return packets},get busy(){return busy},get view(){return view},get grid(){return grid},get selected(){return selected},get plugins(){return plugins},get luaIR(){return luaIR},get streams(){return [...transport.flows.values()]},followOpen,setReference,analysisFilter};\n</script></body></html>')
with TemporaryDirectory() as td, sync_playwright() as pw:
 f=Path(td)/'index.html';f.write_text(html,encoding='utf-8');server=None
 if args.origin=='localhost':
  server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=td));Thread(target=server.serve_forever,daemon=True).start();url=f'http://127.0.0.1:{server.server_port}/index.html'
 else:url=f.as_uri()
 try:
  opts={'channel':args.browser} if args.browser!='chromium' else ({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {})
  b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});errors=[];net=[];p.set_default_timeout(20000);p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
  if args.offline_html:
   assert 'const PS_OFFLINE_BUILD=true;' in html
   def block(route):
    if server and route.request.url.startswith(f'http://127.0.0.1:{server.server_port}/'):route.continue_()
    else:net.append(route.request.url);route.abort()
   p.route('http**',block)
  p.goto(url);p.wait_for_function('window.realSmoke',timeout=30000);p.locator('#captureInput').set_input_files(str(root/'tests/fixtures/preview-http.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function('!realSmoke.busy && realSmoke.packets.length===17',timeout=30000)
  rows=p.locator('#grid tr[recid]:visible, #grid tr[id*="_rec_"]:visible');rows.first.wait_for();p.evaluate('realSmoke.analysisFilter("tcp")');p.wait_for_function('realSmoke.view.length===16');p.locator('#grid .w2ui-grid-records tr[recid]:visible td.w2ui-grid-data[col="1"]:visible').first.click();p.wait_for_function('realSmoke.selected && document.querySelectorAll(\'#tree tr[recid], #tree tr[id*="_rec_"]\').length>0');assert not errors,errors;assert not net,net
  # Desktop W2UI keeps its original editable keyboard/copy focus sink.
  for id in ['grid_packets_focus','grid_packetDetails_focus']:
   assert p.locator('#'+id).evaluate("e=>!e.readOnly && e.getAttribute('inputmode')!=='none'")
  # RC78 follow stream: packet list changes before modal opens; export selected preview.
  stream=p.evaluate("realSmoke.streams.find(s=>s.kind==='tcp').id")
  p.evaluate("(id)=>realSmoke.followOpen(realSmoke.streams.find(s=>s.kind==='tcp'&&s.id===id))",stream)
  p.locator('#streamDialog').wait_for(state='visible')
  assert p.locator('#filter').input_value()==f'tcp.stream == {stream}'
  assert f'Stream {stream}' in p.locator('#streamTitle').inner_text()
  with p.expect_download() as di:p.locator('#streamExportText').click()
  assert f'Stream {stream}' in Path(di.value.path()).read_text(encoding='utf-8')
  p.locator('#streamFilter').click();assert p.locator('#filter').input_value()==f'tcp.stream == {stream}'
  # Preserve an uncommitted input when changing/clearing reference.
  p.locator('#streamDialog').wait_for(state='hidden')
  # Explicit application focus handoff. Do not retry a lost edit or overwrite
  # the input through evaluate: that would hide the original regression.
  p.wait_for_function("document.activeElement?.id==='filter'")
  p.locator('#filter').fill('tcp.stream == ')
  assert p.locator('#filter').input_value()=='tcp.stream == ', p.evaluate("({value:document.getElementById('filter').value,focus:document.activeElement?.id,tag:document.activeElement?.tagName})")
  p.evaluate('realSmoke.setReference(realSmoke.view[0])')
  assert p.locator('#filter').input_value()=='tcp.stream == ', repr(p.locator('#filter').input_value())
  p.evaluate('realSmoke.setReference(null)')
  assert p.locator('#filter').input_value()=='tcp.stream == ', repr(p.locator('#filter').input_value())
  # Native folder-picker upload retaining relative paths.
  p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
  p.locator('#luaFolderInput').set_input_files(str(root/'examples/plugins/folder-demo'))
  p.wait_for_function("!realSmoke.busy&&realSmoke.plugins.some(p=>p.name==='alarming/operational.lua'&&p.module)&&realSmoke.plugins.some(p=>p.name==='main.lua'&&!p.module)")
  assert not errors,errors
  if args.screenshot:args.screenshot.parent.mkdir(parents=True,exist_ok=True);p.screenshot(path=str(args.screenshot))
  b.close()
 finally:
  if server:server.shutdown();server.server_close()
print(f'PASS actual W2UI {args.browser} {args.origin} {"offline" if args.offline_html else "CDN"}: import, rendered grid, filter and packet details')
