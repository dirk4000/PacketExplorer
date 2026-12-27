"""RC79 full browser and actual W2UI + Wasmoon runtime smoke (requires CDN W2UI)."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
root=Path(__file__).resolve().parents[1]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>','\nwindow.fieldSmoke={get packets(){return packets},get busy(){return busy},get plugins(){return plugins},get luaIR(){return luaIR},get wasm(){return !!worker},get view(){return view},selectPacket,analysisFilter};\n</script></body></html>')
with TemporaryDirectory() as td,sync_playwright() as pw:
    (Path(td)/'index.html').write_text(html,encoding='utf-8')
    server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=td));Thread(target=server.serve_forever,daemon=True).start()
    try:
        opts={'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}
        b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage'])
        p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(30000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.goto(f'http://127.0.0.1:{server.server_port}/index.html');p.wait_for_function('window.fieldSmoke')
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaInput').set_input_files(str(root/'examples/plugins/field-extract.lua'))
        p.wait_for_function("!fieldSmoke.busy&&fieldSmoke.plugins.some(p=>p.name==='field-extract.lua')")
        p.locator('#pluginList .pluginRow').filter(has_text='field-extract.lua').locator('input[type=checkbox]').check()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.luaIR!==null')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/plugins/telemetry.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.packets.length===10')
        def check():
            assert p.evaluate("fieldSmoke.packets.every(p=>p.f['fielddemo.port']===32000||p.f['udp.dstport']!==32000)")
            assert p.evaluate("fieldSmoke.packets.filter(p=>p.f['fielddemo.port']!==undefined).length>0")
            assert p.evaluate("!fieldSmoke.packets.some(p=>p.luaError)")
            p.evaluate('fieldSmoke.analysisFilter("fielddemo.port == 32000")')
            p.wait_for_function('fieldSmoke.view.length>0 && fieldSmoke.view.every(p=>p.f["fielddemo.port"]===32000)')
            p.evaluate('fieldSmoke.selectPacket(fieldSmoke.view[0].id)')
            p.wait_for_function("document.getElementById('tree').innerText.includes('fielddemo.port') || document.getElementById('tree').innerText.includes('Destination port')")
        check()
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.wasm')
        p.evaluate('document.getElementById("settingsDialog").close()');check()
        assert not errors,errors
        print('PASS actual W2UI browser: import, IR/Wasmoon reindex, FieldInfo extracted values, filtering and selected detail')
        b.close()
    finally:server.shutdown();server.server_close()
