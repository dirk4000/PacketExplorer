"""RC85 Expert overview browser and actual W2UI + Wasmoon runtime smoke (requires CDN W2UI)."""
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
        p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(30000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.goto(f'http://127.0.0.1:{server.server_port}/index.html');p.wait_for_function('window.fieldSmoke')
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaInput').set_input_files(str(root/'examples/plugins/packet-comments.lua'))
        p.wait_for_function("!fieldSmoke.busy&&fieldSmoke.plugins.some(p=>p.name==='packet-comments.lua')")
        p.locator('#pluginList .pluginRow').filter(has_text='packet-comments.lua').locator('input[type=checkbox]').check()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.luaIR!==null')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/plugins/telemetry.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.packets.length===10')
        def check():
            assert p.evaluate("fieldSmoke.packets[7].f['expert.plugin.severity'].includes('WARN')")
            p.evaluate('fieldSmoke.analysisFilter("frame.number == 1")')
            p.wait_for_function('fieldSmoke.view.length===1')
            before=p.locator('#filter').input_value()
            p.locator('#expertOverviewOpen').evaluate('(e)=>e.click()')
            p.wait_for_function('document.getElementById("expertSummary").innerText.includes("loaded packets scanned")')
            p.select_option('#expertEngine','Lua')
            row=p.locator('#expertTable tr').filter(has_text='Expected at least 8 bytes')
            assert row.count()==1
            row.get_by_role('button',name='Frames',exact=True).click()
            assert p.locator('#expertTable').inner_text().find('8')>=0
            with p.expect_download() as info:p.locator('#expertCsv').click()
            assert info.value.suggested_filename=='expert-info.csv'
            row=p.locator('#expertTable tr').filter(has_text='Expected at least 8 bytes')
            row.get_by_role('button',name='Go to frame').click()
            assert p.locator('#filter').input_value()==before
            p.wait_for_function('!document.getElementById("frameContextBadge").hidden')
            p.evaluate('(q)=>fieldSmoke.analysisFilter(q)', 'expert.plugin.severity == "WARN"')
            p.wait_for_function('fieldSmoke.view.length===1&&fieldSmoke.view[0].id===8')
        check()
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.wasm')
        p.evaluate('document.getElementById("settingsDialog").close()');check()
        assert not errors,errors
        print('PASS actual W2UI browser: import, IR/Wasmoon reindex, Expert groups, frame list, CSV, filter-preserving jump and severity filter')
        b.close()
    finally:server.shutdown();server.server_close()
