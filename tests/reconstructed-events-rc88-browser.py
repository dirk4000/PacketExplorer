"""RC88 Expert overview browser and actual W2UI + Wasmoon runtime smoke (requires CDN W2UI)."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
root=Path(__file__).resolve().parents[1]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>','\nwindow.fieldSmoke={get packets(){return packets},get busy(){return busy},get plugins(){return plugins},get luaIR(){return luaIR},get wasm(){return !!worker},get view(){return view},get unifiedRows(){return unifiedRows},selectPacket,analysisFilter};\n</script></body></html>')
with TemporaryDirectory() as td,sync_playwright() as pw:
    (Path(td)/'index.html').write_text(html,encoding='utf-8')
    server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=td));Thread(target=server.serve_forever,daemon=True).start()
    try:
        opts={'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}
        b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage'])
        p=b.new_page(accept_downloads=True,viewport={'width':1360,'height':800});p.set_default_timeout(30000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.goto(f'http://127.0.0.1:{server.server_port}/index.html');p.wait_for_function('window.fieldSmoke')
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaInput').set_input_files(str(root/'examples/reassembly/media-tcp-events.lua'))
        p.wait_for_function("!fieldSmoke.busy&&fieldSmoke.plugins.some(p=>p.name==='media-tcp-events.lua')")
        p.locator('#pluginList .pluginRow').filter(has_text='media-tcp-events.lua').locator('input[type=checkbox]').check()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.luaIR!==null')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/reassembly/media-tcp.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.packets.length===8')
        def check(engine='Lua'):
            assert p.evaluate("fieldSmoke.packets[5].f['expert.plugin.severity'].includes('NOTE')")
            assert p.evaluate("fieldSmoke.unifiedRows.filter(r=>r.kind==='TCP PDU'&&r.pluginEvents?.comments.length).length===2")
            assert 'Message #' in p.evaluate("fieldSmoke.packets[5].f['frame.plugin_comment.reassembled']")
            p.evaluate('fieldSmoke.analysisFilter("frame.number == 1")')
            p.wait_for_function('fieldSmoke.view.length===1')
            before=p.locator('#filter').input_value()
            p.locator('#expertOverviewOpen').evaluate('(e)=>e.click()')
            p.wait_for_function('document.getElementById("expertSummary").innerText.includes("loaded packets scanned")')
            p.select_option('#expertEngine',engine)
            row=p.locator('#expertTable tr').filter(has_text='Media message reviewed')
            assert row.count()==1
            row.get_by_role('button',name='Messages',exact=True).click()
            rows=p.locator('#expertTable tr').filter(has_text='Media message reviewed')
            assert rows.count()==2
            with p.expect_download() as info:p.locator('#expertCsv').click()
            assert info.value.suggested_filename=='expert-info.csv'
            assert '"Message"' in Path(info.value.path()).read_text(encoding='utf-8-sig')
            rows.first.get_by_role('button',name='Open message').click()
            p.wait_for_function("document.getElementById('unifiedEvents').innerText.includes('Media message reviewed')")
            p.wait_for_function("document.getElementById('unifiedTree').innerText.includes('BMP chunk')")
            p.locator('#unifiedClose').click()
            assert p.locator('#filter').input_value()==before
            p.locator('#expertOverviewOpen').evaluate('(e)=>e.click()')
            p.wait_for_function('document.getElementById("expertSummary").innerText.includes("loaded packets scanned")')
            p.select_option('#expertEngine',engine)
            row=p.locator('#expertTable tr').filter(has_text='Media message reviewed')
            row.get_by_role('button',name='Go to frame').click()
            assert p.locator('#filter').input_value()==before
            p.wait_for_function('!document.getElementById("frameContextBadge").hidden')
            p.evaluate('(q)=>fieldSmoke.analysisFilter(q)', 'expert.reassembly.key && expert.plugin.severity == "NOTE"')
            p.wait_for_function('fieldSmoke.view.length===1&&fieldSmoke.view[0].id===6')
        check()
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.wasm')
        p.evaluate('document.getElementById("settingsDialog").close()');check()
        assert not errors,errors
        print('PASS actual W2UI browser: import, IR/Wasmoon reindex, reconstructed expert/message groups, CSV, message tree, filter-preserving frame jump and severity filter')
        b.close()
    finally:server.shutdown();server.server_close()
