"""RC80 real-browser folder import, Wasmoon modules, debugger and recovery; requires actual W2UI."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
root=Path(__file__).resolve().parents[1]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>','\nwindow.moduleSmoke={get packets(){return packets},get busy(){return busy},get plugins(){return plugins},get wasm(){return !!worker},get active(){return [...wasmoonActiveFiles]},get dependencies(){return wasmoonDependencies},get trace(){return luaDebuggerState?.trace},selectPacket,analysisFilter,get view(){return view}};\n</script></body></html>')
with TemporaryDirectory() as td,sync_playwright() as pw:
    (Path(td)/'index.html').write_text(html,encoding='utf-8')
    server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=td));Thread(target=server.serve_forever,daemon=True).start()
    try:
        opts={'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}
        b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage'])
        p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(35000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.goto(f'http://127.0.0.1:{server.server_port}/index.html');p.wait_for_function('window.moduleSmoke')
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!moduleSmoke.busy&&document.getElementById("wasmoonTestStatus").dataset.state==="pass"')
        p.locator('#luaFolderInput').set_input_files(str(root/'examples/plugins/folder-wasmoon-demo'))
        p.wait_for_function('!moduleSmoke.busy&&moduleSmoke.plugins.length===3')
        assert p.evaluate("moduleSmoke.plugins.filter(x=>x.module).map(x=>x.name).sort()")==['alarming/binary.lua','alarming/operational/init.lua']
        def row(name):
            return p.locator('#pluginList .pluginRow').filter(has_text=name).locator('input[type=checkbox]')
        for name in ['alarming/binary.lua','alarming/operational/init.lua','main.lua']:
            row(name).check();p.wait_for_function('!moduleSmoke.busy')
        p.wait_for_function('moduleSmoke.wasm&&moduleSmoke.active.length===3')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/plugins/telemetry.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!moduleSmoke.busy&&moduleSmoke.packets.length===10')
        expected=[100,101,102,103,104,105,106,None,108,109]
        assert p.evaluate('moduleSmoke.packets.map(x=>x.f["psdemo.seq"]??null)')==expected
        p.evaluate('moduleSmoke.selectPacket(1)')
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click();p.locator('#pluginTabDebug').click()
        p.locator('#luaDebuggerOpen').click();p.wait_for_function("moduleSmoke.trace?.points.some(x=>x.file==='alarming/binary.lua')")
        assert p.evaluate("moduleSmoke.trace.points.some(x=>x.file==='alarming/operational/init.lua')")
        p.locator('#luaDebuggerClose').click();p.locator('#pluginTabGeneral').click()
        row('alarming/binary.lua').uncheck();p.wait_for_function('!moduleSmoke.busy&&!moduleSmoke.wasm')
        assert 'Missing Lua module alarming.binary' in p.locator('#luaStatus').inner_text()
        assert p.evaluate('moduleSmoke.packets.every(x=>x.f["psdemo.seq"]===undefined)')
        row('alarming/binary.lua').check();p.wait_for_function('!moduleSmoke.busy&&moduleSmoke.wasm')
        assert p.evaluate('moduleSmoke.packets.map(x=>x.f["psdemo.seq"]??null)')==expected
        assert not errors,errors
        print('PASS actual W2UI browser: import folder roles, Wasmoon nested module decode, debugger source, missing module cleanup and re-enable')
        b.close()
    finally:server.shutdown();server.server_close()
