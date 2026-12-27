"""RC87 full browser and actual W2UI + Wasmoon runtime smoke (requires CDN W2UI)."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
import json
root=Path(__file__).resolve().parents[1]
html=(root/'index.html').read_text(encoding='utf-8').replace('</script></body></html>','\nwindow.fieldSmoke={get packets(){return packets},get busy(){return busy},get plugins(){return plugins},get luaIR(){return luaIR},get wasm(){return !!worker},get view(){return view},get unified(){return unifiedRows},unifiedSelect,unifiedBinary,analysisFilter};\n</script></body></html>')
with TemporaryDirectory() as td,sync_playwright() as pw:
    (Path(td)/'index.html').write_text(html,encoding='utf-8')
    server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=td));Thread(target=server.serve_forever,daemon=True).start()
    try:
        opts={'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}
        b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage'])
        p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(30000);errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.goto(f'http://127.0.0.1:{server.server_port}/index.html');p.wait_for_function('window.fieldSmoke')
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaInput').set_input_files(str(root/'examples/reassembly/media-tcp.lua'))
        p.wait_for_function("!fieldSmoke.busy&&fieldSmoke.plugins.some(p=>p.name==='media-tcp.lua')")
        p.locator('#pluginList .pluginRow').filter(has_text='media-tcp.lua').locator('input[type=checkbox]').check()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.luaIR!==null')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/reassembly/media-tcp.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.packets.length===8')
        expected=json.loads((root/'examples/reassembly/expected.json').read_text(encoding='utf-8'))['tcp']
        def check():
            rows=p.evaluate("fieldSmoke.unified.filter(r=>r.kind==='TCP PDU').map(r=>({id:r.id,frames:r.frames,frame:r.frame,fields:r.fields}))")
            assert len(rows)==2,rows
            for r,e in zip(rows,expected):
                assert r['frames']==e['frames'],r
                assert r['fields']['media_tcp.bmp.width']==e['width'],r
                assert r['fields']['media_tcp.snd.sample']==e['samples'],r
                assert p.evaluate("async id=>Array.from(await fieldSmoke.unifiedBinary(fieldSmoke.unified[id-1]),b=>b.toString(16).padStart(2,'0')).join('')",r['id'])==e['hex']
                p.locator('#unifiedOpen').evaluate('(e)=>e.click()')
                p.evaluate('id=>fieldSmoke.unifiedSelect(id)',r['id'])
                p.wait_for_function("document.getElementById('unifiedTree').innerText.includes('BMP chunk')")
                p.evaluate('document.getElementById("unifiedDialog").close()')
            p.evaluate('(q)=>fieldSmoke.analysisFilter(q)', 'pdu.media_tcp.snd.sample == -1000')
            p.wait_for_function('fieldSmoke.view.length===1')
            p.evaluate("fieldSmoke.analysisFilter('')")
            p.wait_for_function('fieldSmoke.view.length===8')
        check()
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#luaEngine').select_option('wasm');p.wait_for_function('!fieldSmoke.busy&&fieldSmoke.wasm')
        p.evaluate('document.getElementById("settingsDialog").close()');check()
        assert not errors,errors
        print('PASS actual W2UI browser: import, IR/Wasmoon reindex, TCP PDU provenance, repeated samples, byte-exact reconstruction, filtering and selected detail')
        b.close()
    finally:server.shutdown();server.server_close()
