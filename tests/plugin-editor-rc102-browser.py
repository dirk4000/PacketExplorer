"""Real Chromium/W2UI: source overlay, diagnostics navigation, Apply and runtime trust."""
import argparse
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
js=args.assets/'w2ui-2.0.es6.min.js';css=args.assets/'w2ui-2.0.min.css'
assert js.is_file() and css.is_file() and b'w2ui 2.0.0' in js.read_bytes()[:2048].lower()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.editorSmoke={openSettings,get plugins(){return plugins},get trust(){return runtimeTrust},get busy(){return busy}};
</script></body></html>""")
with sync_playwright() as pw:
    b=pw.chromium.launch(args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':900})
        prompts=[];p.on('dialog',lambda d:(prompts.append(d.message),d.accept()))
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=js,content_type='text/javascript') if r.request.url.endswith('.js') else r.fulfill(path=css,content_type='text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.editorSmoke && !editorSmoke.busy')
        p.evaluate("editorSmoke.openSettings('plugins')")
        original='local a = 1'
        p.locator('#luaInput').set_input_files({'name':'test.lua','mimeType':'text/plain','buffer':original.encode()})
        p.wait_for_function("editorSmoke.plugins.some(p=>p.name==='test.lua')&&!editorSmoke.busy")
        pid=p.evaluate("editorSmoke.plugins.find(p=>p.name==='test.lua').id")
        p.locator('#pluginList').get_by_role('button',name='Source',exact=True).click()
        p.locator('#pluginEditorDialog').wait_for(state='visible')
        code=p.locator('#pluginEditorCode')
        assert code.input_value()==original
        bad='-- line\n'*50+'local a = @'
        code.fill(bad);p.locator('#pluginEditorCheck').click()
        error=p.locator('#pluginEditorOutputRows tr[data-level="Error"]').first
        error.wait_for(state='visible');error.dblclick()
        assert 'Ln 51,' in p.locator('#pluginEditorPosition').inner_text()
        assert code.evaluate('e=>e.selectionStart')>=len('-- line\n'*50)
        p.locator('#pluginEditorApply').click()
        p.wait_for_function("document.getElementById('pluginEditorMessage').textContent.includes('Nothing was saved')")
        assert p.evaluate("editorSmoke.plugins.find(p=>p.name==='test.lua').code")==original
        code.fill('a = 2');p.locator('#pluginEditorCheck').click()
        warning=p.locator('#pluginEditorOutputRows tr[data-level="Warning"]').first
        warning.wait_for(state='visible')
        assert 'Implicit global "a"' in warning.inner_text()
        assert p.locator('#pluginEditorOutputRows tr[data-level="Error"]').count()==0
        warning.dblclick();assert 'Ln 1,' in p.locator('#pluginEditorPosition').inner_text()
        p.locator('#pluginEditorApply').click()
        p.wait_for_function("document.getElementById('pluginEditorMessage').textContent==='Source saved; disabled.'")
        result=p.evaluate("editorSmoke.plugins.find(p=>p.name==='test.lua')")
        assert result['id']==pid and result['code']=='a = 2' and not result['enabled']
        p.locator('#pluginEditorClose').click()
        p.locator('#settingsDialog').evaluate('e=>e.close()')
        p.evaluate("editorSmoke.openSettings('security')")
        assert p.locator('#runtimeTrust-js').input_value()=='ask'
        assert p.locator('#runtimeTrust-wasmoon').input_value()=='ask'
        p.locator('#runtimeTrust-js').select_option('yes');p.locator('#runtimeTrust-wasmoon').select_option('no')
        p.locator('#saveSettings').click();p.wait_for_function("!editorSmoke.busy&&(!document.getElementById('settingsDialog').open||document.getElementById('settingsError').textContent)");assert not p.locator('#settingsDialog').evaluate('e=>e.open'),p.locator('#settingsError').inner_text();assert p.evaluate('editorSmoke.trust.js')=='yes'
        p.reload();p.wait_for_function('window.editorSmoke && !editorSmoke.busy')
        assert p.evaluate('editorSmoke.trust')=={'js':'yes','wasmoon':'no'}
        p.evaluate("editorSmoke.openSettings('plugins')")
        p.locator('#jsInput').set_input_files({'name':'test.js','mimeType':'text/javascript','buffer':b'globalThis.__editorExecuted=true;'})
        p.wait_for_function("editorSmoke.plugins.some(p=>p.name==='test.js')&&!editorSmoke.busy")
        p.locator('#pluginList .pluginRow').filter(has_text='test.js').get_by_role('button',name='Source',exact=True).click()
        assert p.locator('#pluginEditorName').input_value()=='test.js'
        p.locator('#pluginEditorCheck').click();p.wait_for_function("document.getElementById('pluginEditorMessage').textContent.includes('Syntax check passed')")
        assert p.evaluate("typeof globalThis.__editorExecuted")== 'undefined'
        code.fill('const good = 1;\nconst broken = ;')
        p.locator('#pluginEditorCheck').click();error.wait_for(state='visible')
        code.fill('globalThis.__editorExecuted=true;')
        p.locator('#pluginEditorEnabled').check()
        before=len(prompts)
        p.locator('#pluginEditorApply').click()
        p.wait_for_function("!editorSmoke.busy&&editorSmoke.plugins.find(p=>p.name==='test.js').enabled")
        p.wait_for_function("!document.getElementById('pluginEditorApply').disabled")
        assert len(prompts)==before and p.evaluate('globalThis.__editorExecuted')==True
        p.locator('#pluginEditorClose').click()
        p.locator('#luaEngine').evaluate("e=>{e.value='wasm';e.dispatchEvent(new Event('change'))}")
        assert p.locator('#luaEngine').input_value()=='ir' and len(prompts)==before
        p.locator('#settingsDialog').evaluate('e=>e.close()')
        p.evaluate("editorSmoke.openSettings('security')")
        p.locator('#runtimeTrust-js').select_option('no')
        p.locator('#saveSettings').click()
        p.wait_for_function("!editorSmoke.busy&&!editorSmoke.plugins.find(p=>p.name==='test.js').enabled")
        assert not errors,errors
        print('PASS Source overlay, Lua error jump, failed Apply, successful Apply, JS syntax without execution, persistent independent runtime policy')
    finally:b.close()
