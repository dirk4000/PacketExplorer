from pathlib import Path
from playwright.sync_api import sync_playwright
import base64
pdir=Path(__file__).resolve().parent
mock=(pdir/'browser.py').read_text(encoding='utf-8').split("mock='''",1)[1].split("'''",1)[0]
html=(pdir.parent/'index.html').read_text(encoding='utf-8').replace('</script></body></html>', '\nwindow.recovery={get busy(){return busy},get packets(){return packets},get captures(){return captures},get rows(){return unifiedRows},get stats(){return perfStats},get config(){return config},get streams(){return transport.flows.size},get unifiedStreams(){return unifiedTransport.flows.size}};\n</script></body></html>').replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)},removeItem(k){delete this.data[k]}}});</script><script id="core">')
with sync_playwright() as pw:
 b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(10000);p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept());p.set_content(html,wait_until='commit');p.wait_for_function('window.recovery')
 def load(path,n,append=False,cancel=False):
  with p.expect_file_chooser() as fc:p.locator('#append' if append else '#open').evaluate('(e)=>e.click()')
  fc.value.set_files(str(pdir/'fixtures'/path));p.wait_for_function('document.getElementById("scopeDialog").open && !document.getElementById("scopeLoad").disabled')
  p.locator('#scopeCancel' if cancel else '#scopeLoad').click();p.wait_for_function(f'!recovery.busy && recovery.packets.length==={n}')
 def mode(label):
  p.locator('#settings').click();p.locator('.settingsTabs button[data-tab="storage"]').click();p.locator('#analysisControls button').get_by_text(label,exact=True).click();p.locator('#saveSettings').click();p.wait_for_function('!recovery.busy && !document.getElementById("settingsDialog").open')
 load('preview-http.pcap',17)
 assert p.evaluate('recovery.rows.some(r=>r.kind==="HTTP Body")')
 mode('Fast mode (all off)');assert p.evaluate('!recovery.config.analysis.enabled && recovery.rows.length===0 && recovery.unifiedStreams===0 && recovery.streams>0 && recovery.stats.analysis.disabled.length===10 && !recovery.packets.some(p=>p.f["reassembled.websocket"])')
 load('preview-a.pcap',17,cancel=True);assert p.evaluate('recovery.captures.length===1')
 load('preview-a.pcap',23);assert p.evaluate('recovery.captures.length===1 && recovery.rows.length===0')
 load('preview-http.pcap',40,append=True);assert p.evaluate('recovery.captures.length===2 && recovery.rows.length===0 && recovery.stats.analysis.disabled.length===10')
 mode('All on');assert p.evaluate('recovery.rows.some(r=>r.kind==="HTTP Body") && recovery.stats.analysis.disabled.length===0')
 # Direct append retains all existing captures without a Time Explorer scan.
 with p.expect_file_chooser() as fc:p.locator('#appendDirect').evaluate('(e)=>e.click()')
 fc.value.set_files(str(pdir/'fixtures'/'preview-a.pcap'));p.wait_for_function('!recovery.busy && recovery.packets.length===63')
 assert p.evaluate('recovery.captures.length===3 && !document.getElementById("scopeDialog").open')
 with p.expect_file_chooser() as fc:p.locator('#openDirect').evaluate('(e)=>e.click()')
 fc.value.set_files(str(pdir/'fixtures'/'preview-http.pcap'));p.wait_for_function('!recovery.busy && recovery.packets.length===17')
 assert p.evaluate('recovery.captures.length===1 && !document.getElementById("scopeDialog").open')
 assert not errors,errors;print('PASS Fast mode clears prior analysis; Open cancel preserves, Open replaces, Append retains; re-enable restores reassembly');b.close()
