"""Real W2UI analysis dialog acceptance (synthetic S7 + TRDP captures).
Clipboard write is intercepted solely to assert the exact text rather than change the host clipboard.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright
import argparse, json
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser()
a.add_argument('--assets',type=Path,required=True)
a.add_argument('--out',type=Path)
args=a.parse_args()
js=args.assets/'w2ui-2.0.es6.min.js';css=args.assets/'w2ui-2.0.min.css'
assert js.is_file() and css.is_file() and b'w2ui 2.0.0' in js.read_bytes()[:2048].lower()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>','\nwindow.ui93={get packets(){return packets},get busy(){return busy}};\n</script></body></html>')
if args.out:args.out.mkdir(parents=True,exist_ok=True)
with sync_playwright() as pw:
 b=pw.chromium.launch(args=['--no-sandbox','--disable-dev-shm-usage'])
 errors=[]
 def page(capture,count):
  p=b.new_page(viewport={'width':1440,'height':950});p.set_default_timeout(12000)
  p.on('pageerror',lambda e:errors.append(str(e)))
  p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=js,content_type='text/javascript') if r.request.url.endswith('.js') else r.fulfill(path=css,content_type='text/css'))
  p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
  p.route('https://**',lambda r:r.abort())
  p.add_init_script("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.lastCopied=text}}})")
  p.goto('http://localhost/');p.wait_for_function('window.ui93')
  p.locator('#captureInput').set_input_files(str(root/'tests/fixtures'/capture))
  p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
  p.wait_for_function(f'!ui93.busy && ui93.packets.length==={count}',timeout=60000)
  return p
 def open_dialog(p,action,dialog):
  p.locator('#'+action).evaluate('e=>e.click()')
  p.locator('#'+dialog).wait_for(state='visible')
 def select(p,grid):
  p.locator('#'+grid+' tr[recid]:visible td.w2ui-grid-data[col="0"]:visible').first.click()
 def copy(p,target):
  button=p.locator('[data-pe-copy="'+target+'"]')
  button.wait_for(state='visible')
  p.wait_for_function('id=>!document.querySelector(\'[data-pe-copy="\'+id+\'"]\').disabled',arg=target)
  expected=p.locator('#'+target).inner_text().strip()
  assert expected
  button.click();p.wait_for_function('text=>window.lastCopied===text',arg=expected)
 def layout(p,dialog):
  # Capture both viewport modes. The body may scroll vertically, but never horizontally.
  for w,h in [(1440,950),(430,750)]:
   p.set_viewport_size({'width':w,'height':h})
   p.wait_for_timeout(120)
   box=p.locator('#'+dialog).bounding_box()
   assert box['x']>=-1 and box['x']+box['width']<=w+1,(dialog,box,w)
   body=p.locator('#'+dialog+' .peAnalysisBody')
   if body.count():
    assert body.evaluate('e=>e.scrollWidth<=e.clientWidth+1'),dialog
   if args.out:p.screenshot(path=str(args.out/f'{dialog}-{w}.png'),animations='disabled')
  p.set_viewport_size({'width':1440,'height':950})
 p=page('s7comm.pcap',16)
 open_dialog(p,'txOpen','txDialog');p.select_option('#txProtocol','S7comm')
 select(p,'txGrid');copy(p,'txDetail');assert json.loads(p.locator('#txDetail').inner_text())
 layout(p,'txDialog');p.locator('#txClose').click()
 open_dialog(p,'unifiedOpen','unifiedDialog');select(p,'unifiedGrid');copy(p,'unifiedDetail');layout(p,'unifiedDialog');p.locator('#unifiedClose').click()
 open_dialog(p,'tcpPerfOpen','tcpPerfDialog');select(p,'tcpPerfGrid');copy(p,'tcpPerfDetails');layout(p,'tcpPerfDialog');p.locator('#tcpPerfClose').click()
 open_dialog(p,'expertOverviewOpen','expertOverview');layout(p,'expertOverview');p.locator('#expertClose').click();p.close()
 p=page('industrial-timing.pcap',24)
 open_dialog(p,'trdpAnalysisOpen','trdpAnalysisDialog');select(p,'trdpAnalysisGrid');copy(p,'trdpAnalysisDetail');layout(p,'trdpAnalysisDialog');p.locator('#trdpAnalysisClose').click()
 open_dialog(p,'timingOpen','timingDialog');select(p,'timingGrid');layout(p,'timingDialog');p.locator('#timingClose').click();p.close()
 assert not errors,errors;b.close()
print('PASS real W2UI analysis dialogs, 1440/430 viewport bounds, four selected-detail clipboard writes')
