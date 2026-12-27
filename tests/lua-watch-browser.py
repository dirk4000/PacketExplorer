from pathlib import Path
from playwright.sync_api import sync_playwright
# Run with local w2ui 2.0.0 distribution files. No third-party assets are bundled.
# python tests/lua-watch-browser.py path/to/w2ui-2.0.es6.min.js path/to/w2ui-2.0.min.css [chromium]
import sys, re
root=Path(__file__).resolve().parents[1]
d=root/'examples/debugger'
js,css=sys.argv[1:3]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=sys.argv[3] if len(sys.argv)>3 else None,args=['--no-sandbox','--disable-gpu'])
 p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(12000);errors=[]
 p.on('pageerror',lambda e: (errors.append(str(e)),print('ERROR',e,e.stack[:300])))
 p.on('dialog',lambda a:(print(a.message),a.accept()))
 p.route('http://localhost/w2ui**',lambda route:route.fulfill(path=js,content_type='text/javascript',headers={'Access-Control-Allow-Origin':'*'}) if 'w2ui-2.0.es6.min.js' in route.request.url else route.fulfill(path=css,content_type='text/css') if 'w2ui-2.0.min.css' in route.request.url else route.abort())
 p.route('http://localhost/',lambda r:r.fulfill(body=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/', '/').replace('</script></body></html>', '\nwindow.testPS={get grid(){return grid},get luaIR(){return luaIR},get plugins(){return plugins},get packets(){return packets},get busy(){return busy},get debug(){return luaDebuggerState}};\n</script></body></html>'),content_type='text/html'))
 L=p.locator
 def snap(name):
  p.wait_for_timeout(175)
  if len(sys.argv)>4:p.screenshot(path=str(Path(sys.argv[4])/(name+'.png')))
 try:
  p.goto('http://localhost/');p.wait_for_function('window.testPS')
  L('#settings').evaluate('(e)=>e.click()');L('[data-tab="plugins"]').click()
  for i,(tag,f) in enumerate([('luaModuleInput','dbg.helper.lua'),('luaInput','debug.lua')]):
   L('#'+tag).set_input_files(str(d/f));p.wait_for_function('!testPS.busy && testPS.plugins.length==='+str(i+1))
   L('#pluginList .pluginRow').filter(has_text=f).locator('input').check();p.wait_for_function('!testPS.busy')
  snap('plug')
  L('#cancelSettings').click()
  L('#captureInput').set_input_files(str(d/'debug.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');L('#scopeLoad').click();p.wait_for_function('!testPS.busy && testPS.packets.length===3')
  L('#grid_packets_rec_1 td[col="1"]').first.click()
  L('#settings').evaluate('(e)=>e.click()');L('[data-tab="plugins"]').click();L('#pluginTabDebug').click();snap('debugSettings')
  L('#luaDebuggerOpen').click();p.wait_for_function('testPS.debug?.grid')
  for i in range(6):L('#luaDebuggerInto').click()
  snap('helper')
  assert L('#luaDebuggerStack button').count()==2
  assert 'm.read' in L('#luaDebuggerStack button').first.inner_text()
  assert 'debug.lua:10' in L('#luaDebuggerStack button').last.inner_text()
  assert 'offset' in L('#luaDebuggerVariables').inner_text()
  L('#luaDebuggerStack button').nth(1).click()
  snap('caller')
  assert p.evaluate('''[...document.querySelectorAll("#luaDebuggerDialog button, #luaDebuggerDialog button *, #luaDebuggerDialog summary")].every(b=>getComputedStyle(b).userSelect==="none")''')
  assert p.evaluate('''[...document.querySelectorAll("#luaDebuggerSource code, #luaDebuggerVariables .watch-value, #luaDebuggerMemoryHex .memoryByte")].every(b=>getComputedStyle(b).userSelect==="text")''')
  assert L('#luaDebuggerFile').input_value()=='debug.lua'
  assert L('#luaDebuggerLine').input_value()=='10'
  assert L('#luaDebuggerCount').inner_text()=='10 / 10'
  def drag(selector):
   rect=L(selector).first.bounding_box()
   p.evaluate('window.getSelection().removeAllRanges()')
   p.mouse.move(rect['x']+3,rect['y']+rect['height']/2);p.mouse.down()
   p.mouse.move(rect['x']+rect['width']-3,rect['y']+rect['height']/2,steps=12);p.mouse.up()
   return p.evaluate('getSelection().toString()')
  assert not drag('#luaDebuggerClear')
  assert drag('#luaDebuggerSource .current code')
  assert drag('#luaDebuggerVariables .watch-value')
  assert drag('#luaDebuggerMemoryHex')
  L('#luaDebuggerVariables .w2ui-col-header').filter(has_text='Variable').first.click()
  p.wait_for_function('testPS.debug.grid.sortData.length===1')
  L('#luaDebuggerFilter').fill('BUf tvb')
  assert L('#luaDebuggerCount').inner_text()=='1 / 10'
  L('#luaDebuggerVariables button[data-watch="buf"]').click()
  assert L('#luaDebuggerMemoryHex .range').count()==4
  snap('filter')
  L('#luaDebuggerStack button').first.click()
  assert L('#luaDebuggerEmpty').is_visible()
  assert 'scope' in L('#luaDebuggerMemoryStatus').inner_text()
  L('#luaDebuggerStack button').last.click()
  assert L('#luaDebuggerMemoryHex .range').count()==4
  L('#luaDebuggerFilter').fill('nonsense');assert L('#luaDebuggerEmpty').is_visible()
  L('#luaDebuggerFilter').press('Escape');assert L('#luaDebuggerFilter').input_value()==''
  L('#luaDebuggerFilter').fill('value 4660')
  L('#luaDebuggerInto').click();assert L('#luaDebuggerFile').input_value()=='dbg.helper.lua'
  assert L('#luaDebuggerFilter').input_value()=='value 4660'
  assert L('#luaDebuggerCount').inner_text()=='1 / 4'
  L('#luaDebuggerOut').click();assert L('#luaDebuggerStack button').count()==1
  L('#luaDebuggerClose').click();L('#luaDebuggerOpen').click();p.wait_for_function('testPS.debug?.grid')
  assert L('#luaDebuggerFilter').input_value()==''
  assert p.title().startswith('PacketExplorer v'+re.search(r'data-build="([^"]+)"',(root/'index.html').read_text(encoding='utf-8')).group(1))
  assert 'PacketExplorer' in L('header strong').filter(has_text='PacketExplorer').inner_text()
  assert L('dialog.peWindow').count()>=34
  def move_handle(css,dx,dy):
   r=L(css).bounding_box()
   x=r['x']+r['width']/2;y=r['y']+r['height']/2
   p.mouse.move(x,y);p.mouse.down();p.mouse.move(x+dx,y+dy,steps=8);p.mouse.up()
   p.wait_for_timeout(100)
  def geometry(css):
   r=L(css).bounding_box()
   return tuple(round(r[k]) for k in ('x','y','width','height'))
  dbg='#luaDebuggerDialog'
  x,y,w,h=geometry(dbg)
  watch_w=geometry('#luaDebuggerVariables')[2]
  move_handle(dbg+' .peGrip',-200,-80)
  assert geometry(dbg)==(x,y,w-200,h-80),geometry(dbg)
  assert geometry('#luaDebuggerVariables')[2]<watch_w
  assert L('#luaDebuggerStack button').count()==1
  move_handle(dbg+' h2',40,24)
  old=geometry(dbg)
  assert old==(x+40,y+24,w-200,h-80),old
  L(dbg+' h2').dblclick()
  assert geometry(dbg)==(6,6,1348,788),geometry(dbg)
  L(dbg+' .peMax').click()
  assert geometry(dbg)==old
  L('#luaDebuggerClose').click()
  L('#luaDebuggerOpen').click();p.wait_for_function('testPS.debug?.grid')
  assert geometry(dbg)[2:]==old[2:]
  L(dbg+' .peGrip').dblclick()
  assert geometry(dbg)[2:]==(w,h)
  print('PASS title, header, resize, grid reflow, move, maximize, restore, reopen and reset')
  for w,h in [(1152,680),(390,820)]:
   p.set_viewport_size({'width':w,'height':h});snap('debug'+str(w))
  L('#luaDebuggerClose').click();L('#pluginTabGeneral').click();snap('mobile')
  p.set_viewport_size({'width':1360,'height':800})
  for tab in ['general','plugins','decodeAs','storage','profiles','columns','filters','colors','virtual','dashboard','timeline','triggers']:
   L('[data-tab="'+tab+'"]').click()
   assert L('#settingsCategory').inner_text()==L('[data-tab="'+tab+'"]').inner_text()
  L('#settingsSearch').fill('call stack')
  assert L('#settingsCategory').inner_text()=='Plugins'
  settings='#settingsDialog'
  L(settings+' .peGrip').press('ArrowLeft')
  assert geometry(settings)[2]==1108,geometry(settings)
  L(settings+' .peGrip').press('Home')
  assert geometry(settings)[2]==1120
  move_handle(settings+' .peGrip',-320,-145)
  assert geometry(settings)[2:]==(800,591),geometry(settings)
  snap('smallSettings')
  p.set_viewport_size({'width':650,'height':510});p.wait_for_timeout(160)
  x,y,w,h=geometry(settings)
  assert x>=0 and y>=0 and x+w<=650 and y+h<=510,(x,y,w,h)
  p.set_viewport_size({'width':1360,'height':800});p.wait_for_timeout(160)
  assert geometry(settings)[2:]==(800,591)
  L(settings+' .peGrip').dblclick()
  print('PASS Settings keyboard and pointer resizing, viewport clamp and restore')
  assert not errors,errors
  print('PASS Chromium real w2ui')
 finally:
  snap('end');b.close()
