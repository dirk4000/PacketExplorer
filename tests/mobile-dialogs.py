from pathlib import Path
from playwright.sync_api import sync_playwright
# Run with local w2ui 2.0.0 distribution files. No third-party assets are bundled.
# python tests/mobile-dialogs.py path/to/w2ui-2.0.es6.min.js path/to/w2ui-2.0.min.css [chromium]
import sys
root=Path(__file__).resolve().parents[1]
d=root/'examples/debugger'
js,css=sys.argv[1:3]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=sys.argv[3] if len(sys.argv)>3 else None,args=['--no-sandbox','--disable-gpu'])
 p=b.new_page(viewport={'width':360,'height':740},is_mobile=True,has_touch=True);p.set_default_timeout(5000);errors=[]
 p.on('pageerror',lambda e: (errors.append(str(e)),print('ERROR',e,e.stack[:300])))
 p.on('dialog',lambda a:(print(a.message),a.accept()))
 p.route('http://localhost/w2ui**',lambda route:route.fulfill(path=js,content_type='text/javascript',headers={'Access-Control-Allow-Origin':'*'}) if 'w2ui-2.0.es6.min.js' in route.request.url else route.fulfill(path=css,content_type='text/css') if 'w2ui-2.0.min.css' in route.request.url else route.abort())
 p.route('http://localhost/',lambda r:r.fulfill(body=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/', '/').replace('</script></body></html>', '\nwindow.testPS={get config(){return config},get grid(){return grid},get detailGrid(){return detailGrid},get luaIR(){return luaIR},get plugins(){return plugins},get packets(){return packets},get busy(){return busy},get debug(){return luaDebuggerState},get topoSelection(){return topoSelection?{key:topoSelection.raw.key,packets:topoSelection.raw.packets,type:topoSelection.type}:null},syncTimePan};\n</script></body></html>'),content_type='text/html'))
 L=p.locator
 def snap(name):
  p.wait_for_timeout(175)
  if len(sys.argv)>4:p.screenshot(path=str(Path(sys.argv[4])/(name+'.png')))
 p.goto('http://localhost/');p.wait_for_function('window.testPS')
 def check():
  return p.evaluate("""()=>{const d=document.querySelector('dialog[open]'),b=d.getBoundingClientRect();return [d.id,d.clientWidth,d.scrollWidth,d.clientHeight,d.scrollHeight,Array.from(d.querySelectorAll('button,input,select,textarea')).filter(e=>{let r=e.getBoundingClientRect();if(!r.width||!r.height)return false;for(let a=e.parentElement;a&&a!==d;a=a.parentElement)if(['auto','scroll'].includes(getComputedStyle(a).overflowX))return false;return r.left<b.left-1||r.right>b.right+1}).map(e=>e.id||e.textContent.slice(0,13)).slice(0,6)]}""")
 snap('mobileHome')
 assert p.locator('html').get_attribute('lang')=='en' and p.locator('html').get_attribute('translate')=='no'
 assert L('meta[name=google]').get_attribute('content')=='notranslate'
 for id in ['peMobileMenu','peMobileFiles','peMobileDetails','open','gotoFrame','help','apply','filterReferenceOpen']:
  assert L('#'+id+' svg').is_visible(),id
  assert L('#'+id).get_attribute('aria-label'),id
 assert not L('#apply .peDesktopLabel').is_visible()
 # The filter bar has no Messages line on mobile; the general setting is the
 # same persistent model as the desktop shortcut, default on, cancel-safe.
 assert not L('#messageRowsToggle').is_visible()
 assert p.evaluate('testPS.config.messageRows===true')
 L('#settings').tap();assert L('#settingsMessageRows').is_checked()
 L('#settingsMessageRows').uncheck();L('#cancelSettings').tap()
 assert p.evaluate('testPS.config.messageRows===true')
 L('#settings').tap();L('#settingsMessageRows').uncheck();L('#saveSettings').tap()
 p.wait_for_function('!testPS.config.messageRows && !document.getElementById("settingsDialog").open')
 p.set_viewport_size({'width':1440,'height':900});assert L('#messageRowsToggle').is_visible() and not L('#messageRowsToggle').is_checked()
 assert L('#apply .peDesktopLabel').is_visible() and not L('#apply svg').is_visible() and not L('#peMobileActions').is_visible()
 L('#messageRowsToggle').check();assert p.evaluate('testPS.config.messageRows===true')
 p.set_viewport_size({'width':360,'height':740});assert not L('#messageRowsToggle').is_visible()
 L('#settings').tap();assert L('#settingsMessageRows').is_checked();L('#cancelSettings').tap()

 for w,h in [(320,640),(360,740),(740,360)]:
  p.set_viewport_size({'width':w,'height':h})
  assert not L('#messageRowsToggle').is_visible()
  count=0
  for did in p.eval_on_selector_all('dialog.peWindow','ds=>ds.map(d=>d.id)'):
   p.evaluate('id=>document.getElementById(id).showModal()',did)
   if did=='coDialog':
    L('#coSettingsPanel summary').tap()
    assert L('#coSettingsPanel').get_attribute('open') is not None
   q=check()
   assert q[2]<=q[1]+1 and not q[-1],q
   if did=='coDialog':
    L('#coSettingsPanel summary').tap()
   count+=1
   p.evaluate('id=>document.getElementById(id).close()',did)
  L('#settings').tap();snap('set'+str(w))
  for tab in ['plugins','columns','filters','virtual','storage','security']:
   L('[data-tab="'+tab+'"]').tap()
   assert L('#settingsCategory').inner_text()==L('[data-tab="'+tab+'"]').inner_text()
   def verify_settings_width(section):
    info=L('.settingsContent').evaluate('''e=>{const b=e.getBoundingClientRect();return {width:e.clientWidth,scrollWidth:e.scrollWidth,offenders:[...e.querySelectorAll('*')].filter(n=>{const r=n.getBoundingClientRect();if(!r.width||!r.height)return false;for(let a=n.parentElement;a&&a!==e;a=a.parentElement)if(['auto','scroll','hidden','clip'].includes(getComputedStyle(a).overflowX))return false;return r.right>b.left+e.clientWidth+1||r.left<b.left-1}).slice(0,15).map(n=>({tag:n.tagName,id:n.id,className:String(n.className),width:Math.round(n.getBoundingClientRect().width)}))}}''')
    assert info['scrollWidth']<=info['width']+1,(w,h,section,info)
   if tab=='plugins':
    snap('plugins'+str(w))
    verify_settings_width('plugins/General')
    L('#pluginPanelGeneral .pluginFold summary').tap()
    verify_settings_width('plugins/Advanced runtime options')
    L('#pluginPanelGeneral .pluginFold summary').tap()
    for sub in ['Status','Debug','General']:
     L('#pluginTab'+sub).tap();verify_settings_width('plugins/'+sub)
   verify_settings_width(tab)
  L('#cancelSettings').tap()
  L('#help').tap();snap('help'+str(w));L('#helpClose').tap()
  print('PASS',w,h,count,'dialog shells, six Settings categories, Help')
 p.set_viewport_size({'width':360,'height':740})
 for i in range(4):
  L('.topMenu summary').nth(i).tap();p.wait_for_timeout(80)
  rect=L('.topMenu[open] .menuPanel').bounding_box()
  assert rect['x']>=0 and rect['x']+rect['width']<=360 and rect['y']+rect['height']<=740,rect
  L('.topMenu summary').nth(i).tap()
 # RC92: all four action groups are discoverable and a real menu action opens its dialog.
 L('.topMenu summary').nth(1).tap()
 assert L('.analyzeMenu .menuGroup').count()==4
 assert L('.analyzeMenu button').count()==18
 L('#tcpPerfOpen').tap();assert L('#tcpPerfDialog').is_visible();L('#tcpPerfClose').tap()
 p.set_viewport_size({'width':1440,'height':900})
 L('.topMenu summary').nth(1).tap();rect=L('.analyzeMenu').bounding_box()
 assert rect['x']>=0 and rect['x']+rect['width']<=1440 and rect['y']+rect['height']<=900
 L('.topMenu summary').nth(1).tap()
 L('#split').focus()
 before=L('#lower').evaluate('e=>e.offsetHeight')
 L('#split').press('ArrowUp')
 assert L('#lower').evaluate('e=>e.offsetHeight')>before
 L('#split').press('ArrowDown')
 L('#lower').evaluate("e=>e.style.height=''")
 p.set_viewport_size({'width':360,'height':740})
 L('#settings').tap();L('[data-tab="plugins"]').tap()
 for i,(tag,f) in enumerate([('luaModuleInput','dbg.helper.lua'),('luaInput','debug.lua')]):
  L('#'+tag).set_input_files(str(d/f));p.wait_for_function('!testPS.busy && testPS.plugins.length==='+str(i+1))
  L('#pluginList .pluginRow').filter(has_text=f).locator('input').tap();p.wait_for_function('!testPS.busy')
 L('#cancelSettings').tap()
 L('#captureInput').set_input_files(str(d/'debug.pcap'));p.wait_for_function('!document.getElementById("scopeLoad").disabled');snap('import63')
 L('#scopeLoad').tap();p.wait_for_function('!testPS.busy && testPS.packets.length===3')
 assert not L('#peToolbar').is_visible() and not L('#files').is_visible() and not L('#lower').is_visible()
 assert L('#peMobileFiles svg').is_visible() and L('#peMobileFileCount').inner_text()=='1'
 assert L('#peMobileFiles').get_attribute('aria-label')=='Loaded files (1)'
 assert L('body > header').evaluate('e=>e.scrollWidth<=e.clientWidth')
 L('#peMobileFiles').tap();assert L('#files').is_visible();L('#peMobileFiles').tap();assert not L('#files').is_visible()
 L('#peMobileMenu').tap();assert L('#settings').is_visible();L('#peMobileMenu').tap()
 # Focus mode is usable even if Chromium declines native fullscreen. A visible
 # top grip reveals hidden controls, and the same maximize button exits.
 L('#peMobileFocus').tap();assert not L('body > header').is_visible() and not L('.filterbar').is_visible() and not L('.status').is_visible()
 assert L('#peFocusReveal').is_visible();L('#peFocusReveal').tap();assert L('body > header').is_visible() and L('.filterbar').is_visible() and L('.status').is_visible()
 L('#peMobileFocus').tap();assert not L('#peFocusReveal').is_visible() and L('body > header').is_visible()

 # A zoomed domain can be shifted across the full domain using a visible native touch slider.
 p.evaluate("()=>{const el=document.createElement('div');el.className='timePan';el.id='qaPan';el.append(document.createElement('div'));document.body.append(el);testPS.syncTimePan('qaPan',[0,100],[20,30],(a,b)=>{window.qaPanResult=[a,b]})}")
 assert L('#qaPan + .peTouchPan').is_visible()
 L('#qaPan + .peTouchPan').evaluate("e=>{e.value='10000';e.dispatchEvent(new Event('input',{bubbles:true}))}")
 assert p.evaluate('window.qaPanResult')==[90,100]
 p.evaluate("()=>{const el=document.getElementById('qaPan');el._peTouchPan.remove();el.remove()}")

 # W2UI's actual internally focused textareas must not request the mobile
 # keyboard. Observe every focus event, not only the final active element.
 for id in ['grid_packets_focus','grid_packetDetails_focus']:
  assert L('#'+id).evaluate("e=>e.readOnly && e.getAttribute('inputmode')==='none'")
 p.evaluate("()=>{window.editableFocus=[];document.addEventListener('focusin',e=>{if(['INPUT','TEXTAREA'].includes(e.target.tagName)&&!e.target.readOnly&&e.target.getAttribute('inputmode')!=='none')window.editableFocus.push(e.target.id)})}")
 for n in [1,2,1]:
  L(f'#grid_packets_rec_{n} td[col="1"]').first.tap()
  p.wait_for_function('n=>testPS.grid.getSelection().includes(n)',arg=n)
  p.wait_for_timeout(120)
 assert p.evaluate('window.editableFocus')==[]
 L('#filter').tap();assert L('#filter').evaluate('e=>document.activeElement===e&&!e.readOnly')
 L('#filter').fill('udp');L('#filter').fill('')
 p.evaluate('window.editableFocus=[]')
 L('#grid_packets_rec_1 td[col="1"]').first.tap();p.wait_for_timeout(120)
 assert p.evaluate('window.editableFocus')==[]
 p.wait_for_function('document.getElementById("hex").psBytes?.length')
 snap('capture63')
 assert L('#lower').is_visible();L('#peMobileDetails').tap();assert not L('#lower').is_visible();L('#peMobileDetails').tap();assert L('#lower').is_visible()
 L('#split').focus();L('#split').press('Home');assert L('#lower').evaluate('e=>e.offsetHeight')>L('#grid').evaluate('e=>e.offsetHeight')
 assert L('#grid').evaluate('e=>e.offsetHeight')>=44
 L('#lower').evaluate("e=>e.style.height=''")
 # Exercise touch drag using the actual W2UI column header; desktop mouse stays W2UI-owned.
 cell=L('#grid .w2ui-grid-columns td[col="0"]').first
 if cell.count():
  old_width=cell.bounding_box()['width'];cell.evaluate("e=>{const r=e.getBoundingClientRect();e.dispatchEvent(new PointerEvent('pointerdown',{bubbles:true,pointerType:'touch',pointerId:13,clientX:r.right-3}));e.dispatchEvent(new PointerEvent('pointermove',{bubbles:true,pointerType:'touch',pointerId:13,clientX:r.right+37}));e.dispatchEvent(new PointerEvent('pointerup',{bubbles:true,pointerType:'touch',pointerId:13,clientX:r.right+37}))}")
  assert int(p.evaluate('parseInt(testPS.grid.columns[0].size,10)'))>=old_width+35

 L('#detailSearch').fill('dbgproto.value')
 # A detail search includes ancestors; first matching non-layer row is the
 # Lua protocol parent (3 bytes), not its uint16 field (2 bytes).
 rows=p.evaluate("""()=>testPS.detailGrid.records.map(({recid,kind,rawKey,off,len})=>({recid,kind,rawKey,off,len}))""")
 parents=[r for r in rows if r['kind']=='subtree' and r['off']==28 and r['len']==3]
 leaves=[r for r in rows if r.get('rawKey')=='dbgproto.value' and r['kind']=='field']
 assert len(parents)==1 and len(leaves)==1,rows
 assert (leaves[0]['off'],leaves[0]['len'])==(28,2),rows
 def marked():
  return L('#hex .marked').evaluate_all("spans=>[...new Set(spans.map(el=>Number(el.dataset.offset)))]")
 def select_detail(r):
  L(f'#grid_packetDetails_rec_{r["recid"]} td[col="1"]').first.tap()
  assert p.evaluate('testPS.detailGrid.getSelection()')==[r['recid']],rows
 for r,expected in [(parents[0],[28,29,30]),(leaves[0],[28,29])]:
  select_detail(r)
  assert marked()==expected,(r,marked())
  L('#showBytePane').tap();assert L('#hex').is_visible();snap('hex63-'+r['kind'])
  assert marked()==expected,(r,marked())
  for w,h,columns in [(740,360,16),(1280,720,16),(360,740,8)]:
   p.set_viewport_size({'width':w,'height':h})
   p.wait_for_function('n=>document.getElementById("hex").psColumns===n',arg=columns)
   assert marked()==expected,(r,w,h,marked())
   assert L('#hex').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
  print('PASS selected',r['kind'],'preserves exact offsets',expected,'through portrait, landscape and desktop layouts')
  L('#showFieldPane').tap();assert L('#tree').is_visible()

 if not L('#peToolbar').is_visible():L('#peMobileMenu').tap()
 L('#settings').tap();L('[data-tab="plugins"]').tap();L('#pluginTabDebug').tap()
 L('#luaDebuggerOpen').tap();p.wait_for_function('testPS.debug?.grid')
 for _ in range(6):L('#luaDebuggerInto').tap()
 assert L('#luaDebuggerStack button').count()==2
 L('#luaDebuggerStack button').last.tap();snap('stack63')
 L('#luaDebuggerFilter').fill('buf tvb')
 L('#luaDebuggerVariables button[data-watch="buf"]').tap()
 assert L('#luaDebuggerMemoryHex .range').count()==4
 L('#luaDebuggerMemoryPanel').scroll_into_view_if_needed();snap('mem63')
 for w,h,columns in [(740,360,16),(360,740,8)]:
  p.set_viewport_size({'width':w,'height':h})
  p.wait_for_function('n=>document.getElementById("luaDebuggerMemoryHex").psColumns===n',arg=columns)
  assert L('#luaDebuggerMemoryHex .range').count()==4
  assert L('#luaDebuggerMemoryHex').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
  assert L('#luaDebuggerFilter').input_value()=='buf tvb'
 L('#luaDebuggerDialog .peMax').tap();assert L('#luaDebuggerDialog.peFull').count()==1
 L('#luaDebuggerDialog .peMax').tap();L('#luaDebuggerClose').tap();L('#cancelSettings').tap()
 # RC150: real topology capture, mobile default hidden, explicit toggle, counts,
 # resize/orientation and desktop default restored on the next open.
 L('#captureInput').set_input_files(str(root/'examples/topology-demo.pcap'))
 p.wait_for_function('document.getElementById("scopeDialog").open && !document.getElementById("scopeLoad").disabled')
 L('#scopeLoad').tap();p.wait_for_function('!testPS.busy && testPS.packets.length===440')
 L('#topoOpen').evaluate('e=>e.click()')
 p.wait_for_function('document.getElementById("topoCount").textContent.includes("11 directed links")')
 assert not L('#topoDetail').is_visible()
 assert L('#topoDetailToggle').get_attribute('aria-expanded')=='false'
 assert L('#topoSvg [data-edge-count]').count()==11
 graph_height=L('#topoSvg').bounding_box()['height']
 assert graph_height>350,graph_height
 L('#topoZoomFit').tap()
 assert L('#topoZoomLevel').inner_text()=='100%'
 # Native Chromium touch gestures, not JS calls to the camera helpers.
 cdp=p.context.new_cdp_session(p)
 box=L('#topoSvg').bounding_box();cx=box['x']+box['width']/2;cy=box['y']+box['height']/2
 def touch(kind,positions):
  cdp.send('Input.dispatchTouchEvent',{'type':kind,'touchPoints':[{'x':x,'y':y,'id':i} for i,x,y in positions]})
 touch('touchStart',[(0,cx-35,cy),(1,cx+35,cy)])
 touch('touchMove',[(0,cx-65,cy),(1,cx+65,cy)])
 touch('touchEnd',[])
 p.wait_for_function('document.getElementById("topoSvg").topoCamera.zoom>1.3')
 before=L('#topoSvg').evaluate('e=>[e.topoCamera.x,e.topoCamera.y]')
 touch('touchStart',[(0,cx,cy)])
 touch('touchMove',[(0,cx-35,cy-35)])
 touch('touchEnd',[])
 p.wait_for_function('before=>{const c=document.getElementById("topoSvg").topoCamera;return Math.abs(c.x-before[0])+Math.abs(c.y-before[1])>1}',arg=before)
 assert L('#topoFilter').is_disabled(), 'gestures must not select a link'
 L('#topoZoomIn').tap();assert L('#topoZoomLevel').inner_text()!='100%'
 L('#topoZoomFit').tap();assert L('#topoZoomLevel').inner_text()=='100%'
 # Tap the displayed count at its actual screen coordinate; verify the
 # selected directed link before opening details (not merely panel visibility).
 label=L('#topoSvg [data-edge-count]').first
 expected_key=label.get_attribute('data-edge-key');expected_count=int(label.get_attribute('data-edge-count'))
 box=label.bounding_box();assert box,expected_key
 p.touchscreen.tap(box['x']+box['width']/2,box['y']+box['height']/2)
 p.wait_for_function('key=>testPS.topoSelection?.key===key',arg=expected_key)
 assert p.evaluate('testPS.topoSelection')=={'key':expected_key,'packets':expected_count,'type':'edge'}
 assert not L('#topoFilter').is_disabled()
 assert not L('#topoDetail').is_visible()
 L('#topoDetailToggle').tap();assert L('#topoDetail').is_visible()
 packet_fact=L('#topoDetail .topoFact').filter(has=p.get_by_text('Packets',exact=True))
 assert packet_fact.count()==1,L('#topoDetail').inner_text()
 assert int(packet_fact.locator('span').last.inner_text().replace(',',''))==expected_count
 L('#topoDetailToggle').tap();assert not L('#topoDetail').is_visible()
 p.set_viewport_size({'width':740,'height':360})
 p.wait_for_function('()=>{const v=document.getElementById("topoSvg").viewBox.baseVal;return v.width>v.height}')
 assert L('#topoSvg [data-edge-count]').count()==11
 L('#topoClose').tap()
 p.set_viewport_size({'width':1440,'height':900})
 L('#topoOpen').evaluate('e=>e.click()')
 p.wait_for_function('document.getElementById("topoCount").textContent.includes("11 directed links")')
 assert L('#topoDetail').is_visible()
 L('#topoClose').tap()
 print('PASS RC150 topology: mobile detail default, 11 directional labels, explicit toggle, orientation, desktop default')
 assert not errors,errors
 print('PASS Touch: menus, compiled Lua module + entry, capture import and selection, Fields and Bytes panes, six debugger steps, caller inspection, Watch filter and Memory Watch, maximize and restore')
 b.close()
