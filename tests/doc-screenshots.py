"""Capture real UI documentation screenshots using locally supplied authentic W2UI assets.

No mocked W2UI, fake runtime, or private capture data. Output is a review candidate,
not automatically inserted into public documentation.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright
from websockets.sync.server import serve
from threading import Thread, Event
from tempfile import TemporaryDirectory
import argparse, hashlib, json, re, struct
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--out',type=Path,required=True);a.add_argument('--browser',choices=['chromium','chrome','msedge'],default='chromium');a.add_argument('--executable');args=a.parse_args()
js=args.assets/'w2ui-2.0.es6.min.js';css=args.assets/'w2ui-2.0.min.css'
assert js.is_file() and css.is_file(),'Real W2UI distribution is required'
assert b'w2ui 2.0.0' in js.read_bytes()[:2048].lower(), 'Unexpected W2UI asset'
args.out.mkdir(parents=True,exist_ok=False)
source=(root/'index.html').read_text(encoding='utf-8');version=re.search(r'data-build="([^"]+)"',source).group(1)
html=source.replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/').replace('</script></body></html>','''\nwindow.docSmoke={get packets(){return packets},get busy(){return busy},get view(){return view},get debug(){return luaDebuggerState},get luaIR(){return luaIR},get plugins(){return plugins},get ct(){return ctModel},get topology(){return topoModel},get cursor(){return liveCursor},get loading(){return liveLoading},get latency(){return liveLatency},get signals(){return tlSeries},get bundleBusy(){return bundleBusy},analysisFilter,selectPacket};\n</script></body></html>''')
alias=json.loads((root/'docs/images/topology-data.json').read_text(encoding='utf-8'))['aliases'];capture=root/'examples/topology-demo.pcap';manifest=[];errors=[]
with sync_playwright() as pw:
    opts={'channel':args.browser} if args.browser!='chromium' else {}
    if args.executable:opts['executable_path']=args.executable
    b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage'])
    def page():
        p=b.new_page(viewport={'width':1600,'height':1000},device_scale_factor=1,locale='en-US',timezone_id='UTC',accept_downloads=True);p.set_default_timeout(25000)
        p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=js,content_type='text/javascript') if r.request.url.endswith('.js') else r.fulfill(path=css,content_type='text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=html,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.add_init_script('localStorage.setItem("packetscope.topology.aliases.v1",'+json.dumps(json.dumps(alias))+')')
        p.goto('http://localhost/');p.wait_for_function('window.docSmoke');return p
    def load(p,path,n):
        p.locator('#captureInput').set_input_files(str(path));p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click();p.wait_for_function(f'!docSmoke.busy&&docSmoke.packets.length==={n}',timeout=60000)
    def click(p,selector):p.locator(selector).evaluate('(el)=>el.click()')
    def snap(p,name,fixture,caption,dialog=None):
        if dialog:assert p.locator(dialog).is_visible(),dialog
        p.evaluate('document.fonts.ready');p.wait_for_function('!docSmoke.busy')
        p.screenshot(path=str(args.out/(name+'.png')),animations='disabled');data=(args.out/(name+'.png')).read_bytes();assert data.startswith(b'\x89PNG\r\n\x1a\n')
        manifest.append({'file':name+'.png','fixture':fixture.relative_to(root).as_posix() if fixture else None,'caption':caption,'sha256':hashlib.sha256(data).hexdigest()})
    p=page()
    p.locator('#captureInput').set_input_files(str(capture))
    p.wait_for_function('!document.getElementById("scopeLoad").disabled')
    snap(p,'capture-scope',capture,'Time Explorer before loading the synthetic capture.','#scopeDialog')
    p.locator('#scopeLoad').click()
    p.wait_for_function('!docSmoke.busy&&docSmoke.packets.length===440',timeout=60000)
    # The actual W2UI table must render visible rows, not just model data.
    p.locator('#grid tr[recid]:visible, #grid tr[id*="_rec_"]:visible').first.wait_for()
    p.locator('#grid_packets_rec_1 td[col="1"]').first.click()
    p.locator('#tree tr[recid]:visible, #tree tr[id*="_rec_"]:visible').first.wait_for()
    snap(p,'packet-details',capture,'Packet list, native TRDP protocol details and captured bytes.')
    click(p,'#topoOpen');p.wait_for_function('docSmoke.topology?.nodes.size===9&&document.getElementById("topoCount").textContent.includes("11 directed links")');p.locator('#topoSvg g[aria-label="PLC-A"]').click();snap(p,'network-topology-ui',capture,'Observed communication graph, selected PLC-A and actual device detail panel.','#topoDialog');p.locator('#topoClose').click()
    p.evaluate('docSmoke.analysisFilter("trdp")');p.wait_for_function('docSmoke.view.length===416');click(p,'#topoOpen');p.wait_for_function('docSmoke.topology?.nodes.size===7');snap(p,'topology-filtered-ui',capture,'The same capture restricted to TRDP display-filter matches.','#topoDialog');p.locator('#topoClose').click()
    click(p,'#ctOpen');p.wait_for_function('docSmoke.ct?.matched===416 && docSmoke.ct.lanes.length>1&&!document.getElementById("ctApply").disabled');snap(p,'communication-timeline',capture,'TRDP ComID tracks from the demo capture.','#ctDialog');p.locator('#ctClose').click()
    click(p,'#exportPcap');p.wait_for_function('document.getElementById("pxInfo").textContent.includes("416")')
    snap(p,'packet-export',capture,'PCAPNG export scoped to the 416 displayed TRDP packets.','#packetExportDialog')
    p.locator('#pxDirect').uncheck()
    with p.expect_download() as exported:
        p.locator('#pxStart').click()
    with TemporaryDirectory() as work:
        subset=Path(work)/'training-trdp.pcapng'
        exported.value.save_as(subset)
        reopened=page();load(reopened,subset,416);reopened.close()
    p.close()
    # Expert overview from the public annotation demo.
    p=page();click(p,'#settings');p.locator('[data-tab="plugins"]').click();plugin=root/'examples/plugins/packet-comments.lua';p.locator('#luaInput').set_input_files(str(plugin));p.wait_for_function('!docSmoke.busy&&docSmoke.plugins.length===1');p.locator('#pluginList .pluginRow').filter(has_text=plugin.name).locator('input[type=checkbox]').check();p.wait_for_function('!docSmoke.busy&&docSmoke.luaIR!==null');p.evaluate('document.getElementById("settingsDialog").close()');expertcap=root/'examples/plugins/telemetry.pcap';load(p,expertcap,10);click(p,'#expertOverviewOpen');p.wait_for_function('document.getElementById("expertSummary").innerText.includes("loaded packets scanned")');assert p.locator('#expertTable').get_by_text('Expected at least 8 bytes',exact=False).count()>0;snap(p,'expert-overview',expertcap,'Plugin-generated Expert findings in the actual overview.','#expertOverview');p.close()
    # Debugger with real compiled IR and native W2UI Watch.
    p=page();d=root/'examples/debugger';click(p,'#settings');p.locator('[data-tab="plugins"]').click()
    for i,(tag,f) in enumerate([('luaModuleInput','dbg.helper.lua'),('luaInput','debug.lua')]):
        p.locator('#'+tag).set_input_files(str(d/f));p.wait_for_function(f'!docSmoke.busy && docSmoke.plugins.length==={i+1}');p.locator('#pluginList .pluginRow').filter(has_text=f).locator('input').check();p.wait_for_function('!docSmoke.busy')
    p.locator('#cancelSettings').click();debugcap=d/'debug.pcap';load(p,debugcap,3);p.locator('#grid_packets_rec_1 td[col="1"]').first.click();click(p,'#settings');p.locator('[data-tab="plugins"]').click();p.locator('#pluginTabDebug').click();p.locator('#luaDebuggerOpen').click();p.wait_for_function('docSmoke.debug?.grid')
    for _ in range(6):p.locator('#luaDebuggerInto').click()
    assert p.locator('#luaDebuggerStack button').count()==2
    snap(p,'plugin-debugger',debugcap,'Actual IR trace, source, variable Watch, Call Stack and Memory Watch.','#luaDebuggerDialog');p.close()
    # Real binary loopback WebSocket, measured timings rather than illustrative numbers.
    stop=Event();data=capture.read_bytes();off=24
    for _ in range(100):off+=16+struct.unpack_from('<I',data,off+8)[0]
    def stream(ws):
        ws.send(data[:off])
        if not stop.wait(35):ws.send(data[off:])
        ws.close()
    with serve(stream,'127.0.0.1',0) as server:
        Thread(target=server.serve_forever,daemon=True).start();p=page()
        try:
            click(p,'#liveOpen');p.locator('#liveUrl').fill(f'ws://127.0.0.1:{server.socket.getsockname()[1]}/capture');p.locator('#liveAppend').check();p.select_option('#liveInterval','100');p.locator('#liveConnect').click();p.wait_for_function('!docSmoke.busy&&!docSmoke.loading&&docSmoke.cursor.records===100&&docSmoke.latency.last!==null');snap(p,'live-capture',capture,'Actual loopback WebSocket capture with measured browser receive-to-grid batch statistics.','#liveDialog')
        finally:stop.set();p.close();server.shutdown()
    # Restore a real workspace ZIP in a clean browser context.
    p=page();load(p,capture,440)
    assert p.evaluate('docSmoke.analysisFilter("trdp")')
    p.wait_for_function('docSmoke.view.length===416')
    first=p.locator('#grid_packets_rec_1 td[col="1"]').first
    first.click(button='right')
    p.get_by_role('button',name='Add packet comment',exact=True).click()
    p.locator('#packetCommentText').fill('Training: cyclic traffic from PLC-A')
    p.locator('#packetCommentSave').click()
    p.wait_for_function('docSmoke.packets[0].f["frame.comment"]==="Training: cyclic traffic from PLC-A"')
    with p.expect_download() as downloaded:click(p,'#workspaceExport')
    with TemporaryDirectory() as work:
        workspace=Path(work)/'training-workspace.zip'
        downloaded.value.save_as(workspace)
        restored=page();restored.locator('#captureInput').set_input_files(str(workspace))
        restored.wait_for_function('document.getElementById("bundleDialog").open')
        snap(restored,'workspace-import',capture,'Workspace ZIP preview before restoring the synthetic investigation.','#bundleDialog')
        restored.locator('#bundleApply').click()
        restored.wait_for_function('!docSmoke.busy&&!docSmoke.bundleBusy&&docSmoke.packets.length===440&&docSmoke.view.length===416')
        assert restored.locator('#filter').input_value()=='trdp'
        assert restored.evaluate('docSmoke.packets[0].f["frame.comment"]')=='Training: cyclic traffic from PLC-A'
        restored.locator('#grid_packets_rec_1 td[col="1"]').first.click(button='right')
        restored.get_by_role('button',name='Edit packet comment',exact=True).click()
        snap(restored,'workspace-restored',capture,'Packet comment and TRDP display filter restored in a fresh browser context.','#packetCommentDialog')
        restored.close()
    p.close()

    # Build a plotted signal through the profile editor and select an actual data point.
    p=page();load(p,capture,440)
    assert p.evaluate('docSmoke.analysisFilter("trdp.comid == 1001")')
    click(p,'#timeline');p.locator('#timelineDialog').wait_for()
    p.locator('#tlEdit').click()
    p.locator('.settingTop button').filter(has_text='Signal').first.click()
    p.get_by_label('Signal field',exact=True).select_option('trdp.sequence')
    p.locator('.tlSetting input[title="Titel"]').fill('TRDP sequence')
    p.locator('.tlSetting input[title="Unit"]').fill('')
    p.locator('#saveSettings').click()
    p.locator('#settingsDialog').wait_for(state='hidden')
    if not p.locator('#timelineDialog').is_visible():click(p,'#timeline')
    p.wait_for_function('docSmoke.signals.length===1 && docSmoke.signals[0].points.length===120')
    assert p.evaluate('docSmoke.signals[0].points[0].y===0 && docSmoke.signals[0].points.at(-1).y===119')
    track=p.locator('canvas[aria-label="TRDP sequence"]')
    track.click(position={'x':90,'y':20})
    p.wait_for_function('document.getElementById("tlReadA").textContent.includes("s")')
    snap(p,'signal-timeline',capture,'TRDP ComID 1001 sequence plotted as a signal, with a selected cursor.','#timelineDialog')
    p.close()

    # Preview the default one-byte schema and round-trip a downloadable test vector.
    p=page();click(p,'#customButton');p.locator('#customNew').click()
    p.locator('#tdTestTab').click()
    p.locator('#customHex').fill('2A');p.locator('#customPreview').click()
    p.wait_for_function('document.getElementById("customResult").textContent.includes("custom.protocol.value")')
    assert p.evaluate('JSON.parse(document.getElementById("customResult").textContent).some(g=>g.fields.some(f=>f.key==="custom.protocol.value"&&f.v===42))')
    p.locator('#customResult').scroll_into_view_if_needed()
    snap(p,'protocol-decode',None,'Protocol Designer decodes hexadecimal 2A into the UINT8 value 42.','#customDialog')
    with p.expect_download() as downloaded:p.locator('#customVector').click()
    with TemporaryDirectory() as work:
        vector=Path(work)/'protocol-vector.json'
        downloaded.value.save_as(vector)
        p.locator('#customVectorFile').set_input_files(str(vector))
        p.wait_for_function('document.getElementById("customStatus").textContent.startsWith("PASS:")')
        assert json.loads(p.locator('#customResult').inner_text())=={'passed':True,'differences':[]}
        p.locator('#customResult').scroll_into_view_if_needed()
        snap(p,'protocol-designer',None,'Protocol Designer confirms the exported test vector for a one-byte UINT8 payload.','#customDialog')
    p.close()
    assert not errors,errors;b.close()
(args.out/'manifest.json').write_text(json.dumps({'build':version,'browser':args.browser,'fixtureData':'synthetic, shipped in repository','w2ui':{'js_sha256':hashlib.sha256(js.read_bytes()).hexdigest(),'css_sha256':hashlib.sha256(css.read_bytes()).hexdigest()},'screenshots':manifest},indent=2)+'\n')
print('PASS',len(manifest),'real UI screenshot candidates; review before publishing')
