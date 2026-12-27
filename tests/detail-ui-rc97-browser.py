"""Actual W2UI interaction: splitter, Shift/Ctrl selection, copy, regex, byte range."""
import argparse
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
js=args.assets/'w2ui-2.0.es6.min.js';css=args.assets/'w2ui-2.0.min.css'
assert js.is_file() and css.is_file() and b'w2ui 2.0.0' in js.read_bytes()[:2048].lower()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.detailSmoke={setupScroll(){const bytes=Uint8Array.from({length:1020},(_,i)=>i%256);showHex(null,bytes);setDetailGroups([{name:'OPC UA',fields:[...Array.from({length:80},(_,i)=>({key:'header.'+i,v:i,off:0,len:1})),{key:'value',v:Array.from(bytes.subarray(8,1008)),off:8,len:1000},...Array.from({length:1000},(_,i)=>({key:'value['+i+']',v:bytes[i+8],off:i+8,len:1})),...Array.from({length:100},(_,i)=>({key:'tail.'+i,v:i,off:0,len:1}))]}]);return detailGrid.records.find(r=>r.rawKey==='value').recid},get packets(){return packets},get plugins(){return plugins},get unified(){return unifiedRows},get busy(){return busy},selectPacket,selectApplicationMessage,setup(){let bytes=Uint8Array.from({length:1020},(_,i)=>i%256);showHex(null,bytes);setDetailGroups([{name:'OPC UA · WriteRequest',fields:[{key:'node_id',v:'Temperature',off:0,len:4},{key:'attribute_id',v:13,off:4,len:4},{key:'value',v:Array.from(bytes.subarray(8,1008)),off:8,len:1000},...Array.from({length:1000},(_,i)=>({key:'value['+i+']',v:bytes[i+8],off:i+8,len:1}))]}])},scrollTo(id){const index=detailGrid.records.findIndex(r=>r.recid===id);detailGrid.scrollIntoView(Math.max(0,index-5),0,true,true)},record(id){return detailGrid.get(id)},ids(){return detailGrid.getSelection()},ranges(){return $('hex').psMarkedRanges},rows(){return detailGrid.records.map(r=>({recid:r.recid,rawKey:r.rawKey,kind:r.kind}))}};
</script></body></html>""")
with sync_playwright() as pw:
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':900})
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
        p.add_init_script("Object.defineProperty(navigator,'clipboard',{value:{writeText:async t=>{window.copied=t}}});window.copyTrace=[];document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='c')window.copyTrace.push({target:e.target.id,active:document.activeElement?.id})},true);")
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=js,content_type='text/javascript') if r.request.url.endswith('.js') else r.fulfill(path=css,content_type='text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.detailSmoke')
        p.evaluate('detailSmoke.setup()')
        def row(id): return p.locator(f'#tree .w2ui-grid-records tr[recid="{id}"]:visible td.w2ui-grid-data[col="1"]:visible').first
        rows=p.evaluate('detailSmoke.rows()');assert len(rows)==4,rows
        row(2).click();row(3).click(modifiers=['Shift'])
        assert set(p.evaluate('detailSmoke.ids()'))=={2,3}
        p.locator('#detailCopy').click();p.wait_for_function("window.copied?.includes('node_id')&&window.copied?.includes('attribute_id')")
        row(4).click()
        assert p.evaluate('detailSmoke.ranges()')==[{'off':8,'len':1000}]
        assert p.locator('#hex .hexbyte.marked').count()==2000
        expected=[i%256 for i in range(8,1008)]
        assert p.evaluate('detailSmoke.record(4).value')==expected
        assert '1000 elements' in p.locator('#tree').inner_text()
        expected_text='value = ['+', '.join(map(str,expected))+']'
        assert p.evaluate('detailSmoke.ids()')==[4]
        p.evaluate('window.copied=null')
        p.keyboard.press('Control+C')
        try:
            p.wait_for_function("typeof window.copied==='string'",timeout=5000)
        except Exception as e:
            raise AssertionError(p.evaluate("({trace:window.copyTrace,active:document.activeElement?.id,ids:detailSmoke.ids(),copied:window.copied})")) from e
        actual=p.evaluate('window.copied')
        assert actual.strip()==expected_text, (len(actual),actual[:100],actual[-100:],p.evaluate('window.copyTrace'))
        # Real clipboard destination also tested via the explicit Copy button.
        p.evaluate('window.copied=null');p.locator('#detailCopy').click()
        p.wait_for_function("typeof window.copied==='string'",timeout=5000)
        assert p.evaluate('window.copied').strip()==expected_text
        # A selected field must not hijack Ctrl+C in an unrelated editable input.
        p.locator('#filter').fill('tcp.stream == 7');p.locator('#filter').select_text()
        p.evaluate('window.copied=null');p.keyboard.press('Control+C')
        assert p.evaluate('window.copied') is None
        p.locator('#filter').fill('')
        row(1).click();p.locator('#detailCopy').click();p.wait_for_function("window.copied?.includes('WriteRequest')&&window.copied?.includes('value = [')")
        assert len(p.evaluate("window.copied.split('value = [')[1].split(']')[0].split(', ')"))==1000
        p.locator('#detailRegex').click();p.locator('#detailSearch').fill(r'value\[999\]$')
        assert p.locator('#tree').inner_text().find('value[999]')>=0
        p.locator('[data-detail-toggle="4"]').click()
        assert 'value[999]' not in p.locator('#tree').inner_text()
        assert p.locator('#detailSearch').input_value()==r'value\[999\]$'
        p.locator('[data-detail-toggle="4"]').click()
        assert 'value[999]' in p.locator('#tree').inner_text()
        p.locator('#detailSearch').fill('[');assert p.locator('#detailSearch').get_attribute('aria-invalid')=='true'
        p.locator('#detailSearch').fill('');p.locator('#detailRegex').click()
        old=p.locator('#fieldPane').bounding_box()['width'];h=p.locator('#detailSplit').bounding_box()
        p.mouse.move(h['x']+h['width']/2,h['y']+h['height']/2);p.mouse.down();p.mouse.move(h['x']-140,h['y']+h['height']/2);p.mouse.up()
        assert p.locator('#fieldPane').bounding_box()['width']<old-100
        parent=p.evaluate('detailSmoke.setupScroll()')
        scroller=p.locator('#grid_packetDetails_records')
        p.evaluate('id=>detailSmoke.scrollTo(id)',parent)
        toggle=p.locator(f'[data-detail-toggle="{parent}"]')
        toggle.wait_for(state='visible')
        p.wait_for_function("document.getElementById('grid_packetDetails_records').scrollTop>1000")
        assert '8, 9, 10' in p.locator('#tree').inner_text()
        for _ in range(2):
            before=scroller.evaluate('e=>e.scrollTop')
            y=toggle.bounding_box()['y']
            toggle.click()
            # Check both synchronous and delayed W2UI/Chromium layout, including
            # the library's 50 ms mousedown focus timer. Never restore in the test.
            for phase in ('immediate','settled'):
                if phase=='settled':p.wait_for_timeout(100)
                after=scroller.evaluate('e=>e.scrollTop')
                box=toggle.bounding_box()
                info=(phase,before,after,y,box,p.evaluate("document.activeElement?.id"))
                assert after>1000,info
                assert box and abs(box['y']-y)<25,info
                assert abs(after-before)<25,info
        p.locator('#detailRegex').click();p.locator('#detailSearch').fill('.*')
        p.evaluate('id=>detailSmoke.scrollTo(id)',parent)
        toggle.wait_for(state='visible')
        p.wait_for_function("document.getElementById('grid_packetDetails_records').scrollTop>1000")
        before=scroller.evaluate('e=>e.scrollTop');y=toggle.bounding_box()['y']
        toggle.click()
        assert p.locator('#detailSearch').input_value()=='.*'
        p.wait_for_timeout(100)
        assert scroller.evaluate('e=>e.scrollTop')>1000
        assert abs(toggle.bounding_box()['y']-y)<25
        assert abs(scroller.evaluate('e=>e.scrollTop')-before)<25
        p.locator('#detailSearch').fill('');p.locator('#detailRegex').click()
        # Real capture: segmented ByteString marking, not only synthetic detail rows.
        p.locator('#captureInput').set_input_files(str(root/'tests/fixtures/rc101/opcua-values.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!detailSmoke.busy&&detailSmoke.packets.length===4')
        for frame in [1,2,3]:
            p.evaluate('id=>detailSmoke.selectPacket(id)',frame)
            if p.locator('#detailRegex').get_attribute('aria-pressed')!='true':p.locator('#detailRegex').click()
            p.locator('#detailSearch').fill(r'\.data_value\.value\.value$')
            p.wait_for_function("detailSmoke.rows().some(r=>r.rawKey==='opcua.parameters.nodes_to_write[0].data_value.value.value')")
            rid=p.evaluate("detailSmoke.rows().find(r=>r.rawKey==='opcua.parameters.nodes_to_write[0].data_value.value.value').recid")
            row(rid).click()
            ranges=p.evaluate('detailSmoke.ranges()')
            assert ranges and all(q['off']>=54 and q['len']>0 for q in ranges),ranges
            expected=':'.join(['aa']*600+['04','00','00','02']+['bb']*396)
            assert p.evaluate('id=>detailSmoke.record(id).value',rid)==expected
            p.evaluate('window.copied=null');p.keyboard.press('Control+C');p.wait_for_function("typeof window.copied==='string'",timeout=5000);assert p.evaluate('window.copied')==expected
            p.evaluate('window.copied=null');p.locator('#detailCopy').click();p.wait_for_function("window.copied?.split(':').length===1000");assert p.evaluate('window.copied')==expected
        # RC137: real W2UI selection on a reassembled application message (not the test double).
        p.on('dialog',lambda d:d.accept())
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#jsInput').set_input_files(str(root/'examples/reassembly/media-udp.js'))
        p.wait_for_function('!detailSmoke.busy && detailSmoke.plugins.length===1')
        p.locator('#pluginList .pluginRow').filter(has_text='media-udp.js').locator('input').check()
        p.wait_for_function('!detailSmoke.busy')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/reassembly/media-udp.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!detailSmoke.busy && detailSmoke.unified.some(r=>r.kind==="UDP Message")')
        mid=p.evaluate('detailSmoke.unified.find(r=>r.kind==="UDP Message").id')
        p.evaluate('id=>detailSmoke.selectApplicationMessage(id)',mid)
        p.wait_for_function('document.getElementById("hexTitle").textContent.startsWith("Message bytes") && document.querySelectorAll("#hex [data-offset]").length>0')
        if p.locator('#detailRegex').get_attribute('aria-pressed')=='true':p.locator('#detailRegex').click()
        p.locator('#detailSearch').fill('BMP width')
        p.wait_for_function('detailSmoke.rows().some(r=>r.rawKey?.endsWith("media_udp.bmp.width"))')
        rid=p.evaluate('detailSmoke.rows().find(r=>r.rawKey?.endsWith("media_udp.bmp.width")).recid')
        row(rid).click()
        p.wait_for_function('document.querySelectorAll("#hex .marked").length===8')
        assert p.evaluate('[...new Set([...document.querySelectorAll("#hex .marked")].map(e=>Number(e.dataset.offset)))].sort((a,b)=>a-b)')==[26,27,28,29]
        assert not errors,errors
        print('PASS actual W2UI: Shift selection, union marking, recursive clipboard, regex validation, splitter drag, scroll anchor, segmented OPC UA ByteString and reconstructed MEDIA byte selection')
    finally:b.close()
