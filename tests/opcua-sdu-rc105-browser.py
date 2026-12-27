"""Browser integration: actual W2UI, correlated OPC UA SDUs, legacy mode and virtual rows."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import argparse
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.sduTest={get packets(){return packets},get busy(){return busy},get view(){return view.map(p=>p.id)},get messages(){return unifiedRows.filter(r=>r.kind==='OPC UA Message').map(r=>({id:r.id,frame:r.frame,scopes:uaSduScopes(r).map(x=>x.fields)}))},get rows(){return grid.records.map(r=>({id:r.recid,number:grid.columns[0].render(r)}))},setModes:async(scope,rows)=>{config.sduScope=scope;config.sduRows=rows;await applyFilter(false,false)},analysisFilter,get detailGroups(){return detailGroups.map(g=>g.name)},get ranges(){return $('hex').psMarkedRanges}};
</script></body></html>""")
with sync_playwright() as pw:
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':900})
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.sduTest')
        p.locator('#captureInput').set_input_files(str(root/'tests/fixtures/rc105/opcua-sdus.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!sduTest.busy&&sduTest.packets.length===4')
        messages=p.evaluate('sduTest.messages');print(messages)
        assert [len(r['scopes']) for r in messages]==[3,2,1,1]
        q='opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03")'
        assert p.evaluate('(q)=>sduTest.analysisFilter(q)',q)
        assert p.evaluate('sduTest.view')==[3]
        p.evaluate('sduTest.setModes(true,true)')
        ids=[r['id'] for r in p.evaluate('sduTest.rows') if '_sdu_' in str(r['id'])]
        assert ids==[f"msg_{messages[1]['id']}_sdu_0"],ids
        p.locator(f'#grid tr[recid="{ids[0]}"] td.w2ui-grid-data[col="1"]').first.click()
        p.wait_for_function("sduTest.detailGroups.some(x=>x.startsWith('SDU ·'))")
        assert p.evaluate('sduTest.ranges')
        assert p.evaluate('(q)=>sduTest.analysisFilter(q)','opcua.node_id contains "ABC" && opcua.value.bytes contains 0x3032')
        assert p.evaluate('sduTest.view')==[3]
        assert p.evaluate('(q)=>sduTest.analysisFilter(q)','opcua.node_id contains "ABC" && not (opcua.value contains "99")')
        assert p.evaluate('sduTest.view')==[3]
        p.evaluate('(q)=>sduTest.analysisFilter(q)',q)
        p.evaluate('sduTest.setModes(false,false)')
        assert p.evaluate('sduTest.view')==[2,3,4]
        p.evaluate('sduTest.setModes(true,false)')
        assert p.evaluate('sduTest.view')==[3]
        assert not errors,errors
        print('PASS correlated SDU filtering, same-frame sibling messages, raw Variant bytes, NOT, virtual selection and legacy mode')
    finally:b.close()
