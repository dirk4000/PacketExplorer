"""Browser integration: actual W2UI, correlated OPC UA SDUs, legacy mode and virtual rows."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import argparse
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--screenshot',type=Path);args=a.parse_args()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.sduTest={get context(){return frameContext!==null},get selectedRecord(){return psSelectionRecordId(selected,selectedMessage,selectedSduIndex)},get gridSelection(){return grid.getSelection()},async selectRow(id){grid.selectNone();grid.select(id);return onPacketGridClick({recid:id})},async rawExpected(text){const needle=new TextEncoder().encode(text),out=[];for(const r of unifiedRows){if(r.kind!=="TCP PDU")continue;const a=await unifiedBinary(r);if(a.some((_,i)=>i+needle.length<=a.length&&needle.every((v,j)=>a[i+j]===v)))out.push(psMessageRecordId(r.id))}return out},get packets(){return packets},get busy(){return busy},get view(){return view.map(p=>p.id)},get messages(){return unifiedRows.filter(r=>r.kind==='OPC UA Message').map(r=>({id:r.id,frame:r.frame,scopes:uaSduScopes(r).map(x=>x.fields)}))},get pdus(){return unifiedRows.filter(psIsApplicationMessage).map(r=>({id:r.id,kind:r.kind,frame:r.frame}))},get rows(){return grid.records.map(r=>({id:r.recid,number:grid.columns[0].render(r)}))}, types:()=>{profile().columns=[{field:'frame.type',label:'Type',width:100},{field:'frame.virtual',label:'Virtual',width:100}];syncColumns();renderPage();return grid.records.map(r=>grid.columns.map(c=>c.render(r)))}, visibility:async(pdu,sdu)=>{config.messageRows=pdu;config.sduRows=sdu;refreshSelectors();await applyFilter(false,false)},setModes:async(scope,rows)=>{config.sduScope=scope;config.sduRows=rows;await applyFilter(false,false)},analysisFilter,get detailGroups(){return detailGroups.map(g=>g.name)},get ranges(){return $('hex').psMarkedRanges}};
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
        def filt(q):
            assert p.evaluate('(q)=>sduTest.analysisFilter(q)',q),q
            return [r['id'] for r in p.evaluate('sduTest.rows')]
        m=[f"msg_{x['id']}" for x in messages]
        all_pdus=p.evaluate('sduTest.pdus')
        assert len(all_pdus)==8 and sum(r['kind']=='TCP PDU' for r in all_pdus)==4,all_pdus
        pdu_ids=[f"msg_{r['id']}" for r in all_pdus]
        sdus=[f"{mid}_sdu_{i}" for mid,r in zip(m,messages) for i in range(len(r['scopes']))]
        p.evaluate('sduTest.visibility(false,false)')
        assert filt('frame.virtual')==[]
        assert set(filt('not frame.virtual'))=={1,2,3,4}
        p.evaluate('sduTest.visibility(false,true)')
        assert set(filt('frame.virtual'))==set(sdus)
        assert filt('frame.type == "pdu"')==[]
        q='opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03")'
        ordinary=filt(q)
        assert set(filt(q+' && frame.virtual'))=={m[1]+'_sdu_0'}
        assert set(filt(q+' && frame.virtual'))=={x for x in ordinary if isinstance(x,str)}
        p.evaluate('sduTest.visibility(true,false)')
        assert set(filt('frame.virtual'))==set(pdu_ids)
        assert filt('frame.type == "sdu"')==[]
        p.evaluate('sduTest.visibility(true,true)')
        ids=filt('frame.virtual == true')
        assert set(ids)==set(pdu_ids+sdus),ids
        assert set(filt('frame.virtual'))==set(ids)
        assert set(filt('frame.virtual == false'))=={1,2,3,4}
        assert set(filt('frame.type == "pdu"'))==set(pdu_ids)
        assert set(filt('frame.type == "sdu"'))==set(sdus)
        assert all(row==['sdu','true'] for row in p.evaluate('sduTest.types()'))
        assert set(filt('frame.type == "sdu" && opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03")'))=={m[1]+'_sdu_0'}
        assert set(filt('frame.type == "sdu" && opcua.node_id contains "ABC" && opcua.value.bytes contains 0x3032'))=={m[1]+'_sdu_0'}
        assert set(filt('frame.type == "pdu" && opcua.node_id contains "ABC" && opcua.value contains "02"'))=={m[1]}
        assert set(filt('frame.type == "pdu" && opcua.value.bytes contains 0x3032'))=={m[1]}
        assert set(filt(q+' && frame.virtual'))=={m[1],m[1]+'_sdu_0'}
        # Raw TCP payload must match its own wire PDU, not another message
        # projected onto the same physical completion frame.
        expected=p.evaluate('sduTest.rawExpected("99")')
        assert 0<len(expected)<4,expected
        assert set(filt('frame.virtual && tcp.reassembled.data contains "99"'))==set(expected)
        assert set(filt('frame.virtual && tcp.reassembled.data contains "99"'))==set(expected)
        assert set(x for x in filt('tcp.reassembled.data contains "99"') if isinstance(x,str))==set(expected)
        # A visible SDU does not imply a visible physical completion row.
        target=m[1]+'_sdu_0';assert filt(q+' && frame.type == "sdu"')==[target]
        p.evaluate('(id)=>sduTest.selectRow(id)',target)
        assert p.evaluate('sduTest.selectedRecord')==target
        if args.screenshot:
            p.locator('#tree tr[recid]:visible').first.wait_for()
            p.screenshot(path=str(args.screenshot),animations='disabled')
        original=p.locator('#filter').input_value()
        p.locator('#gotoFrame').click();p.locator('#gotoFrameNumber').fill('3');p.locator('#gotoFrameSubmit').click()
        p.wait_for_function('sduTest.context && sduTest.selectedRecord===3')
        assert p.evaluate('sduTest.gridSelection')==[3]
        p.locator('#frameContextBadge').click();p.wait_for_function('!sduTest.context')
        assert p.evaluate('sduTest.selectedRecord')==target
        assert p.evaluate('sduTest.gridSelection')==[target]
        assert p.locator('#filter').input_value()==original
        assert set(filt('frame.type == "physical" && opcua.node_id contains "ABC" && opcua.value contains "02"'))=={3}
        assert set(filt('frame.type == "pdu" || frame.number == 1'))==set(pdu_ids+ [1])
        assert set(filt('not frame.virtual'))=={1,2,3,4}
        assert filt('frame.virtual && frame.type == "physical"')==[]
        assert set(filt(''))==set([1,2,3,4]+pdu_ids+sdus)
        # actual toolbar toggle must remove/reinstate only PDU rows with committed filter.
        filt('frame.virtual')
        p.locator('#messageRowsToggle').uncheck()
        p.wait_for_function('sduTest.rows.every(r=>String(r.id).includes("_sdu_")) && sduTest.rows.length===7')
        p.locator('#messageRowsToggle').check()
        p.wait_for_function('sduTest.rows.length===15')
        assert not errors,errors
        print('PASS RC119 wire/service/SDU row types, mixed boolean filters, column values, respect configured virtual visibility and toolbar toggle, raw bytes and legacy mode')
    finally:b.close()
