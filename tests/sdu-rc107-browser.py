"""RC107 real W2UI: opted-in JavaScript and Lua SDUs, parent/child filter scope."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import argparse,struct
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.sduTest={get packets(){return packets},get busy(){return busy},get plugins(){return plugins},get view(){return view.map(p=>p.id)},get scopes(){return packets.map(p=>psPacketSdus(p).map(s=>s.fields))},get rows(){return grid.records.map(r=>r.recid)},setModes:async(scope,rows)=>{config.sduScope=scope;config.sduRows=rows;await applyFilter(false,false)},analysisFilter,get detailGroups(){return detailGroups.map(g=>g.name)},get detailFields(){return detailGroups.flatMap(g=>g.fields.map(f=>({key:f.rawKey??f.key,value:f.v,off:f.off,len:f.len})))},get ranges(){return $('hex').psMarkedRanges}};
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

        p.on('dialog',lambda d:d.accept())
        p.locator('#settings').evaluate('(e)=>e.click()')
        p.locator('[data-tab="plugins"]').click()
        for tag,path in [('jsInput',root/'examples/js/sdu-demo.js'),('luaInput',root/'examples/plugins/sdu-demo.lua')]:
            p.locator('#'+tag).set_input_files(str(path))
            p.wait_for_function('(name)=>!sduTest.busy&&sduTest.plugins.some(x=>x.name===name)',arg=path.name)
            p.locator('#pluginList .pluginRow').filter(has_text=path.name).locator('input').check()
            p.wait_for_function('!sduTest.busy')
        p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files(str(root/'examples/sdu-demo.pcap'))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!sduTest.busy&&sduTest.packets.length===4')
        assert [len(x) for x in p.evaluate('sduTest.scopes')]==[2,2,2,2],p.evaluate('sduTest.scopes')
        for prefix,frame,bad in [('js.sdujs',2,1),('sdulua',4,3)]:
            q=f'{prefix}.id == 1 && {prefix}.value == 1 && {prefix}.parent == 7'
            assert p.evaluate('(q)=>sduTest.analysisFilter(q)',q)
            assert p.evaluate('sduTest.view')==[frame]
            p.evaluate('sduTest.setModes(true,true)')
            ids=[x for x in p.evaluate('sduTest.rows') if str(x).startswith('sdu_')]
            assert ids==[f'sdu_{frame}_0'],ids
            p.locator(f'#grid tr[recid="{ids[0]}"] td.w2ui-grid-data[col="1"]').first.click()
            p.wait_for_function("sduTest.detailGroups.some(x=>x.startsWith('SDU ·'))")
            assert p.evaluate('sduTest.ranges')
            p.evaluate('sduTest.setModes(false,false)')
            actual=p.evaluate('sduTest.view')
            flat=p.evaluate('(prefix)=>sduTest.packets.map(p=>({frame:p.id,id:p.f[prefix+".id"],value:p.f[prefix+".value"],parent:p.f[prefix+".parent"]}))',prefix)
            print('Legacy mode:',prefix,'expected',[bad,frame],'actual',actual,'fields',flat,flush=True)
            assert actual==[bad,frame],(prefix,actual,flat)
            p.evaluate('sduTest.setModes(true,false)')
            assert p.evaluate('sduTest.view')==[frame]
        # RC131: a real TRDP UDP frame and two plugin SDUs. The native
        # protocol headers must remain visible on the selected child row.
        demo=(root/'examples/topology-demo.pcap').read_bytes();at=24;frame=None
        while at+16<=len(demo):
            n=struct.unpack_from('<I',demo,at+8)[0];f=demo[at+16:at+16+n];at+=16+n
            if len(f)>=87 and f[12:14]==b'\x08\x00' and f[14]==0x45 and f[23]==17 and 17224 in struct.unpack_from('!HH',f,34):
                frame=bytearray(f);break
        assert frame is not None
        frame[82:87]=bytes([7,1,11,2,99])
        capture=demo[:24]+struct.pack('<IIII',1700000052,0,len(frame),len(frame))+frame
        code=b"register({id:'trdpsdu',transport:'udp',ports:[17224],sdus:true,workerSafe:true,fields:['id','value','parent'],decode(v,e,m,t){const o=t.addSDU('Container',40,5);o.add(2,v.getUint8(40),40,1);for(let i=0;i<2;i++){const c=o.addSDU('Item '+i,41+2*i,2);c.add(0,v.getUint8(41+2*i),41+2*i,1);c.add(1,v.getUint8(42+2*i),42+2*i,1)}return true}})"
        p.locator('#settings').evaluate('(e)=>e.click()');p.locator('[data-tab="plugins"]').click()
        p.locator('#jsInput').set_input_files({'name':'trdp-sdu-context.js','mimeType':'text/javascript','buffer':code})
        p.wait_for_function("!sduTest.busy&&sduTest.plugins.some(x=>x.name==='trdp-sdu-context.js')")
        p.locator('#pluginList .pluginRow').filter(has_text='trdp-sdu-context.js').locator('input').check()
        p.wait_for_function('!sduTest.busy');p.evaluate('document.getElementById("settingsDialog").close()')
        p.locator('#captureInput').set_input_files({'name':'trdp-sdu-context.pcap','mimeType':'application/octet-stream','buffer':capture})
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!sduTest.busy&&sduTest.packets.length===1')
        p.evaluate('sduTest.setModes(true,true)')
        assert p.evaluate('(q)=>sduTest.analysisFilter(q)','trdp && frame.type == "sdu" && js.trdpsdu.id == 1')
        assert p.evaluate('sduTest.rows')==['sdu_1_0'],p.evaluate('sduTest.rows')
        p.locator('#grid tr[recid="sdu_1_0"] td.w2ui-grid-data[col="1"]').first.click()
        p.wait_for_function("sduTest.detailGroups.includes('TRDP PD')&&sduTest.detailGroups.some(x=>x.startsWith('SDU ·'))")
        fields=p.evaluate('sduTest.detailFields')
        assert any(f['key']=='trdp.comid' and f['off']==50 and f['len']==4 for f in fields),fields
        assert [f['value'] for f in fields if f['key']=='js.trdpsdu.value']==[11],fields
        assert p.evaluate("sduTest.detailGroups.includes('UDP')&&sduTest.detailGroups.includes('IPv4')")
        print('PASS RC131 native TRDP header and exact byte range on selected SDU, sibling value excluded',flush=True)
        assert not errors,errors
        print('PASS RC107 real W2UI: JavaScript + Lua plugin SDUs, inherited fields, scoped/legacy filters and virtual row detail/hex selection')
    finally:b.close()
