"""Exact shipped TRDP Analysis Demo, actual W2UI packet click and Protocol Fields."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from zipfile import ZipFile
import argparse
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.trdpTest={get packets(){return packets},get busy(){return busy},get rows(){return detailGrid.records.map(r=>({layer:r.layer,key:r.rawKey,value:r.rawValue,off:r.off,len:r.len}))},get selected(){return selected},get packetRows(){return grid.records.map(r=>r.recid)},async modes(sdu,refs){config.sduRows=sdu;config.showReassemblyDetails=refs;config.messageRows=true;await applyFilter(false,false)},async xml(code){await changePlugins(()=>{plugins=[{id:'trdp-demo',name:'trdp-project.xml',kind:'xml',enabled:true,code}]})}};
</script></body></html>""")
with ZipFile(root/'examples/demo-bundle.zip') as z:
    demo=z.read('captures/PacketScope-TRDP-Analysis-Demo.pcap');xml=z.read('plugins/trdp-project.xml').decode()
with sync_playwright() as pw:
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1440,'height':900});p.set_default_timeout(20000)
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.trdpTest')
        p.evaluate('code=>trdpTest.xml(code)',xml)
        p.locator('#captureInput').set_input_files({'name':'PacketScope-TRDP-Analysis-Demo.pcap','mimeType':'application/octet-stream','buffer':demo})
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function('!trdpTest.busy&&trdpTest.packets.length>0')
        p.locator('#filter').fill('trdp');p.locator('#apply').click()
        p.wait_for_function("!trdpTest.busy&&document.getElementById('filter').className==='valid'&&trdpTest.packetRows.includes(1)")
        for sdu in [False,True]:
            for refs in [False,True]:
                p.evaluate('(x)=>trdpTest.modes(...x)',[sdu,refs])
                p.locator('#detailSearch').fill('')
                p.locator('#grid tr[recid="1"] td.w2ui-grid-data[col="1"]').first.click()
                p.wait_for_function("(refs)=>trdpTest.selected===1&&trdpTest.rows.some(r=>r.layer==='TRDP PD')&&trdpTest.rows.some(r=>r.key==='pdu.trdp.comid')===refs",arg=refs)
                fields=p.evaluate('trdpTest.rows')
                assert any(f.get('key')=='trdp.comid' and f.get('value')==1001 and f.get('off')==50 and f.get('len')==4 for f in fields),fields
                assert any(f.get('key')=='trdp.data.c1001.speed' and f.get('off')==90 and f.get('len')==2 for f in fields),fields
                assert any(f.get('key')=='pdu.trdp.comid' for f in fields)==refs,fields
                p.locator('#detailSearch').fill('trdp')
                p.wait_for_function("document.getElementById('tree').innerText.includes('trdp.comid')")
                assert 'TRDP PD' in p.locator('#tree').inner_text()
                assert p.locator('#detailEmpty').is_hidden()
        assert not errors,errors
        print('PASS RC132 actual W2UI: original TRDP demo, physical frame click, Protocol Fields live search, XML and exact byte ranges across SDU/reference settings')
    finally:b.close()
