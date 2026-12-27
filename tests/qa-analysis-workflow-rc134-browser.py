"""Actual W2UI: append, exact physical filter identities, annotations, navigation,
filtered and all-packet downloads, independent PCAPNG byte parser and reimport."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright
import argparse, json, struct
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.qa134={
 setup(){decodeSettings.preview=false;config.messageRows=false;config.sduRows=false},
 direct(append){directSelection=true;appendSelection=append},
 get state(){return {busy,n:packets.length,captures:captures.length,rows:grid.records.map(r=>r.recid),view:view.map(p=>p.id),faults:detailDiagnostics.count,selected:psSelectionRecordId(selected,selectedMessage,selectedSduIndex)}},
 filter:analysisFilter,
 annotate:(id,value)=>changeAnnotation(packets[id-1],'comment',value),
 get comments(){return packets.map(p=>p.f['frame.comment']||'')},
 openExport:openPacketExport
};
</script></body></html>""")
# Independent block reader for the little-endian fixture and exported PCAPNG.
def epbs(data):
    pos=0;out=[]
    while pos<len(data):
        kind,n=struct.unpack_from('<II',data,pos)
        assert n>=12 and n%4==0 and pos+n<=len(data)
        assert struct.unpack_from('<I',data,pos+n-4)[0]==n
        if kind==0x0a0d0d0a: assert struct.unpack_from('<I',data,pos+8)[0]==0x1a2b3c4d
        if kind==6:
            _,hi,lo,cap,wire=struct.unpack_from('<IIIII',data,pos+8)
            payload=data[pos+28:pos+28+cap];assert len(payload)==cap
            out.append((hi,lo,wire,payload))
        pos+=n
    return out
fixture=root/'tests/fixtures/standard-headers.pcapng'
expected=epbs(fixture.read_bytes());assert len(expected)==9
with TemporaryDirectory() as td,sync_playwright() as pw:
    td=Path(td);second=td/'second.pcapng';second.write_bytes(fixture.read_bytes())
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(accept_downloads=True,viewport={'width':1440,'height':900})
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.qa134');p.evaluate('qa134.setup()')
        def load(path,append,n,captures):
            p.evaluate('(a)=>qa134.direct(a)',append);p.locator('#captureInput').set_input_files(str(path))
            p.wait_for_function('(x)=>!qa134.state.busy&&qa134.state.n===x[0]&&qa134.state.captures===x[1]',arg=[n,captures],timeout=60000)
        def filt(query,ids):
            assert p.evaluate('(q)=>qa134.filter(q)',query),query
            state=p.evaluate('qa134.state')
            assert state['view']==ids,(query,state['view'],ids)
            assert state['rows']==ids,(query,state['rows'],ids)
        load(fixture,False,9,1);filt('frame.interface_name == "eth1"',[6,7,8])
        load(second,True,18,2);filt('frame.interface_name == "eth1"',[6,7,8,15,16,17])
        filt('frame.number in {2, 8, 11, 17}',[2,8,11,17])
        comment='QA export Äβ🚆';p.evaluate('(v)=>qa134.annotate(8,v)',comment);filt('comment contains "QA export"',[8])
        filt('frame.number in {2, 8, 11, 17}',[2,8,11,17])
        p.locator('#gotoFrame').click();p.locator('#gotoFrameNumber').fill('11');p.locator('#gotoFrameSubmit').click()
        p.wait_for_function('qa134.state.selected===11')
        def export(scope,name):
            p.evaluate('qa134.openExport()');p.locator('#pxScope').select_option(scope)
            p.locator('#pxDirect').evaluate('(e)=>e.checked=false')
            with p.expect_download(timeout=60000) as info:p.locator('#pxStart').click()
            file=td/name;info.value.save_as(file)
            p.wait_for_function('!qa134.state.busy');assert p.locator('#pxError').inner_text()==''
            p.locator('#pxCancel').click();return file
        subset=export('view','subset.pcapng');allfile=export('all','all.pcapng')
        assert epbs(subset.read_bytes())==[expected[i] for i in [1,7,1,7]]
        assert epbs(allfile.read_bytes())==expected*2
        # Reset committed filter before reimport; user annotations and raw order survive.
        filt('',list(range(1,19)));load(subset,False,4,1)
        filt('comment contains "QA export"',[2]);assert p.evaluate('qa134.comments')[1]==comment
        filt('',[1,2,3,4]);assert not errors,errors;assert p.evaluate('qa134.state.faults')==0
        print('PASS QA analysis workflow '+json.dumps({'imports':3,'appendedFrames':18,'filterChecks':8,'filteredExportFrames':4,'fullExportFrames':18,'reimportedFrames':4,'annotationPreserved':True,'navigation':True,'faults':0}),flush=True)
    finally:b.close()
