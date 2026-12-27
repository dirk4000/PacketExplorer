"""Actual W2UI, synthetic capture, explicit Apply interaction timing.
Timing measures app handler to grid return / foreground frame opportunity,
not physical display latency. No performance threshold is asserted.
"""
import argparse,json,struct,tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);a.add_argument('--count',type=int,default=100000);args=a.parse_args()
assert args.count>0 and args.count%2==0
js=args.assets/'w2ui-2.0.es6.min.js';css=args.assets/'w2ui-2.0.min.css'
assert js.is_file() and css.is_file() and b'w2ui 2.0.0' in js.read_bytes()[:2048].lower()
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>','\nwindow.filterSmoke={get packets(){return packets.length},get busy(){return busy},get view(){return view.length},get stats(){return perfStats},get query(){return activeFilter}};\n</script></body></html>')
with tempfile.TemporaryDirectory() as td,sync_playwright() as pw:
    path=Path(td)/'filter.pcap'
    frame=bytearray(42);frame[12:14]=b'\x08\x00';frame[14]=0x45
    frame[16:18]=b'\x00\x1c';frame[22:24]=b'\x40\x11';frame[26:34]=bytes([10,0,0,1,10,0,0,2])
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(args.count):
            struct.pack_into('!HHHH',frame,34,40000,32000+i%2,8,0)
            f.write(struct.pack('<IIII',1780000000+i//10000,i%10000*100,42,42));f.write(frame)
    b=pw.chromium.launch(args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1360,'height':800});p.set_default_timeout(120000)
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=js,content_type='text/javascript') if r.request.url.endswith('.js') else r.fulfill(path=css,content_type='text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.filterSmoke')
        p.locator('#captureInput').set_input_files(str(path))
        p.wait_for_function('!document.getElementById("scopeLoad").disabled');p.locator('#scopeLoad').click()
        p.wait_for_function(f'!filterSmoke.busy&&filterSmoke.packets==={args.count}',timeout=180000)
        p.locator('#grid tr[recid]:visible, #grid tr[id*="_rec_"]:visible').first.wait_for()
        rows=[]
        for i in range(6):
            query=f'frame.len >= 42 && udp.dstport == {32000+i%2}'
            p.evaluate('window.priorSample=filterSmoke.stats.filterInteraction');p.locator('#filter').fill(query);p.locator('#apply').click()
            p.wait_for_function('(q)=>filterSmoke.query===q&&!!filterSmoke.stats.filterInteraction&&filterSmoke.stats.filterInteraction!==window.priorSample&&filterSmoke.stats.filterInteraction.frameState!=="pending"',arg=query,timeout=120000)
            assert p.evaluate('filterSmoke.view')==args.count//2
            data=p.evaluate('JSON.parse(JSON.stringify({interaction:filterSmoke.stats.filterInteraction,filter:filterSmoke.stats.filter}))')
            assert data['interaction']['gridReturnMs']>=data['interaction']['queueMs'],data
            rows.append({'query':query,**data})
            print(json.dumps(rows[-1]),flush=True)
        assert not errors,errors
        print(f'PASS actual W2UI {args.count} synthetic packets, six Apply timings; not physical display latency',flush=True)
    finally:b.close()
