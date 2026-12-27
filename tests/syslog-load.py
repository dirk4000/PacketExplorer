"""Synthetic 200 MB UDP syslog capture: actual decode workers, W2UI test double."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from tempfile import TemporaryDirectory
import struct,base64,json,time,argparse
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--html',type=Path,default=root/'index.html');a.add_argument('--count',type=int,default=200000);a.add_argument('--frame-size',type=int,default=984);a.add_argument('--fast',action='store_true');a.add_argument('--direct',action='store_true');args=a.parse_args()
mock=(root/'tests/browser.py').read_text(encoding='utf-8').split("mock='''",1)[1].split("'''",1)[0]
html=args.html.read_text(encoding='utf-8').replace('</script></body></html>', '''\nwindow.perfTest={get packets(){return packets},get view(){return view},get busy(){return busy},get stats(){return perfStats},setup(fast){decodeSettings.preview=false;decodeSettings.workers=2;if(fast)config.analysis.enabled=false}};\n</script></body></html>''').replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.min.css">','').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js','data:text/javascript;base64,'+base64.b64encode(mock.encode()).decode()).replace('<script id="core">','<script>Object.defineProperty(window,"localStorage",{value:{data:{},getItem(k){return this.data[k]??null},setItem(k,v){this.data[k]=String(v)}}});</script><script id="core">')
with TemporaryDirectory() as td,sync_playwright() as pw:
 f=Path(td)/'syslog.pcap';frame=bytearray(args.frame_size);frame[12:14]=b'\x08\x00';frame[14]=0x45;struct.pack_into('!H',frame,16,len(frame)-14);frame[22:24]=b'\x40\x11';frame[26:34]=bytes([10,0,0,1,10,0,0,2]);struct.pack_into('!HHHH',frame,34,40000,514,len(frame)-34,0);msg=b'<134>1 2026-12-14T20:00:00Z host app - - - '+b'x'*950;frame[42:]=msg[:len(frame)-42]
 with f.open('wb') as out:
  out.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i in range(args.count):out.write(struct.pack('<IIII',1780000000+i//10000,i%10000*100,len(frame),len(frame)));out.write(frame)
 b=pw.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox','--disable-dev-shm-usage']);p=b.new_page();p.route('https://**',lambda r:r.abort());errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.set_content(html,wait_until='commit');p.wait_for_function('window.perfTest');p.evaluate('(x)=>perfTest.setup(x)',args.fast)
 t=time.monotonic()
 if args.direct:
  with p.expect_file_chooser() as fc:p.locator('#openDirect').evaluate('(e)=>e.click()')
  fc.value.set_files(str(f));scan=0
 else:
  p.locator('#captureInput').set_input_files(str(f));p.wait_for_function('!document.getElementById("scopeLoad").disabled',timeout=120000);scan=time.monotonic()-t;p.locator('#scopeLoad').click()
 p.wait_for_function(f'!perfTest.busy && perfTest.packets.length==={args.count} && perfTest.view.length==={args.count}',timeout=120000)
 elapsed=time.monotonic()-t;data=p.evaluate('JSON.parse(JSON.stringify(perfTest.stats))');assert not errors,errors;assert p.evaluate('perfTest.packets.every(p=>p.f["udp.dstport"]===514 && p.f["data.len"]==='+str(args.frame_size-42)+')');print(json.dumps({'bytes':f.stat().st_size,'packets':args.count,'fast':args.fast,'direct':args.direct,'elapsed_s':round(elapsed,3),'prescan_s':round(scan,3),'load':data['load'],'filter':data['filter'],'analysis':data['analysis'],'errors':errors}));b.close()
