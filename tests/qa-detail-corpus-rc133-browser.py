"""Real W2UI corpus acceptance: import every shipped capture, select native and
representative reconstructed rows, verify lower-left Protocol Fields and caught
errors. Uses only synthetic repository captures; no mock grid."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from zipfile import ZipFile
from tempfile import TemporaryDirectory
import argparse,json
root=Path(__file__).resolve().parents[1]
a=argparse.ArgumentParser();a.add_argument('--assets',type=Path,required=True);args=a.parse_args()
baseline=json.loads((root/'tests/qa-capture-baseline-rc133.json').read_text())
source=(root/'index.html').read_text(encoding='utf-8').replace('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/','http://localhost/w2ui/')
source=source.replace('</script></body></html>',"""
window.qa133={
 setup(){decodeSettings.preview=false;config.messageRows=true;config.sduRows=true;config.showReassemblyDetails=true},
 direct(){directSelection=true;appendSelection=false},
 get state(){return {busy,captures:captures.map(c=>({name:c.name,count:c.count})),packets:packets.length,faults:detailDiagnostics.count,last:detailDiagnostics.last}},
 async verify(){
  const fail=(msg)=>{throw Error(msg)},chosen=new Map(),messageCases=new Map(),scopeCases=new Map();let physical=0,virtual=0,sdus=0,searches=0;
  for(const p of packets){const key=p.file+'|'+p.proto;if(!chosen.has(key))chosen.set(key,p)}
  const check=label=>{if(detailDiagnostics.count)fail(label+' caught '+JSON.stringify(detailDiagnostics.last));if(!$('detailEmpty').hidden||!detailGrid.records.length||!$('hex').psBytes)fail(label+' empty Protocol Fields/hex')};
  for(const p of chosen.values()){
   const {buf,packet}=await packetBuffer(captures[p.file],p),expected=decode(buf,packet,true);
   $('detailSearch').value='';detailClosed.clear();await selectPacket(p.id);check('frame '+p.id);
   for(const g of expected.groups)if(g.fields.length&&!detailGrid.records.some(row=>row.kind==='layer'&&row.layer===g.name))fail('frame '+p.id+' missing '+g.name);
   const fields=detailGrid.records.filter(row=>row.kind==='field'&&typeof row.rawKey==='string'&&/^[a-z][a-z0-9._]+$/i.test(row.rawKey)&&!row.rawKey.startsWith('frame.'));
   if(fields.length){const key=fields.at(-1).rawKey;$('detailSearch').value=key;renderDetails();if(!detailGrid.records.some(row=>row.rawKey===key))fail('frame '+p.id+' detail search '+key);await new Promise(resolve=>requestAnimationFrame(resolve));if(!$('tree').innerText.includes(key))fail('frame '+p.id+' W2UI did not render '+key);searches++;$('detailSearch').value='';renderDetails()}
   physical++;
  }
  for(const r of unifiedRows){if(!psIsApplicationMessage(r))continue;const key=r.kind+'|'+r.protocol;if(!messageCases.has(key))messageCases.set(key,r);if(!scopeCases.has(key)&&psMessageSdus(r).length)scopeCases.set(key,r)}
  for(const r of messageCases.values()){
   await selectApplicationMessage(r.id);check('message '+r.id+' '+r.kind);if(!detailGroups.some(g=>g.name.startsWith('Application ·')))fail('no application layer for '+r.id);virtual++;
  }
  for(const r of scopeCases.values()){await selectApplicationMessage(r.id,0);check('message SDU '+r.id);if(!detailGroups.some(g=>g.name.startsWith('SDU ·')))fail('no SDU layer for '+r.id);sdus++}
  return {physical,virtual,sdus,searches,faults:detailDiagnostics.count};
 }
};
</script></body></html>""")
with TemporaryDirectory() as td,sync_playwright() as pw:
    paths=[];expected={}
    for i,(name,meta) in enumerate(baseline.items()):
        if '!' in name:
            archive,member=name.split('!',1)
            with ZipFile(root/archive) as z:data=z.read(member)
            basename=Path(member).name
        else:data=(root/name).read_bytes();basename=Path(name).name
        out=Path(td)/f'{i:03d}-{basename}';out.write_bytes(data);paths.append(out);expected[out.name]=meta['count']
    b=pw.chromium.launch(**({'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}),args=['--no-sandbox','--disable-dev-shm-usage'])
    try:
        p=b.new_page(viewport={'width':1440,'height':900});p.set_default_timeout(30000)
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)));p.on('dialog',lambda d:d.accept())
        p.route('http://localhost/w2ui/**',lambda r:r.fulfill(path=args.assets/('w2ui-2.0.es6.min.js' if r.request.url.endswith('.js') else 'w2ui-2.0.min.css'),content_type='text/javascript' if r.request.url.endswith('.js') else 'text/css'))
        p.route('http://localhost/',lambda r:r.fulfill(body=source,content_type='text/html'))
        p.route('https://**',lambda r:r.abort())
        p.goto('http://localhost/');p.wait_for_function('window.qa133');p.evaluate('qa133.setup()')
        totals={'captures':0,'decodedFrames':0,'physical':0,'virtual':0,'sdus':0,'searches':0,'faults':0}
        # Batches keep full reassembly state independent and limit peak memory.
        for start in range(0,len(paths),16):
            batch=paths[start:start+16];want={f.name:expected[f.name] for f in batch}
            p.evaluate('qa133.direct()');p.locator('#captureInput').set_input_files([str(f) for f in batch])
            p.wait_for_function("(want)=>{const s=qa133.state;return !s.busy&&s.captures.length===Object.keys(want).length&&s.captures.every(c=>want[c.name]===c.count)&&s.packets===Object.values(want).reduce((a,b)=>a+b,0)}",arg=want,timeout=120000)
            stats=p.evaluate('qa133.verify()')
            assert stats['physical']>=len(batch) and stats['faults']==0,stats
            totals['captures']+=len(batch);totals['decodedFrames']+=sum(want.values())
            for key in ('physical','virtual','sdus','searches'):totals[key]+=stats[key]
            print('PASS real W2UI batch',start//16+1,stats,flush=True)
        assert not errors,errors
        assert totals['captures']==len(baseline) and totals['decodedFrames']==sum(x['count'] for x in baseline.values())
        assert totals['virtual']>0 and totals['sdus']>0 and totals['searches']>0,totals
        print('PASS QA real W2UI '+json.dumps(totals,sort_keys=True),flush=True)
    finally:b.close()
