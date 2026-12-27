import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>module.slice(module.indexOf(a),module.indexOf(b,module.indexOf(a)+1));
const buf=Uint8Array.from(fs.readFileSync(new URL('./fixtures/continuous-trdp.pcap',import.meta.url))).buffer,m=[...parseCapture(buf)][0],p={...m,...decode(buf,m,true),id:1};
const get=(rows,key)=>{const x=rows.find(x=>x.key===key);assert(x,key);return x};
const check=(x,off,len)=>{assert.equal(x.off,off,x.key);assert.equal(x.len,len,x.key)};
const base=p.payload+40,header=p.groups.find(g=>g.name==='TRDP PD').fields;
check(get(header,'trdp.comid'),p.payload+8,4);
check(get(header,'trdp.dataset_bytes'),base,13);
const elem=(n,count,key,scale=1)=>({n,count,key,scale,offset:0});
const xmlProject={telegrams:new Map([[1001,{id:1,dataset:'test',name:'test',layout:[elem(10,1,'trdp.data.c1001.seq'),elem(10,1,'trdp.data.c1001.id'),elem(9,1,'trdp.data.c1001.speed',.1),elem(8,3,'trdp.data.c1001.arr')]}]])};
const x=decodeXmlData(xmlProject,p,buf,true),key='trdp.data.c1001.';
check(get(x,key+'speed'),base+8,2);assert.equal(get(x,key+'speed').v,10);
check(get(x,key+'speed.raw'),base+8,2);assert.equal(get(x,key+'speed.raw').v,100);
check(get(x,key+'arr[0]'),base+10,1);check(get(x,key+'arr[2]'),base+12,1);
assert(!decodeXmlData(xmlProject,p,buf).some(x=>x.key.endsWith('[0]')),'indexed detail only');
assert(!decodeXmlData(xmlProject,{...p,payloadEnd:p.payloadEnd-1},buf,true).some(x=>x.key.startsWith(key)));
const data=new Uint8Array(buf,p.off+p.payload,p.payloadEnd-p.payload),extra=Object.fromEntries(x.map(x=>[x.key,x.v]));
const result=await new Function('xmlProject','p','data','extra',`return (async()=>{const luaFields=new Map(),luaIR=null,jsProject={active:new Map()},psJsRoute=()=>null,packets=[p];
${grab('function psReconstructedUdpApp(','function publishMessage(')}
${grab('async function unifiedDetailItems(','async function showUnifiedTree(')}
const app=psReconstructedUdpApp(p,extra);const row={kind:'IP Datagram',frame:1,transport:p,app,fields:p.f};
return {app,items:await unifiedDetailItems(row,data),modbus:await unifiedDetailItems({kind:'TCP PDU',protocol:'MODBUS',dir:0,stream:{a:'x:40000',packets:[{src:'x',dst:'y',sp:40000,dp:502}]}},Uint8Array.from([0,1,0,0,0,6,1,3,0,16,0,2]))}
})()`)(xmlProject,p,data,extra);
assert.equal(result.app.protocol,'TRDP PD');
check(get(result.items,key+'speed'),48,2);check(get(result.items,key+'arr[2]'),52,1);
check(get(result.modbus,'modbus.reference_num'),8,2);check(get(result.modbus,'modbus.word_cnt'),10,2);
const md=new Uint8Array(119),dv=new DataView(md.buffer);dv.setUint16(4,0x100);dv.setUint16(6,0x4d6e);dv.setUint32(20,3);
const mdFields=[];extendedApplication(md,dv,17225,17225,'UDP',(key,v,off,len)=>mdFields.push({key,v,off,len}),()=>{});
check(get(mdFields,'trdp.md.session_id'),28,16);
console.log('PASS production TRDP PD raw dataset, XML scaled/raw/array, truncated dataset, reconstructed TRDP detail offsets, MD header and native Modbus reconstructed fields');
