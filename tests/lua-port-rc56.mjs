import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore']) vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const dir=new URL('../examples/tvb-bytes/',import.meta.url),file='tvb-bytes.lua',source=fs.readFileSync(new URL(file,dir),'utf8');
function project(code,name='test.lua'){
 const migration=psLuaToJs(code,name);assert.equal(migration.complete,true,JSON.stringify(migration.issues));
 const ir=psLuaCompile([{name,code}]),js=psJsProject([{name:name.replace(/\.lua$/,'.js'),code:migration.code}]);
 assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
 return {migration,ir,js,route:psJsRoute(js,'udp',32456,40100)};
}
const demo=project(source,file);
assert.equal(demo.migration.code,fs.readFileSync(new URL('tvb-bytes.js',dir),'utf8'));
assert.match(demo.migration.code,/meta.setColumn\("protocol", "TVBHEX"\)/);
assert.match(demo.migration.code,/psPortHex\(tvb\)/);
const src=body=>`local p=Proto('tvbhex','TVB hex example')
local f=ProtoField.string(string.lower(p.name)..'.value','Value')
p.fields={f}
function p.dissector(tvb,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32456,p)`;
const cases=[
 ['full', 'tree:add(f,tvb:bytes():tohex())', a=>Buffer.from(a).toString('hex').toUpperCase()],
 ['alias','tree:add(f,tvb:bytes():toHex())',a=>Buffer.from(a).toString('hex').toUpperCase()],
 ['lower','tree:add(f,tvb:bytes():tohex(true))',a=>Buffer.from(a).toString('hex')],
 ['literal separator','tree:add(f,tvb:bytes():tohex(false,"a%"))',a=>Array.from(a,x=>x.toString(16).toUpperCase().padStart(2,'0')).join('a%')],
 ['nil args','tree:add(f,tvb:bytes(nil,nil):tohex(nil,nil))',a=>Buffer.from(a).toString('hex').toUpperCase()],
 ['bytearray local','local b=tvb:bytes(); local c=b; tree:add(f,c:toHex(false,":"))',a=>Array.from(a,x=>x.toString(16).toUpperCase().padStart(2,'0')).join(':')],
 ['empty range','tree:add(f,tvb(0,0):bytes():tohex())',()=> ''],
 ['range optional','tree:add(f,tvb:bytes(0,-1):toHex(true,"_"))',a=>Array.from(a,x=>x.toString(16).padStart(2,'0')).join('_')],
 ['bytearray tostring','tree:add(f,tostring(tvb:bytes()))',a=>Buffer.from(a).toString('hex').toUpperCase()],
 ['raw','local b=tvb:bytes();tree:add(f,b:raw(0,-1))',a=>String.fromCharCode(...a)],
 ['bytearray len','local b=tvb:bytes();tree:add(f,tostring(b:len()))',a=>String(a.length)],
 ['proto description','tree:add(f,p.name .. ":" .. p.description)',()=> 'TVBHEX:TVB hex example'],
 ['truth semantics','tree:add(f,tvb:bytes():tohex(0))',a=>Buffer.from(a).toString('hex')],
 ['subTVB','local sub=tvb(0):tvb();tree:add(f,sub:bytes():tohex())',a=>Buffer.from(a).toString('hex').toUpperCase()],
 ['upper/lower name','local name=p.name; tree:add(f,name:lower())',()=> 'tvbhex']
];
let n=0;
function run(p,bytes,detail,proto='udp'){
 const m={id:1,proto,sp:32456,dp:40100,bytes,detail,stage:'packet'};
 const ir=p.ir.decode(m),fields={};
 const tree=p.route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,detail);
 assert.equal(ir.error,undefined);
 assert.equal(fields['js.tvbhex.status'],'decoded',JSON.stringify(fields));
 const map=Object.fromEntries(Object.entries(fields).filter(([k])=>!k.endsWith('.status')).map(([k,v])=>[k==='js._columns.protocol'?'protocol':k.slice(3),v]));
 assert.deepEqual(map,{...ir.values});
 if(detail)for(const [k,v] of Object.entries(map))if(k!=='protocol')assert.ok(tree.some(t=>t.key==='js.'+k&&t.value===v),k);
 return map;
}
for(const [name,body,expected] of cases){
 const p=project(src(body));
 for(const len of [0,1,2,3,7,32])for(const offset of [0,7])for(const detail of [false,true])for(const fill of [0,0x9a,0xff]){
  const store=new Uint8Array(offset+len+4).fill(0xff),bytes=store.subarray(offset,offset+len);
  for(let i=0;i<len;i++)bytes[i]=(fill+i*17)&255;
  const values=run(p,bytes,detail);assert.equal(values['tvbhex.value'],expected(bytes),name);n++;
 }
}
const data=Uint8Array.of(0,0xab,0xff,0x12);
const vals=run(demo,data,true);
assert.deepEqual(vals,{'protocol':'TVBHEX','tvbhex.all':'00ABFF12','tvbhex.alias':'00ABFF12','tvbhex.slice':'ABx%FF','tvbhex.lower':'ab:ff','tvbhex.name':'TVBHEX','tvbhex.description':'TVB hex example','tvbhex.length':4,'tvbhex.text':'ABFF','tvbhex.raw':'«ÿ'});
for(const body of ['tree:add(f,tvb:bytes(9,1):tohex())','tree:add(f,tvb:bytes():tohex(false,"12345678901234567"))','tree:add(f,tvb:bytes():tohex())']){
 const p=project(src(body)),bytes=new Uint8Array(body.includes('9,1')?3:body.includes('12345')?3:4097);
 const m={id:1,proto:'udp',sp:32456,dp:40100,bytes,detail:true,stage:'packet'},fields={};
 assert.ok(p.ir.decode(m).error);p.route.run(new DataView(bytes.buffer),m,'packet',(k,v)=>fields[k]=v,true);assert.equal(fields['js.tvbhex.status'],'error');
}
assert.equal(psLuaToJs(src('tree:add(f,tvb:bytes():tohex(false,123))')).complete,false);
assert.equal(psLuaToJs(src('p.name="other"')).complete,false);
console.log('PASS '+n+' Lua/JS comparisons, Tvb/Range bytes, both hex spellings, Proto properties, alias, bounds and case/separator semantics');
console.log('PASS exact generated example, protocol column and nine decoded fields');
const cap=fs.readFileSync(new URL('tvb-bytes.pcap',dir));let frame=0;
for(let pos=24;pos<cap.length;){
 const size=cap.readUInt32LE(pos+8),raw=Uint8Array.from(cap.subarray(pos+16,pos+16+size));pos+=16+size;frame++;
 const pkt=decode(raw.buffer,{off:0,cap:size,len:size,link:1,ts:1700000000+frame/1000}),bytes=raw.subarray(pkt.payload,pkt.payloadEnd);
 assert.equal(pkt.dp,32456);
 if(bytes.length>=3){const v=run(demo,bytes,true);assert.equal(v['tvbhex.all'],Buffer.from(bytes).toString('hex').toUpperCase());assert.equal(v['tvbhex.name'],'TVBHEX')}
 else {const m={id:frame,proto:'udp',sp:pkt.sp,dp:pkt.dp,bytes,detail:true,stage:'packet'},fields={};assert.deepEqual({...demo.ir.decode(m).values},{}); assert.equal(demo.route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,true),undefined);assert.equal(fields['js.tvbhex.status'],'rejected')}
}
assert.equal(frame,4);
console.log('PASS 4 actual UDP PCAP frames including rejection and exact Protocol Fields');
