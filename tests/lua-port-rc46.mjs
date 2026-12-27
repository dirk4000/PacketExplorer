import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const fixture=n=>fs.readFileSync(new URL('../examples/integration/'+n,import.meta.url));
const src=fixture('syslog-text.lua').toString();
const r=psLuaToJs(src,'syslog-text.lua');assert.equal(r.complete,true,JSON.stringify(r.issues));assert.match(r.code,/message_item\)\?\.setGenerated/);assert.match(r.code,/columns: true/);assert.doesNotMatch(r.code,/TODO Lua line/);
fs.writeFileSync(new URL('../examples/integration/syslog-text.js',import.meta.url),r.code);
const project=psJsProject([{name:'syslog-text.js',code:r.code}]);assert.equal(project.issues.size,0,JSON.stringify([...project.issues]));
const ir=psLuaCompile([{name:'syslog-text.lua',code:src}],{packetBudget:262144});
const norm=items=>items.map(x=>({text:x.text,depth:x.depth,off:x.off,len:x.len,key:x.key?.replace(/^js\./,'')??null,value:x.value??null,generated:!!x.generated}));
const resultFor=(p,bytes,sp,dp,detail=true)=>{const vals={};const route=psJsRoute(p,'udp',sp,dp);const tree=route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),{id:1,sp,dp},'packet',(k,x)=>{vals[k==='js._columns.info'?'info':k==='js._columns.protocol'?'protocol':k.slice(3)]=x},detail);return {vals,tree};};
let cases=0,nodes=0;
function compare(bytes,sp,dp){const expected=ir.decode({id:1,proto:'udp',sp,dp,bytes,detail:true});assert.equal(expected.error,undefined);const {vals,tree}=resultFor(project,bytes,sp,dp);assert.notEqual(vals['syslog9999.status'],'error',JSON.stringify(vals));delete vals['syslog9999.status'];assert.deepEqual(Object.fromEntries(Object.entries(vals).map(([k,v])=>[k,Array.isArray(v)?v.at(-1):v])),{...expected.values});assert.deepEqual(norm(tree??[]),norm(expected.details??[]));const bulk=resultFor(project,bytes,sp,dp,false);delete bulk.vals['syslog9999.status'];assert.deepEqual(bulk.vals,vals);assert.equal(bulk.tree,undefined);nodes+=tree?.length??0;cases++;return vals;}
const capture=fixture('syslog-text.pcap');const actual=[];
for(let pos=24;pos<capture.length;){const n=capture.readUInt32LE(pos+8),frame=capture.subarray(pos+16,pos+16+n);actual.push(compare(frame.subarray(42),frame.readUInt16BE(34),frame.readUInt16BE(36)));pos+=16+n;}
const first=actual[0];assert.equal(first['syslog9999.message'],'INFO    device= motor  ; temp= 42 ; state= ready\r\n');assert.equal(first.info,'INFO    device= motor  ; temp= 42 ; state= ready  ');assert.deepEqual(first['syslog9999.key'],['device','temp','state']);assert.deepEqual(first['syslog9999.value'],['motor','42','ready']);assert.equal(first['syslog9999.tabs'],1);assert.equal(first['syslog9999.attr_count'],3);
assert.equal(actual[1]['syslog9999.value'][1],'');assert.equal(actual[3]['syslog9999.attr_count'],0);assert.deepEqual(actual[4]['syslog9999.value'],['ÿ\x80','x\0y']);assert.equal(actual[5].info.length,120);assert.deepEqual(actual[6]['syslog9999.value'],['A','B','C']);assert.deepEqual(actual[7],{});
for(let i=0;i<100;i++){const bytes=Buffer.from('key'+i+'=  value\t'+i+' ; flag= ; code=  '+(i*7)+'\r\n','latin1');compare(bytes,42000,9999);compare(bytes,9999,42000);}
const raw=capture.buffer.slice(capture.byteOffset,capture.byteOffset+capture.byteLength),meta=[];
for(let pos=24;pos<capture.length;){const n=capture.readUInt32LE(pos+8);meta.push({off:pos+16,cap:n,len:n,link:1,ts:1700000050+meta.length,frame:meta.length+1});pos+=16+n;}
const entry={name:'syslog-text.js',code:r.code},worker=psJsWorkerDecoder(psJsWorkerPlan(project,[entry]),raw),{result}=decodeColumnBatch(raw,meta,worker.decode),stores=newPacketStores();appendColumnBlocks(stores.fields,importColumns(result.fields),0,meta.length);
for(let i=0;i<meta.length;i++){const fields=stores.fields.ref(i);for(const [k,v] of Object.entries(actual[i]))assert.deepEqual(fields[k==='info'?'js._columns.info':k==='protocol'?'js._columns.protocol':'js.'+k],v,'bulk frame '+(i+1)+' '+k);}
assert.equal(worker.count,meta.length);
for(const [q,expected] of [['js.syslog9999.attr_count == 3',[1,7]],['js.syslog9999.value == "motor"',[1]],['js.syslog9999.value == "ready"',[1]]]){const filter=compileFilter(q,project.catalog);assert.deepEqual(meta.filter((m,i)=>filter(stores.fields.ref(i))).map(m=>m.frame),expected,q);}
const plugin=body=>`local p=Proto('strport','String port')
local f=ProtoField.string('strport.value','Value')
p.fields={f}
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(9999,p)`;
const examples=[
 ['tree:add(f, ("abcdef"):sub(2,-2))','bcde'],
 ['tree:add(f, string.sub("abcdef",-50,3))','abc'],
 ['tree:add(f, string.sub("abcdef",0,0))',''],
 ['tree:add(f, string.sub("abcdef",8))',''],
 ['tree:add(f, ("a\u005c\u005ctb"):gsub("\u005c\u005ct"," "))','a b'],
 ['local s,n=string.gsub("a1 b2","(%a)(%d)","%2%1"); tree:add(f,s..":"..n)','1a 2b:2'],
 ['local s,n=("abc"):gsub("","-"); tree:add(f,s..":"..n)','-a-b-c-:4'],
 ['tree:add(f, ("abc"):gsub(".","%0%0",2))','aabbc'],
 ['tree:add(f, ("a"):gsub("a","%%"))','%'],
 ['tree:add(f, ("a1b2b"):match("a.-b") or "")','a1b'],
 ['tree:add(f, ("abc"):match("%d+") or "missing")','missing'],
 ['tree:add(f, tostring(string.find("a.b",".",1,true) or 0))','2'],
 ['tree:add(f, tostring(string.find("abc","^b",2) or 0))','2'],
 ['local a,b,c=string.match("ab12","(%a+)(()(%d+))"); tree:add(f,(a or "")..":"..(b or "")..":"..(c or 0))','ab:12:3'],
 ['local t=""; for pos, k in ("ab12"):gmatch("()(%d)") do t=t..pos..k end; tree:add(f,t)','3142'],
 ['local t=""; for k in string.gmatch("a b","%w+") do t=t..k end; tree:add(f,t)','ab'],
 ['tree:add(f, ("aB"):upper():lower())','ab'],
 ['tree:add(f, tostring(("abc"):len()))','3'],
];
let semantics=0;
for(const [body,want] of examples){const code=plugin(body),translated=psLuaToJs(code);assert.equal(translated.complete,true,body+' '+JSON.stringify(translated.issues));const p=psJsProject([{name:'test.js',code:translated.code}]);assert.equal(p.issues.size,0);const {vals}=resultFor(p,new Uint8Array([0]),42000,9999);const l=psLuaCompile([{name:'test.lua',code}]).decode({id:1,proto:'udp',sp:42000,dp:9999,bytes:new Uint8Array([0])});assert.equal(l.error,undefined,body);assert.equal(l.values['strport.value'],want,body);assert.equal(vals['strport.value'],want,body+JSON.stringify(vals));semantics++;}
for(const [body,expected] of [
 ['tree:add(f, ("a"):mystery())',/Unsupported method mystery on string/],
 ['tree:add(f, ("abc"):gsub(".",function(x) return x end))',/Unsupported expression fn/],
 ['local ptn=buf():raw(); for a in ("abc"):gmatch(ptn) do tree:add(f,a) end',/static Lua pattern/]
]){const r=psLuaToJs(plugin(body));assert.equal(r.complete,false);assert.ok(r.issues.some(i=>expected.test(i.message)),JSON.stringify(r.issues));assert.match(r.code,/Incomplete Lua migration/);}
for(const [body,expected] of [
 ['tree:add(f, ("abc"):gsub(".","%9"))',/replacement capture/],
 ['tree:add(f, buf():raw():gsub("a*a*a*a*a*b","x"))',/budget/],
]){const r=psLuaToJs(plugin(body));assert.equal(r.complete,true,JSON.stringify(r.issues));const p=psJsProject([{name:'test.js',code:r.code}]);const {vals}=resultFor(p,Buffer.from('a'.repeat(100)),42000,9999);assert.equal(vals['strport.status'],'error');assert.match(vals['strport.error'],expected);}
fs.writeFileSync(new URL('results/rc46-syslog-text.json',import.meta.url),JSON.stringify({cases,nodes,semantics,pcap:actual},null,2)+'\n');
console.log('PASS',cases,'Lua/JS packet comparisons,',nodes,'tree nodes,',semantics,'golden string results, 8 PCAP worker frames, 3 display filters, 3 unsupported guards and 2 runtime errors');
