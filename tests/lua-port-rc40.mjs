import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const read=name=>fs.readFileSync(new URL('../examples/plugins/'+name,import.meta.url),'utf8');
const defs=[['compat-generated',32007],['compat-gmatch',32006],['compat-simple',17777],['diagnostics-9999',9999],['enum-mapping',32008],['field-array',32002],['field-ipairs',32002],['field-pairs',32004],['field-table',32005],['field-while-repeat',32003],['samples-loop',32001]];
const extra=`local function fieldname(s) return 'helper.' .. s end
local p=Proto('helper','Helper example')
local fields={}
local names={'a','b'}
if #names == 2 then
 for i,name in ipairs(names) do fields[i]=ProtoField.uint16(fieldname(name),name) end
end
p.fields=fields
local function sum(buf,off)
 local n=buf(off,2):uint()
 if n < 100 then return n+1 end
 return n
end
function p.dissector(buf,pinfo,tree)
 if buf:len()<4 then return end
 local function twice(n) return n*2 end
 local function values(buf) return buf(0,2):uint(),buf(2,2):uint() end
 local a,b=values(buf)
 a,b=b,a
 tree:add(fields[1],nil,twice(sum(buf,0))+a)
 tree:add(fields[2],nil,b)
end
DissectorTable.get('udp.port'):add(32080,p)`;
let cases=0,errors=0;const rows=[];
function test(name,port,code){const r=psLuaToJs(code,name+'.lua');assert.equal(r.complete,true,JSON.stringify(r.issues));const js=psJsProject([{name:name+'.js',code:r.code}]);assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));const lua=psLuaCompile([{name:name+'.lua',code}],{packetBudget:262144});let ncases=0,nerrors=0;
 const input=[];
 for(let i=0;i<256;i++){const bytes=new Uint8Array(64);for(let n=0;n<bytes.length;n++)bytes[n]=(i+n*7)%256; if(name==='samples-loop')bytes[0]=i%32;input.push(bytes)}
 for(let n=0;n<15;n++)input.push(Uint8Array.from({length:n},(_,i)=>i));
 input.push(new TextEncoder().encode('a\t\tb\t'),new TextEncoder().encode('ERR'),new TextEncoder().encode(''),new TextEncoder().encode('a\r\nb'));
 for(const bytes of input)for(const [sp,dp] of [[port,44444],[44444,port]]){const m={id:1,proto:'udp',sp,dp,bytes};const expected=lua.decode(m);const result={};let status;psJsRoute(js,'udp',sp,dp).run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,x)=>{if(k.endsWith('.status'))status=x;else if(!k.endsWith('.error'))result[k==='js._columns.info'?'info':k==='js._columns.protocol'?'protocol':k.slice(3)]=x});if(expected.error){assert.equal(status,'error',name+' error mismatch '+bytes.length);nerrors++}else{assert.notEqual(status,'error',name+' JS decoder error '+bytes.length);const fields={...expected.values};assert.deepEqual(result,fields,name+' bytes '+bytes.length+' / '+bytes[0]);}ncases++}
 cases+=ncases;errors+=nerrors;rows.push({name,cases:ncases,expectedErrors:nerrors,warnings:r.warnings.length});fs.writeFileSync(new URL('../examples/js/ported-'+name+'.js',import.meta.url),r.code);console.log('PASS',name,ncases,'cases',nerrors,'expected errors',r.warnings.length,'presentation notes');}
for(const [name,port] of defs)test(name,port,read(name+'.lua'));test('helper',32080,extra);
fs.writeFileSync(new URL('../examples/plugins/port-helper.lua',import.meta.url),extra+'\n');
fs.writeFileSync(new URL('results/rc40-port.json',import.meta.url),JSON.stringify({cases,expectedErrors:errors,rows},null,2));
console.log('PASS',cases,'Lua/JS cases;',errors,'expected errors');
