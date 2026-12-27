import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['luaIR','luaPort','jsDissectorCore']) vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=`myfunc = Proto('ascii_demo','ASCII test')
a = ProtoField.string('ascii_demo.a','A',base.ASCII,'ASCII description')
b = ProtoField.stringz('ascii_demo.b','B',base.ASCII)
c = ProtoField.uint8('ascii_demo.c','C',base.DEC)
d = ProtoField.new('D','ascii_demo.d',ftypes.STRING,nil,base.ASCII)
abc = { a, b, c, d }
myfunc.fields = abc
function abc_helper(buf, offset, delta)
    local value = buf(offset,1):uint()
    if value < 10 then return value + delta end
    return value
end
function emit_value(t, field, value)
    t:add(field,nil,value):set_generated()
end
function main(tvb, pinfo, tree)
    if tvb:len()<8 then return end
    local function read_part(buf,t,f)
        t:add(f,buf(0,4))
    end
    read_part(tvb,tree,a)
    tree:add(b,tvb(4,4))
    emit_value(tree,c,abc_helper(tvb,0,1))
    tree:add(d,nil,tvb(0,4):stringz())
end
myfunc.dissector = main
local udp_port = DissectorTable.get('udp.port')
udp_port:add(1234,myfunc)
udp_port:add(1235,Dissector.get('ascii_demo'))
`;
let cases=0;
const r=psLuaToJs(code);assert.equal(r.complete,true,JSON.stringify(r.issues));
const project=psJsProject([{name:'ascii.js',code:r.code}]);assert.equal(project.issues.size,0,JSON.stringify([...project.issues]));
const lua=psLuaCompile([{name:'ascii.lua',code}],{packetBudget:262144});
for(let n=0;n<16;n++)for(let i=0;i<32;i++)for(const port of [1234,1235])for(const [sp,dp] of [[port,43210],[43210,port]]){
 const bytes=Uint8Array.from({length:n},(_,k)=>(i+k*31)%256);if(n>5&&i%2===0)bytes[5]=0;if(n>1&&i%3===0)bytes[1]=0;
 const m={id:1,proto:'udp',sp,dp,bytes};const expected=lua.decode(m);assert.equal(expected.error,undefined);
 const result={};psJsRoute(project,'udp',sp,dp).run(new DataView(bytes.buffer),m,'packet',(k,x)=>{if(!k.endsWith('.status'))result[k.slice(3)]=x});assert.deepEqual(result,{...expected.values});cases++;
}
const tcp=psLuaToJs(code.replaceAll('udp_port','tcp_port').replaceAll('udp.port','tcp.port'));
assert.equal(tcp.complete,true);assert.equal(tcp.issues.length,0,JSON.stringify(tcp.issues));assert.ok(tcp.warnings.some(w=>w.message.includes('TCP segment mode preserved')));assert.match(tcp.code,/transport: "tcp", ports: \[1234,1235\]/);
const bad=psLuaToJs(code.replace('udp_port:add(1234,myfunc)','udp_port:add(1234,main)'));assert.equal(bad.complete,false);assert.match(bad.issues[0].message,/expects a Proto or Dissector, not function/);
const multi=psLuaToJs(code.replace('abc = { a, b, c, d }','abc, alias = { a, b, c, d }, myfunc').replace('myfunc.fields = abc','alias.fields = abc'));assert.equal(multi.complete,true,JSON.stringify(multi.issues));
const forward=psLuaToJs(code.replace('local function read_part(buf,t,f)','local read_part\n    function read_part(buf,t,f)'));assert.equal(forward.complete,true,JSON.stringify(forward.issues));
fs.writeFileSync(new URL('../examples/plugins/port-ascii.lua',import.meta.url),code);
fs.writeFileSync(new URL('../examples/js/ported-ascii.js',import.meta.url),r.code);
console.log('PASS',cases,'Lua/JS comparisons, TCP framing guard, raw function diagnostic, static multiassignment and forward declaration');
