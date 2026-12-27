import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const example=fs.readFileSync(new URL('../examples/plugins/enum-mapping.lua',import.meta.url),'utf8');
const m={id:1,proto:'udp',sp:50000,dp:32008,bytes:new Uint8Array([1,0x20,255,0x34,0x12])};
const plugin=(init,body='tree:add(f,buf(0,1))')=>`local p=Proto('en','Enum')\n${init}\nfunction p.dissector(buf,pinfo,tree)\n${body}\nend\nDissectorTable.get('udp.port'):add(32008,p)`;
let n=0;
for(const options of [{},{optimize:false},{native:false}]){
 const compile=code=>psLuaCompile([{name:'enum.lua',code}],options);
 const p=compile(example);if(options.optimize!==false&&options.native!==false)assert.equal(p.nativeInfo[0].engine,'Native fixed layout');
 for(const field of ['state','mode','ready','signed','code'])assert.ok(p.fields['enumdemo.'+field+'.label']);
 const r=p.decode(m);assert.equal(r.error,undefined);assert.deepEqual({...r.values},{'enumdemo.state':1,'enumdemo.state.label':'Running','enumdemo.mode':2,'enumdemo.mode.label':'Manual','enumdemo.ready':false,'enumdemo.ready.label':'Not ready','enumdemo.signed':-1,'enumdemo.signed.label':'Error','enumdemo.code':4660,'enumdemo.code.label':'Configured'});n++;
 const unknown=p.decode({...m,bytes:new Uint8Array([7,0x31,2,0,0])});assert.equal(unknown.error,undefined);assert.equal(unknown.values['enumdemo.state'],7);assert.equal(unknown.values['enumdemo.state.label'],'Unknown');assert.equal(unknown.values['enumdemo.mode.label'],'Unknown');assert.equal(unknown.values['enumdemo.ready.label'],'Ready');n++;
 assert.deepEqual({...p.decode({...m,bytes:new Uint8Array(1)}).values},{});n++;
 assert.equal(p.decode({...m,sp:32008,dp:50000}).values['enumdemo.state.label'],'Running');n++;
 const decl=`local names={}\nnames[0]='Zero'\nnames[1]='One'\nnames[2]=''\nlocal f=ProtoField.uint8('en.state','State',base.DEC,names)\nnames[1]='Changed'`;
 const snap=compile(plugin(decl));assert.equal(snap.decode(m).values['en.state.label'],'One');assert.equal(snap.decode({...m,bytes:new Uint8Array([2])}).values['en.state.label'],'');n++;
 const dyn=compile(plugin(decl+`\nlocal text=ProtoField.string('en.text','Text')`,`local v=buf(0,1):uint()\ntree:add(f,buf(0,1),v)\ntree:add(text,names[v] or 'Fallback')`));assert.equal(dyn.decode(m).values['en.text'],'Changed');assert.equal(dyn.decode(m).values['en.state.label'],'One');assert.equal(dyn.decode({...m,bytes:new Uint8Array([99])}).values['en.text'],'Fallback');n++;
 const wide=compile(plugin(`local f=ProtoField.uint64('en.wide','Wide',base.DEC,{[1]='One'})`,'tree:add(f,buf(0,8))'));let w=wide.decode({...m,bytes:new Uint8Array([0,0,0,0,0,0,0,1])});assert.equal(w.values['en.wide'],'1');assert.equal(w.values['en.wide.label'],'One');w=wide.decode({...m,bytes:new Uint8Array(8).fill(255)});assert.equal(w.values['en.wide.label'],'Unknown');n++;
 const bad=[['42',/must be a table/],['{[1]=42}',/integer keys and string labels/],['{["1"]="A"}',/integer keys and string labels/],['{[1.5]="A"}',/integer keys and string labels/],['{[1]={0,1,"A"}}',/integer keys and string labels/]];
 for(const [v,re] of bad){assert.throws(()=>compile(plugin(`local f=ProtoField.uint8('en.state','State',base.DEC,${v})`)),re);n++}
 assert.throws(()=>compile(plugin(`local g=ProtoField.string('en.state.label','Label')\nlocal f=ProtoField.uint8('en.state','State',base.DEC,{[1]='One'})`)),/duplicate enum label field/);n++;
 assert.throws(()=>compile(plugin(`local f=ProtoField.uint8('en.state','State',base.DEC,{[1]='One'})\nlocal g=ProtoField.string('en.state.label','Label')`)),/Duplicate field/);n++;
 assert.throws(()=>compile(plugin(`local f=ProtoField.bool('en.state','State',8,{'One'},1)`)),/Boolean valuestring/);n++;
}
console.log(`PASS ${n} enum mapping checks in native, optimized and generic modes`);
