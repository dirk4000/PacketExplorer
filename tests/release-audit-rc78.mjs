import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml(),mod=html.split('<script type="module">')[1].split('</script>')[0];
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const grab = (a, b) => grabProductText(mod, a, b);
const read=n=>fs.readFileSync(new URL('../examples/plugins/folder-demo/'+n,import.meta.url),'utf8');
const pluginNames=['main.lua','alarming/operational.lua'],entries=pluginNames.map((name,i)=>({name,code:read(name),module:!!i}));
const meta={id:1,proto:'udp',sp:1,dp:32000,bytes:new Uint8Array([1,1,0,42,0,0,32,65])};
for(const name of ['alarming/operational.lua','alarming/operational/init.lua']){
 const lib={...entries[1],name},ir=psLuaCompile([entries[0],lib]);assert.equal(ir.decode(meta).values['psdemo.seq'],42);assert(ir.loadedModules.includes('alarming.operational'));
 const converted=psLuaToJs(entries[0].code,entries[0].name,[lib]);assert(converted.complete,JSON.stringify(converted.issues));assert.equal(psJsProject([{name:'main.js',code:converted.code}]).issues.size,0);
}
assert.throws(()=>psLuaCompile([...entries,{...entries[1],name:'alarming/operational/init.lua'}]),/duplicate module/i);
const ctx=vm.createContext({psLuaParse,plugins:[],newId:()=>Math.random(),status(){},confirm:()=>true,changePlugins:async f=>f()});
const statement = (anchor) => productLine(mod, anchor);
vm.runInContext([
  statement("function isLuaLibrary("),
  statement("function luaFolderName("),
  statement("async function importPlugins(")
].join("\n"), ctx);
const files=entries.map(e=>({name:e.name.split('/').at(-1),webkitRelativePath:'folder-demo/'+e.name,size:e.code.length,text:async()=>e.code}));
await ctx.importPlugins([...files,{name:'readme.txt'}],'lua',false,true);assert.equal(ctx.plugins.length,2);assert.equal(ctx.plugins[1].name,'alarming/operational.lua');assert.equal(ctx.plugins[1].module,true);assert.equal(ctx.plugins[0].enabled,false);assert.throws(()=>ctx.luaFolderName({webkitRelativePath:'folder/../bad.lua'}),/Invalid/);
const nodes=new Map(),$=id=>{if(!nodes.has(id))nodes.set(id,{textContent:'',children:[],showModal(){this.open=true}});return nodes.get(id)};
const stream={kind:'tcp',id:7,file:0},calls=[],flow=new Map([['tcp:7',stream]]);
const ui=vm.createContext({$,transport:{flows:flow},captures:[{name:'a.pcap'}],streamParts:async()=>({}),analysisFilter:async x=>{calls.push(x);return true},status(){},followRender(){calls.push('render')},currentStream:null,streamResult:null});
vm.runInContext([
  statement("let streamRequest=0"),
  statement("async function followOpen("),
  grab("function followPreviewText(", "function exportStream")
].join("\n"), ui);
await ui.followOpen(stream);assert.equal(calls[0],'tcp.stream == 7');assert.equal(calls[1],'render');assert.equal($('streamDialog').open,true);assert.match($('streamTitle').textContent,/Stream 7/);
$('streamBody').children=[{textContent:'A → B'},{textContent:'hello'}];assert.match(ui.followPreviewText(),/hello/);
const p={id:1,ts:123,file:0,f:{'frame.source_number':1}},args=[];const filterInput={value:'tcp.stream == ',selectionStart:14,selectionEnd:14,setSelectionRange(){}};const active={query:'tcp'};const ref=vm.createContext({$:()=>filterInput,filterEditRevision:0,busy:false,packets:[p],captures:[{liveMeta:true}],referenceFrame:null,refreshReference(){},annotationJob:async fn=>fn(),annotationDB:{},annotationFlush(){},applyFilter:async(...a)=>{args.push(a);filterInput.value='tcp'},profile:()=>active,selected:1,selectedMessage:null,grid:{get:()=>true,select:n=>calls.push(n)},status(){}});
vm.runInContext(statement('async function setReference('),ref);await ref.setReference(p);assert.equal(filterInput.value,'tcp.stream == ');await ref.setReference(null);assert.equal(filterInput.value,'tcp.stream == ');assert.deepEqual(args,[[false,false,true,'tcp',true],[false,false,true,'tcp',true]]);
console.log('PASS folder import + module role/path, dotted and init.lua IR/migration, duplicate/path rejection, Follow Stream filter first and preview copy text, set/clear reference committed filter and scroll/context flag');
