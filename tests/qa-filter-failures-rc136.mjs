import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const ctx=vm.createContext({console,TextDecoder,TextEncoder,performance,assert,setTimeout,clearTimeout});
vm.runInContext(core,ctx);
const app=html.slice(html.indexOf('async function applyFilter('),html.indexOf('async function addCaptures('));
const env=`
const config=defaultConfig(),profile=()=>config.profiles[0],registry=compileRegistry(config,new Map());
const input={value:'tcp',className:'',selectionStart:2,selectionEnd:2},elements={filter:input,fileFilter:{value:''},frameContextBadge:{}},$=id=>elements[id];
const packets=[{id:1,file:0,f:{tcp:true,'tcp.srcport':80}},{id:2,file:0,f:{udp:true,'udp.srcport':123}}],packetFields=p=>p.f,perfStats={},bitmapCache=new Map(),bitmapBytes=0,colorRules=[];
let view=[],activeFilter='',filterFn=null,filterGeneration=0,frameContext=null,page=0,selected=null,selectedMessage=null,busy=false,liveLoading=false,errors=[],saved=0;
const rebuildVirtuals=()=>{},rebuildDisplayed=()=>{},candidates=()=>null,renderPage=()=>{},persist=()=>saved++,fmt=String,status=s=>{if(s.startsWith('Filter error'))errors.push(s)},storageWarning='',tick=()=>Promise.resolve();
`;
vm.runInContext(env+app,ctx);
await vm.runInContext(`(async()=>{
 const invalid=['('.repeat(2)+'tcp)','tcp &&','tcp ||','(udp','udp )','udp tcp','tcp & 1.5','tcp & 9007199254740992','udp.srcport in {1,','udp.srcport in {3..1}','udp.srcport in {}','udp.srcport in {1 2}','tcp.srcport ==','tcp.srcport == (','udp.payload == tcp.payload','udp.payload[0:0] == 00','udp.payload[9007199254740992] == 00','udp.payload > 2','ip.addr == 10.1.1.0/99','ipv6.addr == 2001:db8::/129','frame.comment matches "["','frame.comment contains "unterminated','unknown.field == 2','tcp && @','x'.repeat(10001)];
 for(const q of invalid)assert.throws(()=>registry.compileView(q),undefined,q.slice(0,80));
 const c=defaultConfig();c.filters=[{id:'a',expr:'filter.id.b',description:''},{id:'b',expr:'filter.id.a',description:''}];assert.throws(()=>compileRegistry(c,new Map()),/Circular named filter/);
 c.filters=[{id:'rawtest',expr:'udp.payload contains 0x1234',description:''}];const r=compileRegistry(c,new Map());assert.throws(()=>r.compileView('filter.id.rawtest == true'),/raw named filters/);assert.throws(()=>r.compileView('frame.time_displayed >= 1'),/Display-dependent/);
 const tests=[['tcp',p=>!!p.f.tcp],['udp',p=>!!p.f.udp],['tcp.srcport == 80',p=>p.f['tcp.srcport']===80],['not tcp',p=>!p.f.tcp],['',()=>true]];
 let cycles=0,comparisons=0;
 for(let i=0;i<300;i++){
  const p={id:packets.length+1,file:0,f:i%2?{tcp:true,'tcp.srcport':i%3?80:443}:{udp:true,'udp.srcport':123}};packets.push(p);
  const [query,oracle]=tests[i%tests.length];busy=true;liveLoading=true;
  input.value='udp';requestDisplayFilter();input.value=query;requestDisplayFilter();input.value='udp.srcport == ';input.selectionStart=input.selectionEnd=15;
  busy=false;await flushDisplayFilter();assert.equal(profile().query,query,'last submitted query');assert.equal(input.value,'udp.srcport == ');assert.equal(input.selectionStart,15);
  liveLoading=false;requestDisplayFilter();while(displayFilterRunning)await Promise.resolve();assert.equal(input.className,'invalid');assert.equal(profile().query,query);
  await refreshLivePacketFilter();assert.deepEqual(view.map(x=>x.id),packets.filter(oracle).map(x=>x.id),'cycle '+i);assert.equal(input.value,'udp.srcport == ');assert.equal(input.className,'invalid');comparisons+=packets.length;cycles++;
 }
 console.log('PASS RC136 filter failures',JSON.stringify({invalid:invalid.length+3,cycles,comparisons,reportedErrors:errors.length}));
})()`,ctx);
