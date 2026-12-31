import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml(),core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];vm.runInThisContext(core);vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const m=new LiveLatencyStats();m.receive(3,10);m.receive(5,20);assert.equal(m.oldest(30),20);m.commit(2,35,45,{totalMs:4,gridMs:2,scanMs:1,mode:'Live append'});assert.deepEqual(m.last,{records:2,queue:25,processing:10,total:35,filter:4,grid:2,scan:1,mode:'Live append'});assert.equal(m.oldest(45),35);m.commit(4,50,60);assert.equal(m.oldest(60),40);m.commit(5,65,68);assert.equal(m.oldest(70),null);assert.equal(m.summary().p95,50);assert.equal(m.summary().p99,50);assert.equal(m.summary().average,(35+50+48)/3);assert.equal(m.last.total,48);
for(let i=1;i<=300;i++){m.receive(5+i,100*i);m.commit(5+i,100*i,100*i+i)}assert.deepEqual(((x)=>[x.samples,x.runs,x.p95,x.p99,x.max])(m.summary()),[256,303,288,298,300]);
const burst=new LiveLatencyStats();for(let i=1;i<=8000;i++)burst.receive(i,i);assert.equal(burst.groups.length,4096);assert.equal(burst.coalesced,3904);burst.commit(7999,9000,9001);assert.equal(burst.oldest(9001),9001-4096);burst.commit(8000,9002,9003);assert.equal(burst.groups.length,0);assert.equal(burst.oldest(9003),null);
console.log('PASS production bounded latency statistics: split receipt cohorts, backlog age, queue/processing, last-256 percentiles, conservative overflow, no remote clock dependence');
for(const q of ['','tcp','udp.port == 123','ip.src == 10.1.1.1 && (udp || !tcp)','frame.number >= 2','filter.id.largePacket'])assert.notEqual(liveStablePlanKey(compileRegistry(defaultConfig()).compileView(q).plan),null,q);
for(const q of ['frame.comment contains "x"','tcp.analysis.retransmission','frame.time_delta > 1','udp.payload contains "x"','trdp.comid == 1','frame.number == frame.time_delta'])assert.equal(liveStablePlanKey(compileRegistry(defaultConfig()).compileView(q).plan),null,q);
const app=html.split('<script type="module">')[1].split('</script>')[0],grab=(a,b)=>{const i=app.indexOf(a),j=app.indexOf(b,i+1);assert(i>=0&&j>i,a);return app.slice(i,j)},line=a=>{const x=app.split('\n').find(x=>x.startsWith(a));assert(x,a);return x};
await new Function('assert',`return (async()=>{
const config=defaultConfig(),profile=()=>config.profiles[0],registry=compileRegistry(config),luaFields=new Map(),packetStores=newPacketStores(),packets=[],unifiedRows=[];
const input={value:'udp.port == 123',className:''},e={filter:input,fileFilter:{value:''}},$=id=>e[id]??={},grid={name:'test',records:[],sortData:[],selectNone(){},refresh(){},last:{}};const document={getElementById:()=>null},colorRules=[],perfStats={},bitmapCache=new Map(),bitmapBytes=0,storageWarning='';$('grid').querySelector=()=>null;
let view=[],activeFilter='',filterFn=null,filterGeneration=0,frameContext=null,page=0,selected=null,selectedMessage=null,busy=false,liveLoading=false,sort=false;
const invalidatePostings=()=>{},packetDisplayView=()=>sort?view.slice().reverse():view,packetFields=p=>p.f,fmt=String,status=()=>{},currentEmpty=()=>{},persist=()=>{},candidates=()=>null,tick=async()=>{};
${line('let virtualDirty=true,virtualKeys=')}
${productLine(app,'function rebuildVirtuals(')}
${line('function rebuildDisplayed(')}
${grab('function renderPage(','async function addCaptures(')}
function add(n){for(let j=0;j<n;j++){const i=packets.length,id=i+1,file=i%3,ts=i%17===0?null:1700000000+(i%47)*0.001,f=packetStores.fields.ref(i);for(const [k,v] of Object.entries({'frame.number':id,'frame.len':70,'frame.time_epoch':ts,udp:true,'udp.port':[123+(i%2),567]})){if(v!=null)fieldSet(f,k,v)}packets.push({id,file,ts,f})}virtualDirty=true}
const snap=()=>packets.map(p=>['frame.time_delta','frame.time_delta_displayed','frame.time_displayed','virtual.deltaDisplayedMs'].map(k=>p.f[k]));
add(9000);await applyFilter();const oldRows=grid.records.slice();const from=packets.length;add(50);await refreshLivePacketFilter(false,true,from);assert.equal(perfStats.filter.mode,'Live append');assert.equal(perfStats.filter.candidates,50);assert(grid.records[0]===oldRows[0]);const a=snap(),v=view.map(p=>p.id),rows=grid.records.map(r=>r.recid);virtualDirty=true;await refreshLivePacketFilter();assert.deepEqual(snap(),a);assert.deepEqual(view.map(p=>p.id),v);assert.deepEqual(grid.records.map(r=>r.recid),rows);
// Non-append analysis can retroactively update a header field. A full pass must replace the old match set.
fieldSet(packets[0].f,'udp.port',[124,567]);await refreshLivePacketFilter();assert(!view.includes(packets[0]));
// Sorting, color rules, virtual definitions and changed query must not use a stale row cache.
grid.sortData=[{field:'c0'}];sort=true;const from2=packets.length;add(5);await refreshLivePacketFilter(false,true,from2);assert.equal(grid.records[0].recid,view.at(-1).id);grid.sortData=[];sort=false;
input.value='frame.comment contains "tag"';await applyFilter();fieldSet(packets[4].f,'frame.comment','tag');const from3=packets.length;add(1);await refreshLivePacketFilter(false,true,from3);assert.notEqual(perfStats.filter.mode,'Live append');assert.deepEqual(view.map(p=>p.id),[5]);
input.value='udp.port == 123';await applyFilter();input.value='udp.port == ';const from4=packets.length;add(1);await refreshLivePacketFilter(false,true,from4);assert.equal(input.value,'udp.port == ');assert.equal(perfStats.filter.mode,'Live append');assert.equal(profile().query,'udp.port == 123');
console.log('PASS production incremental physical filters: 50 candidates vs 9050, row reuse, bit-identical delta rebuild, multi-file/out-of-order/untimed timestamps, analysis fallback, sort and draft preservation');
})()`)(assert);
const source=html.slice(html.indexOf('let liveSocket=null,liveBuffer=null'),html.indexOf('function liveRender(){')),controller=source.slice(0,source.indexOf('function liveRange('))+source.slice(source.indexOf('async function livePump()'));
const raw=fs.readFileSync(new URL('fixtures/preview-http.pcap',import.meta.url)),hdr=raw.subarray(0,24),record=raw.subarray(24,40+raw.readUInt32LE(32));
await new Function('assert','hdr','record',`return(async()=>{
let now=1000,tid=0,timers=new Map(),busy=false,bundleBusy=false,displayFilterRunning=false,view=[],captures=[],packets=[],perfStats={},config={navigation:{enabled:false}},calls=[];
const performance={now:()=>now},setTimeout=(fn,ms)=>{timers.set(++tid,{fn,at:now+ms});return tid},clearTimeout=id=>timers.delete(id),elements={livePause:{checked:false},liveFollow:{checked:false},ctDialog:{open:false}},$=id=>elements[id]??={},document={querySelector:()=>null},liveRender=()=>{},liveRefreshPlots=async()=>{},flushDisplayFilter=async()=>{},refreshLivePacketFilter=async()=>{},setBusy=b=>busy=b,liveClose=s=>{throw Error(s)};
const analysisOn=()=>false,indexUnified=async()=>{calls.push('analysis');now+=420};
const loadCaptureFiles=async([file],opt)=>{let n=0;for(const _ of parseCapture(await file.arrayBuffer()))n++;const delta=n-(captures[0]?.count??0);captures[0]={source:file,liveMeta:{offset:file.size},count:n};packets.length=n;calls.push(opt.deferUnified?'physical':'full');now+=opt.deferUnified?8:428;perfStats.load={unifiedMs:opt.deferUnified?0:420};perfStats.filter={totalMs:3,gridMs:1,scanMs:1};return {added:delta,errors:[]}};
${controller}
const advance=async()=>{const next=[...timers.entries()].sort((a,b)=>a[1].at-b[1].at)[0];assert(next);timers.delete(next[0]);now=Math.max(now,next[1].at);next[1].fn();while(liveLoading)await new Promise(r=>globalThis.setTimeout(r,0))};
const send=()=>{liveBuffer.append(record);liveLatency.receive(liveBuffer.records,now);liveSchedule()};
liveBuffer=new CaptureStreamBuffer(100000,1024,100);liveBuffer.append(hdr);liveAutoMode=true;liveSocket={};liveDelay=100;liveAnalysis=new LiveAnalysisCadence('adaptive',100);send();await advance();assert.deepEqual(calls,['physical']);assert.equal(liveCursor.records,1);assert.equal(liveLatency.last.total,108);assert(liveAnalysis.pending);assert.equal(liveAnalysis.analyzed,0);assert.equal(liveAnalysis.nextAt,1358);
// New input before the initial analysis deadline gets a second cheap update, no timer reset on every packet.
now=1120;send();now=1150;send();await advance();assert.equal(liveCursor.records,3);assert.equal(liveLatency.last.total,108);assert.deepEqual(calls,['physical','physical']);await advance();assert.equal(liveAnalysis.analyzed,3);assert.deepEqual(calls,['physical','physical','analysis']);assert.equal(liveAnalysis.nextAt,1358+420+1260);
// A stop while analysis is deferred forces a last pass immediately and leaves no pending records.
now+=10;send();await advance();assert(liveAnalysis.pending);liveSocket=null;liveSchedule(0);await advance();assert(!livePending());assert.equal(liveAnalysis.analyzed,4);assert.equal(liveLatency.summary().runs,3);assert.equal(liveLatency.oldest(now),null);
const exact=new LiveAnalysisCadence('every',50);assert(exact.shouldAnalyze(0,true));const standard=new LiveAnalysisCadence('adaptive',1000);assert(standard.shouldAnalyze(0,true));
console.log('PASS production low-latency scheduler adapter: 100-ms timer + simulated 8-ms processing, first physical update before 420-ms analysis, no timer starvation, final catch-up and Every batch compatibility');
})()`)(assert,hdr,record);
