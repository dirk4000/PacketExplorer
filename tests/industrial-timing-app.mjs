import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const buf=Uint8Array.from(fs.readFileSync(new URL('./fixtures/industrial-timing.pcap',import.meta.url))).buffer,meta=[...parseCapture(buf)],packets=[],stores=newPacketStores();
for(const m of meta){const i=packets.length,p={...m,...decode(buf,m),id:i+1,file:0};for(const [k,v] of Object.entries(p.f))stores.fields.ensure(k,v).set(i,v);p.f=stores.fields.ref(i);packets.push(p)}
const module=html.split('<script type="module">')[1].split('</script>')[0],start=module.indexOf('// RC69 Industrial Timing snapshot controller.'),end=module.indexOf("const trdpCanvas=$('trdpAnalysisPlot');",start);assert.ok(start>=0&&end>start);const source=module.slice(start,end);
const env=`
const packetStores=stores,xmlProject={telegrams:new Map([[1001,{cycle:1000}]])},unifiedRows=[],captures=[{name:'industrial-timing.pcap'}],config={profiles:[{id:'default',base:''}]};let view=packets.slice(),busy=false,virtualDirty=false,applied='',jumped=null,downloads=[],liveSocket=null;const ctx=new Proxy({},{get:(t,k)=>t[k]??(()=>{}),set:(t,k,v)=>(t[k]=v,true)}),elems={};
const $=id=>elems[id]??=({value:({timingNominal:'1',timingTolerance:'10',timingProtocol:'all',timingMode:'interval',timingScope:'all'})[id]??'',open:id==='timingDialog',checked:false,disabled:false,textContent:'',clientWidth:900,clientHeight:245,replaceChildren(...a){this.children=a},append(...a){this.children=(this.children||[]).concat(a)},addEventListener(k,f){this[k]=f},getContext(){return ctx},getBoundingClientRect(){return {left:0,top:0,width:900,height:245}},showModal(){this.open=true},close(){this.open=false;this.onclose?.()},click(){return this.onclick?.()},setPointerCapture(){}});
const makeTable=(name,host,cols,click,dbl)=>({name,cols,records:[],select(id){this.selected=id},destroy(){this.destroyed=true}}),tableRows=(g,a)=>{g.records=a},eventId=e=>e.recid,fmt=String,escapeHtml=String,node=(tag,attrs,...children)=>({tag,attrs,children}),tick=async()=>{},setBusy=b=>{busy=b},invalidatePostings=()=>{},refreshRegistry=()=>{},applyFilter=async()=>true,syncTimePan=()=>{},profile=()=>({base:''}),switchProfile=async()=>{},analysisFilter=async x=>{applied=x},jumpTimeline=id=>{jumped=id},selectPacket=id=>{jumped=id},download=(name,data)=>downloads.push({name,data});
`;
const result=await new Function('packets','stores',`return (async()=>{${env}\n${source}\n
await timingRun();const rows=timingGrid.records.length,tr=timingModel.rows.find(r=>r.protocol==='TRDP'&&r.selector===1001);timingSelect(tr.id);
const stats=$('timingStats').children.length,firstSamples=timingSampleGrid.records.length;const known=new Set(Object.keys(BASE_FIELDS)),late=packets.filter(p=>compileFilter('timing.stream == '+tr.id+' && timing.late',known)(p.f)).map(p=>p.id);
$('timingMode').value='histInterval';$('timingMode').onchange();const hist=timingAxes.bins;const i=hist.findIndex(b=>b.count>0),x=timingAxes.left+(i+.5)*(timingAxes.right-timingAxes.left)/hist.length;
timingCanvas.onpointerdown({clientX:x,clientY:100,pointerId:1});timingCanvas.onpointerup({clientX:x,clientY:100,pointerId:1});const binCount=timingSampleGrid.records.length,expectedBin=hist[i].count;
$('timingResetZoom').onclick();$('timingSampleIssues').checked=true;$('timingSampleIssues').onchange();const issueRows=timingSampleGrid.records.length;
$('timingCSV').onclick();$('timingSummaryCSV').onclick();
timingSampleSelect(tr.samples[3].frame);await timingJump();const id=jumped;
$('timingDialog').showModal();timingRender();timingSelect(tr.id);$('timingFilterIssues').onclick();const filter=applied;
resetIndustrialTiming();return {rows,stats,firstSamples,late,binCount,expectedBin,issueRows,id,filter,downloads,cleared:packets.every(p=>p.f['timing.stream']===undefined)};
})()`)(packets,stores);
assert.equal(result.rows,6);assert.ok(result.stats>=10);assert.equal(result.firstSamples,8);assert.deepEqual(result.late,[10]);assert.equal(result.binCount,result.expectedBin);assert.ok(result.issueRows>0);assert.equal(result.id,10);assert.match(result.filter,/timing.stream == 1 && timing.issues/);assert.equal(result.downloads.length,2);assert.match(result.downloads[0].data,/cycleJitter/);assert.equal(result.cleared,true);
console.log('PASS actual Timing controller: scan and column commit, indexed filter, summary/sample grids, histogram bin selection, packet navigation, CSV, reset on capture reindex');
