/* Reproducible CPU/heap test, not a browser or wall-clock capture import benchmark.
   Usage: node --expose-gc tests/sdu-performance-rc108.mjs [frames] [sdus] [html]
   Set SDU_RATIO=1 (all frames) or 2 (one in two); SDU_CARDINALITY=repeat or unique. */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {performance} from 'node:perf_hooks';
const n=Number(process.argv[2]??100000),m=Number(process.argv[3]??4), ratio=Number(process.env.SDU_RATIO??2),unique=process.env.SDU_CARDINALITY!=='repeat';
assert(Number.isSafeInteger(n)&&n>0&&n<=1000000);assert(Number.isSafeInteger(m)&&m>=2&&m<=64);assert(Number.isSafeInteger(ratio)&&ratio>=1);
const html=fs.readFileSync(process.argv[4]??new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const project=psJsProject([{name:'stress.js',code:`register({id:'sduperf',transport:'udp',ports:[32109],workerSafe:true,sdus:true,fields:['id','value','sequence'],decode(v,e,meta,t){if(!v.byteLength)return false;const root=t.addSDU('Container',0,v.byteLength);root.add(2,v.getUint32(0),0,4);for(let i=0;i<${m};i++){const pos=4+i*2,item=root.addSDU('Item '+i,pos,2);item.add(0,v.getUint8(pos),pos,1);item.add(1,v.getUint8(pos+1),pos+1,1)}return true}})`}]);assert(!project.issues.size);
const route=project.active.get('sduperf'),reg=compileRegistry(defaultConfig(),project.catalog), packets=[],store=newPacketStores(),data=new DataView(new ArrayBuffer(4+m*2)), f=store.fields;
const bytes=()=>{global.gc?.();return process.memoryUsage().heapUsed}, timed=(fn)=>{const a=performance.now(),value=fn();return {ms:Math.round((performance.now()-a)*100)/100,value}}, before=bytes();let encodedChars=0,expected=0,sdus=0,active=0;
const indexing=timed(()=>{for(let i=0;i<n;i++){const p={id:i+1,f:f.ref(i)};packets.push(p);fieldSet(p.f,'frame.number',i+1);fieldSet(p.f,'udp',true);fieldSet(p.f,'udp.dstport',i%ratio===0?32109:9999);if(i%ratio!==0)continue;active++;sdus+=m;const match=(active%8===0);if(match)expected++;data.setUint32(0,unique?i:active%8);for(let j=0;j<m;j++){data.setUint8(4+j*2,j+1);data.setUint8(5+j*2,j===0?(match?1:99):1)}route.run(data,p,'packet',(k,v)=>fieldSet(p.f,k,v));encodedChars+=(p.f[PS_SDU_JS]?.length??0)}});const afterIndex=bytes();
const normal=reg.compileView('udp.dstport == 9999'),q=reg.compileView('js.sduperf.id == 1 && js.sduperf.value == 1'),neg=reg.compileView('js.sduperf.id == 1 && not (js.sduperf.value == 1)'),keys=psSduPlanFields(q.plan),negKeys=psSduPlanFields(neg.plan),raw=()=>false;
const scanNormal=()=>packets.reduce((count,p)=>count+Number(normal(p.f)),0),scan=(plan,ks)=>{let count=0;for(const p of packets)if(psPacketScopedMatch(p,[],plan,raw,ks))count++;return count};
const normalScan=timed(scanNormal);assert.equal(normalScan.value,n-active);const flat=timed(()=>packets.reduce((count,p)=>count+Number(q(p.f)),0));assert.equal(flat.value,active);
const cold=timed(()=>scan(q.plan,keys));assert.equal(cold.value,expected);const afterCold=bytes();
const warm=timed(()=>scan(q.plan,keys));assert.equal(warm.value,expected);const afterWarm=bytes();
const negative=timed(()=>scan(neg.plan,negKeys));assert.equal(negative.value,active-expected);
const ranges=psPacketSdus(packets[0])[m-1];assert.equal(ranges.ranges['js.sduperf.value'][0].off,5+(m-1)*2);
const mb=x=>Math.round(x/1048576*100)/100,stats=f.columns.get(PS_SDU_JS).stats();
console.log(JSON.stringify({version:html.match(/0\.13\.0-rc\.\d+/)?.[0],frames:n,sdusPerFrame:m,active,sdus,unique,expected,encodedChars,encodedMiB:mb(encodedChars),dictionaryChars:stats.dictionaryChars,dictEntries:stats.dictionaryValues,indexMs:indexing.ms,normalScanMs:normalScan.ms,flatScanMs:flat.ms,coldMs:cold.ms,warmMs:warm.ms,negativeMs:negative.ms,indexHeapMiB:mb(afterIndex-before),coldHeapMiB:mb(afterCold-before),warmHeapMiB:mb(afterWarm-before),cache:typeof psSduCacheStats==='function'?psSduCacheStats():null},null,2));
