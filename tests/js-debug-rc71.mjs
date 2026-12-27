import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const read=f=>fs.readFileSync(new URL('../'+f,import.meta.url),'utf8'),html=read('index.html');
for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)<\\/script>'))[1]);
const log=psPluginPrintLog();log.enabled=true;log.minLevel='warn';
const entry={name:'level.js',code:`psLog.trace('trace init');psPrint('old');psLog.warn('warning init');
register({id:'levels',transport:'udp',ports:[1],workerSafe:true,fields:['x'],decode(view,emit,meta){
 psLog.debug('debug decode');psLog.info('info decode');psLog.warn('warning decode');psLog.error('error decode');
 if(psLog.enabled('error'))psLog.error('guard');emit(0,view.getUint8(0));
}});`};
const m={id:7,proto:'udp',sp:3,dp:1,stage:'packet',bytes:Uint8Array.of(42)};
const p=psJsProject([entry],null,'JavaScript / Main',log),v={};assert.equal(p.issues.size,0);
p.active.get('levels').run(new DataView(m.bytes.buffer),m,'packet',(k,x)=>v[k]=x);
assert.deepEqual(log.lines.map(x=>[x.level,x.text,x.frame]),[['warn','warning init',undefined],['warn','warning decode',7],['error','error decode',7],['error','guard',7]]);
assert.equal(v['js.levels.x'],42);assert.match(log.text('guard'),/ERROR.*guard/);assert(!log.text('guard').includes('warning'));assert.equal(psJsWorkerPlan(p,[entry]).entries.length,0);
log.enabled=false;assert.equal(psJsWorkerPlan(p,[entry]).entries.length,1);p.active.get('levels').run(new DataView(m.bytes.buffer),m,'packet',()=>{});assert.equal(log.lines.length,4);
const power={name:'power-debug.js',code:read('examples/js/power-debug.js')},data=Uint8Array.of(1,1,0,100,0,0,32,65),packet={...m,dp:32000,bytes:data};
const trace=psJsDebugRun([power],packet);assert.equal(trace.points.length,2);assert.equal(trace.result.values['js.powerdebug.sequence'],100);assert.equal(trace.result.values['js.powerdebug.value'],10);
assert.equal(trace.points[0].name,'Header decoded');assert.equal(trace.points[0].line,10);assert.equal(trace.points[0].vars.find(v=>v.name==='sequence').value,'100');assert.deepEqual(trace.points[0].vars.find(v=>v.name==='view').memory,{buffer:0,off:0,len:8});assert.equal(trace.points[1].vars.find(v=>v.name==='value').value,'10');
const ordinary=psJsProject([power]),values={};ordinary.active.get('powerdebug').run(new DataView(data.buffer),packet,'packet',(k,x)=>values[k]=x,true);assert.deepEqual(values,trace.result.values);
assert.throws(()=>psJsDebugRun([entry],m),/No psDebug checkpoints/);
const nested={name:'nest.js',code:`function helper(n){psDebug('helper',{n});return n+1}
register({id:'nested',transport:'udp',ports:[1],fields:['n'],decode(v,emit){const n=helper(v.getUint8(0));psDebug('decode',{n});emit(0,n)}})`};
const t=psJsDebugRun([nested],m);assert.equal(t.points[0].depth,2);assert.equal(t.points[1].depth,1);assert.equal(t.points[0].line,1);assert.equal(t.result.values['js.nested.n'],43);
const long={name:'long.js',code:`register({id:'long',transport:'udp',ports:[1],fields:[],decode(){for(let i=0;i<1100;i++)psDebug('loop',{i})}})`};const lim=psJsDebugRun([long],m);assert.equal(lim.points.length,1024);assert.equal(lim.truncated,true);
console.log('PASS JS leveled logs, threshold/search/guard, worker eligibility, actual checkpoint source/locals/stack/payload range, result parity and trace limits');
