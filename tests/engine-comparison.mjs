import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict'; import {performance} from 'node:perf_hooks'; import os from 'node:os';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','jsDissectorCore']) vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const names=['sequence','speed','flags','counter'];
const fixedLua=`local p=Proto('bench','Benchmark')
local f={sequence=ProtoField.uint32('bench.sequence','Sequence'),speed=ProtoField.int16('bench.speed','Speed'),flags=ProtoField.uint16('bench.flags','Flags'),counter=ProtoField.int32('bench.counter','Counter')}
p.fields=f
function p.dissector(buf,pinfo,tree)
 if buf:len()<12 then return end
 tree:add(f.sequence,buf(0,4));tree:add(f.speed,buf(4,2));tree:add(f.flags,buf(6,2));tree:add(f.counter,buf(8,4))
end
DissectorTable.get('udp.port'):add(32074,p)`;
const fixedJS=`register({id:'bench',transport:'udp',ports:[32074],fields:${JSON.stringify(names)},decode(v,e){if(v.byteLength<12)return false;e(0,v.getUint32(0));e(1,v.getInt16(4));e(2,v.getUint16(6));e(3,v.getInt32(8));}})`;
const dynamicLua=fixedLua.replace(' if buf:len()<12 then return end',' if buf:len()<44 then return end\n local sum=0\n for i=12,42,2 do sum=sum+buf(i,2):int() end').replace('tree:add(f.counter,buf(8,4))','tree:add(f.counter,nil,sum)');
const dynamicJS=fixedJS.replace('v.byteLength<12','v.byteLength<44').replace('e(3,v.getInt32(8));','let sum=0;for(let i=12;i<=42;i+=2)sum+=v.getInt16(i);e(3,sum);');
const n=100000, rounds=5, mask=4095;
const data=Array.from({length:mask+1},(_,i)=>{const a=new Uint8Array(468);const v=new DataView(a.buffer);v.setUint32(0,i);v.setInt16(4,(i%256)-128);v.setUint16(6,i%16);v.setInt32(8,i*2);for(let j=12;j<=42;j+=2)v.setInt16(j,(i+j)%256-128);return {v,m:{id:i+1,proto:'udp',sp:40000,dp:32074,bytes:a,src:'10.0.0.1',dst:'10.0.0.2',ts:1700000000+i/10000,stage:'packet'}}});
const med=a=>[...a].sort((a,b)=>a-b)[Math.floor(a.length/2)];const results=[];
for(const [scenario,lua,js] of [['fixed',fixedLua,fixedJS],['loop16',dynamicLua,dynamicJS]]){
 const project=psJsProject([{name:'bench.js',code:js}]);assert.equal(project.issues.size,0);const engines={};
 for(const [name,opt] of [['lua_generic',{optimize:false,native:false}],['lua_optimized',{native:false}],['lua_auto',{}]]){const e=psLuaCompile([{name:'bench.lua',code:lua}],{...opt,packetBudget:32768});engines[name]={label:e.nativeInfo[0].engine,fn(d){const r=e.decode(d.m);if(r.error)throw Error(r.error);return r.values}};}
 engines.js={label:'JavaScript API',fn(d){const out=Object.create(null);psJsRoute(project,'udp',d.m.sp,d.m.dp).run(d.v,d.m,'packet',(k,v)=>out[k]=v);if(out['js.bench.status']!=='decoded')throw Error(JSON.stringify(out));return out}};
 const keys=Object.keys(engines);const expectedValues=data.map(({v})=>{let sum=v.getInt32(8);if(scenario==='loop16'){sum=0;for(let j=12;j<=42;j+=2)sum+=v.getInt16(j)}return [v.getUint32(0),v.getInt16(4),v.getUint16(6),sum]});let expected=0;
 for(let i=0;i<data.length;i++)for(const k of keys){const o=engines[k].fn(data[i]);assert.deepEqual(names.map(f=>o[(k==='js'?'js.bench.':'bench.')+f]),expectedValues[i]);}
 for(let i=0;i<n;i++)expected+=expectedValues[i&mask].reduce((a,b)=>a+b,0);
 const times=Object.fromEntries(keys.map(k=>[k,[]]));
 function run(name,count){const prefix=name==='js'?'js.bench.':'bench.';const [k0,k1,k2,k3]=names.map(k=>prefix+k);const fn=engines[name].fn;let sum=0;const t=performance.now();for(let i=0;i<count;i++){const o=fn(data[i&mask]);sum+=o[k0]+o[k1]+o[k2]+o[k3]}return {ms:performance.now()-t,sum}}
 for(const k of keys)run(k,20000);
 for(let r=0;r<rounds;r++)for(const k of [...keys.slice(r%keys.length),...keys.slice(0,r%keys.length)]){const a=run(k,n);assert.equal(a.sum,expected);times[k].push(a.ms);}
 const row={scenario,n,rounds,validatedPayloads:data.length,engines:Object.fromEntries(keys.map(k=>[k,{label:engines[k].label,ms:times[k],medianMs:med(times[k]),usPerPacket:med(times[k])*1000/n}]))};results.push(row);console.log(JSON.stringify(row));fs.writeFileSync(new URL('results/engine-comparison.json',import.meta.url),JSON.stringify({node:process.version,cpu:os.cpus()[0].model,logicalCpus:os.cpus().length,results},null,2)+'\n');
}
fs.writeFileSync(new URL('fixtures/engine-bench.lua',import.meta.url),fixedLua+'\n');fs.writeFileSync(new URL('fixtures/engine-bench.js',import.meta.url),fixedJS+'\n');
