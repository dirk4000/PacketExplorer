import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {performance} from 'node:perf_hooks';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const entry=(name,code,module=false)=>({name,code,module});const example=n=>fs.readFileSync(new URL('../examples/plugins/'+n,import.meta.url),'utf8');
const inputs=[entry('telemetry-modular.lua',example('telemetry-modular.lua')),entry('lib.binary.lua',example('lib.binary.lua'),true)];
const msg={id:1,proto:'udp',sp:1,dp:32000,bytes:new Uint8Array([1,1,0,42,0,0,32,65])};
function pair(entries){return [psLuaCompile(entries,{optimize:false}),psLuaCompile(entries,{native:false})]}
const [plain,fast]=pair(inputs);assert.equal(fast.optimization.rangeFieldSites,5);assert.equal(fast.optimization.rangeReadSites,1);assert.deepEqual(plain.optimization,{rangeFieldSites:0,rangeReadSites:0,constantSites:0});
let seed=123456;function rnd(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed>>>24}
let comparisons=0;function check(a,b,m){assert.deepEqual(b.decode(m),a.decode(m));comparisons++}
for(let i=0;i<2000;i++){const backing=Uint8Array.from({length:24},rnd);const bytes=backing.subarray(3,3+i%15);check(plain,fast,{...msg,bytes,id:i})}
const generic=(decl,body)=>`local p=Proto("test","Test")\n${decl}\nfunction p.dissector(buf,pinfo,tree)\n${body}\nend\nDissectorTable.get("udp.port"):add(32000,p)`;
const cases=[['uint8',1],['int8',1],['uint16',2],['int16',2],['uint24',3],['int24',3],['uint32',4],['int32',4],['uint64',8],['int64',8],['float',4],['double',8],['bool',1],['string',4],['stringz',4],['bytes',4],['ipv4',4],['ether',6]];
for(const [kind,n] of cases){for(const le of [false,true]){const [a,b]=pair([entry('x.lua',generic(`local f=ProtoField.${kind}("test.x","X")`,`tree:${le?'add_le':'add'}(f,buf(1,${n}))`))]);for(let i=0;i<50;i++){let buf=Uint8Array.from({length:18},rnd);check(a,b,{...msg,bytes:buf.subarray(3,3+i%12)})}}}
for(const method of ['uint','le_uint','int','le_int','float','le_float'])for(const n of [0,1,2,3,4,5,8]){let [a,b]=pair([entry('x.lua',generic('local f=ProtoField.uint32("test.x","X")',`tree:add(f,buf(1,${n}):${method}())`))]);for(let i=0;i<20;i++)check(a,b,{...msg,bytes:Uint8Array.from({length:i%12},rnd)})}
// Aliases, nested ranges, dynamic values, non-Tvb callable fallback, invalid width, Lua truth and constant folding.
for(const body of [
'local r=buf(1,6)\ntree:add(f,r(1,2))',
'local function r(a,b) return a+b end\ntree:add(f,r(1,2))',
'local x=1\ntree:add(f,buf(x,2))',
'if 0 and "" then tree:add(f,2+3) end',
'if 1 < 2 then tree:add(f,buf(0,3)) end',
'if false then tree:add(f,1/0) end',
'local function r(a,b) return buf(a,b) end\ntree:add(f,r(1,2):uint())',
'local function recur() return recur() end\nrecur()',
]){let [a,b]=pair([entry('x.lua',generic('local f=ProtoField.uint16("test.x","X")',body))]);check(a,b,msg)}
assert.equal(psLuaCompile([entry('x.lua',generic('local f=ProtoField.uint16("test.x","X")','tree:add(f,2+3)'))]).optimization.constantSites,1);
// Bounded safety: specialization must not elide calls from the execution budget.
const budgetSource=generic('local f=ProtoField.uint16("test.x","X")\nlocal function work(buf,tree)\n'+Array(8).fill('tree:add(f,buf(0,2))').join('\n')+'\nend',Array(180).fill('work(buf,tree)').join('\n'));
const [budgetA,budgetB]=pair([entry('budget.lua',budgetSource)]);check(budgetA,budgetB,msg);assert.match(budgetB.decode(msg).error,/instruction budget/);
console.log('PASS differential comparisons:',comparisons,'optimization sites:',fast.optimization);
for(let i=0;i<20000;i++){plain.decode(msg);fast.decode(msg)}
const times={generic:[],optimized:[]};let checksum=0;for(let round=0;round<5;round++){for(const [name,engine] of (round%2?[['optimized',fast],['generic',plain]]:[['generic',plain],['optimized',fast]])){const t=performance.now();let sum=0;for(let i=0;i<100000;i++)sum+=engine.decode(msg).values['psdemo.seq'];times[name].push(performance.now()-t);assert.equal(sum,4200000);checksum+=sum}}
const med=a=>[...a].sort((a,b)=>a-b)[Math.floor(a.length/2)];console.log(JSON.stringify({n:100000,rounds:5,times,medianGeneric:med(times.generic),medianOptimized:med(times.optimized),speedup:med(times.generic)/med(times.optimized),checksum}));
