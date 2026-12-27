import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {performance} from 'node:perf_hooks';
const html=fs.readFileSync(process.argv[2]??new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const cat=(...a)=>Buffer.concat(a.flat()),u8=x=>Buffer.from([x]),u32=x=>{const b=Buffer.alloc(4);b.writeUInt32LE(x>>>0);return b},u16=x=>{const b=Buffer.alloc(2);b.writeUInt16LE(x);return b},dt=Buffer.alloc(8),arr=(...a)=>cat(u32(a.length),a),node=x=>cat(u8(1),u8(0),u16(x)),ext=cat(u8(0),u8(0),u8(0)),res=cat(dt,u32(42),u32(0),u8(0),arr(),ext);
const n=Number(process.argv[3]??1000);assert(n>=2&&n<=2000&&n%2===0);
function group(start,end){const items=[];for(let i=start;i<end;i++){const value=Buffer.from([i>>>8,i&255,0x55]);items.push(cat(u32(i+1),u8(1),u8(15),u32(value.length),value))}const change=cat(arr(...items),arr());return cat(node(811),u8(1),u32(change.length),change)}
const data=cat(node(829),res,u32(7),arr(u32(3)),u8(0),u32(3),dt,arr(group(0,n/2),group(n/2,n)),arr(),arr());
const row={id:1,frame:1,kind:'OPC UA Message',appData:data,fields:uaDecodeService(data).fields}, p={id:1,f:{'reassembly.message':1}};
const a=performance.now(),scopes=uaSduScopes(row),ms=performance.now()-a;assert.equal(scopes.length,n);const reg=compileRegistry(defaultConfig(),new Map());
for(let i=0;i<n;i++){const s=scopes[i];assert.equal(s.fields['opcua.client_handle'],i+1);assert.equal(s.values.length,1);const v=s.values[0];assert.deepEqual(data.subarray(v.off,v.off+v.len),Buffer.from([i>>>8,i&255,0x55]));assert.equal(s.fields['opcua.subscription_id'],7)}
for(const [q,expect] of [['opcua.client_handle == 1 && opcua.value.bytes contains 0x000055',true],['opcua.client_handle == 1 && opcua.value.bytes contains 0x000155',false]])assert.equal(psPacketScopedMatch(p,[row],reg.compileView(q).plan),expect,q);
console.log(JSON.stringify({version:html.match(/0\.13\.0-rc\.\d+/)?.[0],n,pduBytes:data.length,scopesMs:ms,cache:typeof psSduCacheStats==='function'?psSduCacheStats():null},null,2))
