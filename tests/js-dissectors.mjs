import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const entries=['telemetry','length-framed','custom-framing'].map(n=>({name:n+'.js',code:fs.readFileSync(new URL('../examples/js/'+n+'.js',import.meta.url),'utf8')}));
const p=psJsProject(entries);assert.equal(p.issues.size,0);assert.equal(p.active.size,3);
const a=new Uint8Array([0,0,0,1,0,100,1,2,1,0,255,255]);
for(const [sp,dp] of [[32070,40000],[40000,32070],[32070,32070]]){const r=psJsRoute(p,'udp',sp,dp),out={};r.run(new DataView(a.buffer),{sp,dp},'packet',(k,v)=>out[k]=v);assert.equal(out['js.telemetry.speed'],10);assert.deepEqual(out['js.telemetry.sample'],[1,-1]);assert.equal(out['js.telemetry.status'],'decoded')}
const r=psJsRoute(p,'udp',32070,0),out={};r.run(new DataView(a.buffer,0,1),{},'packet',(k,v)=>out[k]=v);assert.deepEqual(out,{'js.telemetry.status':'rejected'});
const framing=p.active.get('control').framing,bytes=Uint8Array.of(0,5,1,0,0,0,7);assert.equal(pduSize(bytes,0,framing),7);assert.equal(pduSize(bytes.subarray(0,3),0,framing),0);
const variable=p.active.get('variable').framing;assert.equal(pduSize(Uint8Array.of(0xab,0,0,2,3,4),0,variable),6);assert.equal(pduSize(Uint8Array.of(0xab,0,0),0,variable),0);assert.equal(pduSize(Uint8Array.of(0xff,0),0,variable),-1);
const errors=psJsProject([{name:'duplicate',code:entries[0].code+entries[0].code},{name:'runtime',code:`register({id:'bad',transport:'udp',ports:[9],fields:['n'],decode(v,e){e(0,3);e(1,4)}})`}]);assert.match(errors.issues.get('duplicate'),/duplicate/);assert.equal(errors.active.size,1);const o={};errors.active.get('bad').run(new DataView(new ArrayBuffer(0)),{},'packet',(k,v)=>o[k]=v);assert.equal(o['js.bad.status'],'error');assert.equal(o['js.bad.n'],undefined);assert.match(o['js.bad.error'],/numeric field/);
console.log('PASS JS registration, bidirectional dispatch, repeated values, rejection, framing, atomic errors');
