import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8'),mod=html.split('<script type="module">')[1].split('</script>')[0];
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const grab=(a,b)=>{const i=mod.indexOf(a),j=mod.indexOf(b,i+1);assert(i>=0&&j>i,a);return mod.slice(i,j)};
vm.runInThisContext(grab('function psSduContextGroups(','async function selectPhysicalSdu('));
const bytes=fs.readFileSync(new URL('../examples/topology-demo.pcap',import.meta.url)),buf=bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength);
const meta=[...parseCapture(buf)].find(m=>decode(buf,m).f.trdp),decoded=decode(buf,meta,true);
assert(decoded.f.trdp);
const p={id:1,file:0,...meta,...decoded,f:{...decoded.f,'test.id':[1,2],'test.value':[11,99],'other.id':[5,6]}};
const a={kind:'plugin',path:'Entry A',fields:{'test.id':1,'test.value':11},owned:['test.id','test.value'],namespaces:['test'],ranges:{}},b={...a,path:'Entry B',fields:{'test.id':2,'test.value':99}},other={...a,path:'Other',fields:{'other.id':5},owned:['other.id'],namespaces:['other']};
const groups=[...decoded.groups,{name:'Plugin',fields:[{key:'test.id',v:[1,2]},{key:'test.value',v:[11,99]},{key:'other.id',v:[5,6]}]},{name:'Reassembly references (original packet bytes)',fields:[{key:'pdu.test.id',v:[1,2]}]}];
const view=psSduFieldView(null,p,a),ctx=psSduContextGroups(groups,a,view,[a,b,other]);
const trdp=ctx.find(g=>g.name==='TRDP PD');
assert(trdp,'TRDP native header absent on virtual physical SDU');
assert.equal(trdp.fields.find(f=>f.key==='trdp.comid').v,view['trdp.comid']);
assert.equal(trdp.fields.find(f=>f.key==='trdp.comid').off,decoded.groups.find(g=>g.name==='TRDP PD').fields.find(f=>f.key==='trdp.comid').off);
assert(ctx.some(g=>g.name==='UDP'));assert(ctx.some(g=>g.name==='IPv4'));
assert(!ctx.some(g=>g.name==='Plugin'||g.name.startsWith('Reassembly references')));
assert.equal(view['test.id'],1);assert.equal(view['test.value'],11);assert.equal(psSduFieldView(null,p,b)['test.value'],99);
// Same selection with a reconstructed UDP parent: use only its own indexed
// protocol fields and exact local byte spans, not the completion frame aggregate.
const rf={'trdp':true,'trdp.comid':777,'test.id':[1,2],'test.value':[11,99]};
const r={kind:'IP Datagram',id:1,frame:1,frames:[1],protocol:'IP Datagram',app:{fields:rf,protocol:'TRDP PD'},fields:rf};
const v=psSduFieldView(r,p,a),virtual=psSduContextGroups([{name:'Application · TRDP PD',fields:[{key:'trdp.comid',rawKey:'reassembled.trdp.comid',v:777,off:8,len:4,tree:true,depth:1},{key:'test.value',rawKey:'reassembled.test.value',v:[11,99],off:40,len:2}]}],a,v,[a,b]);
assert.equal(virtual[0].fields.length,1);assert.equal(virtual[0].fields[0].v,777);assert.equal(virtual[0].fields[0].off,8);assert.equal(virtual[0].fields[0].tree,undefined);
assert.equal(v['trdp.comid'],777);
// OPC UA sibling parameter paths must not leak even if represented in parent fields.
const ua={kind:'opcua',path:'opcua.parameters.nodes[0]',fields:{'opcua.nodeid':'ABC'},values:[]};
const u=psSduContextGroups([{name:'Application · OPC UA',fields:[{key:'opcua.service_id',v:631,off:0,len:4},{key:'opcua.parameters.nodes[1].nodeid',v:'DEF',off:10,len:4}]}],ua,{'opcua.service_id':631,'opcua.parameters.nodes[1].nodeid':'DEF'},[ua]);
assert.deepEqual(u[0].fields.map(f=>f.key),['opcua.service_id']);
console.log('PASS RC131 native TRDP/UDP/IP parent details and byte offsets; reconstructed parent, sibling ownership and OPC UA sibling isolation');
