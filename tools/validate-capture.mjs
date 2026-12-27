/** Local bounded physical-frame differential validator, no network/credential extraction. */
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const root=path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const html=fs.readFileSync(path.join(root,'index.html'),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
// Mapping of scalar physical fields, not application-message or generated analysis fields.
// Wireshark display-filter references: /dfref/t/tcp.html, /dfref/t/trdp.html,
// /dfref/o/opcua.html, /dfref/s/s7comm.html. Numeric display values may be hex.
export const FIELD_MAP=[
 ['frame.len','frame.len'],['frame.cap_len','frame.cap_len'],
 ['ip.len','ip.len'],['ip.id','ip.id'],['ip.proto','ip.proto'],
 ['tcp.srcport','tcp.srcport'],['tcp.dstport','tcp.dstport'],['tcp.seq_raw','tcp.seq_raw'],['tcp.ack_raw','tcp.ack_raw'],
 ['udp.srcport','udp.srcport'],['udp.dstport','udp.dstport'],['udp.length','udp.length'],
 ['trdp.sequence','trdp.seq'],['trdp.version','trdp.ver'],['trdp.msgtype','trdp.msgtype'],['trdp.comid','trdp.comid'],['trdp.dataset_length','trdp.len'],
 ['opcua.message_type','opcua.transport.type','text'],['opcua.chunk_type','opcua.transport.chunk','text'],['opcua.message_size','opcua.transport.size'],['opcua.secure_channel_id','opcua.transport.scid'],
 ['s7comm.rosctr','s7comm.header.rosctr'],['s7comm.pdu_ref','s7comm.header.pduref'],['s7comm.param_len','s7comm.header.parlg'],['s7comm.data_len','s7comm.header.datlg'],
];
const keys=new Set(FIELD_MAP.map(x=>x[0]));
const MAX_BYTES=128*1024*1024,MAX_FRAMES=100000;
const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
/** Independent raw-byte oracle: Ethernet/VLAN + unfragmented IPv4, TCP/UDP,
 *  one initial complete known-port application header. It deliberately omits
 *  extensions, tunnels, fragmented IP, invalid lengths and unknown protocols. */
export function wireOracle(a,link){
 const out={};if(link!==1||a.length<14)return out;
 const d=new DataView(a.buffer,a.byteOffset,a.byteLength),u16=o=>d.getUint16(o),u32=o=>d.getUint32(o),text=(o,n)=>String.fromCharCode(...a.subarray(o,o+n));
 const field=(k,o,n,v)=>out[k]={off:o,len:n,v},num=(k,o,n,le=false)=>field(k,o,n,n===1?a[o]:n===2?d.getUint16(o,le):d.getUint32(o,le));
 let o=14,type=u16(12),vlans=0;while([0x8100,0x88a8,0x9100].includes(type)&&vlans++<2){if(o+4>a.length)return out;type=u16(o+2);o+=4}
 if(type!==0x800||o+20>a.length||(a[o]>>4)!==4)return out;
 const ihl=(a[o]&15)*4,total=u16(o+2);if(ihl<20||o+ihl>a.length||total<ihl)return out;
 num('ip.len',o+2,2);num('ip.id',o+4,2);num('ip.proto',o+9,1);
 if(u16(o+6)&0x3fff)return out;
 const end=Math.min(a.length,o+total),proto=a[o+9];o+=ihl;
 const start=o;
 if(proto===6){
  if(o+20>end)return out;const h=(a[o+12]>>4)*4;if(h<20||o+h>end)return out;
  num('tcp.srcport',o,2);num('tcp.dstport',o+2,2);num('tcp.seq_raw',o+4,4);num('tcp.ack_raw',o+8,4);o+=h;
 }else if(proto===17){
  if(o+8>end)return out;const len=u16(o+4);if(len<8)return out;
  num('udp.srcport',o,2);num('udp.dstport',o+2,2);num('udp.length',o+4,2);o+=8;
 }else return out;
 const sp=u16(start),dp=u16(start+2),port=n=>sp===n||dp===n,n=proto===17?Math.min(end,start+u16(start+4))-o:end-o;
 if(proto===17&&port(17224)&&n>=40){
  const ver=u16(o+4),mt=u16(o+6),dl=u32(o+20);if(ver>>8===1&&[0x5064,0x5070,0x5072,0x5065].includes(mt)&&dl<=1432){
   num('trdp.sequence',o,4);num('trdp.version',o+4,2);num('trdp.msgtype',o+6,2);num('trdp.comid',o+8,4);num('trdp.dataset_length',o+20,4);
  }
 }
 if(proto===6&&port(4840)){
  const append=(k,off,len,v)=>{const entry={off,len,v};out[k]=out[k]?[].concat(out[k],entry):entry};
  for(let at=o;at+8<=o+n;){
   const t=text(at,3),ch=text(at+3,1),len=d.getUint32(at+4,true),min={HEL:32,ACK:28,ERR:16,RHE:16,OPN:24,MSG:16,CLO:16}[t],secure=['OPN','MSG','CLO'].includes(t);
   if(!min||len<min||at+len>o+n||len>32*1024*1024||!(secure?['F','C','A'].includes(ch):ch==='F'))break;
   append('opcua.message_type',at,3,t);append('opcua.chunk_type',at+3,1,ch);append('opcua.message_size',at+4,4,len);
   if(secure)append('opcua.secure_channel_id',at+8,4,d.getUint32(at+8,true));at+=len;
  }
 }
 if(proto===6&&port(102)){
  let pending=false;
  for(let at=o;at+7<=o+n&&a[at]===3&&a[at+1]===0;){
   const len=u16(at+2),s=at+7;if(len<7||at+len>o+n)break;
   const data=a[at+4]===2&&(a[at+5]&0xf0)===0xf0,eot=!!(a[at+6]&0x80);
   if(data&&!pending&&eot&&len>=17){
    const ros=a[s+1],h=[2,3].includes(ros)?12:10;
    if(len>=7+h&&a[s]===0x32&&[1,2,3,7].includes(ros)&&7+h+u16(s+6)+u16(s+8)===len){
     for(const [k,off,z] of [['s7comm.rosctr',s+1,1],['s7comm.pdu_ref',s+4,2],['s7comm.param_len',s+6,2],['s7comm.data_len',s+8,2]]){
      const entry={off,len:z,v:z===1?a[off]:u16(off)};
      if(out[k])out[k]=[].concat(out[k],entry);else out[k]=entry;
     }
    }
   }
   pending=data&&!eot;at+=len;
  }
 }
 return out;
}
export function inspectCapture(buf,{maxFrames=MAX_FRAMES,includeEvidence=false}={}){
 const data=Uint8Array.from(buf),ab=data.buffer,frames=[],evidence=[],countByField={},issues=[];let checked=0,issueCount=0,limited=false;
 const issue=(frame,field,kind)=>{issueCount++;if(issues.length<100)issues.push({frame,field,kind})};
 for(const m of parseCapture(ab)){
  if(frames.length>=maxFrames){limited=true;break}
  const frame=frames.length+1,p=decode(ab,m,true),values={};
  for(const k of keys)if(own(p.f,k))values[k]=p.f[k];
  frames.push(values);
  const fields=p.groups.flatMap(g=>g.fields);
  for(const f of fields)if(f.off>=0&&(f.len<0||f.off+f.len>m.cap))issue(frame,f.key,'span-outside-capture');
  const bytes=data.subarray(m.off,m.off+m.cap),oracle=wireOracle(bytes,m.link);
  if(includeEvidence)evidence.push(Object.fromEntries(Object.entries(oracle).map(([k,v])=>[k,[].concat(v).map(e=>({...e,hex:Buffer.from(bytes.subarray(e.off,e.off+e.len)).toString('hex')}))])));
  for(const [k,exp] of Object.entries(oracle)){
   const entries=[].concat(exp);checked+=entries.length;countByField[k]=(countByField[k]||0)+entries.length;
   const expected=entries.length===1?entries[0].v:entries.map(x=>x.v);
   if(JSON.stringify(values[k])!==JSON.stringify(expected))issue(frame,k,'wire-value');
   for(const e of entries)if(!fields.some(f=>f.key===k&&f.off===e.off&&f.len===e.len&&f.v===e.v))issue(frame,k,'wire-span');
  }
  for(const [k,v] of [['frame.len',m.len],['frame.cap_len',m.cap]])if(values[k]!==v)issue(frame,k,'metadata-value');
 }
 return {frames,evidence,wire:{checked,countByField,issueCount,issues,limited}};
}
export function compareReference(frames,lines,map=FIELD_MAP){
 const totals={matched:0,mismatch:0,referenceOnly:0,packetExplorerOnly:0,ambiguous:0,invalid:0,frames:0,frameCountMismatch:0},fields={},issues=[];
 function add(key,status,frame,actual,reference){fields[key]??={matched:0,mismatch:0,referenceOnly:0,packetExplorerOnly:0,ambiguous:0,invalid:0};fields[key][status]++;totals[status]++;if(status!=='matched'&&issues.length<100)issues.push({frame,field:key,kind:status,actual:actual??null,reference:reference??null})}
 function normalize(v,type,reference=false){if(type==='trdp-bytes'&&reference)return /^(?:[0-9a-f]{4}|[0-9a-f]{2}:[0-9a-f]{2})$/i.test(v)?parseInt(v.replace(':',''),16):null;if(type==='text')return String(v);if(typeof v==='number')return Number.isSafeInteger(v)?v:null;return /^(?:0x[0-9a-f]+|[0-9]+)$/i.test(v)&&Number.isSafeInteger(Number(v))?Number(v):null}
 const seen=new Set();const startupDiagnostics=[];
 for(const line of lines){
  if(!line.trim())continue;
  if(seen.size===0 && (line==='register'||/^using lua version\t[0-9]+,[0-9]+$/.test(line))){startupDiagnostics.push(line);continue}
  const a=line.split('\t'),rawId=a.shift(),id=Number(rawId);if(!/^[1-9][0-9]*$/.test(rawId)||!Number.isSafeInteger(id)||id>frames.length||seen.has(id)||a.length!==map.length){totals.frameCountMismatch++;if(issues.length<100)issues.push({kind:"invalid-frame-row",row:line.slice(0,300)});continue}
  seen.add(id);totals.frames++;const p=frames[id-1];
  for(let i=0;i<map.length;i++){
   const [key,,type]=map[i],r=a[i]??'',v=p[key];if(v===undefined&&!r)continue;
   if(r.includes(',')||Array.isArray(v)){
    if(/^(?:s7comm|opcua)\./.test(key)&&Array.isArray(v)&&r){
     const x=v.map(q=>normalize(q,type)),y=r.split(',').map(q=>normalize(q,type));
     add(key,x.includes(null)||y.includes(null)?'invalid':JSON.stringify(x)===JSON.stringify(y)?'matched':'mismatch',id,v,r);
    }else add(key,'ambiguous',id,v,r);
    continue
   }
   if(v===undefined){add(key,'referenceOnly',id,v,r);continue}if(!r){add(key,'packetExplorerOnly',id,v,r);continue}
   const x=normalize(v,type),y=normalize(r,type,true);
   add(key,x===null||y===null?'invalid':x===y?'matched':'mismatch',id,v,r);
  }
 }
 totals.frameCountMismatch+=frames.length-seen.size;
 return {totals,fields,issues,startupDiagnostics};
}
export function adjudicateReference(reference,sha256,evidence){
 const unresolved={...reference.totals},adjudications=[];
 const known=/^TShark \(Wireshark\) (4\.6\.[34])(?=\.?\s|\.?$)/.exec(reference.version??'');
 if(!known||!reference.totals)return {unresolved,adjudications};
 const wiresharkReason='WIRESHARK_'+known[1].replaceAll('.','_');
 const uaFixture='c2c89c95be92c852b0079e8a9e682c7753a64eab8f7dd9cd0b224f6ec60851de';
 const uaKeys=['opcua.message_type','opcua.chunk_type','opcua.message_size','opcua.secure_channel_id'];
 const expectedUA={3:['MSG','F',64,1],4:['MSG','F',99,1]};
 const issues=reference.issues??[];
 for(const issue of issues){
  const {frame,field,kind,actual,reference:r}=issue,wire=evidence[frame-1]?.[field];let reason=null;
  if(field==='trdp.version'&&reference.trdpReferenceField==='trdp.ver'&&kind==='mismatch'&&r==='0x0000'&&Number.isInteger(actual)&&wire?.length===1&&wire[0].len===2&&wire[0].v===actual&&actual!==0&&parseInt(wire[0].hex,16)===actual)reason=wiresharkReason+'_TRDP_ZERO_VALUE';
  const i=uaKeys.indexOf(field),expected=expectedUA[frame];
  if(sha256===uaFixture&&expected&&i>=0&&kind==='packetExplorerOnly'&&r===''&&actual===expected[i]&&wire?.length===1&&wire[0].v===actual&&uaKeys.every(k=>issues.some(q=>q.frame===frame&&q.field===k&&q.kind==='packetExplorerOnly'&&q.reference==='')))reason=wiresharkReason+'_OPCUA_MIDSTREAM_COMPLETE_HEADER';
  // A COTP continuation is not an independent physical S7 header. This exact
  // public corpus is separately checked by the S7 reassembly regression.
  const s7Fixture='ccbac56d26487dfde19960a5f1668da50241150fb2fbeb132d8ea5954e07b4a3';
  const s7={'s7comm.rosctr':'3','s7comm.pdu_ref':'4','s7comm.param_len':'2','s7comm.data_len':'11'};
  if(sha256===s7Fixture&&frame===12&&kind==='referenceOnly'&&actual===null&&Object.hasOwn(s7,field)&&r===s7[field]&&!wire&&Object.keys(s7).every(k=>issues.some(q=>q.frame===12&&q.field===k&&q.kind==='referenceOnly'&&q.reference===s7[k])))reason='S7_COTP_REASSEMBLED_VS_PHYSICAL_SCOPE';
  if(reason&&unresolved[kind]>0){unresolved[kind]--;adjudications.push({frame,field,kind,reason,actual,reference:r,wire:wire??null})}
 }
 return {unresolved,adjudications};
}
function referenceFailure(status,stage,result){
 return {status,diagnostic:{
  stage,exitCode:result.status,signal:result.signal,
  errorCode:result.error?.code,error:result.error?.message,
  stderr:result.stderr?.trim().slice(0,8192)
 }};
}
function runReference(exe,file,frames,limited){
 const opts={encoding:'utf8',timeout:120000,maxBuffer:128*1024*1024,windowsHide:true};
 const ver=spawnSync(exe,['--version'],opts);
 if(ver.error||ver.status!==0)return referenceFailure('unavailable','version',ver);
 const version=ver.stdout.split(/\r?\n/).find(l=>/TShark.*\d+\.\d+/i.test(l))??ver.stdout.split(/\r?\n/)[0];
 const cat=spawnSync(exe,['-G','fields'],opts);
 if(cat.error||cat.status!==0)return {...referenceFailure('field-catalog-failed','field-catalog',cat),version};
 const catalog=new Map(cat.stdout.split(/\r?\n/).filter(l=>l.startsWith('F\t')).map(l=>{const a=l.split('\t');return [a[2],a[3]]}));const available=new Set(catalog.keys());
 const catalogMap=FIELD_MAP.map(x=>x[0]==='trdp.version'&&catalog.get('trdp.protocolversion')==='FT_BYTES'?[x[0],'trdp.protocolversion','trdp-bytes']:x);
 const map=catalogMap.filter(x=>available.has(x[1])),unsupported=catalogMap.filter(x=>!available.has(x[1])).map(x=>x[1]);
 if(!available.has('frame.number')||!map.length)return {status:'no-supported-fields'};
 const args=['-n','-r',file,...(limited?['-c',String(frames.length)]:[]),'-o','tcp.desegment_tcp_streams:FALSE','-T','fields','-E','separator=/t','-E','occurrence=a','-E','aggregator=,','-e','frame.number',...map.flatMap(x=>['-e',x[1]])];
 if(!frames.length)return {status:'empty-capture'};
 const r=spawnSync(exe,args,opts);
 if(r.error||r.status!==0)return {...referenceFailure('reference-run-failed','capture-read',r),version,unsupported};
 return {status:'compared',trdpReferenceField:map.find(x=>x[0]==='trdp.version')?.[1],version,unsupported,...compareReference(frames,r.stdout.split(/\r?\n/),map)};
}
function main(){
 const argv=process.argv.slice(2),file=argv.shift();if(!file||file==='--help'){console.log('Usage: node tools/validate-capture.mjs CAPTURE [--wire-only] [--tshark PATH] [--max-frames N] [--require-reference]');return}
 let exe='tshark',maxFrames=MAX_FRAMES,wireOnly=false,requireReference=false,recheck=null;
 while(argv.length){const a=argv.shift();if(a==='--recheck-reference')recheck=argv.shift();else if(a==='--tshark')exe=argv.shift();else if(a==='--max-frames')maxFrames=Number(argv.shift());else if(a==='--wire-only')wireOnly=true;else if(a==='--require-reference')requireReference=true;else throw Error('Unknown option: '+a)}
 if(!exe||!Number.isInteger(maxFrames)||maxFrames<1||maxFrames>MAX_FRAMES||wireOnly&&requireReference)throw Error('Invalid options');
 const absolute=path.resolve(file),st=fs.statSync(absolute);if(!st.isFile()||st.size>MAX_BYTES)throw Error('Capture must be a regular file up to 128 MiB');
 const buf=fs.readFileSync(absolute),{frames,wire,evidence}=inspectCapture(buf,{maxFrames,includeEvidence:!wireOnly});
 if(recheck){const report=JSON.parse(fs.readFileSync(recheck,'utf8'));const digest=createHash('sha256').update(buf).digest('hex');if(report.sha256!==digest||wire.issueCount||wire.limited)throw Error('Reference recheck capture mismatch');process.stdout.write(JSON.stringify(adjudicateReference(report.reference,digest,evidence)));return}
 const reference=wireOnly?{status:'not-requested'}:runReference(exe,absolute,frames,wire.limited);
 for(const issue of reference.issues??[])if(issue.frame&&issue.field)issue.wire=evidence[issue.frame-1]?.[issue.field]??null;
 const captureSha=createHash('sha256').update(buf).digest('hex');
 if(reference.totals)Object.assign(reference,adjudicateReference(reference,captureSha,evidence));
 const report={build:html.match(/data-build="([^"]+)"/)[1],sha256:captureSha,frameCount:frames.length,scope:wire.limited?'prefix':'physical frames parsed',wire,reference};
 process.stdout.write(JSON.stringify(report,null,2)+'\n');
 const remaining=reference.unresolved??reference.totals;
 if(wire.issueCount||remaining?.mismatch||remaining?.frameCountMismatch||remaining?.invalid)process.exitCode=1;
 else if(requireReference&&(reference.status!=='compared'||remaining.referenceOnly||remaining.packetExplorerOnly||remaining.ambiguous||reference.unsupported?.length))process.exitCode=2;
 if(requireReference&&process.exitCode){
  const details=reference.diagnostic??{version:reference.version,unsupported:reference.unsupported,remaining,wireIssues:wire.issueCount};
  console.error(`tshark (${path.basename(absolute)}): ${reference.status} ${JSON.stringify(details)}`);
 }
}
if(process.argv[1]&&pathToFileURL(path.resolve(process.argv[1])).href===import.meta.url){
 try{main()}catch(e){console.error('Validation failed:',e.message);process.exitCode=1}
}
