/** AST-based statement/function entry and explicit branch-arm coverage from
 * V8 precise ranges. Not equivalent to Istanbul's instrumented branch count. */
import fs from 'node:fs';import path from 'node:path';import {createRequire} from 'node:module';import {sourceSections,mergeSnapshots,digest} from './coverage-map.mjs';
const require=createRequire(import.meta.url);
const {parse,version:acorn}=require('internal/deps/acorn/acorn/dist/acorn');
const root=new URL('../',import.meta.url),html=fs.readFileSync(new URL('index.html',root),'utf8'),sections=sourceSections(html),dir=process.argv[2];if(!dir)throw Error('Usage: node --expose-internals tools/coverage-report.mjs OUTPUT_DIR');
const runs=JSON.parse(fs.readFileSync(path.join(dir,'runs.json')));if(!runs.length||runs.some(r=>r.status!=='PASS'))throw Error('Incomplete successful test run inventory');
const snaps=runs.flatMap(r=>{const x=JSON.parse(fs.readFileSync(path.join(dir,r.snapshot)));if(x.snapshots){if(x.errors?.length||!x.snapshots.length)throw Error('Incomplete browser snapshot '+r.snapshot);return x.snapshots}return [x]});
const merged=mergeSnapshots(sections,snaps),out={build:html.match(/data-build="([^"]+)"/)[1],indexSha256:digest(html),node:process.version,acorn,runs:runs.length,mappedScripts:merged.scripts,exactSections:merged.exact,uniqueLines:merged.partial,scope:runs.some(r=>r.runtime==='chromium')?'Chromium main-page execution; workers, popups and missing navigation scripts are not credited':'local Node regression execution; browser coverage not included',metrics:'source AST statement starts, function body entries, explicit branch-arm starts; unmapped points counted uncovered',sections:{},areas:{},total:{},uncoveredFunctions:[]};
const categories={
 'Capture import/export':/^(parseCapture|fileMetadata|CaptureReader|captureBlob|rawBlob|rawBytes|pcapngParts|exportPcapng|writePcapng|addCaptures|loadCaptureFiles|loadFiles|mergeDecoded|classicMergeBatch|parallelDecoded|sendDecode)$/,
 'Display filters':/^(compileFilter|compileRegistry|psRegistryField|psCanonicalReader|psCanonicalField|evalBitmap|invalidateBitmaps|bitmapPut|bitmapCombine|bitmapNumericSource|bitmapNumericChunk|bitmapNumericComparator|applyFilter|requestDisplayFilter|flushDisplayFilter|refreshLivePacketFilter)$/,
 'PDU/SDU correlation':/^(psTypedRows|psTypedRowPlans|psPlanForRowType|psSduFieldView|psGenericSduView|psMessageFieldView|psMessageField|psPacketScopedMatch|psCompactSduMatch|uaSduMatches|uaPacketScopedMatch|uaSduView|uaSduScopes|psPacketSdus|psMessageSdus|psPackSdus|psUnpackSdus|psTreeSduScopes)$/,
 'Protocol decoding (selected entry points)':/^(decode|native[A-Z].*|headerChecksums|uaDecodeService|decodeAppPayload)$/,
 'Reassembly (selected entry points)':/^(streamParts|transportIndex|reassembledPDUs|reassembledPDUsAsync|ipFragment.*|ipv4Fragments|fragmentCoverage|fragmentPayload|uaReassembledPDUs|uaPlainMessages|indexUnified)$/,
 'Resource management (selected entry points)':/^(psReplay.*|psResource.*|psReleaseResourceCaches|psCurrentResources|psClearSduCaches|PsSduCache|PsReplayCache|columnMemory)$/,
 'Detail and navigation (selected entry points)':/^(selectPacket|selectPhysicalSdu|selectApplicationMessage|renderDetails|setDetailGroups|psSduContextGroups|onPacketGridClick|renderPage|jumpTimeline|frameContextReturn|packetDisplayView|psRecordDetailFailure)$/,
};
const zero=()=>({statements:{total:0,observed:0,hit:0},functions:{total:0,observed:0,hit:0},explicitArms:{total:0,observed:0,hit:0}});
function count(group,kind,obs,hit){const x=group[kind];x.total++;x.observed+=obs;x.hit+=hit}
if(fs.existsSync(path.join(dir,'identity.json'))){
 const identity=JSON.parse(fs.readFileSync(path.join(dir,'identity.json')));
 if(identity.build!==out.build||identity.index_sha256!==out.indexSha256)throw Error('Coverage build identity mismatch');
 out.testSuiteSha256=identity.test_suite_sha256;
}
out.commands=runs.map(r=>r.command);
const total=zero();
for(const [section,source] of Object.entries(sections)){
 const ast=parse(source,{ecmaVersion:'latest',sourceType:section==='module'?'module':'script',allowAwaitOutsideFunction:true,locations:true});
 const bit=merged.result[section],summary=zero();out.sections[section]=summary;
 function record(kind,node,point,owner){
  const obs=bit.observed[point]||0,hit=bit.hit[point]||0;count(total,kind,obs,hit);count(summary,kind,obs,hit);
  for(const [area,re] of Object.entries(categories))if(re.test(owner||'')){out.areas[area]??=zero();count(out.areas[area],kind,obs,hit)}
  if(kind==='functions'&&!hit){out.uncoveredFunctions.push({section,name:owner||'(anonymous)',line:node.loc.start.line,sourceOffset:node.start,observed:!!obs})}
 }
 const arm=(n,owner)=>{if(!n)return;if(n.type==='BlockStatement'){if(!n.body.length)return;n=n.body[0]}record('explicitArms',n,n.start,owner)};
 function visit(n,owner,parent,key){
  if(!n||typeof n.type!=='string')return;
  if(n.type==='ClassDeclaration'&&n.id)owner=n.id.name;
  if(/^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)){
   const name=n.id?.name||(parent?.type==='VariableDeclarator'?parent.id?.name:parent?.type==='AssignmentExpression'&&parent.left.type==='Identifier'?parent.left.name:undefined);
   if(name)owner=name;record('functions',n,n.body.start,owner);
  }
  if((n.type.endsWith('Statement')&&!['BlockStatement','EmptyStatement'].includes(n.type))||n.type==='VariableDeclaration'||n.type==='ThrowStatement'||n.type==='ClassDeclaration')record('statements',n,n.start,owner);
  if(n.type==='IfStatement'||n.type==='ConditionalExpression'){arm(n.consequent,owner);arm(n.alternate,owner)}
  if(n.type==='LogicalExpression')arm(n.right,owner);
  if(n.type==='SwitchCase'&&n.consequent.length)arm(n.consequent[0],owner);
  if(n.type==='CatchClause')arm(n.body,owner);
  for(const [k,v] of Object.entries(n)){if(k==='loc')continue;if(Array.isArray(v)){for(const c of v)visit(c,owner,n,k)}else if(v&&typeof v==='object'&&v.type)visit(v,owner,n,k)}
 }
 visit(ast,null,null,null);
}
out.total=total;
const pct=(x)=>x.total?Math.round(1000*x.hit/x.total)/10:null;
for(const m of [out.total,...Object.values(out.sections),...Object.values(out.areas)])for(const x of Object.values(m)){x.percent=pct(x)}
fs.writeFileSync(path.join(dir,'coverage.json'),JSON.stringify(out,null,2)+'\n');
const summary=['# '+out.build+' measured JavaScript coverage','',out.scope+'. '+out.metrics+'.','', '| Scope | Statement entry | Function entry | Explicit branch arms |','|---|---:|---:|---:|',...Object.entries({'TOTAL':out.total,...out.sections,...out.areas}).map(([k,v])=>'| '+k+' | '+Object.values(v).map(x=>x.percent+'% ('+x.hit+'/'+x.total+')').join(' | ')+' |'),'','Full per-function gap inventory in coverage.json. Areas are selected named functions, not comprehensive partitions.'];
fs.writeFileSync(path.join(dir,'coverage.md'),summary.join('\n')+'\n');console.log(summary.join('\n'));
