/** Frozen shipped-capture coverage and production packet-selection/detail rendering.
 * Native decode and physical detail model only: no claim of real W2UI or full
 * application-reassembly/plug-in coverage. The separate browser gates cover those. */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("../", import.meta.url)),
  html = fs.readFileSync(root + "index.html", "utf8");
const bundle = fs.readFileSync(root + "src/storage/bundle-ui.js", "utf8");
const unified = fs.readFileSync(root + "src/reassembly/unified-ui.js", "utf8");
const designer = fs.readFileSync(root + "src/protocols/designer-codec-ui.js", "utf8");
const details = fs.readFileSync(root + "src/ui/protocol-fields.js", "utf8");
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const grab = (source, a, b) => {
  const i = source.indexOf(a),
    j = source.indexOf(b, i + 1);
  assert(i >= 0 && j > i, a);
  return source.slice(i, j);
};
const readZip = new Function(
  "file",
  grab(bundle, "const zipLimit =", "async function zipWrite(") + "\nreturn zipRead(file)"
);
function* walk(d) {
  for (const x of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, x.name);
    if (x.isDirectory()) yield* walk(p);
    else yield p;
  }
}
const entries = new Map();
for (const folder of ["examples", "tests/fixtures"])
  for (const p of walk(root + folder)) {
    const name = path.relative(root, p).replaceAll("\\", "/");
    if (/\.pcap(?:ng)?$/i.test(p)) entries.set(name, fs.readFileSync(p));
    else if (/\.zip$/i.test(p))
      for (const [n, b] of await readZip(new Blob([fs.readFileSync(p)])))
        if (/\.pcap(?:ng)?$/i.test(n)) entries.set(name + "!" + n, b);
  }
const baseline = JSON.parse(fs.readFileSync(root + "tests/qa-capture-baseline-rc133.json", "utf8"));
assert.deepEqual(
  [...entries.keys()].sort(),
  Object.keys(baseline).sort(),
  "capture inventory changed: review baseline explicitly"
);
const source = [
  grab(unified, "function unifiedSet(", "function unifiedAppend("),
  grab(designer, "function customDecode(", "function customEncode("),
  grab(unified, "const TRDP_PD_PDU_HEADERS =", "function originalIds("),
  grab(details, "let detailGroups =", "function detailValue("),
  grab(details, "function detailValue(", "function detailMatches("),
  grab(details, "function detailMatches(", "const detailGrid ="),
  grab(details, "function renderDetails(", '$("detailSearch").addEventListener'),
  grab(details, "function psPacketMessageFieldKeys(", "renderDetails();"),
].join("\n");
const env = `let selected=null,selectedMessage=null,selectedSduIndex=null,detailRequest=0;
const config={messageRows:true,sduRows:true,showReassemblyDetails:true},unifiedRows=[],unifiedKeys=new Set(),xmlProject={telegrams:new Map(),catalog:new Map()},jsProject={active:new Map()},customProject={byPort:new Map()};
const elements={},$=id=>elements[id]??={value:'',textContent:'',hidden:false},detailGrid={records:[],last:{},selectNone(){},refresh(){},select(){}},tick=async()=>{},mark=()=>{},showHex=(_p,b)=>{$('hex').psBytes=b};
let injectFault=false;const packetBuffer=async(c,p)=>{if(injectFault)throw Error('QA injected detail fault');return realPacketBuffer(c,p)};
`;
const exercise = new Function(
  "assert",
  "packets",
  "captures",
  "packetStores",
  "buf",
  "samples",
  "name",
  "realPacketBuffer",
  "injectCheck",
  `return (async()=>{${env}\n${source}
await indexTrdpPdPdus();let selections=0,fieldsChecked=0,byteRanges=0,searches=0;
for(const p of samples){
 const expected=decode(buf,p,true),ctx=name+' frame '+p.id+' '+p.proto;
 for(const messageRows of [false,true])for(const sduRows of [false,true])for(const references of [false,true]){
  config.messageRows=messageRows;config.sduRows=sduRows;config.showReassemblyDetails=references;
  $('detailSearch').value='';await selectPacket(p.id);selections++;
  assert.equal(detailDiagnostics.count,0,ctx+' caught failure '+JSON.stringify(detailDiagnostics.last));
  assert($('hex').psBytes?.length===p.cap,ctx+' missing or wrong hex bytes');assert($('detailEmpty').hidden,ctx+' empty Protocol Fields');
  const seen=new Map();
  for(const g of expected.groups){
   if(!g.fields.length)continue;
   const index=seen.get(g.name)||0;seen.set(g.name,index+1);
   const actual=detailGroups.filter(x=>x.name===g.name)[index];assert(actual,ctx+' missing layer '+g.name);
   assert(detailGrid.records.some(r=>r.kind==='layer'&&r.groupId===actual.id),ctx+' missing layer row '+g.name);
   for(const f of g.fields){
    const value=(f.key.endsWith('.checksum.status')||f.key==='tcp.window_size')?(p.f[f.key]??f.v):f.v;
    // S7's synthetic return-code aggregate is now display-only hidden when
    // exact indexed item rows are present. Verify the same value independently
    // through the complete ordered canonical items and their original ranges.
    if(f.key==='s7comm.return_code'){
     const codes=actual.fields.filter(x=>(x.rawKey??x.key).startsWith('s7comm.data_items[')&&(x.rawKey??x.key).endsWith('].return_code'));
     if(codes.length){assert(!actual.fields.some(x=>(x.rawKey??x.key)===f.key),ctx+' redundant S7 alias');assert.deepEqual(codes.map(x=>x.v),[].concat(value),ctx+' S7 alias reconstructed from visible items');if(f.off>=0){assert.equal(codes[0].off,f.off);assert.equal(codes[0].len,f.len);byteRanges++}fieldsChecked++;continue}
    }
    const field=actual.fields.find(x=>(x.rawKey??x.key)===f.key&&x.off===f.off&&x.len===f.len&&JSON.stringify(x.v)===JSON.stringify(value));
    assert(field,ctx+' native field mismatch '+g.name+' '+f.key);
    fieldsChecked++;
    if(field.off>=0&&field.len>0){assert(field.off+field.len<=p.cap,ctx+' invalid range '+field.key);byteRanges++}
   }
  }
  const visible=detailGrid.records.filter(r=>r.kind==='field'&&typeof r.rawKey==='string'&&/^[a-z][a-z0-9._]+$/i.test(r.rawKey)&&!r.rawKey.startsWith('frame.'));
  if(visible.length){const key=visible[visible.length-1].rawKey;$('detailSearch').value=key;renderDetails();assert(detailGrid.records.some(r=>r.rawKey===key),ctx+' live detail search lost '+key);searches++;$('detailSearch').value='';renderDetails()}
 }
}
if(injectCheck){
 injectFault=true;await selectPacket(samples[0].id);assert.equal(detailDiagnostics.count,1);assert.equal(detailDiagnostics.last.stage,'packet-detail');assert.equal(detailDiagnostics.last.message,'QA injected detail fault');assert.equal(detailGrid.records.length,0);
 injectFault=false;await selectPacket(samples[0].id);assert.equal(detailDiagnostics.count,1,'healthy selection must not erase the caught-failure evidence');assert($('detailEmpty').hidden);
}
return {selections,fieldsChecked,byteRanges,searches};
})()`
);
let totalFrames = 0,
  totalSelections = 0,
  totalFields = 0,
  totalRanges = 0,
  totalSearches = 0,
  selectedFrames = 0;
const protocols = new Set();
for (const [name, b] of entries) {
  const buf = b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength),
    packetStores = newPacketStores(),
    packets = [],
    counts = {},
    byShape = new Map();
  for (const m of parseCapture(buf)) {
    const id = packets.length + 1,
      d = decode(buf, m),
      p = { ...m, ...d, id, file: 0 };
    p.f = packetStores.fields.row(id - 1, d.f);
    packets.push(p);
    counts[d.proto] = (counts[d.proto] || 0) + 1;
    protocols.add(d.proto);
    const shape = d.proto + "|" + Object.keys(d.f).sort().join(",");
    const a = byShape.get(shape) ?? [];
    a.push(p);
    byShape.set(shape, a);
  }
  assert.equal(packets.length, baseline[name].count, name + " frame count");
  assert.deepEqual(counts, baseline[name].protocols, name + " native protocol histogram");
  // Fully visit small fixtures, sample first/middle/last for each distinct indexed field shape on larger ones.
  const samples =
    packets.length <= 128
      ? packets
      : [
          ...new Set(
            [...byShape.values()].flatMap((a) => [a[0], a[Math.floor(a.length / 2)], a.at(-1)])
          ),
        ].sort((a, b) => a.id - b.id);
  assert(samples.length, name + " no selection samples");
  const file = new Blob([buf]),
    captures = [{ source: file, reader: new CaptureReader(file), name }];
  const stats = await exercise(
    assert,
    packets,
    captures,
    packetStores,
    buf,
    samples,
    name,
    packetBuffer,
    totalSelections === 0
  );
  totalFrames += packets.length;
  selectedFrames += samples.length;
  totalSelections += stats.selections;
  totalFields += stats.fieldsChecked;
  totalRanges += stats.byteRanges;
  totalSearches += stats.searches;
  console.log(
    "PASS",
    name,
    "frames",
    packets.length,
    "selected",
    samples.length,
    "views",
    stats.selections
  );
}
console.log(
  "PASS QA corpus",
  JSON.stringify({
    captures: entries.size,
    decodedFrames: totalFrames,
    nativeProtocolLabels: protocols.size,
    selectedFrames,
    detailViews: totalSelections,
    fieldsCompared: totalFields,
    byteRanges: totalRanges,
    detailSearches: totalSearches,
    injectedCaughtErrorDetected: true,
  })
);
