import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");
const bundle = fs.readFileSync(new URL("../src/storage/bundle-ui.js", import.meta.url), "utf8");
const unified = fs.readFileSync(
  new URL("../src/reassembly/unified-ui.js", import.meta.url),
  "utf8"
);
const designer = fs.readFileSync(
  new URL("../src/protocols/designer-codec-ui.js", import.meta.url),
  "utf8"
);
const details = fs.readFileSync(new URL("../src/ui/protocol-fields.js", import.meta.url), "utf8");
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const grab = (source, a, b) => {
  const i = source.indexOf(a),
    j = source.indexOf(b, i + 1);
  assert(i >= 0 && j > i, a);
  return source.slice(i, j);
};
const zip = await new Function(
  "file",
  grab(bundle, "const zipLimit =", "async function zipWrite(") + "\nreturn zipRead(file)"
)(new Blob([fs.readFileSync(new URL("../examples/demo-bundle.zip", import.meta.url))]));
const demo = zip.get("captures/PacketScope-TRDP-Analysis-Demo.pcap");
assert(demo?.length);
const buf = demo.buffer.slice(demo.byteOffset, demo.byteOffset + demo.byteLength),
  packetStores = newPacketStores(),
  packets = [];
for (const m of parseCapture(buf)) {
  const id = packets.length + 1,
    p = { ...m, ...decode(buf, m), id, file: 0 };
  p.f = packetStores.fields.row(id - 1, p.f);
  packets.push(p);
}
const captures = [
  {
    source: new Blob([buf]),
    reader: new CaptureReader(new Blob([buf])),
    name: "TRDP Analysis Demo",
  },
];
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
`;
await new Function(
  "assert",
  "packets",
  "captures",
  "packetStores",
  `return (async()=>{${env}\n${source}
await indexTrdpPdPdus();
const q=compileRegistry(defaultConfig(),new Map()).compileView('trdp'),matches=packets.filter(p=>q(p.f)&&completeTrdpPd(p));
assert(matches.length>0);
for(const sduRows of [false,true])for(const showReassemblyDetails of [false,true]){
 config.sduRows=sduRows;config.showReassemblyDetails=showReassemblyDetails;
 for(const p of matches){
  await selectPacket(p.id);
  assert(detailGrid.records.some(r=>r.kind==='layer'&&r.layer==='TRDP PD'),'frame '+p.id+': '+$('hex').textContent);
  const native=detailGrid.records.find(r=>r.rawKey==='trdp.comid');assert.equal(native?.value,p.f['trdp.comid']);assert.equal(native.off,p.payload+8);assert.equal(native.len,4);
  const alias=detailGrid.records.find(r=>r.rawKey==='pdu.trdp.comid');
  if(showReassemblyDetails){assert.equal(alias?.value,native.value);assert.equal(alias.off,native.off);assert.equal(alias.len,4)}else assert.equal(alias,undefined);
  assert($('hex').psBytes?.length===p.cap);assert($('detailEmpty').hidden);
  $('detailSearch').value='trdp';renderDetails();assert(detailGrid.records.some(r=>r.rawKey==='trdp.comid'));
  $('detailSearch').value='';renderDetails();
 }
}
console.log('PASS RC132 actual bundled TRDP Analysis Demo: '+matches.length+' selected PD frames × 4 SDU/reassembly display settings; native Protocol Fields grid, live detail search and exact byte ranges');
})()`
)(assert, packets, captures, packetStores);
