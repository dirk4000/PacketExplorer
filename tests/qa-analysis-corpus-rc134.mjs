/** Independent predicates on decoded native fields; production bitmap and raw reader,
 * all bundled captures; multi-file PCAPNG round trip via streaming exporter. */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("../", import.meta.url)),
  html = fs.readFileSync(root + "index.html", "utf8");
const bundle = fs.readFileSync(root + "src/storage/bundle-ui.js", "utf8"),
  worker = fs.readFileSync(root + "src/workers/index-and-decode.js", "utf8");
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
const baseline = JSON.parse(fs.readFileSync(root + "tests/qa-capture-baseline-rc133.json", "utf8")),
  archives = new Map();
const registry = compileRegistry(defaultConfig(), new Map());
const cases = [
  ["tcp", (p) => !!p.f.tcp],
  ["udp", (p) => !!p.f.udp],
  ["trdp", (p) => !!p.f.trdp],
  ["tcp || udp", (p) => !!(p.f.tcp || p.f.udp)],
  ["not (tcp || udp)", (p) => !p.f.tcp && !p.f.udp],
  ["udp && not trdp", (p) => !!p.f.udp && !p.f.trdp],
  ["tcp && not tcp", () => false],
  ["frame.len >= 100", (p) => p.len >= 100],
  ["frame.cap_len < frame.len", (p) => p.cap < p.len],
  ["tcp.dstport == 4840", (p) => p.f["tcp.dstport"] === 4840],
  ["udp.dstport == 17224", (p) => p.f["udp.dstport"] === 17224],
  ["frame.bytes contains 0x0000", (p, raw) => raw.includes(Buffer.from([0, 0]))],
  ["(udp || tcp) && frame.len >= 100", (p) => !!(p.f.udp || p.f.tcp) && p.len >= 100],
  [
    "udp && frame.bytes contains 0x0000",
    (p, raw) => !!p.f.udp && raw.includes(Buffer.from([0, 0])),
  ],
];
const run = new Function(
  "packets",
  "packetStores",
  "captures",
  "registry",
  "cases",
  "raw",
  "assert",
  "name",
  `return (async()=>{let filterGeneration=1;const unifiedRows=[],tick=async()=>{};
${grab(worker, "const bitmapCache = new Map();", "function makeDecodeWorker(")}
let comparisons=0,warm=0;for(const [query,predicate] of cases){
 const expected=packets.map((p,i)=>predicate(p,raw[i])),plan=registry.compileView(query).plan;
 for(let pass=0;pass<2;pass++){const metrics={hits:0,misses:0,operations:0};const bits=await evalBitmap(plan,packets.length,filterGeneration,metrics);if(pass)warm+=metrics.hits;
 for(let i=0;i<packets.length;i++){assert.equal(!!(bits[i>>>5]&(1<<(i&31))),expected[i],name+' '+query+' frame '+(i+1)+' pass '+pass);comparisons++}}
}
const before=filterGeneration;filterGeneration++;await assert.rejects(evalBitmap(registry.compileView('tcp').plan,packets.length,before,{hits:0,misses:0,operations:0}),/BITMAP_CANCEL/);
invalidateBitmaps();const metrics={hits:0,misses:0,operations:0};await evalBitmap(registry.compileView('tcp').plan,packets.length,filterGeneration,metrics);assert.equal(metrics.hits,0);assert(metrics.misses>0);
return {comparisons,warm};})()`
);
let frames = 0,
  comparisons = 0,
  warmHits = 0,
  roundtrip = 0,
  exportBytes = 0,
  skipped = 0;
const files = [],
  selected = [],
  original = [];
for (const [name, meta] of Object.entries(baseline)) {
  let b;
  if (name.includes("!")) {
    const [archive, member] = name.split("!");
    if (!archives.has(archive))
      archives.set(archive, await readZip(new Blob([fs.readFileSync(root + archive)])));
    b = archives.get(archive).get(member);
  } else b = fs.readFileSync(root + name);
  const buf = b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength),
    reader = new CaptureReader(new Blob([buf])),
    packets = [],
    packetStores = newPacketStores(),
    raw = [];
  const stream = [];
  for await (const batch of fileMetadata(reader)) stream.push(...batch);
  const parsed = [...parseCapture(buf)];
  assert.deepEqual(stream, parsed, name + " streaming metadata");
  assert.equal(parsed.length, meta.count, name);
  for (const m of parsed) {
    const d = decode(buf, m),
      p = { ...m, ...d, id: packets.length + 1, file: 0 };
    p.f = packetStores.fields.row(p.id - 1, d.f);
    if (m.nativeComment) packetCommentText(p.f, m.nativeComment);
    packets.push(p);
    raw.push(Buffer.from(buf, p.off, p.cap));
  }
  const result = await run(packets, packetStores, [{ buf }], registry, cases, raw, assert, name);
  frames += packets.length;
  comparisons += result.comparisons;
  warmHits += result.warm;
  if (files.length === 0) packetCommentText(packets[0].f, "QA export: Äβ🚆");
  const file = files.length;
  files.push({ reader, source: new Blob([buf]) });
  // Select across each capture, retaining original ordering, with distinct interface IDs.
  for (const i of [...new Set([0, Math.floor(packets.length / 2), packets.length - 1])]) {
    const p = packets[i];
    if (p.ts == null && (p.cap !== p.len || p.f.comment || p.f["frame.comment"])) {
      skipped++;
      continue;
    }
    selected.push({ ...p, file });
    original.push(raw[i]);
  }
}
const chunks = [];
exportBytes = await writePcapng(selected, files, {
  blockSize: 257,
  write: async (a) => chunks.push(Buffer.from(a)),
});
const output = Buffer.concat(chunks);
assert.equal(output.length, exportBytes);
const ab = output.buffer.slice(output.byteOffset, output.byteOffset + output.byteLength),
  meta = [...parseCapture(ab)];
assert.equal(meta.length, selected.length);
for (let i = 0; i < meta.length; i++) {
  const a = selected[i],
    b = meta[i];
  assert.deepEqual(Buffer.from(ab, b.off, b.cap), original[i], "roundtrip raw " + i);
  for (const k of ["cap", "len", "link"]) assert.equal(b[k], a[k], "roundtrip " + k + " " + i);
  if (a.ts == null) assert.equal(b.ts, null);
  else {
    assert.equal(
      b.tsTicks,
      a.tsTicks ?? BigInt(a.tsSec) * BigInt(a.tsScale) + BigInt(a.tsFrac),
      "exact ticks " + i
    );
    assert.equal(b.tsResCode, a.tsResCode ?? (a.tsScale === 1e9 ? 9 : 6));
    assert.equal(b.tsOffset, a.tsOffset ?? 0n);
  }
  assert.equal(
    b.nativeComment || "",
    a.f.comment || a.f["frame.comment"] || "",
    "roundtrip comment " + i
  );
  roundtrip++;
}
await assert.rejects(
  writePcapng(selected, files, { write: async () => {}, cancelled: () => true }),
  { name: "AbortError" }
);
assert.equal(frames, 42601);
assert.equal(comparisons, frames * cases.length * 2);
assert(warmHits > 0 && roundtrip >= 95);
console.log(
  "PASS QA analysis",
  JSON.stringify({
    captures: files.length,
    frames,
    filterQueries: cases.length,
    comparisons,
    warmHits,
    roundtrip,
    exportBytes,
    skipped,
    cancellation: true,
  })
);
