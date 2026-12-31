/** Independently constructed PCAP headers and deterministic PCAPNG corruption.
 * Distinguish incomplete stream prefixes (accepted, not published) from invalid
 * complete headers/blocks (rejected). */
import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const liveSource = fs.readFileSync(new URL("../src/plugins/lua-ir.js", import.meta.url), "utf8"),
  begin = liveSource.indexOf("class CaptureStreamBuffer {");
assert(begin >= 0);
vm.runInThisContext(
  liveSource.slice(begin) + "\n globalThis.CaptureStreamBuffer = CaptureStreamBuffer;"
);
const ab = (b) => Uint8Array.from(b).buffer,
  read = async (b) => {
    const out = [];
    for await (const batch of fileMetadata(new CaptureReader(new Blob([b]), 19, 2)))
      out.push(...batch);
    return out;
  };
let valid = 0,
  rejected = 0,
  prefixes = 0,
  livePrefixes = 0;
function classic(le, nano) {
  const h = Buffer.alloc(24),
    d = new DataView(h.buffer, h.byteOffset, h.length);
  d.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, le);
  d.setUint16(4, 2, le);
  d.setUint16(6, 4, le);
  d.setUint32(16, 65535, le);
  d.setUint32(20, 1, le);
  const parts = [h];
  for (let i = 0; i < 3; i++) {
    const record = Buffer.alloc(16 + i + 3),
      r = new DataView(record.buffer, record.byteOffset, record.length);
    r.setUint32(0, 1700000000 + i, le);
    r.setUint32(4, (nano ? 1e9 : 1e6) - 1 - i, le);
    r.setUint32(8, i + 3, le);
    r.setUint32(12, i + 3, le);
    record.fill(65 + i, 16);
    parts.push(record);
  }
  return Buffer.concat(parts);
}
async function reject(b, pattern) {
  assert.throws(() => [...parseCapture(ab(b))], pattern);
  await assert.rejects(read(b), pattern);
  const live = new CaptureStreamBuffer(b.length + 4096, 23);
  assert.throws(() => live.append(b), pattern);
  rejected++;
}
for (const le of [false, true])
  for (const nano of [false, true]) {
    const b = classic(le, nano),
      expected = [...parseCapture(ab(b))];
    assert.equal(expected.length, 3);
    assert.deepEqual(await read(b), expected);
    assert.equal(expected[0].tsFrac, (nano ? 1e9 : 1e6) - 1);
    assert.equal(expected[0].tsScale, nano ? 1e9 : 1e6);
    valid++;
    const boundaries = new Set([24, ...expected.map((p) => p.off + p.cap)]);
    for (let n = 0; n <= b.length; n++) {
      const part = b.subarray(0, n);
      if (boundaries.has(n)) {
        assert.deepEqual(
          await read(part),
          expected.filter((p) => p.off + p.cap <= n)
        );
        assert.deepEqual(
          [...parseCapture(ab(part))],
          expected.filter((p) => p.off + p.cap <= n)
        );
      } else {
        assert.throws(() => [...parseCapture(ab(part))]);
        await assert.rejects(read(part));
      }
      const live = new CaptureStreamBuffer(4096, 19);
      live.append(part);
      assert.equal(live.records, expected.filter((p) => p.off + p.cap <= n).length);
      prefixes++;
      livePrefixes++;
    }
    let x = Buffer.from(b);
    new DataView(x.buffer, x.byteOffset).setUint16(4, 3, le);
    await reject(x, /Unsupported PCAP/);
    x = Buffer.from(b);
    new DataView(x.buffer, x.byteOffset).setUint32(28, nano ? 1e9 : 1e6, le);
    await reject(x, /timestamp|record/);
    x = Buffer.from(b);
    new DataView(x.buffer, x.byteOffset).setUint32(36, 1, le);
    await reject(x, /captured length|record/);
    x = Buffer.from(b);
    new DataView(x.buffer, x.byteOffset).setUint32(32, 0xffffffff, le);
    await reject(x, /truncated|record|oversized/);
  }
// Existing fixture has two sections and multiple interfaces; independently scan block boundaries.
const ng = fs.readFileSync(new URL("./fixtures/standard-headers.pcapng", import.meta.url));
let le = true,
  block = [];
for (let p = 0; p < ng.length; ) {
  if (ng.readUInt32BE(p) === 0x0a0d0d0a) le = ng.readUInt32BE(p + 8) === 0x4d3c2b1a;
  const d = new DataView(ng.buffer, ng.byteOffset + p),
    n = d.getUint32(4, le);
  block.push({ p, n, le, type: d.getUint32(0, le) });
  p += n;
}
const parsed = [...parseCapture(ab(ng))],
  ends = new Set(block.map((x) => x.p + x.n));
for (let n = 0; n <= ng.length; n++) {
  const part = ng.subarray(0, n);
  const complete = block.filter((b) => b.p + b.n <= n && [2, 3, 6].includes(b.type)).length;
  const live = new CaptureStreamBuffer(ng.length + 128, 29);
  live.append(part);
  assert.equal(live.records, complete);
  livePrefixes++;
  // PCAPNG may accept an exact section or block boundary, but never a partial block.
  if (ends.has(n)) {
    assert.equal([...parseCapture(ab(part))].length, complete);
    assert.equal((await read(part)).length, complete);
  } else {
    assert.throws(() => [...parseCapture(ab(part))]);
    await assert.rejects(read(part));
  }
  prefixes++;
}
for (const { p, n, le, type } of block) {
  let x = Buffer.from(ng);
  new DataView(x.buffer, x.byteOffset).setUint32(p + n - 4, n + 4, le);
  await reject(x, /block size|block end|block length/);
  if (type === 6) {
    x = Buffer.from(ng);
    new DataView(x.buffer, x.byteOffset).setUint32(p + 8, 65535, le);
    await reject(x, /interface/i);
    x = Buffer.from(ng);
    new DataView(x.buffer, x.byteOffset).setUint32(p + 20, 0xffffffff, le);
    await reject(x, /truncated|oversized/i);
  }
}
assert.equal(parsed.length, 9);
console.log(
  "PASS RC136 malformed captures",
  JSON.stringify({ validFormats: valid + 1, prefixes, livePrefixes, rejected })
);
