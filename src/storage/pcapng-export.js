// Yield PCAPNG parts so the exporter can assemble the capture without copying every packet into one buffer.
function* pcapngParts(ps, files, rawFactory = rawBlob) {
  const parts = [],
    ifs = new Map();
  const encoder = new TextEncoder();
  const block = (type, n) => {
    const a = new Uint8Array(n),
      d = new DataView(a.buffer);
    d.setUint32(0, type, true);
    d.setUint32(4, n, true);
    d.setUint32(n - 4, n, true);
    return [a, d];
  };
  const section = () => {
    const [a, d] = block(0x0a0d0d0a, 28);
    d.setUint32(8, 0x1a2b3c4d, true);
    d.setUint16(12, 1, true);
    d.setBigInt64(16, -1n, true);
    parts.push(a);
    ifs.clear();
  };
  section();
  for (const p of ps) {
    const timed = p.ts != null;
    if (!timed) {
      if (p.f.comment || p.f["frame.comment"]) {
        throw Error(
          "PCAPNG Simple Packet Blocks cannot store comments; keep the local annotation or export a timed subset"
        );
      }
      if (p.cap !== p.len) {
        throw Error("Truncated packet without timestamp cannot be exported losslessly");
      }
      section();
    }
    const res = p.tsResCode ?? (p.tsScale === 1e9 ? 9 : 6),
      offset = p.tsOffset ?? 0n,
      key = JSON.stringify([p.file, p.interfaceKey ?? 0, p.link, res, String(offset)]);
    if (!ifs.has(key)) {
      const [a, d] = block(1, 44);
      d.setUint16(8, p.link, true);
      d.setUint32(12, 0, true);
      d.setUint16(16, 9, true);
      d.setUint16(18, 1, true);
      a[20] = res;
      d.setUint16(24, 14, true);
      d.setUint16(26, 8, true);
      d.setBigInt64(28, BigInt(offset), true);
      ifs.set(key, ifs.size);
      parts.push(a);
    }
    const pad = (4 - (p.cap % 4)) % 4,
      raw = rawFactory(files[p.file], p.off, p.cap);
    if (timed) {
      const comment = p.f.comment || p.f["frame.comment"],
        enc = comment ? encoder.encode(comment) : null;
      if (enc && enc.length > 65535) {
        throw Error("Packet comment exceeds PCAPNG option limit (65535 UTF-8 bytes)");
      }
      const opt = enc ? 8 + Math.ceil(enc.length / 4) * 4 : 0,
        n = 32 + p.cap + pad + opt,
        a = new Uint8Array(28),
        d = new DataView(a.buffer);
      d.setUint32(0, 6, true);
      d.setUint32(4, n, true);
      d.setUint32(8, ifs.get(key), true);
      const stamp =
        p.tsTicks ??
        (p.tsSec != null
          ? BigInt(p.tsSec) * BigInt(p.tsScale) + BigInt(p.tsFrac)
          : BigInt(Math.round(p.ts * 1e6)));
      d.setUint32(12, Number(stamp >> 32n), true);
      d.setUint32(16, Number(stamp & 0xffffffffn), true);
      d.setUint32(20, p.cap, true);
      d.setUint32(24, p.len, true);
      const tail = new Uint8Array(pad + opt + 4),
        td = new DataView(tail.buffer);
      if (enc) {
        td.setUint16(pad, 1, true);
        td.setUint16(pad + 2, enc.length, true);
        tail.set(enc, pad + 4);
      }
      td.setUint32(pad + opt, n, true);
      parts.push(a, raw, tail);
    } else {
      const n = 16 + p.cap + pad,
        a = new Uint8Array(12),
        d = new DataView(a.buffer);
      d.setUint32(0, 3, true);
      d.setUint32(4, n, true);
      d.setUint32(8, p.len, true);
      const tail = new Uint8Array(pad + 4);
      new DataView(tail.buffer).setUint32(pad, n, true);
      parts.push(a, raw, tail);
      section();
    }
    yield parts.splice(0);
  }
  if (parts.length) {
    yield parts;
  }
}
function exportPcapng(ps, files) {
  const parts = [];
  for (const group of pcapngParts(ps, files)) {
    for (const x of group) {
      parts.push(x);
    }
  }
  return new Blob(parts, { type: "application/octet-stream" });
}
async function writePcapng(
  ps,
  files,
  { write, progress = () => {}, cancelled = () => false, blockSize = 4 * 1024 * 1024 } = {}
) {
  if (typeof write !== "function") {
    throw Error("Missing output writer");
  }
  let out = new Uint8Array(blockSize),
    used = 0,
    bytes = 0,
    done = 0,
    last = performance.now();
  const check = () => {
    if (cancelled()) {
      throw new DOMException("Export cancelled", "AbortError");
    }
  };
  async function flush() {
    if (!used) {
      return;
    }
    check();
    await write(out.subarray(0, used));
    bytes += used;
    out = new Uint8Array(blockSize);
    used = 0;
  }
  async function copy(a) {
    let i = 0;
    while (i < a.length) {
      const n = Math.min(a.length - i, out.length - used);
      out.set(a.subarray(i, i + n), used);
      used += n;
      i += n;
      if (used === out.length) {
        await flush();
      }
    }
  }
  check();
  progress(0, ps.length, 0);
  for (const group of pcapngParts(ps, files, (c, off, len) => ({
    c,
    off,
    len,
  }))) {
    check();
    for (const part of group) {
      let a = part;
      if (!(part instanceof Uint8Array)) {
        const { c, off, len } = part;
        if (c.buf) {
          a = new Uint8Array(c.buf, off, len);
        } else {
          const d = c.reader.cached(off, len) || (await c.reader.data(off, len));
          a = new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
        }
      }
      if (a.length <= out.length - used) {
        out.set(a, used);
        used += a.length;
      } else {
        await copy(a);
      }
    }
    if (done < ps.length) {
      done++;
    }
    if (done % 2048 === 0 || performance.now() - last > 60) {
      progress(done, ps.length, bytes + used);
      await new Promise((r) => setTimeout(r, 0));
      last = performance.now();
    }
  }
  await flush();
  check();
  progress(ps.length, ps.length, bytes);
  return bytes;
}
