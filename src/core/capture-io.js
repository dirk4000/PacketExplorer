// File-backed capture access. Offsets are Numbers, never truncated to uint32.
const IO_BLOCK = 8 * 1024 * 1024;
class CaptureReader {
  constructor(file, block = IO_BLOCK, maxBlocks = 2) {
    this.file = file;
    this.block = block;
    this.maxBlocks = maxBlocks;
    this.cache = new Map();
    this.bytesRead = 0;
    this.reads = 0;
    this.hits = 0;
    this.peakCache = 0;
    this.lastWindow = -1;
  }
  async exact(off, len) {
    if (
      !Number.isSafeInteger(off) ||
      !Number.isSafeInteger(len) ||
      off < 0 ||
      len < 0 ||
      off + len > this.file.size
    ) {
      throw Error("Invalid file range: " + off + " + " + len);
    }
    const b = await this.file.slice(off, off + len).arrayBuffer();
    if (b.byteLength !== len) {
      throw Error("Could not read the entire file");
    }
    this.bytesRead += len;
    this.reads++;
    return b;
  }
  replaceFile(file) {
    if (!file || file.size < this.file.size) {
      throw Error("Invalid capture append snapshot");
    }
    const oldSize = this.file.size;
    this.file = file;
    for (const [off, b] of this.cache) {
      if (off + b.byteLength === oldSize && b.byteLength < this.block) {
        this.cache.delete(off);
      }
    }
    this.lastWindow = -1;
  }
  async window(off) {
    const start = Math.floor(off / this.block) * this.block;
    let b = this.cache.get(start);
    if (b) {
      this.hits++;
      if (this.lastWindow !== start) {
        this.cache.delete(start);
        this.cache.set(start, b);
        this.lastWindow = start;
      }
      return b;
    }
    const snapshot = this.file;
    b = await this.exact(start, Math.min(this.block, snapshot.size - start));
    if (snapshot !== this.file) {
      return this.window(off);
    }
    this.cache.set(start, b);
    this.lastWindow = start;
    while (this.cache.size > this.maxBlocks) {
      this.cache.delete(this.cache.keys().next().value);
    }
    this.peakCache = Math.max(
      this.peakCache,
      [...this.cache.values()].reduce((n, x) => n + x.byteLength, 0)
    );
    return b;
  }
  // Synchronous fast path for headers entirely inside a cached window.
  cached(off, len) {
    const start = Math.floor(off / this.block) * this.block,
      b = this.cache.get(start);
    if (b && off - start + len <= b.byteLength) {
      this.hits++;
      if (this.lastWindow !== start) {
        this.cache.delete(start);
        this.cache.set(start, b);
        this.lastWindow = start;
      }
      return new DataView(b, off - start, len);
    }
    return null;
  }
  async data(off, len) {
    if (off < 0 || len < 0 || off + len > this.file.size) {
      throw Error("Capture truncated at " + off);
    }
    if (!len) {
      return new DataView(new ArrayBuffer(0));
    }
    const start = Math.floor(off / this.block) * this.block;
    if (off - start + len > this.block) {
      return new DataView(await this.exact(off, len));
    }
    const b = await this.window(off);
    return new DataView(b, off - start, len);
  }
  async packet(off, len) {
    const d = this.cached(off, len) || (await this.data(off, len));
    return d.buffer.slice(d.byteOffset, d.byteOffset + len);
  }
  stats() {
    return {
      fileBytes: this.file.size,
      readBytes: this.bytesRead,
      reads: this.reads,
      cacheHits: this.hits,
      cacheBytes: [...this.cache.values()].reduce((n, b) => n + b.byteLength, 0),
      peakCacheBytes: this.peakCache,
    };
  }
}
function captureBlob(c) {
  return c.source || new Blob([c.buf]);
}
function rawBlob(c, off, len) {
  return captureBlob(c).slice(off, off + len);
}
async function rawBytes(c, off, len) {
  if (c.buf) {
    return new Uint8Array(c.buf, off, len);
  }
  return new Uint8Array(await c.reader.packet(off, len));
}
async function packetBuffer(c, p) {
  if (c.buf) {
    return { buf: c.buf, packet: p };
  }
  return {
    buf: await c.reader.packet(p.off, p.cap),
    packet: {
      off: 0,
      cap: p.cap,
      len: p.len,
      link: p.link,
      ts: p.ts,
      payload: p.payload,
      payloadEnd: p.payloadEnd,
      f: p.f,
    },
  };
}
async function readPacketComments(reader, start, end, le) {
  const comments = [];
  for (let q = start; q + 4 <= end; ) {
    const h = reader.cached(q, 4) || (await reader.data(q, 4)),
      k = h.getUint16(0, le),
      n = h.getUint16(2, le);
    q += 4;
    if (!k) {
      break;
    }
    const padded = Math.ceil(n / 4) * 4;
    if (q + padded > end) {
      break;
    }
    if (k === 1 && n) {
      const a = reader.cached(q, n) || (await reader.data(q, n));
      comments.push(new TextDecoder().decode(new Uint8Array(a.buffer, a.byteOffset, a.byteLength)));
    }
    q += padded;
  }
  return comments.join("\n");
}
async function restoreCachedComments(reader, batch) {
  for (const m of batch) {
    if (m.tsTicks == null || m.off < 28) {
      continue;
    }
    const start = m.off - 28,
      h = reader.cached(start, 8) || (await reader.data(start, 8)),
      type = h.getUint32(0),
      le = type === 0x06000000 || type === 0x02000000;
    if (!le && type !== 6 && type !== 2) {
      continue;
    }
    const end = start + h.getUint32(4, le) - 4,
      opt = m.off + Math.ceil(m.cap / 4) * 4;
    if (end > reader.file.size || end < opt) {
      continue;
    }
    if (opt + 4 <= end) {
      const v = await readPacketComments(reader, opt, end, le);
      if (v) {
        m.nativeComment = v;
      }
    }
  }
  return batch;
}
async function* fileMetadata(reader, resume = null) {
  const n = reader.file.size;
  if (n < 4) {
    throw Error("File too short");
  }
  let d = resume?.offset
      ? new DataView(await reader.exact(0, Math.min(24, n)))
      : await reader.data(0, Math.min(24, n)),
    magic = d.getUint32(0),
    p = 0,
    batch = [],
    start = 0;
  const push = (m) => {
    if (!batch.length) {
      start = m.off;
    }
    batch.push(m);
  };
  const flush = (m) =>
    batch.length &&
    (batch.length >= 4096 ||
      m.off + m.cap - start > IO_BLOCK ||
      Math.floor(start / reader.block) !==
        Math.floor(Math.max(m.off, m.off + m.cap - 1) / reader.block));
  if (magic !== 0x0a0d0d0a) {
    const le = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1,
      nano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
    if (!le && magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d) {
      throw Error("Unknown capture format");
    }
    if (n < 24) {
      throw Error("Incomplete PCAP header");
    }
    if (d.getUint16(4, le) !== 2 || d.getUint16(6, le) !== 4) {
      throw Error("Unsupported PCAP version");
    }
    const link = d.getUint32(20, le) & 65535,
      scale = nano ? 1e9 : 1e6;
    for (p = resume?.offset || 24; p < n; ) {
      if (n - p < 16) {
        throw Error("Incomplete packet header at " + p);
      }
      d = reader.cached(p, 16) || (await reader.data(p, 16));
      const sec = d.getUint32(0, le),
        frac = d.getUint32(4, le),
        cap = d.getUint32(8, le),
        len = d.getUint32(12, le);
      if (cap > n - p - 16) {
        throw Error("Packet truncated at " + p);
      }
      if (cap > len || cap > 16777216) {
        throw Error("Invalid or oversized captured length at " + p);
      }
      if (frac >= (nano ? 1e9 : 1e6)) {
        throw Error("Invalid PCAP timestamp fraction at " + p);
      }
      const m = {
        off: p + 16,
        cap,
        len,
        link,
        ts: sec + frac / scale,
        tsSec: sec,
        tsFrac: frac,
        tsScale: scale,
      };
      if (flush(m)) {
        yield batch;
        batch = [];
      }
      push(m);
      p += 16 + cap;
    }
    if (batch.length) {
      yield batch;
    }
    if (resume) {
      resume.offset = n;
    }
    return;
  }
  let le = resume?.le ?? true,
    interfaces = resume?.interfaces?.slice() || [],
    section = resume?.section ?? false,
    sectionIndex = resume?.sectionIndex ?? -1;
  p = resume?.offset || 0;
  while (p < n) {
    if (n - p < 12) {
      throw Error("Truncated PCAPNG block");
    }
    d = reader.cached(p, 12) || (await reader.data(p, 12));
    if (d.getUint32(0) === 0x0a0d0d0a) {
      const bom = d.getUint32(8);
      if (bom !== 0x1a2b3c4d && bom !== 0x4d3c2b1a) {
        throw Error("Invalid PCAPNG byte-order marker");
      }
      le = bom === 0x4d3c2b1a;
      interfaces = [];
      section = true;
      sectionIndex++;
    }
    if (!section) {
      throw Error("Missing PCAPNG section");
    }
    const type = d.getUint32(0, le),
      size = d.getUint32(4, le);
    if (size < 12 || (type === 0x0a0d0d0a && size < 28) || size % 4 || size > n - p) {
      throw Error("Invalid PCAPNG block size at " + p);
    }
    const end = p + size - 4,
      tail = reader.cached(end, 4) || (await reader.data(end, 4));
    if (tail.getUint32(0, le) !== size) {
      throw Error("PCAPNG block end mismatch at " + p);
    }
    let m;
    if (type === 1) {
      if (size < 20) {
        throw Error("IDB too short");
      }
      d = reader.cached(p + 8, 8) || (await reader.data(p + 8, 8));
      const it = {
        link: d.getUint16(0, le),
        snap: d.getUint32(4, le),
        res: 1e-6,
        offset: 0,
        resCode: 6,
        offsetRaw: 0n,
      };
      for (let q = p + 16; q + 4 <= end; ) {
        d = reader.cached(q, 4) || (await reader.data(q, 4));
        const k = d.getUint16(0, le),
          l = d.getUint16(2, le);
        q += 4;
        if (!k) {
          break;
        }
        if (q + Math.ceil(l / 4) * 4 > end) {
          throw Error("Truncated IDB option");
        }
        if (k === 2 && l) {
          const v = reader.cached(q, l) || (await reader.data(q, l));
          it.name = new TextDecoder().decode(v);
        }
        if (k === 9 && l === 1) {
          d = reader.cached(q, 1) || (await reader.data(q, 1));
          const v = d.getUint8(0);
          it.resCode = v;
          it.res = v & 128 ? 2 ** -(v & 127) : 10 ** -v;
        }
        if (k === 14 && l === 8) {
          d = reader.cached(q, 8) || (await reader.data(q, 8));
          it.offsetRaw = d.getBigInt64(0, le);
          it.offset = Number(it.offsetRaw);
        }
        q += Math.ceil(l / 4) * 4;
      }
      if (interfaces.length >= 65536) {
        throw Error("Too many interfaces in a PCAPNG section");
      }
      interfaces.push(it);
    } else if (type === 6 || type === 2) {
      if (size < 32) {
        throw Error("Packet block too short");
      }
      d = reader.cached(p + 8, 20) || (await reader.data(p + 8, 20));
      const id = type === 6 ? d.getUint32(0, le) : d.getUint16(0, le),
        it = interfaces[id];
      if (!it) {
        throw Error("Unknown interface " + id);
      }
      const hi = d.getUint32(4, le),
        lo = d.getUint32(8, le),
        cap = d.getUint32(12, le),
        len = d.getUint32(16, le);
      if (cap > end - p - 28 || Math.ceil(cap / 4) * 4 > end - p - 28) {
        throw Error("Truncated PCAPNG packet");
      }
      if (cap > len || cap > 16777216) {
        throw Error("Invalid or oversized captured length at " + p);
      }
      m = {
        off: p + 28,
        cap,
        len,
        link: it.link,
        interfaceKey: sectionIndex + ":" + id,
        interfaceName: it.name,
        tsResCode: it.resCode,
        tsOffset: it.offsetRaw,
        tsTicks: (BigInt(hi) << 32n) | BigInt(lo),
        ts: (hi * 4294967296 + lo) * it.res + it.offset,
      };
      const opt = m.off + Math.ceil(cap / 4) * 4;
      if (opt + 4 <= end) {
        const v = await readPacketComments(reader, opt, end, le);
        if (v) {
          m.nativeComment = v;
        }
      }
    } else if (type === 3) {
      if (size < 16 || !interfaces[0]) {
        throw Error("Invalid Simple Packet Block");
      }
      d = reader.cached(p + 8, 4) || (await reader.data(p + 8, 4));
      const len = d.getUint32(0, le),
        it = interfaces[0],
        cap = Math.min(len, it.snap || len);
      if (Math.ceil(cap / 4) * 4 > end - p - 12) {
        throw Error("Truncated simple packet block");
      }
      if (cap > 16777216) {
        throw Error("Oversized captured length at " + p);
      }
      m = {
        off: p + 12,
        cap,
        len,
        link: it.link,
        interfaceKey: sectionIndex + ":0",
        interfaceName: it.name,
        ts: null,
      };
    }
    if (m) {
      if (flush(m)) {
        yield batch;
        batch = [];
      }
      push(m);
    }
    p += size;
  }
  if (batch.length) {
    yield batch;
  }
  if (resume) {
    Object.assign(resume, { offset: n, le, interfaces, section, sectionIndex });
  }
}
// Portable metadata cache, exact content identity from ordered SHA-256 chunk digests.
// Cache records are 56 bytes, including 64-bit offsets and PCAPNG timestamp metadata.
const IDX_ROW = 56,
  IDX_MAGIC = 0x50534932;
function encodeIndexBatch(ms) {
  const b = new ArrayBuffer(ms.length * IDX_ROW),
    d = new DataView(b);
  for (let i = 0; i < ms.length; i++) {
    const m = ms[i],
      o = i * IDX_ROW;
    d.setFloat64(o, m.off, true);
    d.setUint32(o + 8, m.cap, true);
    d.setUint32(o + 12, m.len, true);
    d.setUint16(o + 16, m.link, true);
    d.setUint8(o + 18, m.ts === null ? 0 : m.tsSec != null ? 1 : 2);
    d.setUint8(o + 19, m.tsResCode ?? (m.tsScale === 1e9 ? 9 : 6));
    d.setFloat64(o + 20, m.ts ?? 0, true);
    if (m.tsSec != null) {
      d.setUint32(o + 28, m.tsSec, true);
      d.setUint32(o + 32, m.tsFrac, true);
    } else {
      d.setBigUint64(o + 28, m.tsTicks ?? 0n, true);
      d.setBigInt64(o + 36, m.tsOffset ?? 0n, true);
    }
    if (m.interfaceKey) {
      const [s, id] = m.interfaceKey.split(":").map(Number);
      d.setUint32(o + 44, s, true);
      d.setUint32(o + 48, id, true);
      d.setUint8(o + 52, 1);
    }
  }
  return b;
}
function decodeIndexBatch(b, fileSize) {
  if (b.byteLength % IDX_ROW) {
    throw Error("Corrupt index");
  }
  const d = new DataView(b),
    ms = [];
  for (let o = 0; o < b.byteLength; o += IDX_ROW) {
    const off = d.getFloat64(o, true),
      cap = d.getUint32(o + 8, true),
      len = d.getUint32(o + 12, true),
      link = d.getUint16(o + 16, true),
      kind = d.getUint8(o + 18),
      res = d.getUint8(o + 19),
      ts = kind ? d.getFloat64(o + 20, true) : null;
    if (
      !Number.isSafeInteger(off) ||
      off < 0 ||
      off + cap > fileSize ||
      cap > len ||
      cap > 16777216 ||
      kind > 2 ||
      (kind && !Number.isFinite(ts))
    ) {
      throw Error("Invalid index range");
    }
    const m = { off, cap, len, link, ts };
    if (kind === 1) {
      m.tsSec = d.getUint32(o + 28, true);
      m.tsFrac = d.getUint32(o + 32, true);
      m.tsScale = res === 9 ? 1e9 : 1e6;
    } else if (kind === 2) {
      m.tsTicks = d.getBigUint64(o + 28, true);
      m.tsOffset = d.getBigInt64(o + 36, true);
      m.tsResCode = res;
    }
    if (d.getUint8(o + 52)) {
      m.interfaceKey = d.getUint32(o + 44, true) + ":" + d.getUint32(o + 48, true);
    }
    ms.push(m);
  }
  return ms;
}
async function captureFingerprint(file, onProgress = () => {}) {
  let state = new Uint8Array(32);
  for (let p = 0; p < file.size; p += IO_BLOCK) {
    const b = await file.slice(p, p + IO_BLOCK).arrayBuffer(),
      h = new Uint8Array(await crypto.subtle.digest("SHA-256", b)),
      pair = new Uint8Array(64);
    pair.set(state);
    pair.set(h, 32);
    state = new Uint8Array(await crypto.subtle.digest("SHA-256", pair));
    onProgress(Math.min(p + IO_BLOCK, file.size));
  }
  return Array.from(state, (b) => b.toString(16).padStart(2, "0")).join("");
}
async function indexDirectory() {
  if (!navigator.storage?.getDirectory || !globalThis.crypto?.subtle) {
    throw Error("OPFS / WebCrypto unavailable (HTTPS or localhost recommended)");
  }
  return (await navigator.storage.getDirectory()).getDirectoryHandle("packetscope-index-v1", {
    create: true,
  });
}
function indexHeader(size, count) {
  const b = new ArrayBuffer(24),
    d = new DataView(b);
  d.setUint32(0, IDX_MAGIC, true);
  d.setUint32(4, IDX_ROW, true);
  d.setFloat64(8, size, true);
  d.setFloat64(16, count, true);
  return b;
}
async function openCachedIndex(dir, key, size) {
  try {
    const f = await (await dir.getFileHandle(key + ".idx")).getFile();
    if (f.size < 24) {
      throw Error("Missing index header");
    }
    const d = new DataView(await f.slice(0, 24).arrayBuffer()),
      count = d.getFloat64(16, true);
    if (
      d.getUint32(0, true) !== IDX_MAGIC ||
      d.getUint32(4, true) !== IDX_ROW ||
      d.getFloat64(8, true) !== size ||
      !Number.isSafeInteger(count) ||
      count < 0 ||
      f.size !== 24 + count * IDX_ROW
    ) {
      throw Error("Invalid index header");
    }
    return f;
  } catch (e) {
    if (e.name !== "NotFoundError") {
      try {
        await dir.removeEntry(key + ".idx");
      } catch {}
    }
    return null;
  }
}
async function* cachedMetadata(file, size) {
  let prev = -1;
  for (let p = 24; p < file.size; p += IDX_ROW * 4096) {
    const b = await file.slice(p, Math.min(file.size, p + IDX_ROW * 4096)).arrayBuffer(),
      ms = decodeIndexBatch(b, size);
    let batch = [],
      start = 0;
    for (const m of ms) {
      if (m.off <= prev) {
        throw Error("Invalid index order");
      }
      prev = m.off;
      if (batch.length && m.off + m.cap - start > IO_BLOCK) {
        yield batch;
        batch = [];
      }
      if (!batch.length) {
        start = m.off;
      }
      batch.push(m);
    }
    if (batch.length) {
      yield batch;
    }
  }
}
async function* captureMetadata(c, useCache, stats, onProgress) {
  let dir,
    key,
    w = null,
    hit = null,
    count = 0,
    complete = false;
  const ifNames = new Map();
  let isNg = false;
  if (useCache && c.source.size >= 4) {
    const sig = await c.reader.data(0, 4);
    isNg = sig.getUint32(0) === 0x0a0d0d0a;
  }
  if (useCache) {
    try {
      dir = await indexDirectory();
      const start = performance.now();
      key = c.annotationKey || (await captureFingerprint(c.source, onProgress));
      c.annotationKey = key;
      stats.fingerprintMs += performance.now() - start;
      hit = await openCachedIndex(dir, key, c.source.size);
      if (hit && isNg) {
        try {
          const nf = await (await dir.getFileHandle(key + ".ifnames.json")).getFile();
          if (nf.size > 8 * 1024 * 1024) {
            throw Error("Interface name cache too large");
          }
          for (const [k, v] of JSON.parse(await nf.text())) {
            if (typeof k !== "string" || typeof v !== "string") {
              throw Error("Invalid interface name cache");
            }
            ifNames.set(k, v);
          }
        } catch {
          await dir.removeEntry(key + ".idx");
          hit = null;
          ifNames.clear();
        }
      }
      if (hit) {
        stats.cacheHits++;
        stats.cacheIndexBytes += hit.size;
        for await (const batch of cachedMetadata(hit, c.source.size)) {
          if (isNg) {
            for (const m of batch) {
              if (ifNames.has(m.interfaceKey)) {
                m.interfaceName = ifNames.get(m.interfaceKey);
              }
            }
          }
          yield await restoreCachedComments(c.reader, batch);
        }
        return;
      }
      stats.cacheMisses++;
      w = await (await dir.getFileHandle(key + ".idx", { create: true })).createWritable();
      await w.write(indexHeader(c.source.size, 0));
    } catch (e) {
      if (hit) {
        try {
          await dir.removeEntry(key + ".idx");
        } catch {}
        throw Error("Corrupt index removed. Reopen capture: " + e.message);
      }
      stats.cacheWarning = e.message;
      if (w) {
        try {
          await w.abort();
        } catch {}
      }
      w = null;
    }
  }
  try {
    for await (const ms of fileMetadata(c.reader)) {
      if (w) {
        try {
          if (isNg) {
            for (const m of ms) {
              if (m.interfaceName !== undefined) {
                ifNames.set(m.interfaceKey, m.interfaceName);
              }
            }
          }
          await w.write(encodeIndexBatch(ms));
          count += ms.length;
        } catch (e) {
          stats.cacheWarning = e.message;
          try {
            await w.abort();
          } catch {}
          w = null;
        }
      }
      yield ms;
    }
    complete = true;
    if (w) {
      try {
        if (isNg) {
          const text = JSON.stringify([...ifNames]);
          if (new TextEncoder().encode(text).length > 8 * 1024 * 1024) {
            throw Error("Interface name cache too large");
          }
          const nw = await (
            await dir.getFileHandle(key + ".ifnames.json", { create: true })
          ).createWritable();
          await nw.write(text);
          await nw.close();
        }
        await w.write({
          type: "write",
          position: 0,
          data: indexHeader(c.source.size, count),
        });
        await w.close();
        stats.cacheIndexBytes += 24 + count * IDX_ROW;
      } catch (e) {
        stats.cacheWarning = e.message;
        try {
          await w.abort();
        } catch {}
      }
      w = null;
    }
  } finally {
    if (w) {
      try {
        await w.abort();
      } catch {}
    }
    if (!complete && dir && key) {
      try {
        await dir.removeEntry(key + ".idx");
      } catch {}
    }
  }
}
