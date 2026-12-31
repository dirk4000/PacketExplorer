// Live TCP replay: bounded wire parts plus pure native PDU results; no plugin or duplex state.
const PS_TCP_NATIVE_REPLAY = new Set([
  "OPC UA",
  "DNS",
  "MODBUS",
  "S7COMM",
  "MQTT",
  "SOME/IP",
  "TLS",
]);
function psTcpNativeTag(kind, sp, dp, rulesKey = "[]") {
  return PS_TCP_NATIVE_REPLAY.has(kind) ? JSON.stringify([kind, sp, dp, rulesKey]) : null;
}
// Copy only plain decoder output. Slice byte views to avoid retaining whole stream buffers.
function psTcpNativeCopy(result, limit = Infinity) {
  let weight = 0;
  function add(n) {
    weight += n;
    if (weight > limit) {
      throw Error("Native TCP cache budget");
    }
  }
  function copy(v, depth = 0) {
    if (depth > 64) {
      throw Error("Native TCP cache depth");
    }
    if (v === null || typeof v !== "object") {
      if (
        !["string", "number", "boolean", "bigint", "undefined"].includes(typeof v) &&
        v !== null
      ) {
        throw Error("Unsupported native value");
      }
      add(typeof v === "string" ? 32 + v.length * 2 : 16);
      return v;
    }
    if (ArrayBuffer.isView(v)) {
      if (Object.prototype.toString.call(v) !== "[object Uint8Array]") {
        throw Error("Unsupported native view");
      }
      add(64 + v.byteLength);
      return new Uint8Array(v);
    }
    if (Array.isArray(v)) {
      add(64 + v.length * 8);
      return v.map((x) => copy(x, depth + 1));
    }
    if (Object.prototype.toString.call(v) !== "[object Object]") {
      throw Error("Unsupported native object");
    }
    const o = Object.getPrototypeOf(v) === null ? Object.create(null) : {};
    add(64);
    for (const k of Object.keys(v)) {
      add(32 + k.length * 2);
      Object.defineProperty(o, k, {
        value: copy(v[k], depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return o;
  }
  try {
    return { result: copy(result), weight };
  } catch {
    return null;
  }
}
// A full live analysis revisits earlier flows in capture order. Avoid cyclic LRU
// thrashing when a pass exceeds capacity: protect admitted entries during the
// pass and retire untouched entries only after a successful complete scan.
// Resource budgets cover the five bounded replay caches, not the whole browser heap.
function psReplayBudgetApply(caches, mib) {
  if (![10, 20, 40].includes(mib) || ![5, 6].includes(caches.length)) {
    throw Error("Invalid replay budget");
  }
  const total = mib * 1048576,
    limit = Math.floor(total / caches.length),
    rest = total % caches.length;
  for (const [i, c] of caches.entries()) {
    const n = limit + (i < rest ? 1 : 0);
    if (c.limit !== n) {
      c.clear();
      c.limit = n;
      if (c.work) {
        c.work.limitBytes = n;
      }
    }
  }
  return limit;
}
function psResourceSnapshot({
  caches,
  readers = [],
  receive = null,
  columns = null,
  sdus = {},
  bitmapBytes = 0,
  postingBytes = 0,
  packets = 0,
  messages = 0,
  captureBytes = 0,
  heap = null,
}) {
  const replay = Object.fromEntries(Object.entries(caches).map(([k, c]) => [k, c.stats()])),
    values = Object.values(replay),
    estimatedBytes = values.reduce((n, x) => n + (x.estimatedBytes || 0), 0),
    limitBytes = values.reduce((n, x) => n + (x.limitBytes || 0), 0);
  const warnings = [];
  if (limitBytes && estimatedBytes >= 0.9 * limitBytes) {
    warnings.push("Replay budget near capacity; further entries may be skipped.");
  }
  if (receive) {
    if (receive.size >= 0.9 * receive.limit) {
      warnings.push("Live capture byte limit near capacity.");
    }
    if (receive.records >= 0.9 * receive.recordLimit) {
      warnings.push("Live packet limit near capacity.");
    }
  }
  const heapSample =
    Number.isFinite(heap?.usedJSHeapSize) && heap.usedJSHeapSize >= 0
      ? {
          usedJSHeapSize: heap.usedJSHeapSize,
          totalJSHeapSize: heap.totalJSHeapSize,
          jsHeapSizeLimit: heap.jsHeapSizeLimit,
        }
      : null;
  return {
    packets,
    messages,
    captureBytes,
    columns,
    replay: { estimatedBytes, limitBytes, caches: replay },
    sdus,
    rawReaderCacheBytes: readers.reduce((n, r) => n + (r.stats().cacheBytes || 0), 0),
    bitmapBytes,
    postingTypedBytes: postingBytes,
    receive: receive
      ? {
          ...receive.stats(),
          size: receive.size,
          limit: receive.limit,
          records: receive.records,
          recordLimit: receive.recordLimit,
        }
      : null,
    heapSample,
    warnings,
    scope:
      "File sizes, typed-array allocations, cache estimates and optional browser heap sample overlap; do not sum them as total process memory.",
  };
}
function psReleaseResourceCaches(caches, readers) {
  for (const c of caches) {
    c.clear();
  }
  for (const r of readers) {
    r.cache.clear();
    r.lastWindow = -1;
  }
}
function psReplayScanBegin(cache) {
  if (cache) {
    cache.scanToken = {};
  }
}
function psReplayScanEnd(cache, complete = false) {
  if (!cache?.scanToken) {
    return;
  }
  if (complete) {
    for (const [k, e] of cache.entries) {
      if (e.scanToken !== cache.scanToken) {
        cache.entries.delete(k);
        cache.bytes -= e.weight;
        cache.scanRetired = (cache.scanRetired ?? 0) + 1;
      }
    }
  }
  cache.scanToken = null;
}
function psReplayScanTouch(cache, key) {
  if (cache.scanToken) {
    const e = cache.entries.get(key);
    if (e) {
      e.scanToken = cache.scanToken;
    }
  }
}
function psReplayScanAdmit(cache, weight) {
  if (
    cache.scanToken &&
    (cache.bytes + weight > cache.limit || cache.entries.size >= cache.maxEntries)
  ) {
    cache.scanSkipped = (cache.scanSkipped ?? 0) + 1;
    return false;
  }
  return true;
}
class PsTcpReplayCache {
  constructor(
    limit = 8 * 1024 * 1024,
    maxEntries = 2048,
    maxDirectionBytes = 512 * 1024,
    maxPackets = 4096
  ) {
    this.limit = limit;
    this.maxEntries = maxEntries;
    this.maxDirectionBytes = maxDirectionBytes;
    this.maxPackets = maxPackets;
    this.clear();
  }
  clear() {
    this.epoch = (this.epoch ?? 0) + 1;
    this.entries = new Map();
    this.bytes = 0;
    this.scanToken = null;
    this.scanSkipped = 0;
    this.scanRetired = 0;
    this.hits = 0;
    this.misses = 0;
    this.bypasses = 0;
    this.evictions = 0;
    this.nativeHits = 0;
    this.nativeMisses = 0;
    this.sourceIds = new WeakMap();
    this.nextSourceId = 0;
  }
  sourceId(source) {
    if (!source || typeof source !== "object") {
      return 0;
    }
    let id = this.sourceIds.get(source);
    if (id === undefined) {
      id = ++this.nextSourceId;
      this.sourceIds.set(source, id);
    }
    return id;
  }
  describe(s, files, dir, ps = s.packets.filter((p) => streamDirection(s, p) === dir)) {
    if (s.kind !== "tcp" || !ps.length || ps.length > this.maxPackets) {
      this.bypasses++;
      return null;
    }
    const file = ps[0].file,
      capture = files[file];
    if (!capture?.reader || capture.buf) {
      this.bypasses++;
      return null;
    }
    let bytes = 0;
    for (const p of ps) {
      if (p.file !== file || p.fragmentGroup || p.readPayload) {
        this.bypasses++;
        return null;
      }
      bytes += Math.max(0, p.payloadEnd - p.payload);
      if (bytes > this.maxDirectionBytes) {
        this.bypasses++;
        return null;
      }
    }
    const signature = new Float64Array(ps.length * 6);
    let at = 0;
    for (const p of ps) {
      signature[at++] = p.id;
      signature[at++] = p.off;
      signature[at++] = p.payload;
      signature[at++] = p.payloadEnd;
      signature[at++] = p.f["tcp.seq"];
      signature[at++] = p.f["tcp.flags"];
    }
    const source = capture.source ?? capture.reader.file;
    return {
      key: file + ":" + ps[0].id + ":" + dir,
      a: s.a,
      signature,
      capture,
      reader: capture.reader,
      sourceId: this.sourceId(source),
      size: source?.size,
      append: capture.liveMeta ?? null,
      epoch: this.epoch,
    };
  }
  same(a, b) {
    if (
      a.capture !== b.capture ||
      a.reader !== b.reader ||
      a.a !== b.a ||
      a.signature.length !== b.signature.length
    ) {
      return false;
    }
    if (
      a.sourceId !== b.sourceId &&
      !(a.append && a.append === b.append && Number.isFinite(a.size) && b.size >= a.size)
    ) {
      return false;
    }
    for (let i = 0; i < a.signature.length; i++) {
      if (!Object.is(a.signature[i], b.signature[i])) {
        return false;
      }
    }
    return true;
  }
  clone(stream) {
    return {
      ...stream,
      parts: stream.parts.map((p) => (p.data ? { ...p, data: p.data.slice() } : { ...p })),
    };
  }
  lookup(d) {
    if (!d || d.epoch !== this.epoch) {
      return null;
    }
    const e = this.entries.get(d.key);
    if (!e || !this.same(e.d, d)) {
      if (e) {
        this.entries.delete(d.key);
        this.bytes -= e.weight;
      }
      this.misses++;
      return null;
    }
    this.entries.delete(d.key);
    this.entries.set(d.key, e);
    psReplayScanTouch(this, d.key);
    this.hits++;
    return e;
  }
  get(d) {
    const e = this.lookup(d);
    return e ? this.clone(e.stream) : null;
  }
  getWork(d, tag) {
    const e = this.lookup(d);
    if (!e) {
      if (tag && d) {
        this.nativeMisses++;
      }
      return null;
    }
    if (tag && e.native?.tag === tag) {
      const copy = psTcpNativeCopy(e.native.result);
      if (copy) {
        this.nativeHits++;
        return {
          stream: { conflict: e.stream.conflict, gaps: e.stream.gaps },
          result: copy.result,
        };
      }
    }
    if (tag) {
      this.nativeMisses++;
    }
    return { stream: this.clone(e.stream), result: null };
  }
  set(d, stream, tag = null, result = null) {
    if (
      !d ||
      d.epoch !== this.epoch ||
      !Array.isArray(stream?.parts) ||
      d.capture.reader !== d.reader
    ) {
      return;
    }
    // A file replacement is safe only for the existing verified append-only live capture.
    const source = d.capture.source ?? d.reader.file;
    if (
      this.sourceId(source) !== d.sourceId &&
      !(d.append && d.capture.liveMeta === d.append && source?.size >= d.size)
    ) {
      return;
    }
    let weight =
      d.signature.byteLength +
      256 +
      stream.parts.reduce((n, p) => n + 128 + (p.data?.byteLength ?? 0), 0);
    if (weight > this.limit || !this.maxEntries) {
      return;
    }
    let native = null;
    if (tag && result && !stream.conflict) {
      const copied = psTcpNativeCopy(
        result,
        Math.min(1024 * 1024, this.limit - weight - 64 - tag.length * 2)
      );
      if (copied) {
        native = {
          tag,
          result: copied.result,
          weight: copied.weight + 64 + tag.length * 2,
        };
        weight += native.weight;
      }
    }
    const old = this.entries.get(d.key);
    if (old) {
      this.entries.delete(d.key);
      this.bytes -= old.weight;
    }
    if (!psReplayScanAdmit(this, weight)) {
      return;
    }
    while (
      this.entries.size &&
      (this.bytes + weight > this.limit || this.entries.size >= this.maxEntries)
    ) {
      const [k, e] = this.entries.entries().next().value;
      this.entries.delete(k);
      this.bytes -= e.weight;
      this.evictions++;
    }
    this.entries.set(d.key, { d, stream: this.clone(stream), weight, native });
    this.bytes += weight;
    psReplayScanTouch(this, d.key);
  }
  stats() {
    let nativeEntries = 0,
      nativeBytes = 0;
    for (const e of this.entries.values()) {
      if (e.native) {
        nativeEntries++;
        nativeBytes += e.native.weight;
      }
    }
    return {
      entries: this.entries.size,
      estimatedBytes: this.bytes,
      limitBytes: this.limit,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      bypasses: this.bypasses,
      evictions: this.evictions,
      scanSkipped: this.scanSkipped,
      scanRetired: this.scanRetired,
      nativeHits: this.nativeHits,
      nativeMisses: this.nativeMisses,
      nativeEntries,
      nativeBytes,
    };
  }
}
const psTcpReplayCache = new PsTcpReplayCache();
async function psReadTcpReplay(s, files, dir, cache = psTcpReplayCache) {
  const d = cache.describe(s, files, dir),
    hit = cache.get(d);
  if (hit) {
    return hit;
  }
  const stream = await streamParts(s, files, dir, true);
  cache.set(d, stream);
  return stream;
}
async function psReadTcpNativeReplay(
  s,
  files,
  dir,
  kind,
  sp,
  dp,
  rulesKey,
  cache = psTcpReplayCache
) {
  const d = cache.describe(s, files, dir),
    tag = psTcpNativeTag(kind, sp, dp, rulesKey),
    hit = cache.getWork(d, tag);
  if (hit?.result) {
    return hit;
  }
  const stream = hit?.stream ?? (await streamParts(s, files, dir, true)),
    result = tag && !stream.conflict ? reassembledPDUs(stream, kind, sp, dp) : null;
  if (!hit || result) {
    cache.set(d, stream, tag, result);
  }
  return { stream, result };
}
async function streamParts(s, buffers, dir, strict = false) {
  const ps = s.packets.filter((p) => streamDirection(s, p) === dir),
    parts = [];
  let overlap = 0,
    gaps = 0,
    bytes = 0,
    conflict = false;
  const payload = (p) =>
    p.readPayload
      ? p.readPayload()
      : rawBytes(buffers[p.file], p.off + p.payload, Math.max(0, p.payloadEnd - p.payload));
  if (s.kind === "udp") {
    for (const p of ps) {
      const data = await payload(p);
      parts.push({ data, id: p.id, offset: bytes });
      bytes += data.length;
    }
    return { parts, overlap, gaps, bytes, datagrams: ps.length };
  }
  let ref = null,
    high = null,
    origin = null,
    ordered = true;
  const seg = [];
  for (const p of ps) {
    const seq = p.f["tcp.seq"];
    if (!Number.isFinite(seq)) {
      continue;
    }
    const start32 = (seq + (p.f["tcp.flags"] & 2 ? 1 : 0)) >>> 0;
    if (ref === null) {
      ref = start32;
      high = 0;
    }
    const base = (start32 - ref) >>> 0;
    const start = base + Math.round((high - base) / 4294967296) * 4294967296;
    const data = p.readPayload || p.payloadEnd > p.payload ? await payload(p) : null,
      len = data?.length ?? 0;
    if (p.f["tcp.flags"] & 2) {
      origin = start;
    }
    high = Math.max(high, start + len);
    if (len) {
      const prev = seg.at(-1);
      if (prev && (start < prev.start || (start === prev.start && p.id < prev.id))) {
        ordered = false;
      }
      seg.push({ start, data, id: p.id });
    }
  }
  if (!ordered) {
    seg.sort((a, b) => a.start - b.start || a.id - b.id);
  }
  let end = origin ?? seg[0]?.start ?? 0;
  const startAt = end;
  for (const x of seg) {
    if (x.start > end) {
      parts.push({ gap: x.start - end, offset: end - startAt });
      gaps += x.start - end;
      end = x.start;
    }
    const skip = Math.max(0, end - x.start);
    overlap += Math.min(skip, x.data.length);
    if (strict && skip) {
      const lo = x.start - startAt,
        hi = lo + Math.min(skip, x.data.length);
      let l = 0,
        r = parts.length;
      while (l < r) {
        const m = (l + r) >>> 1,
          q = parts[m];
        if (q.offset + (q.data?.length ?? q.gap) <= lo) {
          l = m + 1;
        } else {
          r = m;
        }
      }
      for (let j = l; j < parts.length && parts[j].offset < hi; j++) {
        const q = parts[j];
        if (!q.data) {
          continue;
        }
        for (let k = Math.max(lo, q.offset); k < Math.min(hi, q.offset + q.data.length); k++) {
          if (q.data[k - q.offset] !== x.data[k - lo]) {
            conflict = true;
            break;
          }
        }
        if (conflict) {
          break;
        }
      }
    }
    if (skip >= x.data.length) {
      continue;
    }
    const data = x.data.subarray(skip);
    parts.push({
      data,
      id: x.id,
      offset: x.start + skip - startAt,
      sourceOffset: skip,
    });
    end = x.start + x.data.length;
    bytes += data.length;
  }
  return { parts, overlap, gaps, bytes, datagrams: 0, conflict };
}
