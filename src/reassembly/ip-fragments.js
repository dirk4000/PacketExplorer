async function ipv4Fragments(ps, files) {
  const active = new Map(),
    groups = [];
  for (const p of ps) {
    const f = p.f;
    if (!f.ip || !(f["ip.flags.mf"] || f["ip.frag_offset"])) {
      continue;
    }
    const key = JSON.stringify([
        p.file,
        f["vlan.id"],
        f["ip.src"],
        f["ip.dst"],
        f["ip.proto"],
        f["ip.id"],
      ]),
      off = f["ip.frag_offset"],
      data = await rawBytes(files[p.file], p.off + p.payload, p.payloadEnd - p.payload);
    let g = active.get(key);
    if (!g || (p.ts != null && g.last != null && p.ts - g.last > 60)) {
      g = {
        key,
        first: p.id,
        file: p.file,
        src: p.src,
        dst: p.dst,
        ipid: f["ip.id"],
        proto: f["ip.proto"],
        parts: [],
        last: p.ts,
        total: null,
        invalid: false,
      };
      active.set(key, g);
      groups.push(g);
    }
    g.last = p.ts;
    g.parts.push({ off, data, id: p.id });
    if (off + data.length > 65535 || (f["ip.flags.mf"] && data.length % 8)) {
      g.invalid = true;
    }
    if (!f["ip.flags.mf"]) {
      if (g.total !== null && g.total !== off + data.length) {
        g.invalid = true;
      }
      g.total = off + data.length;
    }
    if (g.total !== null && !g.invalid) {
      let end = 0;
      for (const part of [...g.parts].sort((a, b) => a.off - b.off)) {
        if (part.off > end) {
          break;
        }
        end = Math.max(end, part.off + part.data.length);
      }
      if (end >= g.total) {
        active.delete(key);
      }
    }
  }
  for (const g of groups) {
    const len = Math.min(
        65535,
        g.total ?? g.parts.reduce((n, x) => Math.max(n, x.off + x.data.length), 0)
      ),
      data = new Uint8Array(len),
      seen = new Uint8Array(len);
    let count = 0,
      conflict = false;
    for (const p of g.parts) {
      if (p.off + p.data.length > len) {
        g.invalid = true;
      }
      for (let i = 0; i < p.data.length && i + p.off < len; i++) {
        const j = p.off + i;
        if (seen[j]) {
          if (data[j] !== p.data[i]) {
            conflict = true;
          }
        } else {
          seen[j] = 1;
          data[j] = p.data[i];
          count++;
        }
      }
    }
    g.status = g.invalid
      ? "Invalid"
      : conflict
        ? "Conflicting overlap"
        : g.total !== null && count === len
          ? "Complete"
          : "Incomplete";
    g.bytes = count;
    g.missing = g.total === null ? null : len - count;
    if (g.status === "Complete") {
      g.data = data;
    }
  }
  return groups;
}

// Reassembly uses original frame metadata, never replaces original bytes or counts.
const IP_REASSEMBLY_FIELDS = {
  "ip.fragment.header_offset": "IP header offset",
  "ip.fragment.declared_bytes": "Declared fragment payload length",
  "ipv6.fragment": "IPv6 Fragment header",
  "ipv6.fragment.id": "IPv6 identification",
  "ipv6.fragment.offset": "IPv6 fragment offset in bytes",
  "ipv6.fragment.more": "More fragments",
  "ipv6.fragment.next": "Fragment next header",
  "ipv6.fragment.atomic": "Atomic fragment",
  "ipv6.fragment.previous_next": "Previous next header offset",
  "ipv6.fragment.header_offset": "Fragment header offset",
  "ip.reassembly.id": "Datagram group (first observed frame)",
  "ip.reassembly.status": "Fragment reconstruction status",
  "ip.reassembly.fragments": "Number of fragments",
  "ip.reassembly.missing": "Known missing bytes",
  "ip.reassembly.overlap": "Overlapping captured bytes",
  "ip.reassembly.conflict": "Conflicting overlapping bytes",
  "ip.reassembly.truncated": "Truncated fragment present",
  "ip.reassembly.complete": "Complete datagram",
  "ip.reassembled.in": "Frame completing datagram",
  "ip.reassembled.length": "Reconstructed IP payload length",
  "ip.reassembled.protocol": "Decoded protocol",
  "ip.reassembled.time_ms": "Elapsed time from first to completing frame (ms)",
  "ip.reassembled.frame": "Frame carrying decoded datagram fields",
};
Object.assign(BASE_FIELDS, IP_REASSEMBLY_FIELDS);
for (const [k, v] of Object.entries(BASE_FIELDS)) {
  if (
    /^(udp|tcp|icmp|icmpv6|trdp|opcua|someip|mqtt|dns|http|tls|websocket|mbtcp|modbus|snmp|data)(\.|$)/.test(
      k
    ) &&
    !/(\.stream$|\.analysis\.)/.test(k)
  ) {
    BASE_FIELDS["reassembled." + k] = "Reconstructed: " + v;
  }
}
function ipFragmentMeta(p) {
  const f = p.f,
    v6 = f["ipv6.fragment"] && !f["ipv6.fragment.atomic"];
  if (!v6 && !(f.ip && (f["ip.flags.mf"] || f["ip.frag_offset"]))) {
    return null;
  }
  const off = v6 ? f["ipv6.fragment.offset"] : f["ip.frag_offset"],
    more = v6 ? f["ipv6.fragment.more"] : f["ip.flags.mf"],
    declared = f["ip.fragment.declared_bytes"],
    length = p.payloadEnd - p.payload;
  return {
    p,
    id: p.id,
    off,
    more,
    length,
    declared,
    version: v6 ? 6 : 4,
    proto: v6 ? f["ipv6.fragment.next"] : f["ip.proto"],
    ipid: v6 ? f["ipv6.fragment.id"] : f["ip.id"],
    header: f["ip.fragment.header_offset"],
    prev: f["ipv6.fragment.previous_next"],
    fragHeader: f["ipv6.fragment.header_offset"],
  };
}
function ipFragmentKey(p, x) {
  return JSON.stringify([
    p.file,
    p.interfaceKey ?? p.link,
    p.f["vlan.id"],
    x.version,
    p.src,
    p.dst,
    x.ipid,
    x.version === 4 ? x.proto : null,
  ]);
}
// A group removed from the analyzer's active map is final. A group still
// active at EOF may already report overlap/conflict, even before full coverage.
// Replaying only that group's original fragments preserves timeout, ID reuse and overlap policy.
function psIPContinuationPlan(groups, appended) {
  const incoming = [],
    keys = new Set();
  for (const p of appended) {
    const x = ipFragmentMeta(p);
    if (x) {
      incoming.push(p);
      keys.add(ipFragmentKey(p, x));
    }
  }
  const last = new Map();
  if (keys.size) {
    for (const g of groups) {
      if (keys.has(g.key)) {
        last.set(g.key, g);
      }
    }
  }
  const resumed = new Set(),
    input = incoming.slice();
  for (const g of last.values()) {
    if (g.openAtEnd === true) {
      resumed.add(g);
      for (const x of g.parts) {
        input.push(x.p);
      }
    }
  }
  if (resumed.size) {
    input.sort((a, b) => a.id - b.id);
  }
  return {
    input,
    resumed,
    newFragments: incoming.length,
    reusedGroups: groups.length - resumed.size,
  };
}
function psClearIPGroupFields(g, packets) {
  for (const x of g.parts) {
    for (const k of [
      "ip.reassembly.id",
      "ip.reassembly.status",
      "ip.reassembly.fragments",
      "ip.reassembly.missing",
      "ip.reassembly.overlap",
      "ip.reassembly.conflict",
      "ip.reassembly.truncated",
      "ip.reassembly.complete",
      "ip.reassembled.in",
      "ip.reassembled.length",
      "ip.reassembled.protocol",
      "ip.reassembled.time_ms",
      "ip.reassembled.frame",
    ]) {
      fieldDelete(x.p.f, k);
    }
  }
  if (g.completed != null) {
    for (const k of Object.keys(g.decoded || {})) {
      fieldDelete(packets[g.completed - 1].f, "reassembled." + k);
    }
  }
}
function fragmentCoverage(g) {
  let end = 0;
  for (const x of [...g.parts].sort((a, b) => a.off - b.off)) {
    if (x.off > end) {
      break;
    }
    end = Math.max(end, x.off + x.length);
  }
  return g.total !== null && end >= g.total && g.parts.some((x) => x.off === 0);
}
async function fragmentPayload(g, files) {
  const len = Math.max(0, Math.min(65535, g.total ?? g.extent)),
    data = new Uint8Array(len),
    seen = new Uint8Array(len);
  let count = 0,
    overlap = 0,
    conflict = false;
  for (const x of g.parts) {
    const a = await rawBytes(files[x.p.file], x.p.off + x.p.payload, x.length);
    for (let i = 0; i < a.length && x.off + i < len; i++) {
      const j = x.off + i;
      if (seen[j]) {
        overlap++;
        if (data[j] !== a[i]) {
          conflict = true;
        }
      } else {
        data[j] = a[i];
        seen[j] = 1;
        count++;
      }
    }
  }
  return { data, count, overlap, conflict };
}
async function reconstructIP(g, files, data) {
  const x = g.parts.find((x) => x.off === 0);
  if (!x) {
    throw Error("First fragment missing");
  }
  const p = x.p,
    headEnd = g.version === 4 ? p.payload : x.fragHeader,
    head = await rawBytes(files[p.file], p.off + x.header, headEnd - x.header),
    a = new Uint8Array(head.length + data.length);
  a.set(head);
  a.set(data, head.length);
  const d = new DataView(a.buffer);
  if (g.version === 4) {
    if (a.length > 65535) {
      throw Error("IPv4 length overflow");
    }
    d.setUint16(2, a.length);
    d.setUint16(6, d.getUint16(6) & 0x4000);
    d.setUint16(10, 0);
    let sum = 0;
    for (let i = 0; i < head.length; i += 2) {
      sum += d.getUint16(i);
    }
    while (sum >>> 16) {
      sum = (sum & 65535) + (sum >>> 16);
    }
    d.setUint16(10, ~sum & 65535);
  } else {
    if (a.length - 40 > 65535) {
      throw Error("IPv6 length overflow");
    }
    a[x.prev - x.header] = x.proto;
    d.setUint16(4, a.length - 40);
  }
  const m = {
    off: 0,
    cap: a.length,
    len: a.length,
    link: 101,
    ts: g.parts[g.parts.length - 1].p.ts,
  };
  return {
    a,
    m,
    fragmentDataOffset: head.length,
    decoded: decode(a.buffer, m, true),
  };
}
// Cache immutable reconstructed wire bytes, never decoder output or user plugin
// state. Clone on both insertion and retrieval, decode using current rules.
class PsIPReplayCache {
  constructor(limit = 8 * 1024 * 1024, maxEntries = 16384) {
    this.limit = limit;
    this.maxEntries = maxEntries;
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
    this.evictions = 0;
  }
  get(g, c) {
    const e = this.entries.get(g);
    if (!e || e.capture !== c || e.buffer !== c?.buf || e.reader !== c?.reader) {
      if (e) {
        this.entries.delete(g);
        this.bytes -= e.weight;
      }
      this.misses++;
      return null;
    }
    this.entries.delete(g);
    this.entries.set(g, e);
    psReplayScanTouch(this, g);
    this.hits++;
    const a = e.a.slice(),
      m = { ...e.m };
    return {
      a,
      m,
      fragmentDataOffset: e.fragmentDataOffset,
      decoded: decode(a.buffer, m, true),
    };
  }
  set(g, c, q) {
    if (g.status !== "Complete" || !c) {
      return;
    }
    const weight = q.a.byteLength + 256;
    if (weight > this.limit || !this.maxEntries) {
      return;
    }
    const old = this.entries.get(g);
    if (old) {
      this.entries.delete(g);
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
    this.entries.set(g, {
      capture: c,
      buffer: c.buf,
      reader: c.reader,
      a: q.a.slice(),
      m: { ...q.m },
      fragmentDataOffset: q.fragmentDataOffset,
      weight,
    });
    this.bytes += weight;
    psReplayScanTouch(this, g);
  }
  stats() {
    return {
      entries: this.entries.size,
      estimatedBytes: this.bytes,
      limitBytes: this.limit,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      scanSkipped: this.scanSkipped,
      scanRetired: this.scanRetired,
    };
  }
}
const psIPReplayCache = new PsIPReplayCache();
async function psReadReconstructedIP(g, files, cache = psIPReplayCache) {
  const c = files[g.file],
    epoch = cache.epoch,
    hit = g.status === "Complete" && cache.get(g, c);
  if (hit) {
    return hit;
  }
  const r = await fragmentPayload(g, files),
    q = await reconstructIP(g, files, r.data);
  if (cache.epoch === epoch && files[g.file] === c) {
    cache.set(g, c, q);
  }
  return q;
}
async function analyzeIPFragments(ps, files, onGroup = () => {}, yieldFn = async () => {}) {
  const active = new Map(),
    groups = [];
  let n = 0;
  async function finish(g) {
    if (g.done) {
      return;
    }
    g.done = true;
    const r = await fragmentPayload(g, files);
    g.bytes = r.count;
    g.overlap = r.overlap;
    g.conflict = r.conflict;
    g.missing = g.total === null ? null : Math.max(0, g.total - r.count);
    g.status = g.invalid
      ? "Invalid"
      : r.conflict
        ? "Conflicting overlap"
        : g.version === 6 && r.overlap
          ? "IPv6 overlap"
          : g.total !== null && g.missing === 0 && g.parts.some((x) => x.off === 0)
            ? "Complete"
            : "Incomplete";
    if (g.status === "Complete") {
      try {
        const q = await reconstructIP(g, files, r.data);
        g.protocol = q.decoded.proto;
        g.info = q.decoded.info;
        g.decoded = Object.fromEntries(
          Object.entries(q.decoded.f).filter(([k]) =>
            Object.hasOwn(BASE_FIELDS, "reassembled." + k)
          )
        );
        g.completed = g.parts[g.parts.length - 1].id;
      } catch (e) {
        g.status = "Invalid";
        g.error = e.message;
      }
    }
    await onGroup(g);
    if ((++n & 127) === 0) {
      await yieldFn();
    }
  }
  for (const p of ps) {
    const x = ipFragmentMeta(p);
    if (!x) {
      continue;
    }
    const key = ipFragmentKey(p, x);
    let g = active.get(key);
    if (g && Number.isFinite(p.ts) && Number.isFinite(g.start) && p.ts - g.start > 60) {
      active.delete(key);
      await finish(g);
      g = null;
    }
    if (!g) {
      g = {
        key,
        first: p.id,
        file: p.file,
        src: p.src,
        dst: p.dst,
        ipid: x.ipid,
        version: x.version,
        proto: x.proto,
        parts: [],
        start: p.ts,
        total: null,
        extent: 0,
        invalid: false,
        truncated: false,
      };
      active.set(key, g);
      groups.push(g);
    }
    g.parts.push(x);
    g.extent = Math.max(g.extent, x.off + x.declared);
    if (
      !Number.isInteger(x.declared) ||
      x.declared <= 0 ||
      x.length > x.declared ||
      x.off + x.declared > 65535 ||
      (x.more && x.declared % 8) ||
      g.proto !== x.proto
    ) {
      g.invalid = true;
    }
    if (x.length < x.declared) {
      g.truncated = true;
    }
    if (!x.more) {
      const end = x.off + x.declared;
      if (g.total !== null && g.total !== end) {
        g.invalid = true;
      }
      g.total = end;
    }
    if (
      g.total !== null &&
      (g.extent > g.total || g.parts.some((y) => y.more && y.off + y.declared >= g.total))
    ) {
      g.invalid = true;
    }
    if (g.parts.length >= 8192) {
      g.invalid = true;
      active.delete(key);
      await finish(g);
    } else if (g.invalid || fragmentCoverage(g)) {
      active.delete(key);
      await finish(g);
    }
  }
  for (const g of active.values()) {
    g.openAtEnd = true;
    await finish(g);
  }
  return groups;
}
