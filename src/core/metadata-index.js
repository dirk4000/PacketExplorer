// Compact classic-PCAP metadata index. Five uint32 columns, allocated in bounded chunks.
function indexClassic(buf) {
  const d = new DataView(buf),
    n = d.byteLength;
  if (n < 24 || n > 0xffffffff) {
    return null;
  }
  const magic = d.getUint32(0),
    le = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1,
    nano = magic === 0x4d3cb2a1 || magic === 0xa1b23c4d;
  if (!le && magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d) {
    return null;
  }
  if (d.getUint16(4, le) !== 2 || d.getUint16(6, le) !== 4) {
    return null;
  }
  const link = d.getUint32(20, le) & 65535,
    scale = nano ? 1e9 : 1e6,
    chunks = [],
    block = 65536;
  let count = 0,
    p = 24,
    a,
    error = "";
  while (p < n) {
    if (n - p < 16) {
      error = "Incomplete packet header at " + p;
      break;
    }
    const cap = d.getUint32(p + 8, le);
    if (cap > n - p - 16) {
      error = "Packet truncated at " + p;
      break;
    }
    if (cap > d.getUint32(p + 12, le) || cap > 16777216 || d.getUint32(p + 4, le) >= scale) {
      error = "Invalid captured length or timestamp fraction at " + p;
      break;
    }
    let i = count % block;
    if (!i) {
      a = new Uint32Array(5 * block);
      chunks.push(a);
    }
    i *= 5;
    a[i] = p + 16;
    a[i + 1] = cap;
    a[i + 2] = d.getUint32(p + 12, le);
    a[i + 3] = d.getUint32(p, le);
    a[i + 4] = d.getUint32(p + 4, le);
    count++;
    p += 16 + cap;
  }
  return { chunks, count, link, scale, error };
}
function* indexedMetadata(idx) {
  let left = idx.count;
  for (const a of idx.chunks) {
    const end = Math.min(left, 65536) * 5;
    for (let i = 0; i < end; i += 5) {
      const sec = a[i + 3],
        frac = a[i + 4];
      yield {
        off: a[i],
        cap: a[i + 1],
        len: a[i + 2],
        link: idx.link,
        ts: sec + frac / idx.scale,
        tsSec: sec,
        tsFrac: frac,
        tsScale: idx.scale,
      };
    }
    left -= end / 5;
  }
  if (idx.error) {
    throw Error(idx.error);
  }
}
// Candidate index preserves the full filter predicate as the final authority.
function exactCandidate(expr) {
  const m = expr
    .trim()
    .match(
      /^(trdp\.comid|udp\.stream|tcp\.stream|udp\.port|tcp\.port|frame\.capture_id|ip\.src|ip\.dst)\s*==\s*(0x[0-9a-f]+|[0-9]+|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$/i
    );
  if (!m) {
    return null;
  }
  const v = m[2];
  return [m[1], String(/^0x|^\d+$/i.test(v) ? Number(v) : v).toLowerCase()];
}
function buildPosting(list, key) {
  const map = new Map();
  for (let i = 0; i < list.length; i++) {
    const v = list[i].f[key];
    if (v == null) {
      continue;
    }
    const values = Array.isArray(v) ? v : [v];
    let previous;
    for (const x of values) {
      const k = String(x).toLowerCase();
      if (k === previous) {
        continue;
      }
      previous = k;
      let a = map.get(k);
      if (!a) {
        map.set(k, (a = []));
      }
      a.push(i);
    }
  }
  for (const [k, v] of map) {
    map.set(k, Uint32Array.from(v));
  }
  return map;
}
function buildColumnPosting(store, count, key) {
  const map = new Map(),
    col = store.columns.get(key);
  if (!col) {
    return map;
  }
  for (let i = 0; i < count; i++) {
    const v = col.get(i);
    if (v == null) {
      continue;
    }
    const values = Array.isArray(v) ? v : [v];
    let previous;
    for (const x of values) {
      const k = String(x).toLowerCase();
      if (k === previous) {
        continue;
      }
      previous = k;
      let a = map.get(k);
      if (!a) {
        map.set(k, (a = []));
      }
      a.push(i);
    }
  }
  for (const [k, v] of map) {
    map.set(k, Uint32Array.from(v));
  }
  return map;
}
function syntheticPcap(count) {
  const cap = 42,
    stride = 58,
    buf = new ArrayBuffer(24 + stride * count),
    d = new DataView(buf),
    a = new Uint8Array(buf);
  d.setUint32(0, 0xa1b2c3d4, true);
  d.setUint16(4, 2, true);
  d.setUint16(6, 4, true);
  d.setUint32(16, 65535, true);
  d.setUint32(20, 1, true);
  const frame = new Uint8Array(cap);
  frame[12] = 8;
  frame[14] = 0x45;
  frame[17] = 28;
  frame[22] = 64;
  frame[23] = 17;
  frame.set([192, 168, 0, 1, 192, 168, 0, 2], 26);
  frame.set([0x43, 0x48, 0x43, 0x48, 0, 8], 34);
  for (let i = 0, p = 24; i < count; i++, p += stride) {
    d.setUint32(p, 1780000000 + Math.floor(i / 10000), true);
    d.setUint32(p + 4, (i % 10000) * 100, true);
    d.setUint32(p + 8, cap, true);
    d.setUint32(p + 12, cap, true);
    a.set(frame, p + 16);
  }
  return buf;
}
function metadataBenchmark(n) {
  let t = performance.now();
  const buf = syntheticPcap(n),
    gen = performance.now() - t;
  t = performance.now();
  let old = 0,
    sum = 0;
  for (const m of parseCapture(buf)) {
    old++;
    sum += m.cap;
  }
  const legacy = performance.now() - t;
  t = performance.now();
  const idx = indexClassic(buf),
    packed = performance.now() - t;
  t = performance.now();
  let cnt = 0,
    bytes = 0;
  for (const a of idx.chunks) {
    const end = Math.min(idx.count - cnt, 65536) * 5;
    for (let i = 0; i < end; i += 5) {
      bytes += a[i + 1];
      cnt++;
    }
  }
  const scan = performance.now() - t;
  if (cnt !== old || sum !== bytes || old !== n) {
    throw Error("Benchmark: Indexvergleich fehlgeschlagen");
  }
  return {
    n,
    gen,
    legacy,
    packed,
    scan,
    rawBytes: buf.byteLength,
    indexBytes: idx.chunks.reduce((s, a) => s + a.byteLength, 0),
  };
}
