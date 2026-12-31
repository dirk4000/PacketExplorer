// RC72: bounded OPC UA/TCP header recovery for midstream captures.
function uaTcpHeader(a, at) {
  if (at < 0 || at + 8 > a.length) {
    return null;
  }
  const t = String.fromCharCode(a[at], a[at + 1], a[at + 2]),
    c = String.fromCharCode(a[at + 3]),
    secure = ["OPN", "MSG", "CLO"].includes(t);
  const min = { HEL: 32, ACK: 28, ERR: 16, RHE: 16, OPN: 24, MSG: 16, CLO: 16 }[t];
  if (!min || !(secure ? ["F", "C", "A"].includes(c) : c === "F")) {
    return null;
  }
  const n = new DataView(a.buffer, a.byteOffset + at, 8).getUint32(4, true);
  return n >= min && n <= 32 * 1024 * 1024 ? { type: t, chunk: c, length: n } : null;
}
function uaRecoverBoundary(a, from, limit = 1024 * 1024) {
  const end = Math.min(a.length - 8, from + limit - 1);
  for (let i = from; i <= end; i++) {
    // Cheap first-byte test; reject false magic/flag/length before allocating a view.
    if (![72, 65, 69, 82, 79, 77, 67].includes(a[i])) {
      continue;
    }
    const h = uaTcpHeader(a, i);
    if (!h || i + h.length > a.length) {
      continue;
    }
    const next = i + h.length;
    // A complete chunk ending at the observed island boundary, or a plausible
    // immediately following header. Never treat a partial candidate as recovered.
    if (next === a.length || uaTcpHeader(a, next)) {
      return i;
    }
  }
  return -1;
}
Object.assign(BASE_FIELDS, {
  "opcua.tcp.resynchronized": "Heuristic UA TCP message boundary recovered",
  "opcua.tcp.skipped_bytes": "Captured bytes skipped before recovered boundary",
  "opcua.tcp.gap_before": "Missing TCP bytes before recovered island",
  "opcua.message.unverified_plaintext":
    "Complete structural plaintext candidate; channel policy not captured",
});
function uaReassembledPDUs(stream, sp, dp) {
  if (stream.conflict) {
    return { out: [], notes: ["Conflicting TCP overlap"] };
  }
  const out = [],
    notes = [];
  let offset = 0,
    total = 0,
    gap = 0,
    parts = [],
    scanBudget = 2 * 1024 * 1024;
  for (const p of stream.parts) {
    if (p.data?.length) {
      total += p.data.length;
    }
  }
  if (total > 32 * 1024 * 1024) {
    throw Error("PDU analysis: 32 MiB limit per direction");
  }
  const flush = () => {
    if (!parts.length) {
      return;
    }
    const size = parts.reduce((n, p) => n + p.data.length, 0),
      a = new Uint8Array(size),
      ranges = [];
    let k = 0;
    for (const p of parts) {
      ranges.push({
        start: k,
        end: k + p.data.length,
        id: p.id,
        sourceOffset: p.sourceOffset ?? 0,
      });
      a.set(p.data, k);
      k += p.data.length;
    }
    let at = 0,
      ri = 0,
      first = true;
    while (at < a.length && out.length < 20000) {
      let h = uaTcpHeader(a, at),
        skip = 0;
      if (h && at + h.length > a.length) {
        notes.push("Incomplete OPC UA chunk at observed stream offset " + (offset + at));
        break;
      }
      if (!h) {
        const allowance = Math.min(1024 * 1024, scanBudget, a.length - at),
          found = allowance > 0 ? uaRecoverBoundary(a, at + 1, allowance) : -1;
        scanBudget -= found < 0 ? allowance : found - at;
        if (found < 0) {
          notes.push("No validated OPC UA boundary at observed stream offset " + (offset + at));
          break;
        }
        skip = found - at;
        at = found;
        h = uaTcpHeader(a, at);
        notes.push(
          "OPC UA boundary recovered at observed offset " +
            (offset + at) +
            "; skipped " +
            skip +
            " captured bytes (heuristic)."
        );
      }
      const len = h.length;
      while (ri < ranges.length && ranges[ri].end <= at) {
        ri++;
      }
      const ids = [],
        sourceSpans = [];
      for (let j = ri; j < ranges.length && ranges[j].start < at + len; j++) {
        const q = ranges[j],
          lo = Math.max(at, q.start),
          hi = Math.min(at + len, q.end);
        if (!ids.includes(q.id)) {
          ids.push(q.id);
        }
        if (hi > lo) {
          sourceSpans.push({
            id: q.id,
            off: lo - at,
            len: hi - lo,
            payloadOff: q.sourceOffset + lo - q.start,
          });
        }
      }
      const data = a.subarray(at, at + len),
        f = Object.create(null);
      let info = "OPC UA";
      try {
        const d = nativeApplication(
          data,
          new DataView(data.buffer, data.byteOffset, data.byteLength),
          sp,
          dp,
          "TCP",
          (key, v) => {
            f[key] = v;
          },
          () => {}
        );
        if (d) {
          info = d[1];
        }
      } catch (e) {
        notes.push("Decoder: " + e.message);
      }
      const discontinuity = !!skip || (first && gap > 0);
      if (discontinuity) {
        f["opcua.tcp.resynchronized"] = true;
        f["opcua.tcp.skipped_bytes"] = skip;
        if (first && gap) {
          f["opcua.tcp.gap_before"] = gap;
        }
      }
      out.push({
        offset: offset + at,
        length: len,
        ids,
        data,
        fields: f,
        info,
        discontinuity,
        sourceSpans,
      });
      first = false;
      at += len;
    }
    offset += size;
    parts = [];
    gap = 0;
  };
  for (const p of stream.parts) {
    if (p.gap) {
      flush();
      gap += p.gap;
      notes.push("TCP gap: " + p.gap + " bytes; OPC UA recovery starts a new island.");
    } else if (p.data?.length) {
      parts.push(p);
    }
  }
  flush();
  if (out.length >= 20000) {
    notes.push("Limit: 20,000 messages per direction");
  }
  return { out, notes };
}
function pduSize(a, at, kind) {
  const n = a.length - at,
    d = new DataView(a.buffer, a.byteOffset + at, n),
    b = (i) => a[at + i];
  let len;
  if (kind && typeof kind === "object") {
    if (kind.type === "js") {
      return psJsFramingSize(kind, d);
    }
    if (kind.type === "fixed") {
      len = kind.size;
    } else if (kind.type === "length") {
      const w = kind.bits / 8,
        o = kind.offset;
      if (n < o + w) {
        return 0;
      }
      const le = kind.endian === "le";
      let value =
        w === 1
          ? BigInt(d.getUint8(o))
          : w === 2
            ? BigInt(d.getUint16(o, le))
            : w === 4
              ? BigInt(d.getUint32(o, le))
              : d.getBigUint64(o, le);
      value += BigInt(kind.add ?? 0);
      if (value < BigInt(o + w) || value > BigInt(32 * 1024 * 1024)) {
        return -1;
      }
      len = Number(value);
    } else {
      return -1;
    }
    if (!Number.isSafeInteger(len) || len < 1 || len > 32 * 1024 * 1024) {
      return -1;
    }
    return len <= n ? len : 0;
  }
  if (kind === "S7COMM") {
    if (n < 4) {
      return 0;
    }
    if (b(0) !== 3 || b(1) !== 0) {
      return -1;
    }
    len = d.getUint16(2);
    if (len < 7) {
      return -1;
    }
  } else if (kind === "MODBUS") {
    if (n < 7) {
      return 0;
    }
    if (d.getUint16(2) !== 0) {
      return -1;
    }
    len = 6 + d.getUint16(4);
    if (len < 8 || len > 260) {
      return -1;
    }
  } else if (kind === "DNS") {
    if (n < 2) {
      return 0;
    }
    len = 2 + d.getUint16(0);
    if (len < 14) {
      return -1;
    }
  } else if (kind === "OPC UA") {
    if (n < 8) {
      return 0;
    }
    const t = String.fromCharCode(b(0), b(1), b(2)),
      c = String.fromCharCode(b(3));
    if (
      !["HEL", "ACK", "ERR", "RHE", "OPN", "MSG", "CLO"].includes(t) ||
      !["F", "C", "A"].includes(c)
    ) {
      return -1;
    }
    len = d.getUint32(4, true);
    if (len < 8) {
      return -1;
    }
  } else if (kind === "MQTT") {
    if (n < 2) {
      return 0;
    }
    const type = b(0) >> 4,
      flags = b(0) & 15;
    if (
      type < 1 ||
      type > 15 ||
      (type === 3 ? ((flags >> 1) & 3) === 3 : flags !== ([6, 8, 10].includes(type) ? 2 : 0))
    ) {
      return -1;
    }
    let v = 0,
      m = 1,
      i = 1;
    for (; i <= 4; i++) {
      if (i >= n) {
        return 0;
      }
      v += (b(i) & 127) * m;
      if (!(b(i) & 128)) {
        len = i + 1 + v;
        break;
      }
      m *= 128;
    }
    if (len === undefined) {
      return -1;
    }
  } else if (kind === "SOME/IP") {
    if (n < 16) {
      return 0;
    }
    if (b(12) !== 1) {
      return -1;
    }
    len = 8 + d.getUint32(4);
    if (len < 16) {
      return -1;
    }
  } else if (kind === "TLS") {
    if (n < 5) {
      return 0;
    }
    if (b(0) < 20 || b(0) > 24 || b(1) !== 3 || b(2) > 4) {
      return -1;
    }
    len = 5 + d.getUint16(3);
    if (len > 18437) {
      return -1;
    }
  } else if (kind === "HTTP") {
    let e = -1;
    for (let i = 0; i < Math.min(n - 3, 65536); i++) {
      if (b(i) === 13 && b(i + 1) === 10 && b(i + 2) === 13 && b(i + 3) === 10) {
        e = i + 4;
        break;
      }
    }
    if (e < 0) {
      return n > 65536 ? -1 : 0;
    }
    const h = new TextDecoder().decode(a.subarray(at, at + e)),
      line = h.split("\r\n")[0],
      request = /^(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP\/1\.[01]$/.test(
        line
      ),
      response = /^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(line);
    if (!request && !response) {
      return -1;
    }
    if (response && (+response[1] < 200 || [204, 304].includes(+response[1]))) {
      return e;
    }
    const te = [...h.matchAll(/\r\nTransfer-Encoding:[ \t]*([^\r\n]+)/gi)].flatMap((x) =>
      x[1].split(",").map((s) => s.trim().toLowerCase())
    );
    if (te.length) {
      if (/\r\nContent-Length:/i.test(h)) {
        return -1;
      }
      if (te.at(-1) !== "chunked" || te.filter((x) => x === "chunked").length !== 1) {
        return -2;
      }
      return httpChunkEnd(a, at, at + e);
    }
    const lengths = [...h.matchAll(/\r\nContent-Length:[ \t]*(\d+)[ \t]*\r?$/gim)].map((x) =>
      Number(x[1])
    );
    if (lengths.some((x) => x !== lengths[0])) {
      return -1;
    }
    if (response && !lengths.length && !([204, 304].includes(+response[1]) || +response[1] < 200)) {
      return -2;
    }
    len = e + (lengths[0] || 0);
  } else {
    return -1;
  }
  if (!Number.isSafeInteger(len) || len > 32 * 1024 * 1024) {
    return -2;
  }
  return len <= n ? len : 0;
}
// The same first-observed-byte rule as fragmentPayload; only complete, accepted datagrams.
const psFragmentOrigins = new WeakMap();
function psFragmentSourceRanges(g) {
  if (
    g.status !== "Complete" ||
    !Number.isSafeInteger(g.total) ||
    g.total <= 0 ||
    g.total > 65535
  ) {
    return [];
  }
  const cached = psFragmentOrigins.get(g);
  if (cached) {
    return cached;
  }
  const seen = new Uint8Array(g.total),
    ranges = [];
  for (const x of g.parts) {
    const stop = Math.min(g.total, x.off + x.length);
    let at = x.off;
    while (at < stop) {
      while (at < stop && seen[at]) {
        at++;
      }
      const start = at;
      while (at < stop && !seen[at]) {
        seen[at++] = 1;
      }
      if (at > start) {
        ranges.push({
          start,
          end: at,
          id: x.id,
          payloadOff: start - x.off,
          packetOff: x.p.payload + start - x.off,
        });
      }
    }
  }
  ranges.sort((a, b) => a.start - b.start);
  psFragmentOrigins.set(g, ranges);
  return ranges;
}
function psPhysicalTcpSpans(spans, idMap) {
  const out = [];
  for (const q of spans ?? []) {
    const p = idMap.get(q.id);
    if (!p || q.len <= 0 || q.payloadOff < 0 || q.payloadOff + q.len > p.payloadEnd - p.payload) {
      continue;
    }
    if (!p.fragmentGroup) {
      out.push({ ...q, packetOff: p.payload + q.payloadOff });
      continue;
    }
    if (!Number.isSafeInteger(p.fragmentDataOffset)) {
      continue;
    }
    const start = p.payload - p.fragmentDataOffset + q.payloadOff,
      stop = start + q.len,
      ranges = psFragmentSourceRanges(p.fragmentGroup);
    let lo = 0,
      hi = ranges.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (ranges[mid].end <= start) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    for (let i = lo; i < ranges.length && ranges[i].start < stop; i++) {
      const r = ranges[i],
        a = Math.max(start, r.start),
        b = Math.min(stop, r.end);
      if (b > a) {
        out.push({
          id: r.id,
          off: q.off + a - start,
          len: b - a,
          payloadOff: r.payloadOff + a - r.start,
          packetOff: r.packetOff + a - r.start,
        });
      }
    }
  }
  return out;
}
function psTcpSourceSpans(ranges, i, start, stop) {
  const spans = [];
  for (let j = i; j < ranges.length && ranges[j].start < stop; j++) {
    const q = ranges[j],
      lo = Math.max(start, q.start),
      hi = Math.min(stop, q.end);
    if (hi > lo) {
      spans.push({
        id: q.id,
        off: lo - start,
        len: hi - lo,
        payloadOff: (q.sourceOffset ?? 0) + lo - q.start,
      });
    }
  }
  return spans;
}
function* psNativeTcpSteps(a, ranges, kind, sp, dp, notes, metaForId) {
  const out = [];
  let at = 0,
    end = 0,
    ri = 0,
    calls = 0,
    probeBytes = 0;
  const findRange = (pos) => {
    while (ri < ranges.length && ranges[ri].end <= pos) {
      ri++;
    }
    return ri;
  };
  const rangeAt = (pos) => {
    let lo = 0,
      hi = ranges.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (ranges[mid].end <= pos) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return ranges[lo];
  };
  function append(lo, hi, roots) {
    if (hi <= lo) {
      return true;
    }
    // Only actual top-level Proto root spans forming an exact partition are message boundaries.
    // Never infer PDU boundaries from arbitrary chunk or field ranges.
    const chunks = [];
    let next = lo;
    for (const root of roots || []) {
      const start = root.off + lo,
        stop = start + root.len;
      if (start !== next || !Number.isSafeInteger(stop) || stop <= start || stop > hi) {
        chunks.length = 0;
        break;
      }
      chunks.push([start, stop]);
      next = stop;
    }
    if (next !== hi || !chunks.length) {
      chunks.length = 0;
      chunks.push([lo, hi]);
    }
    for (const [start, stop] of chunks) {
      if (out.length >= 20000) {
        notes.push("Limit: 20,000 messages per direction");
        return false;
      }
      const sourceSpans = psTcpSourceSpans(ranges, findRange(start), start, stop),
        ids = [...new Set(sourceSpans.map((q) => q.id))];
      out.push({
        offset: start,
        length: stop - start,
        ids,
        sourceSpans,
        data: a.subarray(start, stop),
        fields: Object.create(null),
        info: kind.jsId ? "JS " + kind.jsId : "Lua " + kind.luaId,
      });
    }
    return true;
  }
  while (at < a.length) {
    if (++calls > (kind.maxCalls ?? 100000)) {
      notes.push("Native TCP request limit reached");
      break;
    }
    const i = findRange(at);
    if (i >= ranges.length) {
      break;
    }
    if (end <= at) {
      end = ranges[i].end;
    }
    const given = end - at,
      view = new DataView(a.buffer, a.byteOffset + at, given),
      last = rangeAt(end - 1),
      source = metaForId?.(last?.id),
      m = {
        id: source?.id ?? last?.id ?? 0,
        sp: source?.sp ?? sp,
        dp: source?.dp ?? dp,
        src: source?.src,
        dst: source?.dst,
        ts: source?.ts,
        dlSrc: source?.f?.["eth.src"],
        dlDst: source?.f?.["eth.dst"],
      };
    if ((probeBytes += given) > (kind.maxProbeBytes ?? Infinity)) {
      notes.push("Native TCP cumulative probe byte limit reached");
      break;
    }
    let req;
    try {
      req = yield { view, m };
    } catch (e) {
      notes.push("Native TCP dissector: " + e.message);
      break;
    }
    if (req?.error) {
      notes.push("Native TCP dissector: " + req.error);
      break;
    }
    if (!req || !Number.isSafeInteger(req.consumed)) {
      notes.push("Native TCP dissector did not return a valid probe result at offset " + at);
      break;
    }
    const len = req?.len ?? 0,
      off = req?.offset ?? 0,
      consumed = req?.consumed ?? given;
    if (
      !Number.isSafeInteger(len) ||
      len < 0 ||
      !Number.isSafeInteger(off) ||
      off < 0 ||
      off > given ||
      !Number.isSafeInteger(consumed)
    ) {
      notes.push("Invalid native TCP desegment request at offset " + at);
      break;
    }
    if (len) {
      if (consumed === 0) {
        notes.push("Invalid native TCP request: return 0 rejects the payload");
        break;
      }
      if (off) {
        if (
          !append(
            at,
            at + off,
            (req.roots || []).filter((root) => root.off + root.len <= off)
          )
        ) {
          break;
        }
        at += off;
      }
      if (len === 0x0ffffffe) {
        notes.push("DESEGMENT_UNTIL_FIN is not supported");
        break;
      }
      if (len === 0x0fffffff) {
        const next = rangeAt(end);
        if (!next) {
          notes.push("Incomplete message at stream offset " + at + " (one more segment requested)");
          break;
        }
        end = next.end;
      } else {
        if (len > 32 * 1024 * 1024 || end + len > a.length) {
          notes.push(
            "Incomplete message at stream offset " +
              at +
              " (" +
              len +
              " additional bytes requested)"
          );
          break;
        }
        end += len;
      }
      continue;
    }
    if (consumed <= 0 || consumed > given) {
      notes.push("Invalid or rejected native TCP payload at stream offset " + at);
      break;
    }
    if (
      !append(
        at,
        at + consumed,
        (req.roots || []).filter((root) => root.off + root.len <= consumed)
      )
    ) {
      break;
    }
    at += consumed;
  }
  return { out, notes };
}
function psNativeTcpRows(a, ranges, kind, sp, dp, notes, metaForId) {
  const it = psNativeTcpSteps(a, ranges, kind, sp, dp, notes, metaForId);
  let x = it.next();
  while (!x.done) {
    let req;
    try {
      req = kind.probe(x.value.view, x.value.m);
    } catch (e) {
      x = it.throw(e);
      continue;
    }
    if (req?.then) {
      throw Error("Async native TCP route requires async reassembly");
    }
    x = it.next(req);
  }
  return x.value;
}
async function psNativeTcpRowsAsync(a, ranges, kind, sp, dp, notes, metaForId) {
  const it = psNativeTcpSteps(a, ranges, kind, sp, dp, notes, metaForId);
  let x = it.next();
  while (!x.done) {
    let req;
    try {
      req = await kind.probe(x.value.view, x.value.m);
    } catch (e) {
      x = it.throw(e);
      continue;
    }
    x = it.next(req);
  }
  return x.value;
}
function psTcpPduInput(stream) {
  const notes = [];
  let total = 0;
  const parts = [];
  for (const p of stream.parts) {
    if (p.gap) {
      notes.push("TCP gap: " + p.gap + " bytes; subsequent data not interpreted automatically.");
      break;
    }
    if (p.data?.length) {
      parts.push(p);
      total += p.data.length;
    }
  }
  if (total > 32 * 1024 * 1024) {
    throw Error("PDU analysis: 32 MiB limit per direction");
  }
  const a = new Uint8Array(total);
  let k = 0;
  const ranges = [];
  for (const p of parts) {
    ranges.push({
      start: k,
      end: k + p.data.length,
      id: p.id,
      sourceOffset: p.sourceOffset ?? 0,
    });
    a.set(p.data, k);
    k += p.data.length;
  }
  return { a, ranges, notes };
}
async function reassembledPDUsAsync(stream, kind, sp, dp, metaForId) {
  if (stream.conflict) {
    return { out: [], notes: ["Conflicting TCP overlap"] };
  }
  if (!kind?.asyncProbe) {
    return reassembledPDUs(stream, kind, sp, dp, metaForId);
  }
  const { a, ranges, notes } = psTcpPduInput(stream);
  return psNativeTcpRowsAsync(a, ranges, kind, sp, dp, notes, metaForId);
}
function reassembledPDUs(stream, kind, sp, dp, metaForId) {
  if (stream.conflict) {
    return { out: [], notes: ["Conflicting TCP overlap"] };
  }
  if (kind === "OPC UA") {
    return uaReassembledPDUs(stream, sp, dp);
  }
  const { a, ranges, notes } = psTcpPduInput(stream),
    out = [];
  if (kind?.desegment) {
    return psNativeTcpRows(a, ranges, kind, sp, dp, notes, metaForId);
  }
  let r = 0,
    at = 0;
  while (at < a.length) {
    if (out.length >= 20000) {
      notes.push("Limit: 20,000 messages per direction");
      break;
    }
    const len = pduSize(a, at, kind);
    if (len <= 0) {
      notes.push(
        (len === 0
          ? "Incomplete message"
          : len === -2
            ? "Unsupported framing / size limit"
            : "Invalid header") +
          " at stream offset " +
          at +
          " (" +
          (a.length - at) +
          " remaining bytes)."
      );
      break;
    }
    while (r < ranges.length && ranges[r].end <= at) {
      r++;
    }
    const sourceSpans = psTcpSourceSpans(ranges, r, at, at + len),
      ids = [...new Set(sourceSpans.map((q) => q.id))];
    const data = a.subarray(at, at + len),
      f = Object.create(null);
    let info = typeof kind === "object" ? (kind.jsId ? "JS " + kind.jsId : "Custom TCP") : kind;
    try {
      const decoded =
        typeof kind === "object"
          ? null
          : nativeApplication(
              data,
              new DataView(data.buffer, data.byteOffset, data.byteLength),
              sp,
              dp,
              "TCP",
              (key, v) => {
                f[key] = v;
              },
              () => {}
            );
      if (decoded) {
        info = decoded[1];
      }
    } catch (e) {
      notes.push("Decoder: " + e.message);
    }
    out.push({
      offset: at,
      length: len,
      ids,
      sourceSpans,
      data,
      fields: f,
      info,
    });
    at += len;
  }
  return { out, notes };
}

function compareSeries(a, b, mode, tolerance, offset = 0) {
  const rows = [];
  let j = 0;
  for (const x of a) {
    const t = x.t + offset;
    let y;
    if (mode === "next") {
      while (j < b.length && b[j].t < t) {
        j++;
      }
      if (j < b.length && b[j].t - t <= tolerance) {
        y = b[j++];
      }
    } else {
      while (j + 1 < b.length && Math.abs(b[j + 1].t - t) <= Math.abs(b[j].t - t)) {
        j++;
      }
      if (b[j] && Math.abs(b[j].t - t) <= tolerance) {
        y = b[j];
      }
    }
    rows.push({
      a: x,
      b: y,
      dt: y ? (y.t - t) * 1000 : null,
      diff: y && typeof x.v === "number" && typeof y.v === "number" ? y.v - x.v : null,
    });
  }
  return rows;
}
