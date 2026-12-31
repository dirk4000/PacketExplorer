// Parses and evaluates display filters against indexed packet fields and payload bytes.
function payloadPredicate(op, token, key) {
  if (!["==", "!=", "contains", "matches"].includes(op)) {
    throw Error("Payload supports ==, !=, contains and matches");
  }
  if (!token || token.type === "op") {
    throw Error("Missing payload comparison value");
  }
  const value = token.v;
  if (op === "matches" && (key === "frame.bytes" || key === "opcua.value.bytes")) {
    const pattern = /^(?:[0-9a-f]{1,2}:)+[0-9a-f]{1,2}$/i.test(value)
      ? value
          .split(":")
          .map((x) => x.padStart(2, "0"))
          .join(":")
      : value;
    const re = new RegExp(pattern, "i");
    return (bytes) => {
      const parts = new Array(bytes.length);
      for (let i = 0; i < bytes.length; i++) {
        parts[i] = hex2[bytes[i]];
      }
      return re.test(parts.join(":"));
    };
  }
  if (op === "matches") {
    const re = new RegExp(value, "i");
    return (bytes) => {
      let text = "";
      for (let i = 0; i < bytes.length; i += 8192) {
        text += String.fromCharCode(...bytes.subarray(i, i + 8192));
      }
      return re.test(text);
    };
  }
  let needle;
  if (token.type === "str") {
    needle = new TextEncoder().encode(value);
  } else if (/^(?:[0-9a-f]{1,2}:)+[0-9a-f]{1,2}$|^[0-9a-f]{2}$/i.test(value)) {
    needle = Uint8Array.from(value.split(":"), (x) => parseInt(x, 16));
  } else if (/^0x(?:[0-9a-f]{2})+$/i.test(value)) {
    needle = Uint8Array.from(value.slice(2).match(/../g), (x) => parseInt(x, 16));
  } else {
    throw Error("Use quoted payload text or hex bytes (e.g. 01:02:ff)");
  }
  if (op === "==" || op === "!=") {
    return (bytes) => {
      const eq = bytes.length === needle.length && needle.every((v, i) => bytes[i] === v);
      return op === "==" ? eq : !eq;
    };
  }
  // KMP for predictable linear runtime on repetitive binary payloads.
  const prefix = new Uint32Array(needle.length);
  for (let i = 1, j = 0; i < needle.length; i++) {
    while (j && needle[i] !== needle[j]) {
      j = prefix[j - 1];
    }
    if (needle[i] === needle[j]) {
      j++;
    }
    prefix[i] = j;
  }
  return (bytes) => {
    if (!needle.length) {
      return true;
    }
    for (let i = 0, j = 0; i < bytes.length; i++) {
      while (j && bytes[i] !== needle[j]) {
        j = prefix[j - 1];
      }
      if (bytes[i] === needle[j] && ++j === needle.length) {
        return true;
      }
    }
    return false;
  };
}
const LIVE_APPEND_FIELDS = new Set(
  "frame frame.number frame.source_number frame.len frame.cap_len frame.capture_id eth eth.src eth.dst eth.addr ip ip.src ip.dst ip.addr ipv6 ipv6.src ipv6.dst ipv6.addr tcp tcp.srcport tcp.dstport tcp.port udp udp.srcport udp.dstport udp.port".split(
    " "
  )
);
function liveStablePlanKey(plan) {
  let budget = 2048;
  const visit = (p) => {
    if (!p || --budget < 0) {
      return null;
    }
    if (p.op === "leaf") {
      return p.appendStable === true || p.key === "[]" ? p.key : null;
    }
    const a = visit(p.a);
    if (a === null) {
      return null;
    }
    if (p.op === "not") {
      return ["not", a];
    }
    if (p.op !== "and" && p.op !== "or") {
      return null;
    }
    const b = visit(p.b);
    return b === null ? null : [p.op, a, b];
  };
  const key = visit(plan);
  return key === null ? null : JSON.stringify(key);
}
function hasPayloadPlan(plan) {
  return !!(plan && (plan.rawPayload || hasPayloadPlan(plan.a) || hasPayloadPlan(plan.b)));
}
function isUaIndexedPath(k) {
  return /^(?:reassembled\.)?opcua\.(?:messages\[\d{1,5}\]\.)?(?:parameters|header)(?:\.[a-zA-Z_][\w]*|\[\d{1,5}\])+$/.test(
    k
  );
}
function isBasicIndexedPath(k) {
  return /^(?:(?:pdu|reassembled)\.)?(?:dns\.(?:questions|answers|authority|additional)|dhcp(?:v6)?\.options|igmp\.(?:group_records|query\.sources)|icmpv6\.nd\.options|mld\.(?:records|sources)|snmp\.varbinds|modbus\.registers|pn_mrp\.tlvs|pn_dcp\.blocks|ecat\.datagrams|stp\.mst\.instances|syslog\.sd\.elements|s7comm\.(?:items|data_items)|tls\.certificates|http2\.(?:headers|settings)|http3\.(?:headers|settings)|quic\.frames)\[\d{1,5}\](?:\.[a-z_][a-z_0-9]*|\[\d{1,5}\])*$/.test(
    k
  );
}
// RC17 display filter compiler. Raw byte operands are evaluated only on demand.
const RAW_FILTER_KEYS = new Set([
  "frame",
  "frame.bytes",
  "opcua.value.bytes",
  "eth",
  "ip",
  "ipv6",
  "tcp",
  "udp",
  "data.data",
  "tcp.payload",
  "udp.payload",
  "tcp.reassembled.data",
  "ip.reassembled.data",
]);
Object.assign(BASE_FIELDS, {
  "opcua.value.bytes":
    "Encoded OPC UA Variant value bytes (no outer length or mask; completion frame)",
  "data.data": "Captured data bytes",
  "tcp.reassembled.data": "Complete TCP application PDU bytes (completion frame)",
  "ip.reassembled.data": "Reassembled IP fragment payload (completion frame)",
});
function filterIP(s) {
  if (typeof s !== "string") {
    return null;
  }
  const v4 = (x) => {
    const a = x.split(".");
    return a.length === 4 && a.every((z) => /^\d{1,3}$/.test(z) && +z <= 255)
      ? a.reduce((n, z) => (n << 8n) | BigInt(z), 0n)
      : null;
  };
  if (!s.includes(":")) {
    const v = v4(s);
    return v === null ? null : [32, v];
  }
  if (s.includes(".")) {
    const i = s.lastIndexOf(":"),
      v = v4(s.slice(i + 1));
    if (v === null) {
      return null;
    }
    s = s.slice(0, i + 1) + (v >> 16n).toString(16) + ":" + (v & 65535n).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) {
    return null;
  }
  const a = halves[0] ? halves[0].split(":") : [],
    b = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - a.length - b.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) {
    return null;
  }
  const parts = [...a, ...Array(missing).fill("0"), ...b];
  if (!parts.every((x) => /^[0-9a-f]{1,4}$/i.test(x))) {
    return null;
  }
  return [128, parts.reduce((n, x) => (n << 16n) | BigInt("0x" + x), 0n)];
}
function filterCIDR(s) {
  const m = /^(.+)\/(\d+)$/.exec(s);
  if (!m) {
    return null;
  }
  const ip = filterIP(m[1]),
    n = +m[2];
  if (!ip || n > ip[0]) {
    throw Error("Invalid CIDR network: " + s);
  }
  const shift = BigInt(ip[0] - n),
    net = ip[1] >> shift;
  return (x) => {
    const a = filterIP(x);
    return !!a && a[0] === ip[0] && a[1] >> shift === net;
  };
}
function filterSlice(a, spec) {
  if (!spec) {
    return a;
  }
  let start = spec.start < 0 ? a.length + spec.start : spec.start,
    end = spec.length === null ? a.length : start + spec.length;
  if (start < 0 || start >= a.length || end > a.length || end < start) {
    return undefined;
  }
  return a.subarray(start, end);
}
// Validate only captured complete datagrams. Skip fragmented transport, IPv6 routing and jumbograms.
function headerChecksums(p, a) {
  const f = p.f,
    out = {},
    n = a.length,
    d = new DataView(a.buffer, a.byteOffset, n);
  let o =
    p.link === 1
      ? 14
      : p.link === 113
        ? 16
        : p.link === 276
          ? 20
          : p.link === 0 || p.link === 108
            ? 4
            : 0;
  if (p.link === 1) {
    if (n < 14) {
      return out;
    }
    let type = d.getUint16(12);
    while ([0x8100, 0x88a8, 0x9100].includes(type) && o + 4 <= n) {
      type = d.getUint16(o + 2);
      o += 4;
    }
    if (type === 0x892f && o + 6 <= n) {
      o += 6;
    }
  }
  const sum = (lo, hi, init = 0) => {
    let v = init;
    for (let i = lo; i + 1 < hi; i += 2) {
      v += d.getUint16(i);
    }
    if ((hi - lo) & 1) {
      v += a[hi - 1] * 256;
    }
    return v;
  };
  const good = (v) => {
    while (v > 65535) {
      v = (v % 65536) + Math.floor(v / 65536);
    }
    return v === 65535 ? 1 : 0;
  };
  let off, end, seed, pr;
  if (f.ip && o + 20 <= n) {
    const h = (a[o] & 15) * 4;
    if (h < 20 || o + h > n) {
      return out;
    }
    out["ip.checksum.status"] = good(sum(o, o + h));
    off = o + h;
    end = o + d.getUint16(o + 2);
    pr = a[o + 9];
    if (d.getUint16(o + 6) & 0x3fff || h !== 20) {
      return out;
    }
    seed = sum(o + 12, o + 20) + pr;
  } else if (f.ipv6 && o + 40 <= n) {
    const plen = d.getUint16(o + 4);
    if (!plen) {
      return out;
    }
    off = o + 40;
    end = off + plen;
    pr = a[o + 6];
    seed = sum(o + 8, o + 40);
    for (let i = 0; i < 12 && [0, 60, 51, 44, 43].includes(pr); i++) {
      if (pr === 43 || pr === 44 || off + 2 > n) {
        return out;
      }
      const next = a[off],
        l = pr === 51 ? (a[off + 1] + 2) * 4 : (a[off + 1] + 1) * 8;
      off += l;
      pr = next;
    }
    seed += pr;
  } else {
    return out;
  }
  const k = pr === 6 && f.tcp ? "tcp" : pr === 17 && f.udp ? "udp" : null;
  if (!k || end > n || end < off + (k === "tcp" ? 20 : 8)) {
    return out;
  }
  if (k === "udp") {
    const l = d.getUint16(off + 4),
      c = d.getUint16(off + 6);
    if (l < 8 || off + l > end) {
      return out;
    }
    if (c === 0) {
      out["udp.checksum.status"] = f.ip ? 3 : 0;
      return out;
    }
    end = off + l;
  }
  const len = end - off;
  out[k + ".checksum.status"] = good(sum(off, end, seed + (len >>> 16) + (len & 65535)));
  return out;
}
function filterByteRange(key, p, a) {
  const f = p.f,
    n = a.length,
    kind = key.split(".")[0];
  if (key === "frame" || key === "frame.bytes") {
    return a;
  }
  if (key === "data.data" || key.endsWith(".payload")) {
    return f[kind] && p.payloadEnd > p.payload ? a.subarray(p.payload, p.payloadEnd) : undefined;
  }
  if (!f[key]) {
    return undefined;
  }
  if (key === "eth") {
    return a;
  }
  let off =
    p.link === 1
      ? 14
      : p.link === 113
        ? 16
        : p.link === 276
          ? 20
          : p.link === 0 || p.link === 108
            ? 4
            : 0;
  if (p.link === 1) {
    if (n < 14) {
      return;
    }
    let type = a[12] * 256 + a[13];
    while ([0x8100, 0x88a8, 0x9100].includes(type) && off + 4 <= n) {
      type = a[off + 2] * 256 + a[off + 3];
      off += 4;
    }
    if (type === 0x892f && off + 6 <= n) {
      off += 6;
    }
  }
  let end = n;
  if (f.ip && off + 20 <= n) {
    end = Math.min(n, off + a[off + 2] * 256 + a[off + 3]);
    if (key === "ip") {
      return a.subarray(off, end);
    }
    off += (a[off] & 15) * 4;
  } else if (f.ipv6 && off + 40 <= n) {
    const len = a[off + 4] * 256 + a[off + 5];
    end = len ? Math.min(n, off + 40 + len) : n;
    if (key === "ipv6") {
      return a.subarray(off, end);
    }
    let pr = a[off + 6];
    off += 40;
    for (let i = 0; i < 12 && [0, 43, 60, 51, 44].includes(pr) && off + 2 <= end; i++) {
      const next = a[off],
        l = pr === 44 ? 8 : pr === 51 ? (a[off + 1] + 2) * 4 : (a[off + 1] + 1) * 8;
      off += l;
      pr = next;
    }
  } else {
    return;
  }
  if (off > end || off > p.payload) {
    return;
  }
  return a.subarray(off, Math.min(end, p.payloadEnd));
}
// Canonical field access is shared by normal filters and display columns. Stage-qualified
// keys remain exact. Never copy reconstructed fields into physical packet columns.
function psCanonicalReader(k) {
  if (k === "frame.virtual") {
    return (f) => f[k] ?? false;
  }
  if (k === "frame.type") {
    return (f) => f[k] ?? "physical";
  }
  if (typeof k !== "string" || /^(?:pdu|reassembled|reassembly|virtual|filter)\./.test(k)) {
    return (f) => f[k];
  }
  const pdu = "pdu." + k,
    reassembled = "reassembled." + k,
    physical = /^(?:frame|eth|vlan|ip|ipv6|arp|tcp|udp|icmp|icmpv6|data)(?:\.|$)/.test(k);
  return (f) => {
    const direct = f[k];
    if (physical && direct !== undefined && direct !== null) {
      return direct;
    }
    const a = f[pdu],
      b = f[reassembled];
    if (a === undefined || a === null) {
      return b ?? direct;
    }
    if (b === undefined || b === null || a === b) {
      return a;
    }
    return [...(Array.isArray(a) ? a : [a]), ...(Array.isArray(b) ? b : [b])];
  };
}
function psCanonicalField(f, k) {
  return psCanonicalReader(k)(f);
}
// A protocol predicate describes successful dissection, not merely a port match.
// JS and Designer roots use the decoder's explicit acceptance status; Lua roots
// use their marker or emitted fields (also compatible with legacy plugins).
function psProtocolReader(k, spec) {
  const scope = k.startsWith("pdu.") ? "pdu." : k.startsWith("reassembled.") ? "reassembled." : "";
  const read = (name) => (scope ? (f) => f[scope + name] : psCanonicalReader(name));
  const entries = spec.map((e) => ({
    ...e,
    get: read(
      e.kind === "js" ? e.root + ".status" : e.kind === "custom" ? e.root + ".matched" : e.root
    ),
    fallback: e.kind === "lua" && !e.registered ? e.fields.map(read) : [],
  }));
  return (f) => {
    for (const entry of entries) {
      if (entry.kind === "js") {
        const v = entry.get(f);
        if (
          v === "decoded" ||
          v === "no_fields" ||
          (Array.isArray(v) && v.some((x) => x === "decoded" || x === "no_fields"))
        ) {
          return true;
        }
      } else if (entry.kind === "custom") {
        const v = entry.get(f);
        if (v === true || (Array.isArray(v) && v.includes(true))) {
          return true;
        }
      } else {
        if (entry.get(f) != null) {
          return true;
        }
        if (entry.fallback.length && entry.fallback.some((get) => get(f) != null)) {
          return true;
        }
      }
    }
    return undefined;
  };
}
function psRegistryField(f, k, known) {
  if (!known) {
    return psCanonicalField(f, k);
  }
  const cache = (known.readers ??= new Map());
  let get = cache.get(k);
  if (!get) {
    const spec = known.protocols?.get(k);
    get = spec ? psProtocolReader(k, spec) : psCanonicalReader(k);
    cache.set(k, get);
  }
  return get(f);
}
function compileFilter(s, known, resolveNamed = () => null) {
  let i = 0,
    t = [];
  if (s.length > 10000) {
    throw Error("Filter too long");
  }
  while (i < s.length) {
    if (/\s/.test(s[i])) {
      i++;
      continue;
    }
    let m = s.slice(i).match(/^(?:===|!==|&&|\|\||==|!=|>=|<=|[!<>(){},&])/);
    if (m) {
      t.push({ v: m[0], type: "op" });
      i += m[0].length;
      continue;
    }
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i++];
      let v = "",
        closed = false;
      while (i < s.length) {
        const c = s[i++];
        if (c === q) {
          closed = true;
          break;
        }
        if (c === "\\" && i < s.length) {
          const b = s[i++];
          v += b === q || b === "\\" ? b : "\\" + b;
        } else {
          v += c;
        }
      }
      if (!closed) {
        throw Error("Unterminated quoted string");
      }
      t.push({ v, type: "str" });
      continue;
    }
    m = s.slice(i).match(/^[^\s!<>=&|(){},"']+/);
    if (!m) {
      throw Error("Unexpected character: " + s[i]);
    }
    t.push({ v: m[0], type: "word" });
    i += m[0].length;
  }
  if (t.length > 2048) {
    throw Error("Too many filter tokens");
  }
  let at = 0;
  const peek = () => t[at]?.v,
    take = () => t[at++],
    is = (...x) => x.includes(peek()),
    need = (v) => {
      if (!is(v)) {
        throw Error("Expected " + v);
      }
      take();
    },
    valid = (k) => known.has(k) || isUaIndexedPath(k) || isBasicIndexedPath(k),
    exists = (v) => v !== undefined && v !== null,
    values = (v) =>
      v instanceof Uint8Array ? [v] : Array.isArray(v) ? v.filter(exists) : exists(v) ? [v] : [];
  const aliases = { eq: "==", ne: "!=", gt: ">", ge: ">=", lt: "<", le: "<=" },
    ops = [
      "==",
      "!=",
      "===",
      "!==",
      ">",
      ">=",
      "<",
      "<=",
      "contains",
      "matches",
      "in",
      ...Object.keys(aliases),
    ];
  const literal = (x) => {
    if (!x || x.type === "op") {
      throw Error("Missing comparison value");
    }
    if (x.type === "str") {
      return x.v;
    }
    if (/^(?:0x[0-9a-f]+|[+-]?\d+)$/i.test(x.v)) {
      const n = BigInt(x.v);
      return n >= -9007199254740991n && n <= 9007199254740991n ? Number(n) : n;
    }
    if (/^[+-]?\d+(?:\.\d+)?(?:e[+-]?\d+)?$/i.test(x.v)) {
      return Number(x.v);
    }
    if (x.v === "true" || x.v === "false") {
      return x.v === "true";
    }
    return x.v;
  };
  const exactInt = (x) =>
    typeof x === "bigint"
      ? x
      : Number.isSafeInteger(x)
        ? BigInt(x)
        : typeof x === "string" && /^-?\d{1,20}$/.test(x)
          ? BigInt(x)
          : undefined;
  const eq = (x, y) => {
    if (typeof x === "bigint" || typeof y === "bigint") {
      const a = exactInt(x),
        b = exactInt(y);
      return a !== undefined && b !== undefined && a === b;
    }
    if (typeof x === "boolean" && typeof y === "number") {
      return +x === y;
    }
    if (typeof y === "boolean" && typeof x === "number") {
      return x === +y;
    }
    if (typeof x === "string" && typeof y === "string" && x.includes(":") && y.includes(":")) {
      const a = filterIP(x),
        b = filterIP(y);
      if (a && b && a[0] === 128 && b[0] === 128) {
        return a[1] === b[1];
      }
    }
    return x === y;
  };
  function operand(rhs = false, forceRaw = false) {
    const tok = take();
    if (!tok || tok.type === "op") {
      throw Error("Expected field or value");
    }
    const k = tok.v;
    if (
      tok.type === "word" &&
      ["len", "count", "lower", "upper", "string", "int64"].includes(k) &&
      is("(")
    ) {
      take();
      const arg = operand(false, k === "len");
      need(")");
      return {
        raw: arg.raw,
        base: arg.base,
        transformed: true,
        rowTyped: arg.rowTyped || psRowTypedPlan(arg.named?.plan),
        get: (f, b) => {
          const a = arg.get(f, b);
          if (k === "count") {
            return values(a).length;
          }
          if (k === "len") {
            const len = (x) =>
              x instanceof Uint8Array
                ? x.length
                : typeof x === "string"
                  ? new TextEncoder().encode(x).length
                  : undefined;
            return Array.isArray(a) ? a.map(len) : len(a);
          }
          if (!exists(a)) {
            return undefined;
          }
          const cv = (x) =>
            k === "int64"
              ? exactInt(x)
              : k === "lower"
                ? String(x).toLowerCase()
                : k === "upper"
                  ? String(x).toUpperCase()
                  : String(x);
          return Array.isArray(a) ? a.map(cv) : cv(a);
        },
      };
    }
    let key = k,
      spec = null;
    const m = /^(.+)\[(-?\d+)(?::(\d*))?\]$/.exec(k);
    if (tok.type === "word" && m && RAW_FILTER_KEYS.has(m[1]) && valid(m[1])) {
      key = m[1];
      spec = {
        start: Number(m[2]),
        length: m[3] === undefined ? 1 : m[3] === "" ? null : Number(m[3]),
      };
      if (
        !Number.isSafeInteger(spec.start) ||
        (spec.length !== null && (!Number.isSafeInteger(spec.length) || spec.length <= 0))
      ) {
        throw Error("Invalid byte slice");
      }
    }
    if (tok.type === "word" && valid(key)) {
      const named = resolveNamed(key),
        raw =
          RAW_FILTER_KEYS.has(key) &&
          (spec || forceRaw || key.includes(".") || ["contains", "matches"].includes(peek())),
        protocol = known.protocols?.get(key),
        get = protocol ? psProtocolReader(key, protocol) : psCanonicalReader(key);
      return {
        raw: raw ? key : null,
        base: key,
        named,
        columnKey: !raw && !named && !protocol && !spec ? key : null,
        get: (f, b) =>
          raw
            ? filterSlice(b ?? (f[key] instanceof Uint8Array ? f[key] : new Uint8Array(0)), spec)
            : named
              ? named(f)
              : get(f),
        slice: spec,
      };
    }
    if (rhs) {
      return { token: tok, get: () => literal(tok) };
    }
    throw Error("Unknown field: " + k);
  }
  function atom() {
    const start = at;
    if (is("(")) {
      take();
      const fn = or();
      need(")");
      return fn;
    }
    let quant = null;
    if (is("any", "all")) {
      quant = take().v;
    }
    let a = operand();
    if (is("&")) {
      take();
      const mask = literal(take());
      if (!Number.isSafeInteger(mask)) {
        throw Error("Bit mask must be an integer");
      }
      const orig = a;
      a = {
        ...orig,
        get: (f, b) => {
          const x = orig.get(f, b),
            cv = (v) => (Number.isSafeInteger(v) ? Number(BigInt(v) & BigInt(mask)) : undefined);
          return Array.isArray(x) ? x.map(cv) : cv(x);
        },
      };
      a.mask = true;
    }
    let op = is(...ops) ? take().v : null;
    op = aliases[op] || op;
    let b = null,
      pred = null,
      set = null;
    if (op === "in") {
      need("{");
      set = [];
      while (!is("}")) {
        const z = take();
        if (!z || z.type === "op") {
          throw Error("Expected set member");
        }
        const range = z.type === "word" ? /^(.+)\.\.(.+)$/.exec(z.v) : null;
        if (range) {
          const lo = literal({ type: "word", v: range[1] }),
            hi = literal({ type: "word", v: range[2] });
          if (
            !["number", "bigint"].includes(typeof lo) ||
            !["number", "bigint"].includes(typeof hi) ||
            lo > hi
          ) {
            throw Error("Invalid numeric range");
          }
          set.push((x) => {
            if (typeof lo === "bigint" || typeof hi === "bigint" || typeof x === "bigint") {
              const a = exactInt(x);
              return a !== undefined && a >= lo && a <= hi;
            }
            return typeof x === "number" && x >= lo && x <= hi;
          });
        } else {
          const cid = z.type === "word" && /^(?:ip|ipv6)\./.test(a.base) ? filterCIDR(z.v) : null,
            val = literal(z);
          set.push(cid || ((x) => eq(x, val)));
        }
        if (is(",")) {
          take();
        } else if (!is("}")) {
          throw Error("Expected comma or }");
        }
      }
      need("}");
      if (!set.length) {
        throw Error("Empty set");
      }
    } else if (op) {
      b = operand(true);
      if (
        a.base === "opcua.value" &&
        op === "contains" &&
        b.token?.type === "word" &&
        (/^(?:[0-9a-f]{1,2}:)+[0-9a-f]{1,2}$/i.test(b.token.v) ||
          /^0x(?:[0-9a-f]{2})+$/i.test(b.token.v))
      ) {
        a = {
          ...a,
          raw: "opcua.value.bytes",
          columnKey: null,
          get: (f, bytes) => bytes ?? f["opcua.value.bytes"],
        };
      }
      if (a.raw && b.raw) {
        throw Error("Comparing two raw byte operands is not supported");
      }
      if (
        ((a.raw && !a.transformed && !a.mask) || (b.raw && !b.transformed)) &&
        (!b.token || !["==", "!=", "===", "!==", "contains", "matches"].includes(op))
      ) {
        throw Error("Raw bytes require a literal byte comparison or len()");
      }
      if (
        a.raw &&
        b.token &&
        ["==", "!=", "===", "!==", "contains", "matches"].includes(op) &&
        !a.transformed &&
        !a.mask
      ) {
        pred = payloadPredicate(op === "===" ? "==" : op === "!==" ? "!=" : op, b.token, a.raw);
      } else if (b.token && b.token.type === "word" && ["==", "!=", "===", "!=="].includes(op)) {
        const cid = /^(?:ip|ipv6)\./.test(a.base) ? filterCIDR(b.token.v) : null;
        if (cid) {
          pred = (x) => (op === "!=" || op === "!==" ? !cid(x) : cid(x));
        }
      }
    }
    const re =
      op === "matches" && !pred && b?.token ? new RegExp(String(literal(b.token)), "i") : null;
    const compare = (x, y) => {
      if (pred) {
        return pred(x);
      }
      switch (op) {
        case "==":
        case "===":
          return eq(x, y);
        case "!=":
        case "!==":
          return !eq(x, y);
        case ">":
          return x > y;
        case ">=":
          return x >= y;
        case "<":
          return x < y;
        case "<=":
          return x <= y;
        case "contains":
          return String(x).includes(String(y));
        case "matches":
          return (re || new RegExp(String(y), "i")).test(String(x));
        case "in":
          return set.some((fn) => fn(x));
      }
    };
    const raw = a.raw || b?.raw,
      evalFn = (f, bytes) => {
        if (raw && !exists(bytes) && !(f[raw] instanceof Uint8Array)) {
          return false;
        }
        const av = values(a.get(f, a.raw ? bytes : undefined));
        if (!op && a.base === "frame.virtual" && !a.transformed && !a.mask) {
          return av.some((x) => x === true);
        }
        if (!op) {
          return a.mask
            ? av.some((x) => x !== 0)
            : a.named
              ? av.some(Boolean)
              : av.some((x) => !(x instanceof Uint8Array) || x.length > 0);
        }
        const bv = b ? values(b.get(f, b.raw ? bytes : undefined)) : [null];
        if (!av.length || !bv.length) {
          return false;
        }
        const all = quant === "all" || (!quant && (op === "!=" || op === "==="));
        return all
          ? av.every((x) => bv.every((y) => compare(x, y)))
          : av.some((x) => bv.some((y) => compare(x, y)));
      };
    if (!op && a.named && !a.raw && !a.mask && at === start + 1) {
      return a.named;
    }
    if (hasPayloadPlan(a.named?.plan) || hasPayloadPlan(b?.named?.plan)) {
      throw Error("Use raw named filters as standalone boolean terms");
    }
    const fn = bitmapLeaf(
      (f) => {
        if (raw && !(f[raw] instanceof Uint8Array)) {
          throw Error("Raw byte filter requires packet display filter");
        }
        return evalFn(f);
      },
      t.slice(start, at)
    );
    if (raw) {
      fn.plan.rawPayload = { key: raw, eval: evalFn };
    }
    if (
      a.columnKey &&
      !a.mask &&
      !a.transformed &&
      !raw &&
      !pred &&
      b?.token &&
      ["==", "===", "!=", "!==", ">", ">=", "<", "<="].includes(op)
    ) {
      const v = literal(b.token);
      if (typeof v === "number" && Number.isFinite(v)) {
        fn.plan.numericColumn = { key: a.columnKey, op, value: v };
      }
    }
    fn.plan.fieldKeys = [a.base, b?.base].filter(Boolean);
    fn.plan.rowTyped =
      fn.plan.fieldKeys.some(psRowTypeKey) ||
      a.rowTyped ||
      b?.rowTyped ||
      psRowTypedPlan(a.named?.plan) ||
      psRowTypedPlan(b?.named?.plan);
    fn.plan.uaScoped = uaAliasKey(a.base) || uaAliasKey(b?.base) || raw === "opcua.value.bytes";
    fn.plan.appendStable =
      !raw &&
      !a.named &&
      !b?.named &&
      LIVE_APPEND_FIELDS.has(a.base) &&
      (!b?.base || LIVE_APPEND_FIELDS.has(b.base));
    return fn;
  }
  function unary() {
    if (is("!", "not")) {
      take();
      return bitmapLogic("not", unary());
    }
    return atom();
  }
  function and() {
    let fn = unary();
    while (is("&&", "and")) {
      take();
      fn = bitmapLogic("and", fn, unary());
    }
    return fn;
  }
  function or() {
    let fn = and();
    while (is("||", "or")) {
      take();
      fn = bitmapLogic("or", fn, and());
    }
    return fn;
  }
  if (!t.length) {
    return bitmapLeaf(() => true, []);
  }
  const fn = or();
  if (at < t.length) {
    throw Error("Unexpected token: " + peek());
  }
  return fn;
}
