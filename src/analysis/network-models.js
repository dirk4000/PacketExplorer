// Observed logical endpoints, not inferred physical devices or switch links.
function topologyModel(ps) {
  const nodes = new Map(),
    edges = new Map();
  let total = 0,
    bytes = 0,
    unmapped = 0,
    first = Infinity,
    last = -Infinity;
  const endpoint = (f, side) => {
    for (const kind of ["ip", "ipv6", "eth"]) {
      const addr = f[kind + "." + side];
      if (typeof addr === "string" && addr) {
        return { kind, addr, key: kind + "|" + addr };
      }
    }
    return null;
  };
  const kindOf = (e) => {
    if (e.kind === "ip") {
      const a = Number(e.addr.split(".")[0]);
      return e.addr === "255.255.255.255"
        ? "Broadcast"
        : a >= 224 && a <= 239
          ? "Multicast"
          : "Unicast";
    }
    if (e.kind === "ipv6") {
      return /^ff/i.test(e.addr) ? "Multicast" : "Unicast";
    }
    return e.addr.toLowerCase() === "ff:ff:ff:ff:ff:ff"
      ? "Broadcast"
      : parseInt(e.addr.slice(0, 2), 16) & 1
        ? "Multicast"
        : "Unicast";
  };
  const touch = (e) => {
    let r = nodes.get(e.key);
    if (!r) {
      r = {
        ...e,
        category: kindOf(e),
        tx: 0,
        rx: 0,
        packets: 0,
        bytes: 0,
        macs: new Set(),
        vlans: new Set(),
        protocols: new Set(),
        comids: new Set(),
        files: new Set(),
        interfaces: new Set(),
        first: Infinity,
        last: -Infinity,
      };
      nodes.set(e.key, r);
    }
    return r;
  };
  const add = (s, v) => {
    for (const x of Array.isArray(v) ? v : [v]) {
      if (x !== null && x !== undefined && x !== "") {
        s.add(x);
      }
    }
  };
  for (const p of ps) {
    const f = p.f,
      a = endpoint(f, "src"),
      b = endpoint(f, "dst");
    if (!a || !b) {
      unmapped++;
      continue;
    }
    const n = Number(p.len) || 0,
      t = Number.isFinite(p.ts) ? p.ts : null,
      proto = p.proto || "DATA",
      vlan = f["vlan.id"],
      com = [f["trdp.comid"], f["reassembled.trdp.comid"], f["pdu.trdp.comid"]];
    total++;
    bytes += n;
    if (t !== null) {
      first = Math.min(first, t);
      last = Math.max(last, t);
    }
    const x = touch(a),
      y = touch(b);
    x.tx++;
    y.rx++;
    for (const r of new Set([x, y])) {
      r.packets++;
      r.bytes += n;
      add(r.vlans, vlan ?? "Untagged / unknown");
      add(r.protocols, proto);
      for (const v of com) {
        add(r.comids, v);
      }
      add(r.files, p.file);
      add(r.interfaces, p.interfaceKey);
      if (t !== null) {
        r.first = Math.min(r.first, t);
        r.last = Math.max(r.last, t);
      }
    }
    add(x.macs, f["eth.src"]);
    add(y.macs, f["eth.dst"]);
    const k = JSON.stringify([a.key, b.key]);
    let e = edges.get(k);
    if (!e) {
      e = {
        key: k,
        a: a.key,
        b: b.key,
        packets: 0,
        bytes: 0,
        protocols: new Set(),
        vlans: new Set(),
        comids: new Set(),
        files: new Set(),
        first: Infinity,
        last: -Infinity,
      };
      edges.set(k, e);
    }
    e.packets++;
    e.bytes += n;
    add(e.protocols, proto);
    add(e.vlans, vlan ?? "Untagged / unknown");
    for (const v of com) {
      add(e.comids, v);
    }
    add(e.files, p.file);
    if (t !== null) {
      e.first = Math.min(e.first, t);
      e.last = Math.max(e.last, t);
    }
  }
  return {
    nodes,
    edges,
    total,
    bytes,
    unmapped,
    first,
    last,
    duration: Number.isFinite(first) && Number.isFinite(last) ? last - first : 0,
  };
}
function topologyEndpointExpr(n, side = "addr") {
  const k = n.kind;
  const q = JSON.stringify(n.addr);
  return k === "eth"
    ? "(!ip && !ipv6 && " +
        (side === "addr"
          ? "(eth.src == " + q + " || eth.dst == " + q + ")"
          : "eth." + side + " == " + q) +
        ")"
    : k + "." + side + " == " + q;
}

// Directed communication matrix; each original frame contributes at most once.
function matrixEndpoint(f, side, group) {
  const kinds = group === "mac" ? ["eth"] : ["ip", "ipv6", "eth"];
  for (const kind of kinds) {
    const addr = f[kind + "." + side];
    if (typeof addr === "string" && addr) {
      return { kind, addr, key: kind + "|" + addr };
    }
  }
  return null;
}
function matrixEndpointExpr(n, side, group) {
  return group === "mac"
    ? "eth." + side + " == " + JSON.stringify(n.addr)
    : topologyEndpointExpr(n, side);
}
function matrixProblem(f) {
  const positive = (v) =>
    Array.isArray(v) ? v.some(positive) : v === true || (typeof v === "number" && v > 0);
  return (
    [
      "tcp.analysis.retransmitted_bytes",
      "tcp.analysis.zero_window",
      "trdp.analysis.gap_unresolved",
      "trdp.analysis.cycle_violation",
      "trdp.analysis.timeout_gap",
      "trdp.analysis.timeout_end",
      "trdp.analysis.length_mismatch",
      "trdp.analysis.dataset_truncated",
      "ip.reassembly.conflict",
      "ip.reassembly.truncated",
      "transaction.timeout",
    ].some((k) => positive(f[k])) || f["ip.reassembly.complete"] === false
  );
}
function matrixCounter() {
  return { packets: 0, bytes: 0, errors: 0, comids: new Set() };
}
function matrixAdd(c, p) {
  c.packets++;
  c.bytes += Number(p.len) || 0;
  if (matrixProblem(p.f)) {
    c.errors++;
  }
  for (const k of ["trdp.comid", "reassembled.trdp.comid", "pdu.trdp.comid"]) {
    const v = p.f[k];
    for (const x of Array.isArray(v) ? v : [v]) {
      if (x !== undefined && x !== null) {
        c.comids.add(x);
      }
    }
  }
}
function matrixModel() {
  return {
    nodes: new Map(),
    edges: new Map(),
    total: 0,
    unmapped: 0,
    excluded: 0,
    untimed: 0,
  };
}
function matrixAccumulate(m, p, opt) {
  const t = p.ts,
    hasTime = Number.isFinite(t);
  if ((opt.start != null || opt.end != null || opt.compare) && !hasTime) {
    m.untimed++;
    return;
  }
  if (
    (opt.start != null && t < opt.start) ||
    (opt.end != null && t > opt.end) ||
    !opt.predicate(p.f)
  ) {
    m.excluded++;
    return;
  }
  const a = matrixEndpoint(p.f, "src", opt.group),
    b = matrixEndpoint(p.f, "dst", opt.group);
  if (!a || !b) {
    m.unmapped++;
    return;
  }
  m.nodes.set(a.key, a);
  m.nodes.set(b.key, b);
  const k = JSON.stringify([a.key, b.key]);
  let e = m.edges.get(k);
  if (!e) {
    e = {
      key: k,
      a: a.key,
      b: b.key,
      all: matrixCounter(),
      before: matrixCounter(),
      after: matrixCounter(),
    };
    m.edges.set(k, e);
  }
  matrixAdd(e.all, p);
  if (opt.compare) {
    matrixAdd(t < opt.ref ? e.before : e.after, p);
  }
  m.total++;
}
function matrixMetric(c, metric, duration) {
  return metric === "bandwidth"
    ? duration > 0
      ? (c.bytes * 8) / duration
      : null
    : metric === "comids"
      ? c.comids.size
      : c[metric];
}
function matrixValue(e, opt, metric) {
  if (!opt.compare) {
    return matrixMetric(e.all, metric, opt.duration);
  }
  const a = matrixMetric(e.before, metric, opt.beforeDuration),
    b = matrixMetric(e.after, metric, opt.afterDuration);
  return a === null || b === null ? null : b - a;
}

// Versioned, payload-free network fingerprints. Stable keys never include capture-local IDs.
const FP_METRICS = {
  Overview: [
    ["packets", "Packets", "count", 0],
    ["bytes", "Frame bytes", "B", 0],
    ["duration", "Observation span", "s", 0],
    ["pps", "Packets / s", "pkt/s", 1],
    ["bps", "Average bit / s", "bit/s", 1],
    ["devices", "Observed unicast endpoints", "count", 1],
    ["comids", "Distinct ComIDs", "count", 1],
    ["flagged", "Flagged packets", "count", 0],
    ["flagRate", "Flagged per 1,000 packets", "/1000", 1],
  ],
  Endpoints: [
    ["packets", "Packets", "count", 0],
    ["pps", "Packets / s", "pkt/s", 1],
    ["tx", "TX packets", "count", 0],
    ["rx", "RX packets", "count", 0],
    ["bytes", "Frame bytes", "B", 0],
    ["flagRate", "Flagged per 1,000 packets", "/1000", 1],
  ],
  Links: [
    ["packets", "Packets", "count", 0],
    ["pps", "Packets / s", "pkt/s", 1],
    ["bps", "Average bit / s", "bit/s", 1],
    ["bytes", "Frame bytes", "B", 0],
    ["comids", "Distinct ComIDs", "count", 1],
    ["flagged", "Flagged packets", "count", 0],
    ["flagRate", "Flagged per 1,000 packets", "/1000", 1],
  ],
  Protocols: [
    ["packets", "Packets", "count", 0],
    ["pps", "Packets / s", "pkt/s", 1],
    ["bytes", "Frame bytes", "B", 0],
    ["flagRate", "Flagged per 1,000 packets", "/1000", 1],
  ],
  "TRDP PD": [
    ["packets", "PD messages", "count", 0],
    ["pps", "PD messages / s", "pkt/s", 1],
    ["samples", "Consecutive cycle samples", "count", 0],
    ["mean", "Mean cycle", "ms", 1],
    ["p95", "P95 cycle", "ms", 1],
    ["p99", "P99 cycle", "ms", 1],
    ["unresolved", "Unobserved sequence candidates", "count", 0],
    ["gapRate", "Unobserved per 1,000 observed PDs", "/1000", 1],
    ["duplicates", "Duplicates", "count", 0],
    ["timeouts", "Observed timeout gaps / tail", "count", 0],
    ["timeoutRate", "Timeouts per 1,000 observed PDs", "/1000", 1],
    ["nominal", "Configured nominal cycle", "ms", 0],
    ["lengthMismatch", "Dataset length mismatches", "count", 0],
  ],
  Transactions: [
    ["count", "Transactions", "count", 0],
    ["samples", "Latency samples (unambiguous)", "count", 0],
    ["mean", "Mean response time", "ms", 1],
    ["p95", "P95 response time", "ms", 1],
    ["p99", "P99 response time", "ms", 1],
    ["timeout", "Timeouts", "count", 0],
    ["late", "Late responses", "count", 0],
    ["pending", "Pending at end", "count", 0],
    ["orphan", "Orphan responses", "count", 0],
    ["timeoutRate", "Late / timeout per 1,000 resolved requests", "/1000", 1],
  ],
  Diagnostics: [
    ["count", "Flagged frames", "count", 0],
    ["rate", "Flagged per 1,000 packets", "/1000", 1],
  ],
};
const FP_DIAG = [
  "tcp.analysis.retransmitted_bytes",
  "tcp.analysis.zero_window",
  "trdp.analysis.gap_unresolved",
  "trdp.analysis.cycle_violation",
  "trdp.analysis.timeout_gap",
  "trdp.analysis.timeout_end",
  "trdp.analysis.length_mismatch",
  "trdp.analysis.dataset_truncated",
  "ip.reassembly.conflict",
  "ip.reassembly.truncated",
  "transaction.timeout",
  "ip.reassembly.complete",
];
function fpRate(n, d, scale = 1) {
  return d > 0 ? (n / d) * scale : null;
}
function fpPositive(v) {
  return Array.isArray(v) ? v.some(fpPositive) : v === true || (typeof v === "number" && v > 0);
}
function fpState() {
  return {
    nodes: new Map(),
    links: new Map(),
    protocols: new Map(),
    diagnostics: new Map(FP_DIAG.map((k) => [k, 0])),
    comids: new Set(),
    packets: 0,
    bytes: 0,
    flagged: 0,
    first: Infinity,
    last: -Infinity,
    untimed: 0,
  };
}
function fpTouch(map, k, seed) {
  let r = map.get(k);
  if (!r) {
    r = {
      ...seed,
      packets: 0,
      bytes: 0,
      flagged: 0,
      tx: 0,
      rx: 0,
      comids: new Set(),
    };
    map.set(k, r);
  }
  return r;
}
function fpAdd(s, p) {
  const f = p.f,
    b = Number(p.len) || 0;
  let flagged = false;
  s.packets++;
  s.bytes += b;
  if (Number.isFinite(p.ts)) {
    s.first = Math.min(s.first, p.ts);
    s.last = Math.max(s.last, p.ts);
  } else {
    s.untimed++;
  }
  for (const k of FP_DIAG) {
    if (k === "ip.reassembly.complete" ? f[k] === false : fpPositive(f[k])) {
      s.diagnostics.set(k, s.diagnostics.get(k) + 1);
      flagged = true;
    }
  }
  if (flagged) {
    s.flagged++;
  }
  const com = [];
  for (const k of ["trdp.comid", "reassembled.trdp.comid", "pdu.trdp.comid"]) {
    for (const x of [].concat(f[k] ?? [])) {
      if (Number.isInteger(x)) {
        com.push(x);
        s.comids.add(x);
      }
    }
  }
  const count = (r) => {
    r.packets++;
    r.bytes += b;
    if (flagged) {
      r.flagged++;
    }
    for (const x of com) {
      r.comids.add(x);
    }
  };
  const proto = String(p.proto || "DATA");
  count(fpTouch(s.protocols, proto, { label: proto }));
  const a = matrixEndpoint(f, "src", "network"),
    z = matrixEndpoint(f, "dst", "network");
  if (!a || !z) {
    return;
  }
  const x = fpTouch(s.nodes, a.key, a),
    y = fpTouch(s.nodes, z.key, z);
  x.tx++;
  y.rx++;
  count(x);
  if (x !== y) {
    count(y);
  }
  count(fpTouch(s.links, JSON.stringify([a.key, z.key]), { a, z }));
}
function fpUnicast(n) {
  if (n.kind === "ip") {
    return (
      n.addr !== "255.255.255.255" &&
      !(Number(n.addr.split(".")[0]) >= 224 && Number(n.addr.split(".")[0]) <= 239)
    );
  }
  if (n.kind === "ipv6") {
    return !/^ff/i.test(n.addr);
  }
  return !(parseInt(n.addr.slice(0, 2), 16) & 1);
}
function fpFinish(s, meta, trdp, tx) {
  const duration = Number.isFinite(s.first) && Number.isFinite(s.last) ? s.last - s.first : 0,
    rows = [],
    filters = new Map();
  const add = (category, key, label, metrics, expr) => {
    const row = { category, key, label, metrics };
    rows.push(row);
    if (expr) {
      filters.set(JSON.stringify([category, key]), expr);
    }
  };
  const traffic = (r) => ({
    packets: r.packets,
    bytes: r.bytes,
    pps: fpRate(r.packets, duration),
    bps: fpRate(r.bytes, duration, 8),
    flagged: r.flagged,
    flagRate: fpRate(r.flagged, r.packets, 1000),
  });
  add("Overview", "capture", "Capture summary", {
    ...traffic(s),
    duration,
    devices: [...s.nodes.values()].filter(fpUnicast).length,
    comids: s.comids.size,
  });
  for (const [k, r] of s.nodes) {
    add("Endpoints", k, r.addr, { ...traffic(r), tx: r.tx, rx: r.rx }, topologyEndpointExpr(r));
  }
  for (const [k, r] of s.links) {
    add(
      "Links",
      k,
      r.a.addr + " → " + r.z.addr,
      { ...traffic(r), comids: r.comids.size },
      topologyEndpointExpr(r.a, "src") + " && " + topologyEndpointExpr(r.z, "dst")
    );
  }
  for (const [k, r] of s.protocols) {
    add("Protocols", k, k, traffic(r));
  }
  for (const r of trdp) {
    const key = JSON.stringify([r.iface, r.vlan, r.src, r.dst, r.sp, r.dp, r.comid, r.type]),
      count = r.ids.length,
      t = r.timeouts + Number(r.tailTimeout);
    add(
      "TRDP PD",
      key,
      `${r.comid} · ${r.src}:${r.sp} → ${r.dst}:${r.dp} · ${r.iface} / VLAN ${r.vlan ?? "—"} · 0x${r.type.toString(16)}`,
      {
        packets: count,
        pps: fpRate(count, duration),
        samples: r.cycleStats.n,
        mean: r.cycleStats.mean,
        p95: r.cycleStats.p95,
        p99: r.cycleStats.p99,
        unresolved: r.unresolved,
        gapRate: fpRate(r.unresolved, count, 1000),
        duplicates: r.duplicates,
        timeouts: t,
        timeoutRate: fpRate(t, count, 1000),
        nominal: r.nominal,
        lengthMismatch: r.lengthMismatch,
      },
      "trdp.analysis.stream == " + r.id
    );
  }
  const tg = new Map();
  for (const r of tx) {
    if (!tg.has(r.protocol)) {
      tg.set(r.protocol, []);
    }
    tg.get(r.protocol).push(r);
  }
  for (const [k, rs] of tg) {
    const z = transactionStats(rs),
      t = transactionStats(rs.filter((r) => !r.ambiguous));
    add(
      "Transactions",
      k,
      k,
      {
        count: z.count,
        samples: rs.filter((r) => !r.ambiguous && Number.isFinite(r.latency)).length,
        mean: t.mean,
        p95: t.p95,
        p99: t.p99,
        timeout: z.timeout,
        late: z.late,
        pending: z.pending,
        orphan: z.orphan,
        timeoutRate: fpRate(z.timeout + z.late, z.timeout + z.late + z.matched, 1000),
      },
      "transaction.protocol == " + JSON.stringify(k)
    );
  }
  for (const [k, n] of s.diagnostics) {
    add(
      "Diagnostics",
      k,
      k,
      { count: n, rate: fpRate(n, s.packets, 1000) },
      k === "ip.reassembly.complete"
        ? k + " == false"
        : ["tcp.analysis.retransmitted_bytes", "trdp.analysis.gap_unresolved"].includes(k)
          ? k + " > 0"
          : k + " == true"
    );
  }
  return {
    fingerprint: {
      format: "packetscope.fingerprint",
      version: 1,
      meta: {
        ...meta,
        first: Number.isFinite(s.first) ? s.first : null,
        last: Number.isFinite(s.last) ? s.last : null,
        untimed: s.untimed,
        duration,
        packets: s.packets,
      },
      rows,
    },
    filters,
  };
}
function fpValidate(x) {
  if (
    !x ||
    x.format !== "packetscope.fingerprint" ||
    x.version !== 1 ||
    !x.meta ||
    typeof x.meta.name !== "string" ||
    x.meta.name.length > 4096 ||
    !Number.isFinite(x.meta.duration) ||
    x.meta.duration < 0 ||
    !Number.isSafeInteger(x.meta.packets) ||
    x.meta.packets < 0 ||
    !Array.isArray(x.rows) ||
    x.rows.length > 150000
  ) {
    throw Error("Unsupported or invalid PacketExplorer fingerprint.");
  }
  const seen = new Set(),
    rows = [];
  for (const r of x.rows) {
    if (
      !r ||
      !Object.hasOwn(FP_METRICS, r.category) ||
      typeof r.key !== "string" ||
      r.key.length > 8192 ||
      typeof r.label !== "string" ||
      r.label.length > 8192 ||
      !r.metrics ||
      typeof r.metrics !== "object"
    ) {
      throw Error("Invalid fingerprint row.");
    }
    const k = JSON.stringify([r.category, r.key]);
    if (seen.has(k)) {
      throw Error("Duplicate fingerprint key.");
    }
    seen.add(k);
    const metrics = {};
    for (const [m] of FP_METRICS[r.category]) {
      const v = r.metrics[m];
      if (v !== undefined && v !== null && (!Number.isFinite(v) || v < 0)) {
        throw Error("Invalid metric " + m);
      }
      metrics[m] = v ?? null;
    }
    rows.push({ category: r.category, key: r.key, label: r.label, metrics });
  }
  if (!seen.has(JSON.stringify(["Overview", "capture"]))) {
    throw Error("Missing capture summary.");
  }
  return { ...x, rows };
}
function fpCompare(a, b, tolerance) {
  const map = (f) => new Map(f.rows.map((r) => [JSON.stringify([r.category, r.key]), r])),
    am = map(a),
    bm = map(b),
    rows = [];
  for (const key of new Set([...am.keys(), ...bm.keys()])) {
    const x = am.get(key),
      y = bm.get(key),
      r = y || x,
      defs = FP_METRICS[r.category];
    for (const [m, label, unit, compare] of x && y ? defs : [defs[0]]) {
      const v = x?.metrics[m] ?? null,
        w = y?.metrics[m] ?? null,
        d = v !== null && w !== null ? w - v : null,
        p = d !== null && v !== 0 ? (d / v) * 100 : null;
      let status = !x
        ? "New"
        : !y
          ? "Missing"
          : !compare
            ? "Context"
            : d === null
              ? "Unavailable"
              : Math.abs(d) > 1e-8 && (v === 0 || Math.abs(p) > tolerance)
                ? "Changed"
                : "Within tolerance";
      rows.push({
        key,
        category: r.category,
        label: r.label,
        metric: m,
        metricLabel: label,
        unit,
        reference: v,
        current: w,
        delta: d,
        percent: p,
        status,
      });
    }
  }
  return rows;
}

// Robust, capture-local anomaly detection. Scores rank evidence; they are not probabilities.
const AN_FIELDS = {
  anomaly: "Packet has anomaly evidence",
  "anomaly.score": "Maximum anomaly priority (0–100; not probability)",
  "anomaly.reason": "Anomaly reason(s)",
  "anomaly.category": "Anomaly category or categories",
  "anomaly.count": "Number of anomaly findings on this frame",
  "anomaly.statistical": "Statistical timing outlier present",
  "anomaly.diagnostic": "Existing protocol diagnostic present",
};
Object.assign(BASE_FIELDS, AN_FIELDS);
const AN_DEFAULT = {
  sigma: 6,
  minSamples: 8,
  relative: 10,
  floorMs: 0.1,
  gapFactor: 3,
};
function anMedian(a) {
  const b = a.slice().sort((x, y) => x - y),
    n = b.length;
  return n % 2 ? b[n >> 1] : (b[n / 2 - 1] + b[n / 2]) / 2;
}
function anBaseline(values, settings, total = values.length) {
  if (total < settings.minSamples || values.length < settings.minSamples) {
    return null;
  }
  const median = anMedian(values),
    mad = anMedian(values.map((x) => Math.abs(x - median))),
    limit = Math.max(
      settings.floorMs,
      (Math.abs(median) * settings.relative) / 100,
      settings.sigma * 1.4826 * mad
    );
  return { median, mad, limit, n: total, sampled: values.length };
}
function anSample(groups, key, x) {
  if (!Number.isFinite(x) || x < 0) {
    return;
  }
  let a = groups.get(key);
  if (!a) {
    a = { n: 0, stride: 1, values: [] };
    groups.set(key, a);
  }
  const i = a.n++;
  if (i % a.stride !== 0) {
    return;
  }
  if (a.values.length >= 4096) {
    a.values = a.values.filter((_, j) => !(j % 2));
    a.stride *= 2;
    if (i % a.stride !== 0) {
      return;
    }
  }
  a.values.push(x);
}
function anStatScore(distance, limit) {
  return Math.min(
    100,
    Math.round(50 + 25 * Math.log2(Math.max(1, distance / Math.max(1e-12, limit))))
  );
}
const AN_DIAG = [
  ["trdp.analysis.gap_unresolved", "TRDP", "Unresolved sequence gap", 80, "packets"],
  ["trdp.analysis.duplicate", "TRDP", "Repeated sequence counter", 40, ""],
  ["trdp.analysis.reset_candidate", "TRDP", "Publisher restart candidate", 55, ""],
  ["trdp.analysis.burst", "TRDP", "Burst candidate (configured cycle)", 50, ""],
  ["trdp.analysis.timeout_gap", "TRDP", "Configured publisher timeout / recovery", 85, ""],
  ["trdp.analysis.timeout_end", "TRDP", "Configured publisher timeout through capture end", 80, ""],
  ["trdp.analysis.cycle_violation", "TRDP", "Configured cycle tolerance exceeded", 55, ""],
  ["trdp.analysis.length_mismatch", "TRDP", "Dataset length differs from XML", 85, ""],
  ["trdp.analysis.dataset_truncated", "TRDP", "Truncated dataset", 85, ""],
  ["trdp.analysis.dataset_error", "TRDP", "Dataset decode error", 75, ""],
  ["trdp.analysis.xml_unknown", "TRDP", "ComID absent from loaded XML", 45, ""],
  ["trdp.analysis.timestamp_regression", "TRDP", "Timestamp regression", 50, ""],
  ["trdp.analysis.large_jump", "TRDP", "Large sequence jump", 50, ""],
  ["tcp.analysis.retransmitted_bytes", "TCP", "TCP retransmitted bytes", 55, "B"],
  ["tcp.analysis.fast_retransmission", "TCP", "Fast retransmission candidate", 65, ""],
  ["tcp.analysis.zero_window", "TCP", "TCP zero receive window", 80, ""],
  ["tcp.analysis.window_full", "TCP", "TCP receive window full candidate", 50, ""],
  ["ip.reassembly.conflict", "Reassembly", "Conflicting IP fragment overlap", 90, ""],
  ["ip.reassembly.truncated", "Reassembly", "Truncated IP fragment", 70, ""],
  ["reassembly.tcp.status", "Reassembly", "TCP reassembly warning", 55, ""],
];
function anDiagnosticValue(v) {
  if (Array.isArray(v)) {
    return v.find((x) => anDiagnosticValue(x) !== undefined);
  }
  if (typeof v === "number") {
    return v > 0 ? v : undefined;
  }
  if (typeof v === "string") {
    return v.trim() ? v : undefined;
  }
  return v === true ? true : undefined;
}
function anMetricKey(p, kind) {
  const f = p.f;
  if (kind === "cycle") {
    const s = f["trdp.analysis.stream"],
      t = f["trdp.msgtype"] ?? f["reassembled.trdp.msgtype"];
    return s === undefined || (t !== undefined && t !== 0x5064)
      ? null
      : JSON.stringify(["cycle", p.file, s]);
  }
  const s = f["reassembly.tcp.stream"],
    d = f["tcp.analysis.direction"];
  return s === undefined || d === undefined ? null : JSON.stringify(["rtt", p.file, s, d]);
}
function anTxKey(r) {
  const m = r.request;
  if (!m) {
    return null;
  }
  const f = m.fields || {};
  return JSON.stringify([
    "transaction",
    m.file,
    m.flow,
    m.dir,
    r.protocol,
    f["someip.service_id"] ?? null,
    f["someip.method_id"] ?? null,
    f["dns.qry.type"] ?? null,
    f["opcua.service_id"] ?? null,
  ]);
}
// Skip only inputs that cannot yield evidence; retain the full packet array for
// frame addressing and capture-tail calculations. Standalone callers default to all inputs.
function anInputPlan(store) {
  const has = (k) => {
    const c = store.columns.get(k);
    return !!c && (c.extra.size > 0 || c.chunks.some(Boolean));
  };
  return {
    diag: AN_DIAG.filter(([k]) => has(k)),
    cycle: has("trdp.analysis.cycle_ms"),
    rtt: has("tcp.analysis.rtt_ms"),
  };
}
async function anAnalyze(
  ps,
  trdp,
  tx,
  settings,
  emit,
  progress = () => {},
  yieldFn = async () => {},
  plan = null
) {
  const samples = new Map(),
    bases = new Map(),
    counts = { groups: 0, baselines: 0, sampledGroups: 0, findings: 0 };
  let i = 0;
  const metrics = [
      ["cycle", "trdp.analysis.cycle_ms"],
      ["rtt", "tcp.analysis.rtt_ms"],
    ].filter(([k]) => !plan || plan[k]),
    diag = plan ? plan.diag : AN_DIAG;
  if (metrics.length) {
    for (const p of ps) {
      for (const [kind, field] of metrics) {
        const k = anMetricKey(p, kind);
        if (k !== null) {
          anSample(samples, k, p.f[field]);
        }
      }
      if ((++i & 8191) === 0) {
        progress("Learning packet timing", i);
        await yieldFn();
      }
    }
  }
  for (const r of tx) {
    if (!r.ambiguous && r.request && r.response && Number.isFinite(r.latency)) {
      anSample(samples, anTxKey(r), r.latency);
    }
    if ((++i & 8191) === 0) {
      progress("Learning transaction timing", i);
      await yieldFn();
    }
  }
  counts.groups = samples.size;
  for (const [k, s] of samples) {
    const b = anBaseline(s.values, settings, s.n);
    if (b) {
      bases.set(k, b);
      if (b.sampled < b.n) {
        counts.sampledGroups++;
      }
    }
    if ((++i & 8191) === 0) {
      await yieldFn();
    }
  }
  counts.baselines = bases.size;
  samples.clear();
  const send = (
    id,
    category,
    reason,
    score,
    kind,
    value = null,
    unit = "",
    base = null,
    limit = null,
    detail = "",
    samples = null
  ) => {
    if (!Number.isInteger(id) || id < 1) {
      return;
    }
    counts.findings++;
    emit({
      frame: id,
      category,
      reason,
      score,
      kind,
      value,
      unit,
      baseline: base,
      limit,
      detail,
      samples,
    });
  };
  const stat = (id, cat, reason, v, b, twoSided, detail) => {
    if (!b || !Number.isFinite(v) || v < 0) {
      return;
    }
    const d = twoSided ? Math.abs(v - b.median) : v - b.median;
    if (d > b.limit + 1e-9) {
      send(
        id,
        cat,
        reason,
        anStatScore(d, b.limit),
        "Statistical",
        v,
        "ms",
        b.median,
        b.limit,
        detail,
        b.n
      );
    }
  };
  if (diag.length || metrics.length) {
    for (const p of ps) {
      const f = p.f;
      for (const [field, cat, reason, score, unit] of diag) {
        const v = anDiagnosticValue(f[field]);
        if (v !== undefined) {
          send(
            p.id,
            cat,
            reason,
            score,
            "Diagnostic",
            typeof v === "number" ? v : null,
            unit,
            null,
            null,
            typeof v === "string" ? field + ": " + v : field
          );
        }
      }
      const cycle = !plan || plan.cycle ? bases.get(anMetricKey(p, "cycle")) : null;
      if (cycle) {
        stat(
          p.id,
          "TRDP",
          "Cycle time outlier",
          f["trdp.analysis.cycle_ms"],
          cycle,
          true,
          "Consecutive sequence counters"
        );
      }
      if (!plan || plan.rtt) {
        stat(
          p.id,
          "TCP",
          "High ACK RTT",
          f["tcp.analysis.rtt_ms"],
          bases.get(anMetricKey(p, "rtt")),
          false,
          "Unambiguous cumulative ACK"
        );
      }
      if (cycle && cycle.median > 0) {
        const v = f["trdp.analysis.delta_ms"],
          limit = Math.max(cycle.median * settings.gapFactor, cycle.median + cycle.limit);
        if (Number.isFinite(v) && v > limit) {
          send(
            p.id,
            "TRDP",
            "Long receive interval",
            anStatScore(v - cycle.median, limit - cycle.median),
            "Statistical",
            v,
            "ms",
            cycle.median,
            limit,
            "Observed gap; not proof of loss",
            cycle.n
          );
        }
      }
      if ((++i & 8191) === 0) {
        progress("Detecting packet anomalies", i);
        await yieldFn();
      }
    }
  }
  // Look for a short interval after an unusually long one, and tail silence in recurring PD flows.
  const ends = new Map();
  if (trdp.length) {
    for (const p of ps) {
      if (Number.isFinite(p.ts)) {
        const k = JSON.stringify([p.file, p.interfaceKey ?? p.link]);
        ends.set(k, Math.max(ends.get(k) ?? -Infinity, p.ts));
      }
      if ((++i & 8191) === 0) {
        await yieldFn();
      }
    }
  }
  for (const r of trdp) {
    const b = bases.get(JSON.stringify(["cycle", r.file, r.id]));
    if (!b || !(b.median > 0) || r.type !== 0x5064) {
      continue;
    }
    const long = Math.max(b.median * settings.gapFactor, b.median + b.limit),
      short = Math.max(0, Math.min(b.median * 0.25, b.median - b.limit));
    let prev = null,
      last = null;
    for (const id of r.ids) {
      const p = ps[id - 1];
      if (!p) {
        continue;
      }
      const d = p.f["trdp.analysis.delta_ms"];
      if (
        Number.isFinite(d) &&
        Number.isFinite(prev) &&
        prev > long &&
        d < short &&
        !p.f["trdp.analysis.duplicate"]
      ) {
        send(
          id,
          "TRDP",
          "Burst after long receive interval",
          55,
          "Statistical",
          d,
          "ms",
          b.median,
          short,
          "Short interval following " + prev.toFixed(3) + " ms gap",
          b.n
        );
      }
      prev = Number.isFinite(d) ? d : null;
      if (Number.isFinite(p.ts) && (!last || p.ts >= last.ts)) {
        last = p;
      }
      if ((++i & 8191) === 0) {
        await yieldFn();
      }
    }
    const end = ends.get(JSON.stringify([r.file, r.iface]));
    if (last && Number.isFinite(end)) {
      const d = (end - last.ts) * 1000;
      if (d > long && !last.f["trdp.analysis.timeout_end"]) {
        send(
          last.id,
          "TRDP",
          "Observed tail silence",
          65,
          "Statistical",
          d,
          "ms",
          b.median,
          long,
          "Last observed frame; silence through " +
            new Date(end * 1000).toISOString() +
            " on same capture/interface; capture scope may exclude traffic",
          b.n
        );
      }
    }
  }
  for (const r of tx) {
    if (r.status === "Timeout" && r.request) {
      send(
        r.request.frame,
        "Transactions",
        "Request without observed reply by timeout",
        80,
        "Diagnostic",
        r.timeoutMs,
        "ms",
        null,
        null,
        r.protocol + " · timeout window observed"
      );
    } else if (r.status === "Late" && r.response) {
      send(
        r.response.frame,
        "Transactions",
        "Late response",
        70,
        "Diagnostic",
        r.latency,
        "ms",
        null,
        r.timeoutMs,
        r.protocol
      );
    } else if (r.status === "Orphan" && r.response) {
      send(
        r.response.frame,
        "Transactions",
        "Response without observed request",
        40,
        "Diagnostic",
        null,
        "",
        null,
        null,
        r.protocol + " · capture may start mid-transaction"
      );
    }
    if (!r.ambiguous && r.request && r.response) {
      stat(
        r.response.frame,
        "Transactions",
        "High response time",
        r.latency,
        bases.get(anTxKey(r)),
        false,
        r.protocol + " · flow " + r.request.flow
      );
    }
    if ((++i & 8191) === 0) {
      await yieldFn();
    }
  }
  return counts;
}

// Correlation groups observed evidence, not causal relationships. No cross-capture clock assumption.
const CO_FIELDS = {
  correlation: "Packet belongs to an observed event group",
  "correlation.id": "Event group ID (current analysis)",
  "correlation.first": "True on first observed evidence frame of group",
  "correlation.count": "Number of distinct evidence frames in group",
  "correlation.findings": "Number of retained findings in group",
  "correlation.span_ms": "Time between first and last evidence in milliseconds",
  "correlation.category": "Categories of evidence in group",
  "correlation.score": "Maximum anomaly priority in group",
};
Object.assign(BASE_FIELDS, CO_FIELDS);
const CO_DEFAULT = { gapMs: 100, spanMs: 1000, mode: "endpoint", cross: false };
function coSettingsValid(x) {
  return (
    !!x &&
    Number.isFinite(x.gapMs) &&
    x.gapMs >= 0.001 &&
    x.gapMs <= 3600000 &&
    Number.isFinite(x.spanMs) &&
    x.spanMs >= x.gapMs &&
    x.spanMs <= 86400000 &&
    ["endpoint", "time"].includes(x.mode)
  );
}
function coEndpoints(p) {
  const keys = [];
  for (const side of ["src", "dst"]) {
    for (const kind of ["ip", "ipv6", "eth"]) {
      const a = p.f[kind + "." + side] ?? p.f["reassembled." + kind + "." + side];
      if (typeof a !== "string" || !a) {
        continue;
      }
      const v = a.toLowerCase(),
        first = parseInt(v, kind === "eth" ? 16 : 10);
      const shared =
        kind === "ip"
          ? (first >= 224 && first <= 239) || v === "255.255.255.255" || v === "0.0.0.0"
          : kind === "ipv6"
            ? v.startsWith("ff") || v === "::"
            : parseInt(v.slice(0, 2), 16) & 1 || v === "00:00:00:00:00:00";
      if (!shared) {
        keys.push(kind + "|" + v);
      }
      break;
    }
  }
  return [...new Set(keys)];
}
async function coGroup(
  ps,
  findings,
  settings = CO_DEFAULT,
  yieldFn = async () => {},
  clock = null
) {
  if (!coSettingsValid(settings)) {
    throw Error("Use valid gap and maximum span.");
  }
  const frames = new Map(),
    groups = [],
    lastByKey = new Map();
  let untimed = 0,
    steps = 0;
  for (const e of findings) {
    const p = ps[e.frame - 1];
    if (!p || !Number.isFinite(p.ts)) {
      untimed++;
      continue;
    }
    let r = frames.get(e.frame);
    if (!r) {
      r = { p, events: [], keys: coEndpoints(p) };
      frames.set(e.frame, r);
    }
    r.events.push(e);
    if ((++steps & 8191) === 0) {
      await yieldFn();
    }
  }
  const stamp = (p) => (clock ? clock.stamp(p) : p.ts),
    domain = (p) => (settings.cross && clock?.aligned(p) ? "aligned" : "capture:" + p.file),
    delta = (a, b) =>
      referenceSeconds(a, b) * 1000 +
      (clock && domain(a) === "aligned" ? clock.correction(a) - clock.correction(b) : 0);
  const sorted = [...frames.values()].sort((a, b) => stamp(a.p) - stamp(b.p) || a.p.id - b.p.id);
  for (const r of sorted) {
    const p = r.p,
      keys = (settings.mode === "time" ? ["all"] : r.keys).map((k) =>
        JSON.stringify([domain(p), k])
      );
    let g = null;
    for (const key of keys) {
      const q = lastByKey.get(key);
      if (!q) {
        continue;
      }
      const gap = delta(p, q.last),
        span = delta(p, q.first);
      if (
        gap >= -1e-6 &&
        gap <= settings.gapMs + 1e-6 &&
        span <= settings.spanMs + 1e-6 &&
        (!g || stamp(q.last) > stamp(g.last) || (stamp(q.last) === stamp(g.last) && q.id < g.id))
      ) {
        g = q;
      }
    }
    if (!g) {
      g = {
        id: groups.length + 1,
        file: p.file,
        files: new Set(),
        clock: domain(p) === "aligned",
        first: p,
        last: p,
        frames: [],
        events: [],
        categories: new Set(),
        reasons: new Set(),
        endpoints: new Set(),
        score: 0,
        span: 0,
      };
      groups.push(g);
    }
    g.last = p;
    g.files.add(p.file);
    g.frames.push(p.id);
    g.span = delta(p, g.first);
    for (const k of r.keys) {
      g.endpoints.add(k.split("|").slice(1).join("|"));
    }
    for (const e of r.events) {
      g.events.push(e);
      g.categories.add(e.category);
      g.reasons.add(e.reason);
      g.score = Math.max(g.score, e.score);
    }
    for (const k of keys) {
      lastByKey.set(k, g);
    }
    if ((++steps & 8191) === 0) {
      await yieldFn();
    }
  }
  return { groups, untimed, frames: frames.size };
}

const SYNC_FIELDS = {
  "frame.time_corrected_epoch":
    "Clock-aligned Unix time in seconds (original for unaligned captures)",
  "frame.time_corrected_utc": "Clock-aligned ISO UTC (display column)",
  "frame.time_offset_ms": "Applied clock correction in milliseconds",
  "frame.time_drift_ppm": "Applied clock rate correction in ppm",
  "frame.time_aligned": "Capture has an explicit alignment model",
};
Object.assign(BASE_FIELDS, SYNC_FIELDS);
function syncKey(p, mode) {
  const f = p.f,
    src = f["ip.src"] ?? f["ipv6.src"],
    dst = f["ip.dst"] ?? f["ipv6.dst"];
  if (!Number.isFinite(p.ts) || p.cap < p.len) {
    return null;
  }
  if (mode === "ptp" && f.ptp) {
    return JSON.stringify([
      "ptp",
      f["ptp.domain"],
      f["ptp.source_clock"],
      f["ptp.source_port"],
      f["ptp.message_type"],
      f["ptp.sequence_id"],
    ]);
  }
  if (!src || !dst) {
    return null;
  }
  if (mode === "ntp" && f.ntp && f.udp && [3, 4].includes(f["ntp.mode"])) {
    const tx = f["ntp.transmit_timestamp"];
    if (typeof tx !== "string" || !/^[0-9a-f]{16}$/.test(tx) || tx === "0000000000000000") {
      return null;
    }
    return JSON.stringify([
      "ntp",
      src,
      dst,
      f["udp.srcport"],
      f["udp.dstport"],
      f["ntp.mode"],
      f["ntp.origin_timestamp"],
      tx,
    ]);
  }
  const t = !!f.tcp,
    syn = t && !!(f["tcp.flags"] & 2) && !(f["tcp.flags"] & 16);
  if ((mode === "syn" || mode === "tcp") && t && (mode !== "syn" || syn)) {
    if (!Number.isFinite(f["tcp.seq"]) || !Number.isFinite(f["tcp.ack"])) {
      return null;
    }
    if (!syn && !(f["tcp.len"] > 0) && !(f["tcp.flags"] & 7)) {
      return null;
    }
    return JSON.stringify([
      "tcp",
      src,
      dst,
      f["tcp.srcport"],
      f["tcp.dstport"],
      f["tcp.seq"],
      f["tcp.ack"],
      f["tcp.flags"],
      f["tcp.len"],
      f["tcp.options.timestamp.tsval"] ?? null,
      f["tcp.options.timestamp.tsecr"] ?? null,
    ]);
  }
  if (mode === "trdp" && f.trdp && !f["trdp.md"] && f.udp && Number.isFinite(f["trdp.sequence"])) {
    return JSON.stringify([
      "trdp",
      src,
      dst,
      f["udp.srcport"],
      f["udp.dstport"],
      f["trdp.comid"],
      f["trdp.msgtype"],
      f["trdp.sequence"],
      f["trdp.dataset_length"],
    ]);
  }
  return null;
}
function syncMedian(a) {
  const s = a.slice().sort((x, y) => x - y),
    i = s.length >> 1;
  return s.length ? (s.length % 2 ? s[i] : (s[i - 1] + s[i]) / 2) : NaN;
}
function syncFit(pairs, drift) {
  if (!pairs.length) {
    throw Error("No unique matching packets.");
  }
  const origin = pairs[0].b.ts,
    pts = pairs
      .map(({ a, b }) => ({
        x: referenceSeconds(b, pairs[0].b),
        y: referenceSeconds(a, b) * 1000,
      }))
      .sort((a, b) => a.x - b.x);
  let ppm = 0;
  if (drift) {
    if (pts.length < 3 || pts.at(-1).x - pts[0].x < 1) {
      throw Error("Drift estimation needs at least 3 matches spanning 1 second.");
    }
    const n = Math.min(64, pts.length),
      sample = Array.from(
        { length: n },
        (_, i) => pts[Math.round((i * (pts.length - 1)) / (n - 1))]
      ),
      span = pts.at(-1).x - pts[0].x,
      slopes = [];
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const d = sample[j].x - sample[i].x;
        if (d >= span / 4) {
          slopes.push(((sample[j].y - sample[i].y) / d) * 1000);
        }
      }
    }
    ppm = syncMedian(slopes);
    if (!Number.isFinite(ppm) || Math.abs(ppm) > 10000) {
      throw Error("Estimated drift exceeds 10,000 ppm; check packet matching.");
    }
  }
  const offset = syncMedian(pts.map((p) => p.y - (p.x * ppm) / 1000)),
    res = pts.map((p) => p.y - offset - (p.x * ppm) / 1000),
    abs = res.map(Math.abs).sort((a, b) => a - b);
  return {
    origin,
    offset,
    ppm,
    medianResidual: syncMedian(abs),
    p95: abs[Math.ceil(0.95 * abs.length) - 1],
    span: pts.at(-1).x - pts[0].x,
  };
}
function correctedIso(t) {
  if (!Number.isFinite(t)) {
    return undefined;
  }
  const sec = Math.floor(t),
    us = Math.round((t - sec) * 1e6);
  return new Date((sec + (us === 1000000 ? 1 : 0)) * 1000)
    .toISOString()
    .replace(/\.000Z$/, "." + String(us === 1000000 ? 0 : us).padStart(6, "0") + "Z");
}
function syncCorrection(p, m) {
  return m ? m.offset + ((p.ts - m.origin) * m.ppm) / 1000 : 0;
}
