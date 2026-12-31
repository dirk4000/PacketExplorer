// RC20: on-demand observation analysis. No packet fields are mutated.
const RC20_ROW_LIMIT = 50000,
  RC20_OBSERVATION_LIMIT = 250000;
function rc20Scope(p, perInterface = false) {
  const f = p.f;
  return JSON.stringify([
    p.file ?? 0,
    f["frame.section_number"] ?? 0,
    ...(perInterface ? [f["frame.interface_id"] ?? 0] : []),
  ]);
}
function rc20Interface(p) {
  const f = p.f;
  return `Capture ${(p.file ?? 0) + 1} / section ${f["frame.section_number"] ?? "—"} / ${f["frame.interface_name"] ?? (f["frame.interface_id"] === undefined ? "interface unknown" : "IF " + f["frame.interface_id"])}`;
}
function rc20Ts(p) {
  return Number.isFinite(p.ts) ? p.ts : null;
}
function rc20Order(a, b) {
  return (rc20Ts(a) ?? Infinity) - (rc20Ts(b) ?? Infinity) || a.id - b.id;
}
function rc20Ms(a, b) {
  return rc20Ts(a) === null || rc20Ts(b) === null ? null : Math.round((b.ts - a.ts) * 1e6) / 1000;
}
function rc20Timestamp(f) {
  const s = f["ptp.origin_timestamp.seconds"],
    n = f["ptp.origin_timestamp.nanoseconds"];
  return Number.isSafeInteger(s) && Number.isInteger(n) && n >= 0 && n < 1e9
    ? `${s}.${String(n).padStart(9, "0")}`
    : "—";
}
async function rc20Collect(ps, predicate, yieldFn = async () => true) {
  const found = [];
  found.omitted = 0;
  for (let i = 0; i < ps.length; i++) {
    if (predicate(ps[i])) {
      if (found.length < RC20_OBSERVATION_LIMIT) {
        found.push(ps[i]);
      } else {
        found.omitted++;
      }
    }
    if ((i & 16383) === 16383 && !(await yieldFn())) {
      return null;
    }
  }
  found.sort(rc20Order);
  return found;
}
async function rc20Redundancy(
  ps,
  windowMs = 100,
  yieldFn = async () => true,
  limit = RC20_ROW_LIMIT
) {
  const selected = await rc20Collect(ps, (p) => p.f.prp || p.f.hsr, yieldFn);
  if (!selected) {
    return null;
  }
  const flows = new Map(),
    groups = [],
    window = windowMs / 1000;
  let skipped = 0,
    omitted = 0;
  for (let i = 0; i < selected.length; i++) {
    const p = selected[i],
      f = p.f,
      prp = !!f.prp,
      kind = prp ? "PRP" : "HSR",
      seq = f[prp ? "prp.sequence_nr" : "hsr.sequence_nr"],
      lane = prp ? f["prp.lan_id"] - 10 : f["hsr.laneid"],
      network = prp ? 0 : f["hsr.netid"],
      src = f["eth.src"],
      dst = f["eth.dst"];
    if (
      rc20Ts(p) === null ||
      !src ||
      !dst ||
      !Number.isInteger(seq) ||
      seq < 0 ||
      seq > 65535 ||
      !(lane === 0 || lane === 1)
    ) {
      skipped++;
      continue;
    }
    const key = JSON.stringify([rc20Scope(p), kind, network, src, dst]);
    let flow = flows.get(key);
    if (!flow) {
      flow = {
        active: new Map(),
        lanes: [
          { first: p.ts, last: p.ts, seen: false, seq: null },
          { first: p.ts, last: p.ts, seen: false, seq: null },
        ],
        src,
        dst,
        kind,
        network,
      };
      flows.set(key, flow);
    }
    const l = flow.lanes[lane];
    let gap = "";
    if (!l.seen) {
      l.first = p.ts;
      l.seen = true;
    } else {
      const delta = (seq - l.seq + 65536) % 65536;
      if (delta > 1 && delta < 32768) {
        gap = `+${delta - 1} candidate`;
      } else if (delta >= 32768) {
        gap = "late / reset candidate";
      }
      if (delta > 0 && delta < 32768) {
        l.seq = seq;
      }
    }
    if (l.seq === null) {
      l.seq = seq;
    }
    l.last = p.ts;
    let g = flow.active.get(seq);
    if (!g || p.ts - g.first.ts > window) {
      g = {
        flow,
        seq,
        first: p,
        last: p,
        a: null,
        b: null,
        counts: [0, 0],
        gaps: ["", ""],
      };
      flow.active.set(seq, g);
      if (groups.length < limit) {
        groups.push(g);
      } else {
        omitted++;
      }
    }
    g.last = p;
    g.counts[lane]++;
    if (gap && !g.gaps[lane]) {
      g.gaps[lane] = gap;
    }
    if (lane === 0 && !g.a) {
      g.a = p;
    }
    if (lane === 1 && !g.b) {
      g.b = p;
    }
    if ((i & 8191) === 8191 && !(await yieldFn())) {
      return null;
    }
  }
  const rows = [];
  for (const g of groups) {
    const { a, b, flow } = g,
      opposite = flow.lanes[a ? 1 : 0],
      both = !!(a && b),
      repeated = g.counts.some((n) => n > 1),
      coverage =
        opposite.seen &&
        opposite.first <= g.first.ts - window &&
        opposite.last >= g.first.ts + window,
      skew = both ? rc20Ms(a, b) : null;
    const mismatch =
      both &&
      a.f[flow.kind === "PRP" ? "prp.lsdu_size" : "hsr.lsdu_size"] !==
        b.f[flow.kind === "PRP" ? "prp.lsdu_size" : "hsr.lsdu_size"];
    const state = both
      ? repeated
        ? "Multiple observations; ambiguous"
        : mismatch
          ? "Pair candidate; size mismatch"
          : "Pair observed"
      : coverage
        ? "Counterpart not observed"
        : "Unpaired; coverage unknown / edge";
    rows.push({
      recid: g.first.id,
      peer: a && b ? (g.first.id === a.id ? b.id : a.id) : "",
      kind: flow.kind,
      network: flow.kind === "HSR" ? flow.network : "—",
      src: flow.src,
      dst: flow.dst,
      seq: g.seq,
      a: a?.id ?? "—",
      b: b?.id ?? "—",
      skew: skew ?? "—",
      copies: g.counts.join(" / "),
      gap: g.gaps
        .map((v, i) => (v ? (i ? "B: " : "A: ") + v : ""))
        .filter(Boolean)
        .join("; "),
      state,
      scope: rc20Interface(g.first),
    });
  }
  return {
    rows,
    omitted,
    skipped,
    observations: selected.length + selected.omitted,
    omittedObservations: selected.omitted,
  };
}
async function rc20Ptp(ps, windowMs = 2000, yieldFn = async () => true, limit = RC20_ROW_LIMIT) {
  const selected = await rc20Collect(ps, (p) => !!p.f.ptp, yieldFn);
  if (!selected) {
    return null;
  }
  const active = new Map(),
    groups = [];
  let omitted = 0,
    skipped = 0;
  for (let i = 0; i < selected.length; i++) {
    const p = selected[i],
      f = p.f,
      t = f["ptp.message_type"],
      seq = f["ptp.sequence_id"],
      domain = f["ptp.domain"],
      two = !!(f["ptp.flags"] & 0x0200),
      kind =
        t === 0 || t === 8
          ? "Sync / Follow_Up"
          : t === 1 || t === 9
            ? "Delay_Req / Delay_Resp"
            : null;
    if (!kind) {
      continue;
    }
    const clock = f[t === 9 ? "ptp.requesting_clock" : "ptp.source_clock"],
      port = f[t === 9 ? "ptp.requesting_port" : "ptp.source_port"];
    if (
      rc20Ts(p) === null ||
      !clock ||
      !Number.isInteger(port) ||
      !Number.isInteger(seq) ||
      !Number.isInteger(domain)
    ) {
      skipped++;
      continue;
    }
    const key = JSON.stringify([
      rc20Scope(p, true),
      kind,
      domain,
      f["ptp.transport_specific"] ?? 0,
      clock,
      port,
      seq,
    ]);
    let g = active.get(key);
    if (!g || p.ts - g.first.ts > windowMs / 1000) {
      g = {
        kind,
        domain,
        clock,
        port,
        seq,
        first: p,
        a: null,
        b: null,
        counts: [0, 0],
        one: false,
      };
      active.set(key, g);
      if (groups.length < limit) {
        groups.push(g);
      } else {
        omitted++;
      }
    }
    const a = t === 0 || t === 1;
    if (a) {
      g.counts[0]++;
      if (!g.a) {
        g.a = p;
        g.one = t === 0 && !two;
      }
    } else {
      g.counts[1]++;
      if (!g.b) {
        g.b = p;
      }
    }
    if ((i & 8191) === 8191 && !(await yieldFn())) {
      return null;
    }
  }
  const rows = groups.map((g) => {
    const { a, b } = g,
      ambiguous = g.counts.some((n) => n > 1),
      elapsed = a && b ? rc20Ms(a, b) : null,
      validSync = g.kind.startsWith("Sync") && a && ((g.one && !b) || (!g.one && b)) && !ambiguous,
      stamp = validSync
        ? g.one
          ? a
          : b
        : g.kind.startsWith("Delay") && b && !ambiguous
          ? b
          : null,
      correction = validSync
        ? (a.f["ptp.correction_ns"] ?? 0) + (g.one ? 0 : (b.f["ptp.correction_ns"] ?? 0))
        : null;
    const state = ambiguous
      ? "Multiple observations; ambiguous"
      : g.one
        ? b
          ? "Unexpected Follow_Up"
          : "One-step Sync"
        : a && b
          ? elapsed < 0
            ? "Pair observed; reversed capture order"
            : "Pair observed"
          : a
            ? "Response / Follow_Up not observed"
            : "Request / Sync not observed";
    return {
      recid: g.first.id,
      peer: a && b ? (g.first.id === a.id ? b.id : a.id) : "",
      kind: g.kind,
      domain: g.domain,
      clock: g.clock + ":" + g.port,
      seq: g.seq,
      a: a?.id ?? "—",
      b: b?.id ?? "—",
      elapsed: elapsed ?? "—",
      stamp: stamp ? rc20Timestamp(stamp.f) : "—",
      correction: correction ?? "—",
      state,
      scope: rc20Interface(g.first),
    };
  });
  return {
    rows,
    omitted,
    skipped,
    observations: selected.length + selected.omitted,
    omittedObservations: selected.omitted,
  };
}
async function rc20Mrp(ps, yieldFn = async () => true, limit = RC20_ROW_LIMIT) {
  const selected = await rc20Collect(ps, (p) => !!p.f.pn_mrp, yieldFn);
  if (!selected) {
    return null;
  }
  const state = new Map(),
    rows = [];
  let omitted = 0,
    skipped = 0;
  for (let i = 0; i < selected.length; i++) {
    const p = selected[i],
      f = p.f,
      domain = f["pn_mrp.domain_uuid"],
      source = f["pn_mrp.source"] ?? f["eth.src"],
      ring = f["pn_mrp.ring_state"];
    if (rc20Ts(p) === null || !domain || !source || ring === undefined) {
      skipped++;
      continue;
    }
    const key = JSON.stringify([rc20Scope(p, true), domain, source]);
    const old = state.get(key);
    if (!old || old.ring !== ring) {
      const row = {
        recid: p.id,
        peer: old?.p.id ?? "",
        domain,
        src: source,
        previous: old?.ring ?? "—",
        ring,
        elapsed: old ? rc20Ms(old.p, p) : "—",
        transition: f["pn_mrp.transition"] ?? "—",
        state: old ? "Observed state change" : "First observed state",
        scope: rc20Interface(p),
      };
      if (rows.length < limit) {
        rows.push(row);
      } else {
        omitted++;
      }
      state.set(key, { p, ring });
    }
    if ((i & 8191) === 8191 && !(await yieldFn())) {
      return null;
    }
  }
  return {
    rows,
    omitted,
    skipped,
    observations: selected.length + selected.omitted,
    omittedObservations: selected.omitted,
  };
}
async function rc20Lldp(ps, yieldFn = async () => true, limit = RC20_ROW_LIMIT) {
  const selected = await rc20Collect(ps, (p) => !!p.f.lldp, yieldFn);
  if (!selected) {
    return null;
  }
  const groups = new Map();
  let omitted = 0,
    skipped = 0;
  for (let i = 0; i < selected.length; i++) {
    const p = selected[i],
      f = p.f,
      chassis = f["lldp.chassis_id"],
      port = f["lldp.port_id"];
    if (!chassis || !port || f["lldp.truncated"]) {
      skipped++;
      continue;
    }
    const scope = rc20Interface(p),
      key = JSON.stringify([rc20Scope(p, true), chassis, port]);
    let g = groups.get(key);
    if (!g) {
      if (groups.size >= limit) {
        omitted++;
        continue;
      }
      g = {
        recid: p.id,
        peer: "",
        chassis: f["lldp.chassis.id"] ?? chassis,
        port: f["lldp.port.id"] ?? port,
        scope,
        first: p.id,
        count: 0,
      };
      groups.set(key, g);
    }
    g.recid = p.id;
    g.count++;
    g.name = f["lldp.system_name"] ?? g.name ?? "—";
    g.src = f["eth.src"] ?? "—";
    g.address =
      f["lldp.management_address.ipv4"] ?? f["lldp.management_address.ipv6"] ?? g.address ?? "—";
    g.ttl = f["lldp.ttl"] ?? "—";
    g.state = g.ttl === 0 ? "Withdrawal observed" : "Advertisement observed";
    if ((i & 8191) === 8191 && !(await yieldFn())) {
      return null;
    }
  }
  return {
    rows: [...groups.values()],
    omitted,
    skipped,
    observations: selected.length + selected.omitted,
    omittedObservations: selected.omitted,
  };
}
async function rc21MrpTrdp(
  ps,
  { windowMs = 100, cycle = 0, tolerance = 10 } = {},
  yieldFn = async () => true,
  limit = RC20_ROW_LIMIT
) {
  const selected = await rc20Collect(
    ps,
    (p) => p.f.pn_mrp || (p.f.trdp && p.f["trdp.msgtype"] === 0x5064 && !p.f["trdp.md"]),
    yieldFn
  );
  if (!selected) {
    return null;
  }
  const events = new Map(),
    rings = new Map(),
    flows = new Map(),
    gaps = [];
  let skipped = 0,
    omitted = 0;
  const scope = (p) => rc20Scope(p, true),
    window = windowMs / 1000;
  for (let i = 0; i < selected.length; i++) {
    if ((i & 8191) === 8191 && !(await yieldFn())) {
      return null;
    }
    const p = selected[i],
      f = p.f;
    if (!Number.isFinite(p.ts)) {
      skipped++;
      continue;
    }
    const sc = scope(p);
    if (f.pn_mrp) {
      const domain = f["pn_mrp.domain_uuid"],
        src = f["pn_mrp.source"] ?? f["eth.src"],
        ring = f["pn_mrp.ring_state"];
      if (!domain || !src || ring === undefined) {
        skipped++;
        continue;
      }
      const k = JSON.stringify([sc, domain, src]),
        old = rings.get(k);
      rings.set(k, ring);
      if (old !== undefined && old !== ring) {
        let a = events.get(sc);
        if (!a) {
          events.set(sc, (a = []));
        }
        a.push({ p, domain, old, ring });
      }
      continue;
    }
    const comid = f["trdp.comid"],
      seq = f["trdp.sequence"],
      nom = cycle > 0 ? cycle : (f["trdp.analysis.nominal_ms"] ?? f["trdp.xml.cycle_us"] / 1000);
    if (!Number.isInteger(comid) || !Number.isInteger(seq) || !Number.isFinite(nom) || nom <= 0) {
      skipped++;
      continue;
    }
    const k = JSON.stringify([sc, f["vlan.id"], p.src, p.dst, p.sp, p.dp, comid]),
      prev = flows.get(k);
    if (!prev) {
      flows.set(k, { p, seq });
      continue;
    }
    const step = (seq - prev.seq) >>> 0;
    if (!step || step >= 0x80000000) {
      continue;
    }
    flows.set(k, { p, seq });
    const delta = (p.ts - prev.p.ts) * 1000;
    if (delta <= nom * (1 + tolerance / 100)) {
      continue;
    }
    if (gaps.length < RC20_OBSERVATION_LIMIT) {
      gaps.push({ p, prev: prev.p, sc, comid, step, delta, nom });
    } else {
      omitted++;
    }
  }
  const rows = [];
  for (let i = 0; i < gaps.length; i++) {
    if ((i & 8191) === 8191 && !(await yieldFn())) {
      return null;
    }
    const g = gaps[i],
      a = events.get(g.sc);
    if (!a?.length) {
      continue;
    }
    let l = 0,
      h = a.length;
    while (l < h) {
      const m = (l + h) >>> 1;
      if (a[m].p.ts < g.prev.ts) {
        l = m + 1;
      } else {
        h = m;
      }
    }
    const distance = (e) => Math.max(0, g.prev.ts - e.p.ts, e.p.ts - g.p.ts);
    let e = a[l];
    if (l > 0 && (!e || distance(a[l - 1]) < distance(e))) {
      e = a[l - 1];
    }
    if (!e || distance(e) > window) {
      continue;
    }
    const row = {
      recid: g.p.id,
      peer: e.p.id,
      previous: g.prev.id,
      comid: g.comid,
      src: g.p.src,
      dst: g.p.dst,
      nominal: g.nom,
      gap: +g.delta.toFixed(3),
      excess: +Math.max(0, g.delta - g.nom).toFixed(3),
      step: g.step,
      eventOffset: +((e.p.ts - g.prev.ts) * 1000).toFixed(3),
      domain: e.domain,
      ring: e.old + " → " + e.ring,
      state: "Temporal association only",
      scope: rc20Interface(g.p),
    };
    if (rows.length < limit) {
      rows.push(row);
    } else {
      omitted++;
    }
  }
  return {
    rows,
    omitted,
    skipped,
    observations: selected.length + selected.omitted,
    omittedObservations: selected.omitted,
  };
}
const RC20_EXPERT_MARKS = [
  "tcp.analysis.keep_alive",
  "tcp.analysis.keep_alive_ack",
  "tcp.analysis.spurious_retransmission",
  "tcp.analysis.reused_ports",
  "tcp.analysis.retransmission",
  "tcp.analysis.fast_retransmission",
  "tcp.analysis.out_of_order",
  "tcp.analysis.lost_segment",
  "tcp.analysis.duplicate_ack",
  "tcp.analysis.zero_window",
  "tcp.analysis.zero_window_probe",
  "tcp.analysis.window_full",
  "tcp.analysis.window_update",
  "tcp.analysis.ack_unseen",
  "tcp.analysis.rtt_ambiguous",
  "tcp.analysis.perf_limited",
];

const SUP = "hsr_prp_supervision";
Object.assign(
  BASE_FIELDS,
  Object.fromEntries(
    Object.entries({
      "": "HSR/PRP supervision",
      ".path": "Supervision path",
      ".version": "Supervision version",
      ".sequence_nr": "Supervision sequence number",
      ".tlv.type": "TLV type",
      ".tlv.length": "TLV length",
      ".node_mac": "Advertised node MAC",
      ".redbox_mac": "RedBox MAC",
      ".truncated": "Incomplete or invalid TLV",
    }).map(([k, v]) => [SUP + k, v])
  )
);
