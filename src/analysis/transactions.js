// Transaction matching operates on complete logical messages, never on individual TCP segments.
Object.assign(BASE_FIELDS, {
  "transaction.id": "Transaction ID (session-local)",
  "transaction.protocol": "Transaction protocol/rule",
  "transaction.status": "Matched / Late / Timeout / Pending / Orphan",
  "transaction.role": "Request / Response",
  "transaction.response_time": "Response time (ms, completion to completion)",
  "transaction.timeout": "No response within deadline",
  "transaction.request_frame": "Request completion frame",
  "transaction.response_frame": "Response completion frame",
  "transaction.key": "Correlation key",
  "transaction.ambiguous": "Concurrent reuse of correlation key (FIFO assumption)",
});
function transactionRules(defs, known) {
  if (!Array.isArray(defs) || defs.length > 100) {
    throw Error("Rules: array with up to 100 entries");
  }
  const ids = new Set();
  return defs
    .filter((r) => r.enabled !== false)
    .map((r) => {
      if (typeof r.id !== "string" || !/^[a-zA-Z0-9_-]{1,48}$/.test(r.id) || ids.has(r.id)) {
        throw Error("Invalid/duplicate rule ID");
      }
      ids.add(r.id);
      if (
        typeof r.request !== "string" ||
        !r.request.trim() ||
        typeof r.response !== "string" ||
        !r.response.trim()
      ) {
        throw Error(r.id + ": Request and Response filter required");
      }
      if (
        !Array.isArray(r.keys) ||
        !r.keys.length ||
        r.keys.length > 12 ||
        r.keys.some((k) => typeof k !== "string" || !known.has(k))
      ) {
        throw Error(r.id + ": invalid correlation keys");
      }
      if (!Number.isFinite(r.timeoutMs) || r.timeoutMs <= 0) {
        throw Error(r.id + ": invalid timeoutMs");
      }
      return {
        ...r,
        req: compileFilter(r.request, known),
        res: compileFilter(r.response, known),
      };
    });
}
for (const [k, v] of Object.entries(S7_FIELDS)) {
  BASE_FIELDS["reassembled." + k] = "Reconstructed COTP: " + v;
}
for (const k of Object.keys(BASE_FIELDS)) {
  if (
    k === "tls" ||
    k.startsWith("tls.") ||
    k === "http2" ||
    k.startsWith("http2.") ||
    k === "quic" ||
    k.startsWith("quic.") ||
    k === "http3" ||
    k.startsWith("http3.")
  ) {
    BASE_FIELDS["reassembled." + k] = "Reconstructed: " + BASE_FIELDS[k];
  }
}
function transactionEvents(m, rules, timeout, uaPlain = false) {
  const f = m.fields,
    out = [],
    scalar = (x) =>
      (typeof x === "number" && Number.isFinite(x)) ||
      typeof x === "string" ||
      typeof x === "boolean",
    emit = (protocol, role, key, ms = timeout) => {
      if (key.every(scalar)) {
        out.push({ protocol, role, key: JSON.stringify(key), timeoutMs: ms });
      }
    };
  if (f.dns && !f.mdns && !f.llmnr && !f["dns.decode_error"] && f["dns.id"] !== undefined) {
    const q = f["dns.qry.name"],
      t = f["dns.qry.type"];
    emit("DNS", f["dns.flags.response"] ? "response" : "request", [
      f["dns.id"],
      JSON.stringify(q ?? null).toLowerCase(),
      JSON.stringify(t ?? null),
    ]);
  }
  if (f.someip && !f["someip.sd"]) {
    const t = f["someip.message_type"];
    if ([0, 128, 129].includes(t)) {
      emit(
        "SOME/IP",
        t === 0 ? "request" : "response",
        ["someip.service_id", "someip.method_id", "someip.client_id", "someip.session_id"].map(
          (k) => f[k]
        )
      );
    }
  }
  if (f["trdp.md"]) {
    const t = f["trdp.msgtype"],
      id = f["trdp.md.session_id"],
      ms = f["trdp.md.reply_timeout_us"] / 1000 || timeout;
    if (typeof id === "string" && !/^0+$/.test(id)) {
      if ([0x4d72, 0x4d70, 0x4d71, 0x4d65].includes(t)) {
        emit("TRDP MD", t === 0x4d72 ? "request" : "response", [id], ms);
      }
      if ([0x4d71, 0x4d63].includes(t)) {
        emit("TRDP MD Confirm", t === 0x4d71 ? "request" : "response", [id], timeout);
      }
    }
  }
  if (f.opcua) {
    const t = f["opcua.message_type"];
    if (t === "HEL" || t === "ACK") {
      emit("OPC UA HEL/ACK", t === "HEL" ? "request" : "response", [0]);
    }
    if (
      f["opcua.message.reassembled"] &&
      !f["opcua.message.unverified_plaintext"] &&
      m.uaRequest !== undefined &&
      f["opcua.service_role"]
    ) {
      emit("OPC UA " + t, f["opcua.service_role"], [
        t === "OPN" ? 0 : f["opcua.secure_channel_id"],
        m.uaRequest,
      ]);
    }
  }
  if (
    f["http3.header_block"] &&
    !f["http3.qpack_error"] &&
    (f["http3.role"] === "request" ||
      (f["http3.role"] === "response" && f["http3.headers.status"] >= 200))
  ) {
    emit("HTTP/3", f["http3.role"], [f["http3.streamid"]]);
  }
  if (
    f["http2.header_block"] &&
    !f["http2.malformed"] &&
    (f["http2.role"] === "request" ||
      (f["http2.role"] === "response" && f["http2.headers.status"] >= 200))
  ) {
    emit("HTTP/2", f["http2.role"], [f["http2.streamid"]]);
  }
  if (
    f["tls.handshake.reassembled"] &&
    !f["tls.decrypted"] &&
    !f["tls.handshake.decode_error"] &&
    [1, 2].includes(f["tls.handshake.type"])
  ) {
    emit("TLS Hello", f["tls.handshake.type"] === 1 ? "request" : "response", [0]);
  }
  if (f.s7comm && !f["s7comm.malformed"] && [1, 2, 3].includes(f["s7comm.rosctr"])) {
    emit("S7comm", f["s7comm.role"], [f["s7comm.pdu_ref"]]);
  }
  if (f.modbus && !f["modbus.malformed"] && ["request", "response"].includes(f["modbus.role"])) {
    emit("Modbus TCP", f["modbus.role"], [
      f["mbtcp.trans_id"],
      f["mbtcp.unit_id"],
      f["modbus.func_code"],
    ]);
  }
  if (
    f.snmp &&
    !f["snmp.decode_error"] &&
    [160, 161, 162, 163, 165, 166].includes(f["snmp.pdu_type"])
  ) {
    emit("SNMP", f["snmp.pdu_type"] === 162 ? "response" : "request", [
      f["snmp.request_id"],
      f["snmp.community"],
    ]);
  }
  if (f.mqtt) {
    const t = f["mqtt.type"],
      pid = f["mqtt.packet_id"];
    if (t === 1 || t === 2) {
      emit("MQTT CONNECT", t === 1 ? "request" : "response", [0]);
    }
    if (t === 12 || t === 13) {
      emit("MQTT PING", t === 12 ? "request" : "response", [0]);
    }
    if ((t === 3 && f["mqtt.qos"] === 1) || t === 4) {
      emit("MQTT QoS1", t === 3 ? "request" : "response", [pid]);
    }
    if ((t === 3 && f["mqtt.qos"] === 2) || t === 5) {
      emit("MQTT QoS2 publish", t === 3 ? "request" : "response", [pid]);
    }
    if (t === 6 || t === 7) {
      emit("MQTT QoS2 release", t === 6 ? "request" : "response", [pid]);
    }
    if (t === 8 || t === 9) {
      emit("MQTT SUBSCRIBE", t === 8 ? "request" : "response", [pid]);
    }
    if (t === 10 || t === 11) {
      emit("MQTT UNSUBSCRIBE", t === 10 ? "request" : "response", [pid]);
    }
  }
  for (const r of rules) {
    const a = r.req(f),
      b = r.res(f);
    if (a !== b) {
      emit(
        "Custom:" + r.id,
        a ? "request" : "response",
        r.keys.map((k) => f[k]),
        r.timeoutMs
      );
    }
  }
  return out;
}

Object.assign(BASE_FIELDS, {
  "transaction.multicast": "TRDP MD multicast request / reply association",
  "transaction.reply_count": "Distinct observed repliers for multicast request",
  "transaction.reply_source": "Observed reply source (IP)",
});
function mdMulticastTransactions(messages, ends, timeout) {
  const requests = new Map(),
    unicast = new Set(),
    consumed = new Set(),
    rows = [];
  const src = (m) => m.fields["ip.src"] ?? m.fields["ipv6.src"],
    dst = (m) => m.fields["ip.dst"] ?? m.fields["ipv6.dst"],
    isMc = (x) =>
      typeof x === "string" && (/^(22[4-9]|23[0-9])\./.test(x) || /^ff[0-9a-f]{2}:/i.test(x)),
    id = (m) => m.fields["trdp.md.session_id"],
    key = (m, address) => JSON.stringify([m.file, id(m), address]),
    isMd = (m) =>
      m.fields["trdp.md"] &&
      m.fields.udp &&
      Number.isFinite(m.ts) &&
      typeof id(m) === "string" &&
      !/^0+$/.test(id(m));
  for (const m of messages) {
    if (!isMd(m) || m.fields["trdp.msgtype"] !== 0x4d72 || !src(m) || !dst(m)) {
      continue;
    }
    const k = key(m, src(m));
    if (!isMc(dst(m))) {
      unicast.add(k);
      continue;
    }
    let g = requests.get(k);
    if (!g) {
      requests.set(k, (g = { requests: [], replies: new Map() }));
    }
    g.requests.push(m);
  }
  for (const m of messages) {
    if (
      !isMd(m) ||
      ![0x4d70, 0x4d71, 0x4d65].includes(m.fields["trdp.msgtype"]) ||
      !src(m) ||
      !dst(m) ||
      isMc(src(m))
    ) {
      continue;
    }
    const k = key(m, dst(m)),
      g = requests.get(k);
    if (!g || unicast.has(k) || g.requests.length !== 1 || m.ts < g.requests[0].ts) {
      continue;
    }
    let a = g.replies.get(src(m));
    if (!a) {
      g.replies.set(src(m), (a = []));
    }
    a.push(m);
  }
  for (const [k, g] of requests) {
    if (unicast.has(k) || g.requests.length !== 1) {
      continue;
    }
    const m = g.requests[0],
      ms = m.fields["trdp.md.reply_timeout_us"] / 1000 || timeout,
      session = id(m),
      count = g.replies.size;
    consumed.add(m);
    if (!count) {
      rows.push({
        protocol: "TRDP MD",
        key: JSON.stringify([session]),
        request: m,
        response: null,
        timeoutMs: ms,
        status: (ends.get(m.file) - m.ts) * 1000 + 0.001 >= ms ? "Timeout" : "Pending",
        latency: null,
        multicast: true,
        replyCount: 0,
      });
      continue;
    }
    for (const [address, rs] of g.replies) {
      for (const x of rs) {
        consumed.add(x);
      }
      rs.sort((a, b) => a.ts - b.ts || a.frame - b.frame);
      const x = rs[0],
        latency = (x.ts - m.ts) * 1000;
      rows.push({
        protocol: "TRDP MD",
        key: JSON.stringify([session, address]),
        request: m,
        response: x,
        timeoutMs: ms,
        status: latency - ms > 0.001 ? "Late" : "Matched",
        latency,
        multicast: true,
        replyCount: count,
        replySource: address,
        ambiguous: rs.length > 1,
      });
    }
  }
  return { rows, consumed };
}

function transactionMatch(messages, rules, ends, timeout = 1000, uaPlain = false) {
  const pending = new Map(),
    mc = mdMulticastTransactions(messages, ends, timeout),
    rows = mc.rows.slice();
  for (const m of messages) {
    if (!Number.isFinite(m.ts)) {
      continue;
    }
    for (const e of transactionEvents(m, rules, timeout, uaPlain)) {
      if (e.protocol === "TRDP MD" && mc.consumed.has(m)) {
        continue;
      }
      const key = JSON.stringify([
        m.file,
        m.flow,
        e.protocol,
        e.key,
        e.role === "request" ? m.dir : 1 - m.dir,
      ]);
      if (e.role === "request") {
        const r = {
          protocol: e.protocol,
          key: e.key,
          request: m,
          response: null,
          timeoutMs: e.timeoutMs,
          status: "Pending",
          latency: null,
        };
        rows.push(r);
        let q = pending.get(key);
        if (!q) {
          pending.set(key, (q = { items: [], head: 0 }));
        }
        if (q.items.length > q.head) {
          r.ambiguous = true;
          q.items[q.items.length - 1].ambiguous = true;
        }
        q.items.push(r);
      } else {
        const q = pending.get(key);
        if (q && q.head < q.items.length) {
          const r = q.items[q.head++];
          r.response = m;
          r.latency = (m.ts - r.request.ts) * 1000;
          r.status = r.latency - r.timeoutMs > 0.001 ? "Late" : "Matched";
          if (q.head === q.items.length) {
            pending.delete(key);
          }
        } else {
          rows.push({
            protocol: e.protocol,
            key: e.key,
            request: null,
            response: m,
            timeoutMs: e.timeoutMs,
            status: "Orphan",
            latency: null,
          });
        }
      }
    }
  }
  for (const r of rows) {
    if (
      r.status === "Pending" &&
      (ends.get(r.request.file) - r.request.ts) * 1000 + 0.001 >= r.timeoutMs
    ) {
      r.status = "Timeout";
    }
  }
  return rows
    .sort((a, b) => (a.request?.ts ?? a.response?.ts) - (b.request?.ts ?? b.response?.ts))
    .map((r, i) => ({ ...r, id: i + 1 }));
}
// Live-only transaction replay: exact native-event prefixes per file and transport flow.
// Cached rows hold event indices, never references to old packet/message objects or projections.
class PsTransactionReplay {
  constructor(limit = 8 * 1024 * 1024, maxFlows = 2048) {
    this.limit = limit;
    this.maxFlows = maxFlows;
    this.clear();
  }
  clear(mode = "idle") {
    this.entries = new Map();
    this.work = {
      mode,
      scannedEvents: 0,
      matchedEvents: 0,
      reusedEvents: 0,
      reusedFlows: 0,
      appendedFlows: 0,
      rebuiltFlows: 0,
      multicastRows: 0,
      cachedFlows: 0,
      estimatedBytes: 0,
      limitBytes: this.limit,
    };
  }
  stats() {
    return { ...this.work };
  }
  signature(m, e) {
    return [m.dir, m.ts, m.frame, m.offset, e.protocol, e.role, e.key, e.timeoutMs];
  }
  equal(a, m, e) {
    return (
      Object.is(a[0], m.dir) &&
      Object.is(a[1], m.ts) &&
      Object.is(a[2], m.frame) &&
      Object.is(a[3], m.offset) &&
      a[4] === e.protocol &&
      a[5] === e.role &&
      a[6] === e.key &&
      Object.is(a[7], e.timeoutMs)
    );
  }
  match(messages, rules, ends, timeout = 1000, uaPlain = false) {
    if (rules.length) {
      this.clear("custom-full");
      return transactionMatch(messages, rules, ends, timeout, uaPlain);
    }
    const mc = messages.some((m) => m.fields["trdp.md"])
      ? mdMulticastTransactions(messages, ends, timeout)
      : { rows: [], consumed: new Set() };
    const groups = new Map(),
      output = mc.rows.slice();
    let ordinal = 0;
    for (const m of messages) {
      if (!Number.isFinite(m.ts)) {
        continue;
      }
      const events = transactionEvents(m, [], timeout, uaPlain);
      if (!events.length) {
        continue;
      }
      const key = m.file + "\x00" + m.flow;
      let g = groups.get(key);
      for (const e of events) {
        if (e.protocol === "TRDP MD" && mc.consumed.has(m)) {
          continue;
        }
        if (!g) {
          groups.set(key, (g = []));
        }
        g.push({ m, e, order: ordinal++ });
      }
    }
    const ordered = new Array(ordinal),
      old = this.entries;
    this.clear("live");
    const w = this.work;
    w.scannedEvents = ordinal;
    w.multicastRows = mc.rows.length;
    for (const [key, g] of groups) {
      const prev = old.get(key);
      let prefix = 0;
      // Compare correlation inputs, not message object identity; projection uses current objects.
      if (prev && prev.events.length <= g.length) {
        while (
          prefix < prev.events.length &&
          this.equal(prev.events[prefix], g[prefix].m, g[prefix].e)
        ) {
          prefix++;
        }
        if (prefix !== prev.events.length) {
          prefix = 0;
        }
      }
      const unchanged = prefix === g.length && prefix > 0;
      let rows = unchanged ? prev.rows : prefix ? prev.rows.map((r) => ({ ...r })) : [];
      if (unchanged) {
        w.reusedFlows++;
      } else if (prefix) {
        w.appendedFlows++;
      } else {
        w.rebuiltFlows++;
      }
      w.reusedEvents += prefix;
      w.matchedEvents += g.length - prefix;
      if (!unchanged) {
        const pending = new Map(),
          eventKey = (i) => {
            const { m, e } = g[i];
            return JSON.stringify([e.protocol, e.key, e.role === "request" ? m.dir : 1 - m.dir]);
          };
        const enqueue = (key, r, mark) => {
          let q = pending.get(key);
          if (!q) {
            pending.set(key, (q = { items: [], head: 0 }));
          }
          if (mark && q.items.length > q.head) {
            r.ambiguous = true;
            q.items[q.items.length - 1].ambiguous = true;
          }
          q.items.push(r);
        };
        // Keep timed-out requests pending internally: a future reply can turn Timeout into Late.
        if (prefix) {
          for (const r of rows) {
            if (r.request >= 0 && r.response < 0) {
              enqueue(eventKey(r.request), r, false);
            }
          }
        }
        for (let i = prefix; i < g.length; i++) {
          const { m, e } = g[i],
            key = eventKey(i);
          if (e.role === "request") {
            const r = {
              protocol: e.protocol,
              key: e.key,
              request: i,
              response: -1,
              timeoutMs: e.timeoutMs,
              status: "Pending",
              latency: null,
            };
            rows.push(r);
            enqueue(key, r, true);
          } else {
            const q = pending.get(key);
            if (q && q.head < q.items.length) {
              const r = q.items[q.head++];
              r.response = i;
              r.latency = (m.ts - g[r.request].m.ts) * 1000;
              r.status = r.latency - r.timeoutMs > 0.001 ? "Late" : "Matched";
              if (q.head === q.items.length) {
                pending.delete(key);
              }
            } else {
              rows.push({
                protocol: e.protocol,
                key: e.key,
                request: -1,
                response: i,
                timeoutMs: e.timeoutMs,
                status: "Orphan",
                latency: null,
              });
            }
          }
        }
      }
      for (const r of rows) {
        const request = r.request < 0 ? null : g[r.request].m,
          response = r.response < 0 ? null : g[r.response].m;
        const status =
          r.status === "Pending" &&
          (ends.get(request.file) - request.ts) * 1000 + 0.001 >= r.timeoutMs
            ? "Timeout"
            : r.status;
        const row = {
          protocol: r.protocol,
          key: r.key,
          request,
          response,
          timeoutMs: r.timeoutMs,
          status,
          latency: r.latency,
          id: 0,
        };
        if (r.ambiguous) {
          row.ambiguous = true;
        }
        ordered[g[r.request >= 0 ? r.request : r.response].order] = row;
      }
      // Bounded snapshot; no stale flows survive, and oversized flows still match normally.
      if (this.entries.size < this.maxFlows) {
        let weight = unchanged ? prev.weight : 256 + key.length * 2 + rows.length * 192;
        if (!unchanged) {
          for (const { e } of g) {
            weight += 160 + 2 * (e.protocol.length + e.key.length + (e.role?.length ?? 0));
            if (w.estimatedBytes + weight > this.limit) {
              break;
            }
          }
        }
        if (w.estimatedBytes + weight <= this.limit) {
          const events = unchanged ? prev.events : g.map(({ m, e }) => this.signature(m, e));
          this.entries.set(key, { events, rows, weight });
          w.estimatedBytes += weight;
        }
      }
    }
    w.cachedFlows = this.entries.size;
    for (const row of ordered) {
      if (row) {
        output.push(row);
      }
    }
    output.sort((a, b) => (a.request?.ts ?? a.response?.ts) - (b.request?.ts ?? b.response?.ts));
    for (let i = 0; i < output.length; i++) {
      output[i].id = i + 1;
    }
    return output;
  }
}
const psTransactionReplay = new PsTransactionReplay();
function psTransactionRows(messages, rules, ends, timeout, uaPlain, live = false) {
  if (live) {
    return psTransactionReplay.match(messages, rules, ends, timeout, uaPlain);
  }
  psTransactionReplay.clear("static-full");
  return transactionMatch(messages, rules, ends, timeout, uaPlain);
}
function transactionStats(rows) {
  const a = rows
      .map((r) => r.latency)
      .filter(Number.isFinite)
      .sort((a, b) => a - b),
    pct = (p) => (a.length ? a[Math.max(0, Math.ceil(p * a.length) - 1)] : null);
  return {
    count: rows.length,
    matched: rows.filter((r) => r.status === "Matched").length,
    late: rows.filter((r) => r.status === "Late").length,
    timeout: rows.filter((r) => r.status === "Timeout").length,
    pending: rows.filter((r) => r.status === "Pending").length,
    orphan: rows.filter((r) => r.status === "Orphan").length,
    min: a[0] ?? null,
    max: a.at(-1) ?? null,
    mean: a.length ? a.reduce((s, x) => s + x, 0) / a.length : null,
    p50: pct(0.5),
    p95: pct(0.95),
    p99: pct(0.99),
  };
}

const TCP_PERF_FIELDS = {
  "tcp.options.wscale.shift": "Window Scale shift in SYN",
  "tcp.options.mss": "Maximum Segment Size in SYN",
  "tcp.options.sack_permitted": "SACK permitted",
  "tcp.options.timestamp.tsval": "TCP Timestamp value",
  "tcp.options.timestamp.tsecr": "TCP Timestamp echo",
  "tcp.analysis.seq_relative": "Unwrapped sequence relative to first observed sequence",
  "tcp.analysis.ack_relative": "Unwrapped ACK relative to peer first observed sequence",
  "tcp.analysis.ack_rtt": "Observed ACK RTT in seconds (unambiguous cumulative ACK)",
  "tcp.analysis.rtt_ms": "Observed ACK RTT in milliseconds",
  "tcp.analysis.acks_frame": "RTT sample send frame",
  "tcp.analysis.bytes_in_flight":
    "Observed unacknowledged unique payload bytes in sending direction after frame",
  "tcp.analysis.peer_bytes_in_flight":
    "Observed unacknowledged unique payload bytes in reverse direction after frame",
  "tcp.analysis.sack_covered_bytes": "Pending payload covered by SACK blocks in this ACK",
  "tcp.analysis.peer_unsacked_bytes":
    "Pending reverse-direction payload minus current SACK coverage",
  "tcp.analysis.new_bytes": "New unique observed payload bytes",
  "tcp.analysis.retransmitted_bytes": "Overlapping previously observed payload bytes",
  "tcp.analysis.acked_bytes": "Newly cumulatively acknowledged observed payload bytes",
  "tcp.analysis.duplicate_ack_count": "Consecutive duplicate ACKs with unchanged window",
  "tcp.analysis.fast_retransmission": "Retransmission after at least 3 duplicate ACKs (heuristic)",
  "tcp.analysis.window_full": "New data reaches last observed advertised window edge",
  "tcp.analysis.window_update": "Advertised window changes with same ACK",
  "tcp.analysis.zero_window_probe": "Possible one-byte zero-window probe",
  "tcp.analysis.window_size": "Effective advertised window (only when scale known or SYN)",
  "tcp.analysis.window_scale_known": "Window scale negotiation observed",
  "tcp.analysis.window_scale": "Negotiated scale multiplier",
  "tcp.analysis.ack_unseen": "ACK advances over unobserved sequence space",
  "tcp.analysis.rtt_ambiguous": "RTT suppressed due to retransmission or missing data",
  "tcp.analysis.perf_limited": "Analysis exceeded interval limit",
  "tcp.analysis.direction": "Unified TCP stream direction (0/1)",
};
Object.assign(TCP_PERF_FIELDS, {
  "tcp.analysis.keep_alive": "Possible TCP keep-alive probe",
  "tcp.analysis.keep_alive_ack": "ACK matching observed keep-alive",
  "tcp.analysis.spurious_retransmission":
    "Previously observed payload already cumulatively acknowledged",
  "tcp.analysis.initial_rtt": "Observed complete handshake RTT (s)",
  "tcp.analysis.rto": "Observed interval since previous overlapping send (s), not sender timer",
  "tcp.analysis.rto_frame": "Previous overlapping send frame",
});
Object.assign(BASE_FIELDS, TCP_PERF_FIELDS, {
  "tcp.analysis.reused_ports":
    "New SYN with different initial sequence on previously observed tuple",
});
function tcpPerfStream(s, emit, timeOf = (p) => p.ts) {
  const W = 4294967296,
    limit = 65536,
    st = [0, 1].map(() => ({
      ref: null,
      high: null,
      ack: null,
      seen: [],
      pending: [],
      flight: 0,
      dup: 0,
      win: null,
      edge: null,
      syn: false,
      shift: null,
      packets: 0,
      wire: 0,
      unique: 0,
      acked: 0,
      retrans: 0,
      retransFrames: 0,
      fast: 0,
      dups: 0,
      zero: 0,
      full: 0,
      rtts: 0,
      rttSum: 0,
      rttMin: null,
      rttMax: null,
      peak: 0,
      unseen: 0,
    }));
  let first = Infinity,
    last = -Infinity,
    limited = false,
    handshake = null,
    initialRtt = null;
  const unwrap = (x, ref) => (ref == null ? x : x + Math.round((ref - x) / W) * W);
  const lower = (a, x) => {
    let l = 0,
      h = a.length;
    while (l < h) {
      const m = (l + h) >>> 1;
      if (a[m][1] <= x) {
        l = m + 1;
      } else {
        h = m;
      }
    }
    return l;
  };
  function addSeen(a, lo, hi) {
    let i = lower(a, lo),
      j = i,
      cursor = lo,
      newParts = [];
    while (j < a.length && a[j][0] < hi) {
      const [l, h] = a[j++];
      if (l > cursor) {
        newParts.push([cursor, Math.min(l, hi)]);
      }
      cursor = Math.max(cursor, h);
    }
    if (cursor < hi) {
      newParts.push([cursor, hi]);
    }
    let start = lo,
      end = hi;
    i = lower(a, lo);
    if (i > 0 && a[i - 1][1] === lo) {
      i--;
    }
    j = i;
    while (j < a.length && a[j][0] <= end) {
      start = Math.min(start, a[j][0]);
      end = Math.max(end, a[j][1]);
      j++;
    }
    a.splice(i, j - i, [start, end]);
    return newParts;
  }
  function addPending(a, lo, hi, payload, ts, id) {
    if (hi <= lo) {
      return;
    }
    let i = lower(a.pending, lo);
    a.pending.splice(i, 0, [lo, hi, payload, ts, id, false, ts, id]);
    if (payload) {
      a.flight += hi - lo;
    }
  }
  for (const p of s.packets) {
    const f = p.f,
      dir = streamDirection(s, p),
      a = st[dir],
      b = st[1 - dir],
      fl = f["tcp.flags"] || 0,
      raw = f["tcp.seq"],
      len = f["tcp.len"] || 0,
      win = f["tcp.window_size_value"],
      ts = timeOf(p),
      m = {};
    if (!Number.isFinite(raw)) {
      continue;
    }
    const put = (key, v) => {
      if (v !== undefined && v !== null) {
        m["tcp.analysis." + key] = v;
      }
    };
    if (Number.isFinite(ts)) {
      first = Math.min(first, ts);
      last = Math.max(last, ts);
    }
    a.packets++;
    a.wire += len;
    put("direction", dir);
    if (fl & 2) {
      a.syn = true;
      a.shift = f["tcp.options.wscale.shift"] ?? null;
    }
    if (a.ref === null) {
      a.ref = unwrap(raw, a.ack);
    }
    const seq = unwrap(raw, a.high ?? a.ack ?? a.ref),
      start = seq + (fl & 2 ? 1 : 0),
      end = start + len,
      highBefore = a.high;
    put("seq_relative", seq - a.ref);
    const rawAck = f["tcp.ack"],
      ackOnly = !!(fl & 16) && !(fl & 7),
      validTime = Number.isFinite(ts),
      keep =
        ackOnly &&
        len <= 1 &&
        highBefore !== null &&
        seq === highBefore - 1 &&
        a.ack === highBefore &&
        b.high !== null &&
        rawAck >>> 0 === b.high >>> 0 &&
        a.win > 0;
    const keepAck =
      ackOnly &&
      len === 0 &&
      b.keep &&
      seq === highBefore &&
      rawAck >>> 0 === b.keep.ack >>> 0 &&
      win === b.win &&
      validTime &&
      ts >= b.keep.ts;
    if (keep) {
      put("keep_alive", true);
      a.keep = validTime ? { ack: highBefore, ts } : null;
    } else {
      a.keep = null;
    }
    if (keepAck) {
      put("keep_alive_ack", true);
      b.keep = null;
    }
    if (fl & 2 && !(fl & 16)) {
      if (!handshake && validTime) {
        handshake = { dir, seq, ts };
      } else if (initialRtt === null && handshake) {
        handshake.bad = true;
      }
    } else if (
      (fl & 18) === 18 &&
      handshake &&
      !handshake.bad &&
      dir !== handshake.dir &&
      rawAck >>> 0 === (handshake.seq + 1) >>> 0
    ) {
      if (handshake.reply !== undefined) {
        handshake.bad = true;
      } else {
        handshake.reply = seq;
      }
    } else if (
      initialRtt === null &&
      handshake &&
      !handshake.bad &&
      handshake.reply !== undefined &&
      dir === handshake.dir &&
      ackOnly &&
      seq === handshake.seq + 1 &&
      rawAck >>> 0 === (handshake.reply + 1) >>> 0 &&
      validTime &&
      ts >= handshake.ts
    ) {
      initialRtt = ts - handshake.ts;
    }
    if (initialRtt !== null) {
      put("initial_rtt", initialRtt);
    }
    // ACKs are cumulative; measure only captured bytes and fully acknowledged unambiguous segments.
    if (fl & 16 && Number.isFinite(f["tcp.ack"])) {
      const ack = unwrap(f["tcp.ack"], b.high ?? b.ack ?? b.ref),
        old = b.ack,
        advance = old === null || ack > old,
        priorFlight = b.flight;
      if (b.ref !== null) {
        put("ack_relative", ack - b.ref);
      }
      if (advance) {
        let covered = 0,
          acked = 0,
          candidate = null,
          ambiguous = false,
          i = 0;
        const from = old ?? b.ref;
        while (i < b.pending.length && b.pending[i][0] < ack) {
          const r = b.pending[i],
            cut = Math.min(ack, r[1]) - r[0];
          covered += cut;
          if (r[2]) {
            acked += cut;
            b.flight -= cut;
          }
          if (r[5]) {
            ambiguous = true;
          }
          if (r[1] <= ack) {
            candidate = r;
            i++;
          } else {
            r[0] = ack;
            break;
          }
        }
        if (i) {
          b.pending.splice(0, i);
        }
        b.ack = ack;
        b.dup = 0;
        b.acked += acked;
        put("acked_bytes", acked);
        const unseen = from !== null && ack > from && covered < ack - from;
        if (unseen) {
          put("ack_unseen", true);
          b.unseen++;
        }
        if (ambiguous || unseen) {
          put("rtt_ambiguous", true);
        } else if (
          candidate &&
          Number.isFinite(ts) &&
          Number.isFinite(candidate[3]) &&
          ts >= candidate[3]
        ) {
          const ms = (ts - candidate[3]) * 1000;
          put("rtt_ms", ms);
          put("ack_rtt", ms / 1000);
          put("acks_frame", candidate[4]);
          b.rtts++;
          b.rttSum += ms;
          b.rttMin = b.rttMin === null ? ms : Math.min(b.rttMin, ms);
          b.rttMax = b.rttMax === null ? ms : Math.max(b.rttMax, ms);
        }
      } else if (ack === old) {
        if (!keepAck && !len && !(fl & 7) && win > 0 && priorFlight > 0 && win === b.win) {
          b.dup++;
          a.dups++;
          put("duplicate_ack_count", b.dup);
        } else {
          b.dup = 0;
          if (win !== b.win && Number.isFinite(win)) {
            put("window_update", true);
          }
        }
      }
      const left = f["tcp.options.sack.left"],
        right = f["tcp.options.sack.right"];
      if (
        Array.isArray(left) &&
        Array.isArray(right) &&
        left.length === right.length &&
        old !== null &&
        ack >= old
      ) {
        const ranges = [];
        for (let j = 0; j < left.length; j++) {
          let lo = unwrap(left[j], ack),
            hi = unwrap(right[j], lo);
          if (hi > lo && lo >= ack && hi <= b.high) {
            ranges.push([lo, hi]);
          }
        }
        ranges.sort((a, b) => a[0] - b[0]);
        const merged = [];
        for (const r of ranges) {
          const q = merged.at(-1);
          if (q && q[1] >= r[0]) {
            q[1] = Math.max(q[1], r[1]);
          } else {
            merged.push(r);
          }
        }
        let covered = 0;
        for (const [lo, hi] of merged) {
          for (let j = lower(b.pending, lo); j < b.pending.length && b.pending[j][0] < hi; j++) {
            const r = b.pending[j];
            if (r[2]) {
              covered += Math.max(0, Math.min(hi, r[1]) - Math.max(lo, r[0]));
            }
          }
        }
        put("sack_covered_bytes", covered);
        put("peer_unsacked_bytes", Math.max(0, b.flight - covered));
      }
      if (old === null || ack >= old) {
        b.win = win;
        const known = a.syn && b.syn,
          mult = known && a.shift !== null && b.shift !== null ? 2 ** a.shift : 1;
        b.edge =
          Number.isFinite(win) && (known || fl & 2 || win === 0)
            ? ack + win * (fl & 2 ? 1 : mult)
            : null;
      }
    }
    const known = a.syn && b.syn,
      mult = known && a.shift !== null && b.shift !== null ? 2 ** a.shift : 1;
    put("window_scale_known", known);
    if (known) {
      put("window_scale", mult);
    }
    if (Number.isFinite(win) && (fl & 2 || known || win === 0)) {
      put("window_size", win * (fl & 2 ? 1 : mult));
    }
    if (win === 0 && !(fl & 7)) {
      a.zero++;
    }
    if (len && !keep) {
      const novel = addSeen(a.seen, start, end),
        newBytes = novel.reduce((n, r) => n + r[1] - r[0], 0),
        retrans = len - newBytes;
      a.unique += newBytes;
      a.retrans += retrans;
      put("new_bytes", newBytes);
      put("retransmitted_bytes", retrans);
      if (retrans) {
        a.retransFrames++;
        if (newBytes === 0 && a.ack !== null && end <= a.ack) {
          put("spurious_retransmission", true);
        }
        let prior = null;
        for (let i = lower(a.pending, start); i < a.pending.length && a.pending[i][0] < end; i++) {
          const r = a.pending[i];
          r[5] = true;
          if (validTime && Number.isFinite(r[6]) && ts >= r[6] && (!prior || r[6] > prior[0])) {
            prior = [r[6], r[7]];
          }
          r[6] = ts;
          r[7] = p.id;
        }
        if (prior) {
          put("rto", ts - prior[0]);
          put("rto_frame", prior[1]);
        }
        if (a.dup >= 3 && a.ack !== null && start <= a.ack && end > a.ack) {
          put("fast_retransmission", true);
          a.fast++;
        }
      }
      if (a.win === 0 && len === 1 && a.ack !== null && start <= a.ack && end >= a.ack) {
        put("zero_window_probe", true);
      }
      if (newBytes && a.win > 0 && a.edge !== null && end >= a.edge) {
        put("window_full", true);
        a.full++;
      }
      for (const [lo, hi] of novel) {
        addPending(a, Math.max(lo, a.ack ?? lo), hi, true, ts, p.id);
      }
    }
    // SYN/FIN each consume one sequence number; retransmitted control segments invalidate RTT as well.
    for (const [enabled, x] of [
      [fl & 2, seq],
      [fl & 1, end],
    ]) {
      if (enabled) {
        const parts = addSeen(a.seen, x, x + 1);
        if (!parts.length) {
          for (let i = lower(a.pending, x); i < a.pending.length && a.pending[i][0] < x + 1; i++) {
            a.pending[i][5] = true;
          }
        } else if (a.ack === null || x >= a.ack) {
          addPending(a, x, x + 1, false, ts, p.id);
        }
      }
    }
    a.high = Math.max(highBefore ?? seq, end + (fl & 1 ? 1 : 0));
    a.peak = Math.max(a.peak, a.flight);
    put("bytes_in_flight", a.flight);
    put("peer_bytes_in_flight", b.flight);
    if (a.seen.length > limit || a.pending.length > limit || b.pending.length > limit) {
      limited = true;
      put("perf_limited", true);
    }
    emit(p, m);
    if (limited) {
      break;
    }
  }
  return {
    id: s.id,
    file: s.file,
    a: s.a,
    b: s.b,
    first: Number.isFinite(first) ? first : null,
    last: Number.isFinite(last) ? last : null,
    limited,
    dirs: st.map(({ seen, pending, ref, high, ack, edge, dup, win, ...x }) => x),
  };
}
