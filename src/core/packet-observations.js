function protocolCounts(ps) {
  const map = new Map();
  for (const p of ps) {
    const f = p.f,
      keys = [
        "frame",
        ...[
          "eth",
          "vlan",
          "hsr",
          "prp",
          "hsr_prp_supervision",
          "stp",
          "lacp",
          "pn_mrp",
          "pn_rt",
          "pn_dcp",
          "ecat",
          "arp",
          "ip",
          "ipv6",
          "tcp",
          "udp",
          "icmp",
          "icmpv6",
          "igmp",
          "mld",
          "lldp",
          "dhcp",
          "dhcpv6",
          "dns",
          "mdns",
          "llmnr",
          "syslog",
          "http",
          "http2",
          "quic",
          "http3",
          "tls",
          "trdp",
          "trdp.md",
          "opcua",
          "someip",
          "someip.sd",
          "mqtt",
          "ptp",
          "mbtcp",
          "modbus",
          "tpkt",
          "cotp",
          "s7comm",
          "snmp",
        ].filter((k) => f[k]),
      ];
    let path = "";
    for (const k of keys) {
      path += (path ? " / " : "") + k;
      let r = map.get(path);
      if (!r) {
        r = { path, key: k, packets: 0, bytes: 0 };
        map.set(path, r);
      }
      r.packets++;
      r.bytes += p.len;
    }
  }
  return [...map.values()];
}
function ioBuckets(ps, start, end, step) {
  const n = Math.min(10000, Math.max(1, Math.ceil((end - start) / step))),
    out = Array.from({ length: n }, (_, i) => ({
      t: start + i * step,
      packets: 0,
      bytes: 0,
      span: Math.min(step, end - start - i * step),
    }));
  for (const p of ps) {
    const t = p.f["frame.time_relative"];
    if (t == null || t < start || t >= end) {
      continue;
    }
    const b = out[Math.floor((t - start) / step)];
    if (b) {
      b.packets++;
      b.bytes += p.len;
    }
  }
  return out;
}

Object.assign(BASE_FIELDS, {
  "frame.bookmarked": "Packet bookmark",
  "expert.plugin": "Plugin expert finding present",
  "expert.plugin.severity": "Plugin expert severity",
  "expert.plugin.group": "Plugin expert group",
  "expert.plugin.protocol": "Plugin expert protocol",
  "expert.plugin.message": "Plugin expert message",
  "expert.plugin.engine": "Plugin expert engine",
  "expert.plugin.key": "Exact plugin expert finding key",
  "expert.packet.key": "Exact physical-frame plugin expert finding key",
  "expert.reassembly.key": "Exact reconstructed-message plugin expert finding key",
  "expert.reassembly.message": "Reconstructed message IDs with plugin findings",
  "frame.plugin_comment.reassembled": "Generated reconstructed-message comments",
  "frame.comment": "Manual or imported packet comment",
  "frame.plugin_comment": "Generated plugin comments",
  "frame.plugin_comment.lua": "Generated Lua comments",
  "frame.plugin_comment.js": "Generated JavaScript comments",
  comment: "Combined manual and generated packet comments",
  "frame.ref_time": "Selected time reference frame",
  "frame.time_reference": "Signed seconds from selected reference frame",
  "frame.time_reference_ms": "Signed milliseconds from selected reference frame",
});
function referenceSeconds(p, r) {
  if (!Number.isFinite(p.ts) || !Number.isFinite(r.ts)) {
    return null;
  }
  if (p === r) {
    return 0;
  }
  const ticks = (x) => {
    if (x.tsSec != null && x.tsScale) {
      return [BigInt(x.tsSec) * BigInt(x.tsScale) + BigInt(x.tsFrac), BigInt(x.tsScale)];
    }
    if (x.tsTicks != null && x.tsResCode != null) {
      const c = x.tsResCode,
        d = c & 128 ? 2n ** BigInt(c & 127) : 10n ** BigInt(c);
      return [BigInt(x.tsTicks) + BigInt(x.tsOffset ?? 0) * d, d];
    }
    return null;
  };
  if (p.tsScale && p.tsScale === r.tsScale) {
    const n = (p.tsSec - r.tsSec) * p.tsScale + p.tsFrac - r.tsFrac;
    if (Number.isSafeInteger(n)) {
      return n / p.tsScale;
    }
  }
  const a = ticks(p),
    b = ticks(r);
  if (a && b) {
    if (a[1] === b[1]) {
      return Number(a[0] - b[0]) / Number(a[1]);
    }
    return Number(a[0] * b[1] - b[0] * a[1]) / Number(a[1] * b[1]);
  }
  return p.ts - r.ts;
}
function packetUtc(p) {
  if (!Number.isFinite(p.ts)) {
    return undefined;
  }
  return annotationIso(p).replace(/\.(\d+)Z$/, (_, f) => "." + f.padEnd(9, "0") + "Z");
}
function annotationIso(p) {
  if (!Number.isFinite(p.ts)) {
    return "—";
  }
  try {
    let ns;
    if (p.tsSec != null && p.tsScale) {
      ns = BigInt(p.tsSec) * 1000000000n + (BigInt(p.tsFrac) * 1000000000n) / BigInt(p.tsScale);
    } else if (p.tsTicks != null && p.tsResCode != null) {
      const c = p.tsResCode,
        d = c & 128 ? 2n ** BigInt(c & 127) : 10n ** BigInt(c);
      ns = BigInt(p.tsOffset ?? 0) * 1000000000n + (BigInt(p.tsTicks) * 1000000000n) / d;
    } else {
      return new Date(p.ts * 1000).toISOString();
    }
    let sec = ns / 1000000000n,
      frac = ns % 1000000000n;
    if (frac < 0n) {
      sec--;
      frac += 1000000000n;
    }
    return new Date(Number(sec) * 1000).toISOString().replace(
      /\.000Z$/,
      "." +
        String(frac)
          .padStart(9, "0")
          .replace(/0{1,6}$/, "") +
        "Z"
    );
  } catch {
    return new Date(p.ts * 1000).toISOString();
  }
}
function psExpertAdd(list, protocol, key, message, group, severity) {
  if (!list || list.length >= 16) {
    return;
  }
  const e = {
    protocol: String(protocol ?? "").slice(0, 128),
    key: String(key ?? "").slice(0, 128),
    message: String(message ?? "").slice(0, 512),
    group:
      String(group ?? "")
        .toUpperCase()
        .slice(0, 64) || "UNSPECIFIED",
    severity:
      String(severity ?? "")
        .toUpperCase()
        .slice(0, 32) || "UNSPECIFIED",
  };
  if (e.severity === "WARNING") {
    e.severity = "WARN";
  }
  if (
    !list.some(
      (x) =>
        x.protocol === e.protocol &&
        x.key === e.key &&
        x.message === e.message &&
        x.group === e.group &&
        x.severity === e.severity
    )
  ) {
    list.push(e);
  }
}
function psExpertRead(f, engine) {
  const raw = f["expert.plugin.raw." + engine];
  if (typeof raw !== "string") {
    return [];
  }
  try {
    const list = JSON.parse(raw);
    return Array.isArray(list) ? list.slice(0, 16) : [];
  } catch {
    return [];
  }
}
function psReconstructedExpertRead(f) {
  const raw = f["expert.plugin.raw.reassembled"];
  if (typeof raw !== "string") {
    return [];
  }
  try {
    const a = JSON.parse(raw);
    return Array.isArray(a) ? a.slice(0, 128) : [];
  } catch {
    return [];
  }
}
function psRefreshExpert(f) {
  const physical = psExpertRead(f, "lua")
      .map((e) => ({ ...e, engine: "Lua" }))
      .concat(psExpertRead(f, "js").map((e) => ({ ...e, engine: "JavaScript" }))),
    reconstructed = psReconstructedExpertRead(f),
    a = physical.concat(reconstructed);
  for (const k of ["severity", "group", "protocol", "message", "engine", "key"]) {
    const field = "expert.plugin." + k;
    if (a.length) {
      fieldSet(f, field, [...new Set(a.map((e) => (k === "key" ? psExpertKey(e) : e[k])))]);
    } else {
      fieldDelete(f, field);
    }
  }
  if (a.length) {
    fieldSet(f, "expert.plugin", true);
  } else {
    fieldDelete(f, "expert.plugin");
  }
  for (const [k, list] of [
    ["expert.packet.key", physical],
    ["expert.reassembly.key", reconstructed],
  ]) {
    if (list.length) {
      fieldSet(f, k, [...new Set(list.map(psExpertKey))]);
    } else {
      fieldDelete(f, k);
    }
  }
  if (reconstructed.length) {
    fieldSet(f, "expert.reassembly.message", [...new Set(reconstructed.map((e) => e.messageId))]);
  } else {
    fieldDelete(f, "expert.reassembly.message");
  }
}
function psExpertKey(e) {
  return JSON.stringify([e.engine, e.protocol, e.key, e.group, e.severity, e.message]);
}
function psSetLuaExpert(f, list) {
  if (list?.length) {
    fieldSet(f, "expert.plugin.raw.lua", JSON.stringify(list));
  } else {
    fieldDelete(f, "expert.plugin.raw.lua");
  }
  psRefreshExpert(f);
}
function psRefreshPluginComment(f) {
  const generated = [
    ["Lua", f["frame.plugin_comment.lua"]],
    ["JavaScript", f["frame.plugin_comment.js"]],
    ["Reassembly", f["frame.plugin_comment.reassembled"]],
  ]
    .filter(([, v]) => typeof v === "string" && v.trim())
    .map(([k, v]) => "[" + k + "] " + v)
    .join("\n");
  if (generated) {
    fieldSet(f, "frame.plugin_comment", generated);
  } else {
    fieldDelete(f, "frame.plugin_comment");
  }
  const combined = [f["frame.comment"], generated]
    .filter((v) => typeof v === "string" && v.trim())
    .join("\n");
  if (combined) {
    fieldSet(f, "comment", combined);
  } else {
    fieldDelete(f, "comment");
  }
}
function psSetPluginComment(f, engine, v) {
  const k = "frame.plugin_comment." + engine;
  if (typeof v === "string" && v.trim()) {
    fieldSet(f, k, v);
  } else {
    fieldDelete(f, k);
  }
  psRefreshPluginComment(f);
}
// Generated reconstructed events are owned by the message; frame projection is completion-only.
function psPublishReconstructedEvents(row, f) {
  const hasEvents = (x) =>
    x &&
    (x["frame.plugin_comment.lua"] !== undefined ||
      x["frame.plugin_comment.js"] !== undefined ||
      x["expert.plugin.raw.lua"] !== undefined ||
      x["expert.plugin.raw.js"] !== undefined);
  if (!hasEvents(row.fields) && !hasEvents(row.extra)) {
    return;
  }
  const comments = [],
    experts = [],
    sets = [...new Set([row.fields, row.extra].filter(Boolean))];
  for (const [suffix, engine] of [
    ["lua", "Lua"],
    ["js", "JavaScript"],
  ]) {
    const ck = "frame.plugin_comment." + suffix,
      ek = "expert.plugin.raw." + suffix;
    let comment, raw;
    for (const fields of sets) {
      comment ??= fields[ck];
      raw ??= fields[ek];
      delete fields[ck];
      delete fields[ek];
    }
    if (typeof comment === "string" && comment.trim()) {
      comments.push({ engine, text: comment.slice(0, 4096) });
    }
    if (typeof raw === "string") {
      let a;
      try {
        a = JSON.parse(raw);
      } catch {}
      if (Array.isArray(a)) {
        const list = [];
        for (const e of a.slice(0, 16)) {
          if (e && typeof e === "object") {
            psExpertAdd(list, e.protocol, e.key, e.message, e.group, e.severity);
          }
        }
        for (const e of list) {
          experts.push({ ...e, engine });
        }
      }
    }
  }
  if (!comments.length && !experts.length) {
    return;
  }
  row.pluginEvents = { comments, experts }; // stable for this analysis snapshot
  psProjectReconstructedEvents(row, f);
}
function psProjectReconstructedEvents(row, f) {
  const { comments, experts } = row.pluginEvents;
  delete row.pluginEvents.commentProjectionLimited;
  delete row.pluginEvents.expertProjectionLimited;
  if (comments.length) {
    const prior = f["frame.plugin_comment.reassembled"] || "",
      addition = comments
        .map((e) => "Message #" + row.id + " (" + row.kind + ", " + e.engine + "): " + e.text)
        .join("\n"),
      next = prior ? prior + "\n" + addition : addition;
    if (next.length <= 16384) {
      fieldSet(f, "frame.plugin_comment.reassembled", next);
    } else {
      row.pluginEvents.commentProjectionLimited = true;
    }
    psRefreshPluginComment(f);
  }
  if (experts.length) {
    const prior = psReconstructedExpertRead(f);
    for (const e of experts) {
      if (prior.length >= 128) {
        row.pluginEvents.expertProjectionLimited = true;
        break;
      }
      prior.push({ ...e, messageId: row.id });
    }
    fieldSet(f, "expert.plugin.raw.reassembled", JSON.stringify(prior));
    psRefreshExpert(f);
  }
}
// Decoder traversal is grouped by flow and direction, not capture order. Freeze
// message numbering by completion frame once all publishers have finished.
// IDs are snapshot-local; live selection is rebound using immutable row identity.
function psOrderUnifiedMessages(rows, packets) {
  if (rows.length < 2 || rows.every((r, i) => !i || rows[i - 1].frame <= r.frame)) {
    return;
  }
  const frameIds = new Set(),
    eventFrames = new Set();
  rows.sort((a, b) => a.frame - b.frame || a.id - b.id);
  const ids = new Map();
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    ids.set(r.id, i + 1);
    r.id = i + 1;
    for (const id of r.frames) {
      frameIds.add(id);
    }
    if (r.pluginEvents) {
      eventFrames.add(r.frame);
    }
  }
  for (const frame of frameIds) {
    const f = packets[frame - 1]?.f;
    if (!f) {
      continue;
    }
    const prior = f["reassembly.message"];
    if (prior === undefined) {
      continue;
    }
    const remap = (id) => ids.get(id) ?? id;
    fieldSet(
      f,
      "reassembly.message",
      Array.isArray(prior) ? prior.map(remap).sort((a, b) => a - b) : remap(prior)
    );
  }
  for (const frame of eventFrames) {
    const f = packets[frame - 1]?.f;
    if (f) {
      psClearReconstructedEvents(f);
    }
  }
  for (const r of rows) {
    if (r.pluginEvents && packets[r.frame - 1]) {
      psProjectReconstructedEvents(r, packets[r.frame - 1].f);
    }
  }
}
function psClearReconstructedEvents(f) {
  if (f["frame.plugin_comment.reassembled"] !== undefined) {
    fieldDelete(f, "frame.plugin_comment.reassembled");
    psRefreshPluginComment(f);
  }
  if (f["expert.plugin.raw.reassembled"] !== undefined) {
    fieldDelete(f, "expert.plugin.raw.reassembled");
    psRefreshExpert(f);
  }
}
function packetCommentText(f, v) {
  if (typeof v === "string" && v.trim()) {
    fieldSet(f, "frame.comment", v);
  } else {
    fieldDelete(f, "frame.comment");
  }
  psRefreshPluginComment(f);
}
