// Analysis-only transport index: original frames, counters and raw offsets remain untouched.
const unifiedTransport = transportIndex(true),
  unifiedRows = [],
  unifiedNotes = [],
  unifiedKeys = new Set(),
  UNIFIED_CAP = 50000,
  UNIFIED_BYTES = 32 * 1024 * 1024;
let unifiedSkipped = 0,
  unifiedEpoch = 0;
function unifiedSet(p, k, v) {
  if (v === undefined || v === null) {
    return;
  }
  unifiedKeys.add(k);
  fieldSet(p.f, k, v);
}
function unifiedAppend(p, k, v) {
  if (v === undefined || v === null) {
    return;
  }
  const old = p.f[k];
  unifiedSet(
    p,
    k,
    old === undefined ? v : [...(Array.isArray(old) ? old : [old]), ...(Array.isArray(v) ? v : [v])]
  );
}
function resetUnified(preserveTransport = false) {
  if (typeof psClearSduCaches === "function") {
    psClearSduCaches();
  }
  unifiedEpoch++;
  for (const r of unifiedRows) {
    if (r.pluginEvents && packets[r.frame - 1]) {
      psClearReconstructedEvents(packets[r.frame - 1].f);
    }
  }
  if (typeof resetIndustrialTiming === "function") {
    resetIndustrialTiming();
  }
  uaIndexedCatalog.clear();
  resetAnomalies();
  resetTRDPAnalysis();
  resetTCPPerf();
  resetTransactions();
  for (const k of unifiedKeys) {
    if (preserveTransport && PS_UNIFIED_STREAM_FIELDS.has(k)) {
      continue;
    }
    packetStores.fields.columns.get(k)?.reset();
    unifiedKeys.delete(k);
  }
  psClearSduCaches();
  unifiedRows.length = unifiedNotes.length = 0;
  unifiedTransport.appendSnapshot = null;
  if (!preserveTransport) {
    unifiedTransport.clear();
  }
  unifiedSkipped = 0;
}
// A complete UDP TRDP PD is already an application PDU. Publish its native
// header and XML values using the same namespace as reconstructed messages.
const TRDP_PD_PDU_HEADERS = [
  "trdp",
  "trdp.comid",
  "trdp.sequence",
  "trdp.version",
  "trdp.msgtype",
  "trdp.dataset_length",
];
const TRDP_PD_PDU_XML = Object.keys(BASE_FIELDS).filter((k) => k.startsWith("trdp.xml."));
function completeTrdpPd(p) {
  const f = p.f,
    n = f["trdp.dataset_length"];
  return (
    f.udp &&
    f.trdp &&
    !f["trdp.md"] &&
    !f["ip.flags.mf"] &&
    !f["ip.frag_offset"] &&
    (!f["ipv6.fragment"] || f["ipv6.fragment.atomic"]) &&
    Number.isInteger(n) &&
    n >= 0 &&
    p.payloadEnd - p.payload >= 40 + n
  );
}
function publishTrdpPdPdu(target, source, keys) {
  if (!completeTrdpPd(source)) {
    return;
  }
  for (const k of keys) {
    const v = source.f[k];
    if (v !== undefined) {
      unifiedSet(target, "pdu." + k, v);
    }
  }
}
async function indexTrdpPdPdus() {
  if (!packetStores.fields.columns.has("trdp")) {
    return;
  }
  const byCom = new Map();
  for (const k of xmlProject.catalog.keys()) {
    const com = Number(k.split(".")[2]?.slice(1));
    if (!byCom.has(com)) {
      byCom.set(com, []);
    }
    byCom.get(com).push(k);
  }
  const common = [...TRDP_PD_PDU_HEADERS, ...TRDP_PD_PDU_XML];
  for (const [com, keys] of byCom) {
    byCom.set(com, common.concat(keys));
  }
  let i = 0;
  for (const p of packets) {
    if (p.f.trdp) {
      publishTrdpPdPdu(p, p, byCom.get(p.f["trdp.comid"]) || common);
    }
    if ((++i & 16383) === 0) {
      await tick();
    }
  }
}
function originalIds(p) {
  return p.fragmentGroup ? p.fragmentGroup.parts.map((x) => x.id) : [p.id];
}
function messageIds(s, ids) {
  const want = new Set(ids);
  return [...new Set(s.packets.filter((p) => want.has(p.id)).flatMap(originalIds))].sort(
    (a, b) => a - b
  );
}
async function readReconstructed(g) {
  return psReadReconstructedIP(g, captures);
}
async function extraDissection(p, buf, allowLua = true) {
  const f = Object.create(null);
  if (p.f.trdp && xmlProject.telegrams.size) {
    for (const x of decodeXmlData(xmlProject, p, buf)) {
      f[x.key] = x.v;
    }
  }
  for (const g of customDecode(customProject, p, buf)) {
    for (const x of g.fields) {
      f[x.key] = x.v;
    }
  }
  const pr = p.f.tcp ? "tcp" : p.f.udp ? "udp" : null,
    ports = luaPorts[pr],
    jr = pr && psJsRoute(jsProject, pr, p.sp, p.dp);
  if (jr && !jr.fragment && (p.luaStage === "pdu") === !!jr.framing) {
    jr.run(
      new DataView(buf, p.off + p.payload, p.payloadEnd - p.payload),
      { ...p, reconstructed: true },
      p.luaStage === "pdu" ? "pdu" : "datagram",
      (k, v) => {
        f[k] = v;
      },
      false,
      false,
      typeof liveLoading !== "undefined" && liveLoading
    );
  }
  if (allowLua && (worker || luaIR) && ports && (ports.includes(p.sp) || ports.includes(p.dp))) {
    try {
      const a = new Uint8Array(buf, p.off + p.payload, p.payloadEnd - p.payload),
        m = {
          id: p.id,
          proto: pr,
          sp: p.sp,
          dp: p.dp,
          src: p.src,
          dst: p.dst,
          ts: p.ts,
          stage: p.luaStage || "datagram",
          reconstructed: true,
          detail: typeof psLuaSduEnabled === "function" && psLuaSduEnabled(),
        };
      const { result } = luaIR
        ? { result: [profiledLuaDecode({ ...m, bytes: a })] }
        : await profiledWasmoonBatch([{ ...m, hex: Array.from(a, (x) => hex2[x]).join("") }]);
      const r = result[0];
      if (r?.error) {
        f["reassembly.lua_error"] = r.error;
      } else {
        if (m.detail && r?.details) {
          const encoded = psEncodeSdus(r.details);
          if (encoded) {
            f[PS_SDU_LUA] = encoded;
          }
        }
        if (r?.experts?.length) {
          f["expert.plugin.raw.lua"] = JSON.stringify(r.experts);
        }
        for (const [k, v] of Object.entries(r?.values || {})) {
          if (["protocol", "info"].includes(k)) {
            f["lua._columns." + k] = v;
          } else if (
            k === "frame.plugin_comment.lua" ||
            (luaFields.has(k) && (!fieldHas(p.f, k) || p.luaStage === "pdu"))
          ) {
            f[k] = v;
          }
        }
      }
    } catch (e) {
      f["reassembly.lua_error"] = e.message;
    }
  }
  return f;
}
function psReconstructedUdpApp(p, extra) {
  if (!p?.f.udp || !extra) {
    return null;
  }
  const fields = Object.create(null),
    decoders = [],
    names = [];
  if (p.f.trdp) {
    for (const [k, v] of [...Object.entries(fieldSnapshot(p.f)), ...Object.entries(extra)]) {
      if (k === "trdp" || k.startsWith("trdp.")) {
        fields[k] = v;
      }
    }
    decoders.push({ engine: "native-trdp" });
    names.push(p.f["trdp.md"] ? "TRDP MD" : "TRDP PD");
  }
  const lua = Object.entries(extra).filter(
    ([k]) => luaFields.has(k) || k.startsWith("lua._columns.")
  );
  if (lua.length) {
    for (const [k, v] of lua) {
      fields[k] = v;
    }
    const route =
      luaIR?.routeInfo.find((r) => r.transport === "udp" && r.port === p.dp) ||
      luaIR?.routeInfo.find((r) => r.transport === "udp" && r.port === p.sp);
    const name = String(
      extra["lua._columns.protocol"] ??
        route?.protocol ??
        lua.find(([k]) => luaFields.has(k))?.[0].split(".")[0] ??
        "Lua"
    );
    names.push(name);
    decoders.push({ engine: "lua", id: route?.protocol });
  }
  const js = psJsRoute(jsProject, "udp", p.sp, p.dp);
  if (js && ["decoded", "no_fields"].includes(extra[js.prefix + ".status"])) {
    for (const [k, v] of Object.entries(extra)) {
      if (k.startsWith(js.prefix + ".") || k.startsWith("js._columns.")) {
        fields[k] = v;
      }
    }
    const name = String(extra["js._columns.protocol"] ?? js.id);
    names.push(name);
    decoders.push({ engine: "js", id: js.id });
  }
  if (!decoders.length) {
    return null;
  }
  return {
    fields,
    decoders,
    protocol: [...new Set(names)].join(" / "),
    info: String(
      extra["lua._columns.info"] ??
        extra["js._columns.info"] ??
        "Reassembled UDP application datagram"
    ),
    offset: p.payload,
    length: p.payloadEnd - p.payload,
  };
}
function publishMessage(row) {
  if (
    typeof PS_SDU_JS !== "undefined" &&
    (row.fields?.[PS_SDU_JS] ||
      row.extra?.[PS_SDU_JS] ||
      row.fields?.[PS_SDU_LUA] ||
      row.extra?.[PS_SDU_LUA])
  ) {
    const data = Object.fromEntries(
      [PS_SDU_JS, PS_SDU_LUA].map((k) => [k, row.fields?.[k] ?? row.extra?.[k]])
    );
    row.sduData = [data[PS_SDU_JS], data[PS_SDU_LUA]].filter((v) => typeof v === "string");
    for (const k of [PS_SDU_JS, PS_SDU_LUA]) {
      if (row.fields) {
        delete row.fields[k];
      }
      if (row.extra) {
        delete row.extra[k];
      }
    }
  }
  if (row.kind === "IP Datagram") {
    const app = psReconstructedUdpApp(row.transport, row.extra);
    if (app) {
      row.app = app;
    }
  }
  row.id = unifiedRows.length + 1;
  unifiedRows.push(row);
  const p = packets[row.frame - 1];
  psPublishReconstructedEvents(row, p.f);
  for (const id of row.frames) {
    unifiedAppend(packets[id - 1], "reassembly.message", row.id);
  }
  unifiedAppend(p, "reassembly.protocol", row.protocol);
  unifiedSet(p, "reassembly.complete", true);
  if (row.kind === "TCP PDU") {
    unifiedSet(p, "tcp.reassembled.count", (p.f["tcp.reassembled.count"] || 0) + 1);
    unifiedAppend(p, "tcp.reassembled.length", row.length);
    unifiedAppend(p, "tcp.reassembled.segments", row.segments);
    unifiedAppend(p, "tcp.reassembled.frames", row.frames);
    for (const [k, v] of Object.entries(row.fields)) {
      unifiedAppend(p, "pdu." + k, v);
    }
  } else {
    const ua = row.kind === "OPC UA Message",
      uaIndex = ua ? p.f["opcua.message_count"] || 0 : 0;
    if (ua) {
      unifiedSet(p, "opcua.message_count", uaIndex + 1);
      uaIndexedCatalog.set("opcua.message_count", "OPC UA messages completed in this frame");
    }
    for (const [k, v] of Object.entries(row.extra || {})) {
      if (ua && (k.startsWith("opcua.parameters.") || k.startsWith("opcua.header."))) {
        const indexed = "opcua.messages[" + uaIndex + "]." + k.slice(6);
        for (const path of uaIndex === 0 ? [k, indexed] : [indexed]) {
          if (uaIndexedCatalog.has(path) || uaIndexedCatalog.size < 8192) {
            uaIndexedCatalog.set(path, "OPC UA structured member");
            unifiedSet(p, path, v);
            unifiedSet(p, "reassembled." + path, v);
          }
        }
        continue;
      }
      if (
        row.kind === "HTTP Body" ||
        row.kind === "WebSocket Message" ||
        row.kind === "OPC UA Message" ||
        row.kind === "S7 Message" ||
        row.kind === "TLS Handshake" ||
        row.kind === "TLS Plaintext" ||
        row.kind === "TLS Alert" ||
        row.protocol === "HTTP/2" ||
        row.protocol === "QUIC" ||
        row.protocol === "HTTP/3"
      ) {
        unifiedAppend(p, "reassembled." + k, v);
      } else {
        unifiedSet(p, "reassembled." + k, v);
      }
      if (
        row.kind === "OPC UA Message" &&
        ![
          "opcua",
          "opcua.message_type",
          "opcua.chunk_type",
          "opcua.secure_channel_id",
          "opcua.token_id",
        ].includes(k)
      ) {
        unifiedAppend(p, k, v);
      }
    }
  }
}
function wasmoonFraming(sp, dp) {
  if (!worker) {
    return null;
  }
  const port = luaPorts.tcp?.includes(dp) ? dp : sp,
    id = wasmoonTcpRoutes.get(port);
  if (!id) {
    return null;
  }
  return {
    type: "js",
    desegment: true,
    asyncProbe: true,
    luaId: id,
    maxCalls: 20000,
    maxProbeBytes: 128 * 1024 * 1024,
    async probe(view, m) {
      const a = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
      let hex = "";
      for (let j = 0; j < a.length; j += 8192) {
        hex += Array.from(a.subarray(j, j + 8192), (b) => hex2[b]).join("");
      }
      const response = await rpc("batch", {
        packets: [
          {
            id: m.id ?? 0,
            proto: "tcp",
            sp: m.sp ?? sp,
            dp: m.dp ?? dp,
            src: m.src,
            dst: m.dst,
            ts: m.ts,
            stage: "pdu",
            probe: true,
            hex,
          },
        ],
      });
      const result = response.result?.[0];
      return result?.error
        ? { error: result.error }
        : (result?.probe ?? {
            error: "Missing Wasmoon desegment probe result",
          });
    },
  };
}
function customFraming(p) {
  const r = psJsRoute(jsProject, "tcp", p.sp, p.dp);
  const lf =
    luaIR?.framing?.(p.sp, p.dp) ||
    (typeof wasmoonFraming === "function" ? wasmoonFraming(p.sp, p.dp) : null);
  if (r?.framing) {
    if (
      lf &&
      (lf.type === "js" ||
        r.framing.type === "js" ||
        ["type", "size", "offset", "bits", "endian", "add"].some((k) => r.framing[k] !== lf[k]))
    ) {
      throw Error("Conflicting Lua/JS TCP framing");
    }
    return r.framing;
  }
  if (lf) {
    return lf;
  }
  const defs = new Set([
      ...(customProject.byPort.get("tcp:" + p.sp) || []),
      ...(customProject.byPort.get("tcp:" + p.dp) || []),
    ]),
    frames = [...defs]
      .filter((d) => d.framing)
      .map((d) => ({ ...d.framing, endian: d.framing.endian ?? d.endian }));
  if (!frames.length) {
    return null;
  }
  const normalized = (f) =>
    JSON.stringify([
      f.type,
      f.size ?? null,
      f.offset ?? null,
      f.bits ?? null,
      f.endian ?? null,
      f.add ?? 0,
    ]);
  if (frames.some((f) => normalized(f) !== normalized(frames[0]))) {
    throw Error("Ambiguous custom TCP framing");
  }
  return frames[0];
}
function unifiedNote(s, dir, text) {
  unifiedSkipped++;
  if (unifiedNotes.length < 500) {
    unifiedNotes.push({ stream: s?.id, dir, text });
  }
  if (s) {
    for (const p of s.packets) {
      if (streamDirection(s, p) === dir) {
        for (const id of originalIds(p)) {
          unifiedSet(packets[id - 1], "reassembly.tcp.status", text);
        }
      }
    }
  }
}

async function indexJsUdpMessages(flow, budget) {
  const getRoute = (sp, dp) => {
    const js = psJsRoute(jsProject, "udp", sp, dp),
      lr = luaIR?.udpFragment?.(sp, dp);
    if (js?.fragment && lr) {
      return { fragment: true, conflict: true };
    }
    if (js?.fragment) {
      return js;
    }
    if (!lr) {
      return null;
    }
    return {
      ...lr,
      run(view, p, stage, put) {
        const r = profiledLuaDecode({
          id: p.id,
          proto: "udp",
          sp: p.sp,
          dp: p.dp,
          src: p.src,
          dst: p.dst,
          ts: p.ts,
          stage,
          reconstructed: true,
          detail: typeof psLuaSduEnabled === "function" && psLuaSduEnabled(),
          bytes: new Uint8Array(view.buffer, view.byteOffset, view.byteLength),
        });
        if (r.error) {
          put("reassembly.lua_error", r.error);
        } else {
          if (r.details) {
            const encoded = psEncodeSdus(r.details);
            if (encoded) {
              put(PS_SDU_LUA, encoded);
            }
          }
          if (r.experts?.length) {
            put("expert.plugin.raw.lua", JSON.stringify(r.experts));
          }
          for (const [k, v] of Object.entries(r.values || {})) {
            if (["protocol", "info"].includes(k)) {
              put("lua._columns." + k, v);
            } else if (k === "frame.plugin_comment.lua" || luaFields.has(k)) {
              put(k, v);
            }
          }
        }
      },
    };
  };
  const first = flow.packets[0];
  if (
    !first ||
    (!getRoute(first.sp, first.dp)?.fragment && !getRoute(first.dp, first.sp)?.fragment)
  ) {
    return;
  }
  const groups = new Map(),
    routeCache = new Map();
  let visited = 0,
    descriptors = 0,
    flowLimited = false;
  const payload = (p) =>
    p.readPayload
      ? p.readPayload()
      : rawBytes(captures[p.file], p.off + p.payload, p.payloadEnd - p.payload);
  const mark = (p, k, v) => {
    for (const id of originalIds(p)) {
      unifiedSet(packets[id - 1], k, v);
    }
  };
  for (const p of flow.packets) {
    const dir = streamDirection(flow, p);
    let route = routeCache.get(dir);
    if (route === undefined) {
      route = getRoute(p.sp, p.dp);
      routeCache.set(dir, route);
    }
    if (!route?.fragment) {
      continue;
    }
    if (route.conflict) {
      mark(p, "udp.reassembly.status", "route_conflict");
      continue;
    }
    try {
      const a = await payload(p),
        m = route.fragment(new DataView(a.buffer, a.byteOffset, a.byteLength), {
          stage: "fragment",
          frame: p.id,
          srcPort: p.sp,
          dstPort: p.dp,
          src: p.src,
          dst: p.dst,
          timestamp: p.ts,
        });
      if (
        !m ||
        (typeof m.id !== "string" && !Number.isSafeInteger(m.id)) ||
        String(m.id).length > 128 ||
        !Number.isSafeInteger(m.offset) ||
        m.offset < 0 ||
        !Number.isSafeInteger(m.dataOffset) ||
        m.dataOffset < 0 ||
        m.dataOffset >= a.length
      ) {
        throw Error("Invalid fragment descriptor");
      }
      mark(p, "udp.reassembly.message_id", String(m.id));
      const key = JSON.stringify([dir, route.id, m.id]);
      let g = groups.get(key);
      if (!g) {
        if (groups.size >= 50000) {
          mark(p, "udp.reassembly.status", "group_limit");
          continue;
        }
        g = { route, dir, id: m.id, parts: [], limited: false };
        groups.set(key, g);
      }
      if (g.parts.length >= 4096) {
        g.limited = true;
        mark(p, "udp.reassembly.status", "fragment_limit");
        continue;
      }
      if (descriptors >= 250000) {
        flowLimited = true;
        mark(p, "udp.reassembly.status", "flow_limit");
        continue;
      }
      descriptors++;
      g.parts.push({ p, offset: m.offset, dataOffset: m.dataOffset });
    } catch (e) {
      if (p.payloadEnd > p.payload) {
        mark(p, "udp.reassembly.status", "invalid_fragment");
        unifiedNote(null, 0, "UDP #" + p.id + ": " + e.message);
      }
    }
    if ((++visited & 1023) === 0) {
      await tick();
    }
  }
  for (const g of groups.values()) {
    let result;
    try {
      result = flowLimited
        ? { status: "flow_limit" }
        : g.limited
          ? { status: "fragment_limit" }
          : await psAssembleUdpMessage(
              g.parts,
              async (x) => (await payload(x.p)).subarray(x.dataOffset),
              g.route.framing
            );
    } catch (e) {
      result = { status: "error" };
      unifiedNote(null, 0, "UDP message " + g.id + ": " + e.message);
    }
    if (result.data) {
      if (
        budget.bytes + result.data.length > 64 * 1024 * 1024 ||
        unifiedRows.length >= UNIFIED_CAP
      ) {
        result = { status: "global_limit" };
      } else {
        budget.bytes += result.data.length;
        const byId = new Map(g.parts.map((x) => [x.p.id, x.p])),
          frames = [...new Set(result.ids.flatMap((id) => originalIds(byId.get(id))))].sort(
            (a, b) => a - b
          ),
          p = byId.get(result.completed),
          fields = Object.create(null),
          a = result.data;
        g.route.run(
          new DataView(a.buffer, a.byteOffset, a.byteLength),
          {
            id: p.id,
            sp: p.sp,
            dp: p.dp,
            src: p.src,
            dst: p.dst,
            ts: p.ts,
            reconstructed: true,
          },
          "message",
          (k, v) => (fields[k] = v),
          false,
          false,
          typeof liveLoading !== "undefined" && liveLoading
        );
        publishMessage({
          kind: "UDP Message",
          protocol: (g.route.framing.luaId ? "Lua " : "JS ") + g.route.id,
          frame: p.id,
          frames,
          length: a.length,
          segments: result.ids.length,
          fields,
          extra: fields,
          appData: a,
          stream: flow,
          dir: g.dir,
          framing: g.route.framing,
          info: "Message " + g.id,
        });
        for (const x of g.parts) {
          mark(x.p, "udp.reassembly.reassembled_in", p.id);
        }
      }
    }
    for (const x of g.parts) {
      mark(x.p, "udp.reassembly.status", result.status);
    }
    if (result.status !== "complete") {
      unifiedNote(null, 0, "UDP message " + g.id + ": " + result.status);
    }
    if ((++visited & 127) === 0) {
      await tick();
    }
  }
}
async function indexSomeipTp() {
  if (!analysisOn("someip")) {
    return;
  }
  if (
    !packetStores.fields.columns.has("someip.tp") &&
    !unifiedRows.some((r) => r.transport?.f["someip.tp"])
  ) {
    return;
  }
  let retained = 0,
    seen = 0;
  const limit = 64 * 1024 * 1024;
  for (const flow of unifiedTransport.flows.values()) {
    if (flow.kind !== "udp") {
      continue;
    }
    const groups = new Map();
    for (const p of flow.packets) {
      if (!p.f["someip.tp"]) {
        continue;
      }
      const f = p.f,
        key = JSON.stringify([
          streamDirection(flow, p),
          f["someip.service_id"],
          f["someip.method_id"],
          f["someip.client_id"],
          f["someip.session_id"],
          f["someip.interface_version"],
          f["someip.message_type"],
          f["someip.return_code"],
        ]);
      if (!groups.has(key)) {
        groups.set(key, []);
      }
      groups.get(key).push(p);
    }
    for (const ps of groups.values()) {
      const frames = [...new Set(ps.flatMap(originalIds))].sort((a, b) => a - b),
        frame = frames.at(-1);
      let state = "Incomplete";
      try {
        if (ps.length > 4096) {
          throw Error("Segment limit");
        }
        const parts = [];
        let size = 0;
        for (const p of ps) {
          const a = p.readPayload
              ? await p.readPayload()
              : await rawBytes(captures[p.file], p.off + p.payload, p.payloadEnd - p.payload),
            n = 8 + new DataView(a.buffer, a.byteOffset, a.byteLength).getUint32(4);
          if (n !== a.length || n < 20) {
            throw Error("Invalid segment length / multiple messages per datagram");
          }
          size += n;
          if (size > 4 * 1024 * 1024 + 81920) {
            throw Error("Size limit");
          }
          parts.push({
            offset: p.f["someip.tp.offset"],
            more: p.f["someip.tp.more"],
            reserved: p.f["someip.tp.reserved"],
            header: a.slice(0, 16),
            data: a.subarray(20),
          });
        }
        const r = assembleSomeipTp(parts);
        state = r.status;
        if (r.data) {
          if (retained + r.data.length > limit || unifiedRows.length >= UNIFIED_CAP) {
            state = "Global size / message limit";
          } else {
            retained += r.data.length;
            const fields = {};
            const p = ps[0];
            nativeApplication(
              r.data,
              new DataView(r.data.buffer),
              p.sp,
              p.dp,
              "UDP",
              (k, v) => (fields[k] = v),
              () => {}
            );
            publishMessage({
              kind: "SOME/IP TP",
              protocol: "SOME/IP",
              frame,
              frames,
              length: r.data.length,
              fields,
              extra: fields,
              tpData: r.data,
              tpFlow: flow,
              tpDir: streamDirection(flow, p),
              tpSource: p,
              info: "Reconstructed SOME/IP message",
            });
            for (const id of frames) {
              unifiedSet(packets[id - 1], "someip.tp.reassembled_in", frame);
            }
          }
        }
      } catch (e) {
        state = e.message;
      }
      for (const id of frames) {
        unifiedSet(packets[id - 1], "someip.tp.status", state);
      }
      if (state !== "Complete") {
        unifiedNote(null, 0, "SOME/IP TP #" + frame + ": " + state);
      }
      if ((++seen & 63) === 0) {
        await tick();
      }
    }
  }
}

function indexH2Rows(s, dirs, idMap, budget, overTLS = false) {
  const result = h2Duplex(dirs);
  if (!result) {
    return false;
  }
  for (const note of result.notes) {
    unifiedNote(s, 0, note);
  }
  for (const d of result.dirs) {
    if (d.notes.length || d.frameNotes.length) {
      unifiedNote(s, d.dir, [...d.frameNotes, ...d.notes].join(" | "));
    }
    for (const row of d.messages) {
      if (unifiedRows.length >= UNIFIED_CAP || budget.bytes + row.data.length > 64 * 1024 * 1024) {
        unifiedNote(s, d.dir, "HTTP/2 storage limit");
        return true;
      }
      const ids = new Set();
      for (const [a, b] of row.ranges) {
        let lo = 0,
          hi = d.ranges.length;
        while (lo < hi) {
          const m = (lo + hi) >>> 1;
          if (d.ranges[m].end <= a) {
            lo = m + 1;
          } else {
            hi = m;
          }
        }
        for (let j = lo; j < d.ranges.length && d.ranges[j].start < b; j++) {
          for (const id of d.ranges[j].ids ?? [d.ranges[j].id]) {
            ids.add(id);
          }
        }
      }
      const frames = [...new Set([...ids].flatMap((id) => originalIds(idMap.get(id))))].sort(
          (a, b) => a - b
        ),
        frame = frames.at(-1);
      if (!frame) {
        continue;
      }
      const fields = { ...row.fields, "http2.over_tls": overTLS };
      if (overTLS) {
        fields["tls.decrypted"] = true;
      }
      budget.bytes += row.data.length;
      publishMessage({
        kind: row.kind,
        protocol: "HTTP/2",
        stream: s,
        dir: d.dir,
        frame,
        frames,
        length: row.data.length,
        fields,
        extra: fields,
        appData: row.data.slice(),
        h2Headers: row.headers,
        info: row.info,
      });
    }
  }
  return true;
}
async function indexHttpDuplex(s, budget, h2Only = false) {
  const dirs = [];
  for (let dir = 0; dir < 2; dir++) {
    const ps = s.packets.filter((p) => streamDirection(s, p) === dir),
      p = ps[0];
    if (!p) {
      return false;
    }
    const size = ps.reduce((a, p) => a + Math.max(0, p.payloadEnd - p.payload), 0);
    if (size > UNIFIED_BYTES) {
      unifiedNote(s, dir, "HTTP direction size limit");
      return;
    }
    const stream = await (typeof liveLoading !== "undefined" && liveLoading
      ? psReadTcpReplay(s, captures, dir)
      : streamParts(s, captures, dir, true));
    if (stream.conflict) {
      unifiedNote(s, dir, "Conflicting TCP overlap");
      return;
    }
    dirs.push({ ...httpStreamBytes(stream), dir, ps, p });
    if (stream.gaps) {
      unifiedNote(s, dir, "HTTP parsing stops at first TCP gap");
    }
  }
  if (
    typeof indexH2Rows === "function" &&
    indexH2Rows(s, dirs, new Map(s.packets.map((p) => [p.id, p])), budget)
  ) {
    return true;
  }
  if (h2Only) {
    unifiedNote(s, 0, "HTTP/2 client preface missing");
    return true;
  }
  let client;
  for (const d of dirs) {
    try {
      if (httpHeader(d.data, 0)?.method) {
        if (client) {
          return;
        }
        client = d;
      }
    } catch {}
  }
  if (!client) {
    return false;
  }
  const server = dirs[1 - client.dir],
    req = httpDirection(client.data),
    res = httpDirection(server.data, req.rows);
  let retained = 0;
  const idMap = new Map(s.packets.map((p) => [p.id, p]));
  const publish = (d, row, ranges, kind, protocol, fields, data, info) => {
    if (
      unifiedRows.length >= UNIFIED_CAP ||
      retained + data.length > 32 * 1024 * 1024 ||
      budget.bytes + data.length > 64 * 1024 * 1024
    ) {
      return false;
    }
    const ids = new Set();
    for (const [a, b] of ranges) {
      let lo = 0,
        hi = d.ranges.length;
      while (lo < hi) {
        const m = (lo + hi) >>> 1;
        if (d.ranges[m].end <= a) {
          lo = m + 1;
        } else {
          hi = m;
        }
      }
      for (let j = lo; j < d.ranges.length && d.ranges[j].start < b; j++) {
        ids.add(d.ranges[j].id);
      }
    }
    const frames = [...new Set([...ids].flatMap((id) => originalIds(idMap.get(id))))].sort(
        (a, b) => a - b
      ),
      frame = frames.at(-1);
    if (!frame) {
      return false;
    }
    retained += data.length;
    budget.bytes += data.length;
    publishMessage({
      kind,
      protocol,
      stream: s,
      dir: d.dir,
      frame,
      frames,
      segments: ids.size,
      length: data.length,
      offset: row?.at,
      fields,
      extra: fields,
      appData: data.slice(),
      info,
    });
    return true;
  };
  for (const [d, parsed] of [
    [client, req],
    [server, res],
  ]) {
    if (parsed.notes.length) {
      unifiedNote(s, d.dir, parsed.notes.join(" | "));
    }
    for (const row of parsed.rows) {
      const bytes = d.data.subarray(row.at, row.end),
        fields = { http: true };
      nativeApplication(
        bytes,
        new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength),
        d.p.sp,
        d.p.dp,
        "TCP",
        (k, v) => (fields[k] = v),
        () => {}
      );
      if (!publish(d, row, [[row.at, row.end]], "TCP PDU", "HTTP", fields, bytes, row.line)) {
        unifiedNote(s, d.dir, "HTTP output limit");
        return;
      }
      if (row.body.length) {
        const f = {
          http: true,
          "http.body.length": row.body.length,
          "http.body.chunked": row.chunked,
          "http.body.content_encoding": httpTokens(row, "content-encoding").join(", "),
          "http.body.transfer_encoding": httpTokens(row, "transfer-encoding")
            .filter((x) => x !== "chunked")
            .join(", "),
        };
        if (
          !publish(
            d,
            row,
            [[row.at, row.end]],
            "HTTP Body",
            "HTTP",
            f,
            row.body,
            "Transfer-decoded body"
          )
        ) {
          unifiedNote(s, d.dir, "HTTP output limit");
          return;
        }
      }
    }
  }
  const r = res.rows.at(-1),
    q = req.rows.at(-1);
  if (r?.status === 101) {
    if (r.request !== q || !(await wsHandshake(q, r))) {
      unifiedNote(s, server.dir, "WebSocket upgrade not verified or extensions unsupported");
      return;
    }
    for (const [d, parsed] of [
      [client, req],
      [server, res],
    ]) {
      const ws = wsMessages(d.data, parsed.at, d === client);
      if (ws.notes.length) {
        unifiedNote(s, d.dir, ws.notes.join(" | "));
      }
      for (const m of ws.out) {
        if (
          !publish(
            d,
            null,
            m.ranges,
            "WebSocket Message",
            "WebSocket",
            m.fields,
            m.data,
            "Opcode " + m.fields["websocket.opcode"]
          )
        ) {
          unifiedNote(s, d.dir, "WebSocket output limit");
          return;
        }
      }
    }
  }
}

async function indexSyslog() {
  status("Syslog · UDP payload decoding …");
  let n = 0,
    last = performance.now();
  for (const p of packets) {
    if (
      p.f.udp &&
      (!decodeAsRoutes || !decodeAsRule("udp", p.sp, p.dp)) &&
      (p.sp === 514 || p.dp === 514) &&
      p.payloadEnd > p.payload
    ) {
      const c = captures[p.file],
        off = p.off + p.payload,
        len = Math.min(p.payloadEnd - p.payload, 16385);
      let a;
      if (c.buf) {
        a = new Uint8Array(c.buf, off, len);
      } else {
        const d = c.reader.cached(off, len) || (await c.reader.data(off, len));
        a = new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
      }
      nativeSyslog(a, (k, v) => unifiedSet(p, k, v));
    }
    if ((++n & 4095) === 0 && performance.now() - last > 24) {
      await tick();
      last = performance.now();
    }
  }
}
let headerChecksumRan = false;
async function indexHeaderChecksums() {
  const on = analysisOn("checksums");
  if (!on && !headerChecksumRan) {
    return;
  }
  status("Header checksum validation …");
  let i = 0;
  for (const p of packets) {
    const f = p.f;
    for (const k of ["ip", "tcp", "udp"]) {
      if (f[k + ".checksum"] !== undefined) {
        fieldSet(f, k + ".checksum.status", k === "udp" && f.ip && f["udp.checksum"] === 0 ? 3 : 2);
      }
    }
    if (on && (f.ip || f.ipv6)) {
      const c = captures[p.file];
      const d = c.buf
        ? new DataView(c.buf, p.off, p.cap)
        : c.reader.cached(p.off, p.cap) || (await c.reader.data(p.off, p.cap));
      for (const [k, v] of Object.entries(
        headerChecksums(p, new Uint8Array(d.buffer, d.byteOffset, d.byteLength))
      )) {
        fieldSet(f, k, v);
      }
    }
    if ((++i & 4095) === 0) {
      await tick();
    }
  }
  headerChecksumRan = on;
  invalidatePostings();
}
function hasTcpFlow() {
  for (const s of unifiedTransport.flows.values()) {
    if (s.kind === "tcp") {
      return true;
    }
  }
  return false;
}
function psTcpBackground() {
  const replay = typeof liveLoading !== "undefined" && liveLoading,
    rulesKey = JSON.stringify(decodeAsRules);
  const n = Math.min(4, psBackgroundCount()),
    stats = {
      workers: 0,
      jobs: 0,
      pdus: 0,
      fallbacks: 0,
      workerMs: 0,
      replayHits: 0,
    },
    groups = [],
    max = Math.max(1, Math.ceil(n / 2));
  let pool = null;
  const iter = unifiedTransport.flows.values();
  if (n > 1 && analysisOn("application") && hasTcpFlow()) {
    try {
      const code =
        $("core").textContent +
        "\nsetDecodeAs(" +
        JSON.stringify(decodeAsRules) +
        ");\n" +
        `const readers=new Map();onmessage=async e=>{try{const t=performance.now(),{s,dir,files,kind,sp,dp,retainStream}=e.data;const captures=[];for(const [id,file] of files){let c=readers.get(id);if(!c){c={reader:new CaptureReader(file,IO_BLOCK,1)};readers.set(id,c);if(readers.size>4)readers.delete(readers.keys().next().value)}captures[id]=c}const stream=await streamParts(s,captures,dir,true);const result=!stream.conflict&&kind?reassembledPDUs(stream,kind,sp,dp):null,transfer=new Set();if(result){for(const p of result.out)transfer.add(p.data.buffer)}if(retainStream||!result&&!stream.conflict){for(const p of stream.parts)if(p.data)transfer.add(p.data.buffer)}postMessage({stream:!retainStream&&(result||stream.conflict)?{conflict:stream.conflict,gaps:stream.gaps}:stream,result,ms:performance.now()-t},[...transfer])}catch(e){postMessage({error:String(e.message||e)})}}`;
      pool = psBackgroundPool(code, n);
      stats.workers = n;
    } catch (e) {
      stats.warning = e.message;
    }
  }
  function group(s) {
    const jobs = new Map();
    if (!pool) {
      return jobs;
    }
    const first = s.packets[0];
    let http = false;
    try {
      http = ["HTTP", "HTTP2"].includes(pduProtocol(first.sp, first.dp)) && !customFraming(first);
    } catch {}
    if (http) {
      return jobs;
    }
    for (let dir = 0; dir < 2; dir++) {
      const ps = s.packets.filter((p) => streamDirection(s, p) === dir),
        p = ps[0];
      if (
        !p ||
        ps.length > 100000 ||
        ps.some((q) => q.readPayload || q.fragmentGroup) ||
        ps.reduce((a, q) => a + Math.max(0, q.payloadEnd - q.payload), 0) > UNIFIED_BYTES
      ) {
        continue;
      }
      let framing;
      try {
        framing = customFraming(p);
      } catch {
        continue;
      }
      const kind =
        framing ||
        pduProtocol(p.sp, p.dp) ||
        (!decodeAsRule("tcp", p.sp, p.dp) && ps.some((q) => q.f.opcua) ? "OPC UA" : "");
      if (!kind) {
        continue;
      }
      const descriptor = replay ? psTcpReplayCache.describe(s, captures, dir, ps) : null,
        tag = !framing ? psTcpNativeTag(kind, p.sp, p.dp, rulesKey) : null,
        hit = descriptor && psTcpReplayCache.getWork(descriptor, tag);
      if (hit) {
        if (tag && !hit.result && !hit.stream.conflict) {
          try {
            hit.result = reassembledPDUs(hit.stream, kind, p.sp, p.dp);
            psTcpReplayCache.set(descriptor, hit.stream, tag, hit.result);
          } catch {
            /* main decode reports framing errors */
          }
        }
        jobs.set(dir, Promise.resolve({ value: hit, cached: true }));
        continue;
      }
      const data = {
        retainStream: !!descriptor,
        s: {
          kind: "tcp",
          a: s.a,
          packets: ps.map((q) => ({
            id: q.id,
            file: q.file,
            off: q.off,
            payload: q.payload,
            payloadEnd: q.payloadEnd,
            src: q.src,
            sp: q.sp,
            f: { "tcp.seq": q.f["tcp.seq"], "tcp.flags": q.f["tcp.flags"] },
          })),
        },
        dir,
        files: [...new Set(ps.map((q) => q.file))].map((id) => [id, captureBlob(captures[id])]),
        kind: typeof kind === "object" && kind.type === "js" ? null : kind,
        sp: p.sp,
        dp: p.dp,
      };
      jobs.set(
        dir,
        pool.run(data).then(
          (value) => {
            if (descriptor) {
              psTcpReplayCache.set(descriptor, value.stream, tag, value.result);
            }
            return { value };
          },
          (error) => ({ error })
        )
      );
    }
    return jobs;
  }
  function fill() {
    if (!pool) {
      return;
    }
    while (groups.length < max) {
      let r;
      do {
        r = iter.next();
      } while (!r.done && r.value.kind !== "tcp");
      if (r.done) {
        return;
      }
      groups.push({ s: r.value, jobs: group(r.value) });
    }
  }
  fill();
  return {
    stats,
    take(s) {
      if (!pool) {
        return new Map();
      }
      const x = groups.shift();
      if (x?.s !== s) {
        stats.warning = "TCP prefetch order mismatch";
        return new Map();
      }
      return x.jobs;
    },
    next() {
      fill();
    },
    async read(s, dir, jobs, kind, sp, dp) {
      const job = jobs.get(dir);
      if (job) {
        const r = await job;
        if (!r.error) {
          if (r.cached) {
            stats.replayHits++;
          } else {
            stats.jobs++;
            stats.workerMs += r.value.ms;
            stats.pdus += r.value.result?.out.length || 0;
          }
          return r.value;
        }
        stats.fallbacks++;
        stats.warning = r.error.message;
      }
      if (replay) {
        return psReadTcpNativeReplay(s, captures, dir, kind, sp, dp, rulesKey);
      }
      return {
        stream: await streamParts(s, captures, dir, true),
        result: null,
      };
    },
    close() {
      pool?.close();
    },
  };
}
function updateLuaPduStatus() {
  const ipDecoded = unifiedRows.filter(
      (r) => r.kind === "IP Datagram" && r.app?.decoders.some((d) => d.engine === "lua")
    ).length,
    ipErrors = unifiedRows.filter(
      (r) => r.kind === "IP Datagram" && r.fields["reassembly.lua_error"]
    ).length,
    el = $("luaStatus");
  if (
    !luaIR?.routeInfo.some((r) => r.framing) &&
    !(typeof wasmoonTcpRoutes !== "undefined" && wasmoonTcpRoutes.size)
  ) {
    if (luaIR || worker) {
      const base = el.textContent.replace(/ · Lua IP datagrams:.*$/, "");
      el.textContent =
        base +
        (ipDecoded || ipErrors
          ? " · Lua IP datagrams: " + ipDecoded + " decoded, " + ipErrors + " errors"
          : "");
    }
    return;
  }
  const base = el.textContent.replace(/ · Lua (?:PDU results|IP datagrams):.*$/, "");
  let count = 0,
    errors = 0,
    decoded = 0,
    first = "";
  for (const row of unifiedRows) {
    if (!["TCP PDU", "UDP Message"].includes(row.kind)) {
      continue;
    }
    const p = row.stream?.packets?.find((p) => streamDirection(row.stream, p) === row.dir);
    if (
      !p ||
      !(row.kind === "TCP PDU"
        ? luaIR?.framing(p.sp, p.dp) ||
          (typeof wasmoonFraming === "function" ? wasmoonFraming(p.sp, p.dp) : null)
        : luaIR?.udpFragment?.(p.sp, p.dp))
    ) {
      continue;
    }
    count++;
    const error = row.fields["reassembly.lua_error"];
    if (error) {
      errors++;
      first ||= String(error);
    } else if (Object.keys(row.fields).some((k) => luaFields.has(k))) {
      decoded++;
    }
  }
  el.textContent =
    base +
    " · Lua PDU results: " +
    decoded +
    "/" +
    count +
    " decoded, " +
    errors +
    " errors" +
    (!analysisOn("application") ? " (Application Reassembly disabled)" : "") +
    (ipDecoded || ipErrors
      ? " · Lua IP datagrams: " + ipDecoded + " decoded, " + ipErrors + " errors"
      : "");
  if (first) {
    showLuaDiagnostics("First Lua PDU error: " + first);
  }
}
let tlsKeyLog = new Map();
async function indexTlsDecryption(s, dirs, budget) {
  if (dirs.length !== 2 || !budget) {
    return 0;
  }
  const client = dirs.find((x) => x.hello.some((m) => m.fields["tls.handshake.type"] === 1)),
    server = dirs.find((x) =>
      x.hello.some(
        (m) =>
          m.fields["tls.handshake.type"] === 2 && !m.fields["tls.handshake.hello_retry_request"]
      )
    );
  if (!client || !server || client === server) {
    return 0;
  }
  const ch = client.hello.find((m) => m.fields["tls.handshake.type"] === 1),
    sh = server.hello.find(
      (m) => m.fields["tls.handshake.type"] === 2 && !m.fields["tls.handshake.hello_retry_request"]
    ),
    random = ch.fields["tls.handshake.random"],
    cipher = sh.fields["tls.handshake.selected_cipher"];
  const version = sh.fields["tls.handshake.negotiated_version"];
  if (![0x0303, 0x0304].includes(version) || !random) {
    return 0;
  }
  let tls12 = null;
  if (version === 0x0303) {
    const secret = tlsKeyLog.get("CLIENT_RANDOM:" + random);
    if (!secret) {
      return 0;
    }
    if (!TLS12_GCM[cipher]) {
      unifiedNote(s, server.dir, "Unsupported TLS 1.2 cipher for decryption");
      return 0;
    }
    try {
      tls12 = await tls12Keys(secret, random, sh.fields["tls.handshake.random"], cipher);
    } catch (e) {
      unifiedNote(s, server.dir, e.message);
      return 0;
    }
  }
  if (
    !tls12 &&
    ![
      "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
      "SERVER_HANDSHAKE_TRAFFIC_SECRET",
      "CLIENT_TRAFFIC_SECRET_0",
      "SERVER_TRAFFIC_SECRET_0",
    ].some((k) => tlsKeyLog.has(k + ":" + random))
  ) {
    return 0;
  }
  if (
    !tls12 &&
    (ch.fields["tls.handshake.early_data"] ||
      server.hello.some((m) => m.fields["tls.handshake.hello_retry_request"]))
  ) {
    unifiedNote(s, client.dir, "TLS early data / HelloRetryRequest decryption not supported");
    return 0;
  }
  if (!tls12 && ![0x1301, 0x1302].includes(cipher)) {
    unifiedNote(s, server.dir, "Unsupported TLS 1.3 cipher for decryption");
    return 0;
  }
  let retained = 0;
  const h2Dirs = [],
    h2Ids = new Map();
  let h2Negotiated = sh.fields["tls.handshake.alpn"] === "h2";
  for (const x of [client, server]) {
    if (retained >= budget) {
      break;
    }
    const role = x === client ? "CLIENT" : "SERVER",
      result = tls12
        ? await tls12DecryptDirection(
            x.rows,
            tls12[role],
            Math.min(16 * 1024 * 1024, budget - retained)
          )
        : await tls13DecryptDirection(
            x.rows,
            tlsKeyLog,
            random,
            cipher,
            role,
            Math.min(16 * 1024 * 1024, budget - retained)
          );
    const h2Parts = [],
      h2Ranges = [];
    let h2Length = 0;
    for (const [id, p] of x.idMap) {
      h2Ids.set(id, p);
    }
    for (const msg of result.out) {
      if (unifiedRows.length >= UNIFIED_CAP || retained + msg.data.length > budget) {
        unifiedNote(s, x.dir, "TLS decrypted message storage limit");
        break;
      }
      const frames = [...new Set(msg.ids.flatMap((id) => originalIds(x.idMap.get(id))))].sort(
          (a, b) => a - b
        ),
        frame = frames.at(-1);
      if (!frame) {
        continue;
      }
      retained += msg.data.length;
      publishMessage({
        kind: msg.kind,
        protocol: "TLS",
        stream: s,
        dir: x.dir,
        frame,
        frames,
        length: msg.data.length,
        fields: msg.fields,
        extra: msg.fields,
        appData: msg.data,
        info: msg.info,
      });
      unifiedSet(packets[frame - 1], "tls.decryption.status", "Authenticated");
      if (
        x === server &&
        msg.fields["tls.handshake.type"] === 8 &&
        msg.fields["tls.handshake.alpn"] === "h2"
      ) {
        h2Negotiated = true;
      }
      if (
        msg.kind === "TLS Plaintext" &&
        msg.fields["tls.decrypted.content_type"] === 23 &&
        msg.data.length
      ) {
        h2Ranges.push({
          start: h2Length,
          end: h2Length + msg.data.length,
          ids: msg.ids,
        });
        h2Parts.push(msg.data);
        h2Length += msg.data.length;
      }
    }
    if (result.notes.length) {
      for (const p of s.packets) {
        if (
          streamDirection(s, p) === x.dir &&
          packets[p.id - 1].f["tls.decryption.status"] !== "Authenticated"
        ) {
          unifiedSet(packets[p.id - 1], "tls.decryption.status", result.notes.join(" | "));
        }
      }
      unifiedNote(s, x.dir, result.notes.join(" | "));
    }
    h2Dirs.push({ dir: x.dir, parts: h2Parts, ranges: h2Ranges });
  }
  if (h2Negotiated && h2Dirs.length === 2 && typeof indexH2Rows === "function") {
    const extraBudget = {
      bytes: 64 * 1024 * 1024 - Math.max(0, budget - retained),
    };
    const start = extraBudget.bytes;
    indexH2Rows(
      s,
      h2Dirs.map((d) => ({ ...d, data: h2Join(d.parts, 32 * 1024 * 1024) })),
      h2Ids,
      extraBudget,
      true
    );
    retained += extraBudget.bytes - start;
  }
  return retained;
}
async function indexQuicFlow(s, budget) {
  if (!budget) {
    return 0;
  }
  const datagrams = [],
    idMap = new Map();
  let total = 0;
  for (const p of s.packets) {
    if (datagrams.length >= 20000) {
      break;
    }
    const len = Math.max(0, p.payloadEnd - p.payload);
    if (total + len > 32 * 1024 * 1024) {
      break;
    }
    if (!len) {
      continue;
    }
    const data = p.readPayload
      ? await p.readPayload()
      : await rawBytes(captures[p.file], p.off + p.payload, len);
    total += data.length;
    datagrams.push({ id: p.id, dir: streamDirection(s, p), data });
    idMap.set(p.id, p);
    if (datagrams.length % 128 === 0) {
      await tick();
    }
  }
  const result = await quicAnalyze(datagrams, tlsKeyLog, budget);
  let retained = 0;
  for (const r of result.rows) {
    if (unifiedRows.length >= UNIFIED_CAP) {
      break;
    }
    if (!r.ids.length) {
      continue;
    }
    const frames = [...new Set(r.ids.flatMap((id) => originalIds(idMap.get(id))))].sort(
        (a, b) => a - b
      ),
      frame = frames.at(-1),
      protocol = r.kind.startsWith("HTTP/3") ? "HTTP/3" : "QUIC",
      fields = { ...r.fields, "quic.connection": s.id };
    publishMessage({
      kind: r.kind,
      protocol,
      stream: s,
      dir: r.dir,
      frame,
      frames,
      length: r.data.length,
      fields,
      extra: fields,
      appData: r.data,
      h3Headers: r.headers,
      h3Positions: r.positions,
      info: r.info,
    });
    retained += r.data.length;
    unifiedSet(packets[frame - 1], "quic.decryption_status", "Authenticated");
  }
  if (result.notes.length) {
    const message = result.notes.join(" | ");
    if (unifiedNotes.length < 500) {
      unifiedNotes.push({ stream: s.id, dir: 0, text: message });
    }
    for (const p of s.packets) {
      if (packets[p.id - 1].f["quic.decryption_status"] !== "Authenticated") {
        unifiedSet(packets[p.id - 1], "quic.decryption_status", message);
      }
    }
  }
  return retained;
}
async function indexUnified({ appendOnly = false } = {}) {
  const scanCaches =
    typeof liveLoading !== "undefined" && liveLoading
      ? [
          psTcpReplayCache,
          psIPReplayCache,
          psUaServiceReplayCache,
          typeof jsProject !== "undefined" ? jsProject.replay : null,
          typeof luaIR !== "undefined" ? luaIR?.replay : null,
          typeof wasmoonReplay !== "undefined" ? wasmoonReplay : null,
        ].filter(Boolean)
      : [];
  for (const c of scanCaches) {
    psReplayScanBegin(c);
  }
  try {
    if (!scanCaches.length) {
      if (typeof jsProject !== "undefined") {
        jsProject.replay?.clear();
      }
      if (typeof luaIR !== "undefined") {
        luaIR?.replay?.clear();
      }
      if (typeof wasmoonReplay !== "undefined") {
        wasmoonReplay?.clear();
      }
    }
    const liveSelected =
      typeof liveLoading !== "undefined" && liveLoading && typeof selectedMessage !== "undefined"
        ? selectedMessage
        : null;
    const timing = {};
    let stage = performance.now();
    const mark = (k) => {
      timing[k] = performance.now() - stage;
      stage = performance.now();
    };
    const enabled = config.analysis,
      needsTransport = ["application", "someip", "tcp", "transactions"].some(analysisOn),
      needsDatagrams = analysisOn("ip") && ipGroups.length > 0,
      appendFrom = psUnifiedAppendStart(
        unifiedTransport,
        packets,
        packetStores,
        needsTransport,
        ipGroups,
        appendOnly
      ),
      appendTransport = appendFrom !== null,
      appendColumns = new Map();
    resetUnified(appendTransport);
    timing.transportWork = {
      mode: appendTransport ? "append" : "full",
      reusedFrames: appendFrom ?? 0,
      scannedFrames: 0,
      addedTransport: 0,
    };
    mark("reset");
    await indexTrdpPdPdus();
    mark("trdpPdus");
    timing.disabled = Object.keys(ANALYSIS_OPTIONS).filter((k) => !analysisOn(k));
    perfStats.analysis = timing;
    if (!packets.length) {
      updateLuaPduStatus();
      return;
    }
    await indexHeaderChecksums();
    mark("checksums");
    if (
      !needsTransport &&
      !needsDatagrams &&
      !analysisOn("trdp") &&
      !analysisOn("anomaly") &&
      !analysisOn("syslog")
    ) {
      virtualDirty = true;
      invalidatePostings();
      refreshRegistry();
      updateLuaPduStatus();
      return;
    }
    status("Unified Reassembly · transport and application messages …");
    const byFrame = new Map(
      ipGroups.filter((g) => g.status === "Complete").map((g) => [g.completed, g])
    );
    let n = 0,
      appRetained = 0;
    const httpBudget = { bytes: 0 },
      udpBudget = { bytes: 0 },
      hasJsUdpFragments =
        analysisOn("application") &&
        ([...jsProject.active.values()].some((r) => r.fragment) ||
          luaIR?.routeInfo.some((r) => r.transport === "udp" && r.fragment));
    if (needsTransport || needsDatagrams) {
      for (const p of needsTransport
        ? appendTransport
          ? packets.slice(appendFrom)
          : packets
        : [...byFrame.keys()].map((id) => packets[id - 1])) {
        timing.transportWork.scannedFrames++;
        const g = byFrame.get(p.id);
        if (g) {
          try {
            const q = await readReconstructed(g),
              x = q.decoded,
              t = {
                ...x,
                ...q.m,
                id: p.id,
                file: p.file,
                interfaceKey: g.parts[0].p.interfaceKey ?? g.parts[0].p.link,
                fragmentGroup: g,
                fragmentDataOffset: q.fragmentDataOffset,
                readPayload: async () => {
                  const z = await readReconstructed(g);
                  return z.a.subarray(z.decoded.payload, z.decoded.payloadEnd);
                },
              };
            if (g.parts[0].p.f["vlan.id"] !== undefined) {
              t.f["vlan.id"] = g.parts[0].p.f["vlan.id"];
            }
            if (needsTransport && (t.f.tcp || t.f.udp)) {
              unifiedTransport.add(t);
              timing.transportWork.addedTransport++;
            }
            const extra = t.f.tcp ? {} : await extraDissection(t, q.a.buffer);
            if (completeTrdpPd(t)) {
              const full = { ...t, f: { ...t.f, ...extra } };
              publishTrdpPdPdu(p, full, [
                ...TRDP_PD_PDU_HEADERS,
                ...TRDP_PD_PDU_XML,
                ...Object.keys(extra).filter((k) => k.startsWith("trdp.data.")),
              ]);
            }
            if (unifiedRows.length < UNIFIED_CAP) {
              publishMessage({
                kind: "IP Datagram",
                protocol: g.protocol,
                frame: p.id,
                frames: originalIds(t),
                length: q.a.length,
                fields: { ...g.decoded, ...extra },
                extra,
                group: g,
                transport: t,
              });
            } else {
              unifiedSkipped++;
            }
          } catch (e) {
            unifiedNote(null, 0, "IP #" + p.id + ": " + e.message);
          }
        } else if (needsTransport && (p.f.tcp || p.f.udp)) {
          if (appendTransport) {
            psUnifiedAppendPacket(unifiedTransport, p, packetStores, unifiedKeys, appendColumns);
          } else {
            unifiedTransport.add(p);
          }
          timing.transportWork.addedTransport++;
        }
        if ((++n & 16383) === 0) {
          await tick();
        }
      }
    }
    mark("transportIndex");
    const tcpBackground = psTcpBackground();
    timing.tcpWorkers = tcpBackground.stats;
    try {
      for (const s of unifiedTransport.flows.values()) {
        s.unified = true;
        if (!appendTransport) {
          const streamKey = "reassembly." + s.kind + ".stream",
            streamCol = packetStores.fields.ensure(streamKey, s.id);
          unifiedKeys.add(streamKey);
          for (const p of s.packets) {
            if (p.fragmentGroup) {
              for (const part of p.fragmentGroup.parts) {
                streamCol.set(part.id - 1, s.id);
              }
            } else {
              streamCol.set(p.id - 1, s.id);
            }
          }
        }
        if (
          s.kind === "udp" &&
          analysisOn("application") &&
          typeof indexQuicFlow === "function" &&
          (s.packets[0]?.sp === 443 || s.packets[0]?.dp === 443) &&
          s.packets.some((p) => p.f.quic)
        ) {
          try {
            appRetained += await indexQuicFlow(s, Math.max(0, 64 * 1024 * 1024 - appRetained));
          } catch (e) {
            if (unifiedNotes.length < 500) {
              unifiedNotes.push({ stream: s.id, dir: 0, text: e.message });
            }
          }
        }
        if (s.kind === "udp" && hasJsUdpFragments) {
          await indexJsUdpMessages(s, udpBudget);
          continue;
        }
        if (s.kind !== "tcp" || !analysisOn("application")) {
          continue;
        }
        const jobs = tcpBackground.take(s);
        tcpBackground.next();
        const first = s.packets[0];
        let httpNative = false;
        try {
          httpNative =
            ["HTTP", "HTTP2"].includes(pduProtocol(first.sp, first.dp)) && !customFraming(first);
        } catch {}
        if (httpNative) {
          try {
            if (
              (await indexHttpDuplex(
                s,
                httpBudget,
                pduProtocol(first.sp, first.dp) === "HTTP2"
              )) !== false
            ) {
              if ((++n & 31) === 0) {
                await tick();
              }
              continue;
            }
          } catch (e) {
            unifiedNote(s, 0, e.message);
            continue;
          }
        }
        const uaState = { policy: null, channels: new Map() },
          tlsDirections = [];
        for (let dir = 0; dir < 2; dir++) {
          const ps = s.packets.filter((p) => streamDirection(s, p) === dir),
            p = ps[0];
          if (!p) {
            continue;
          }
          let framing;
          try {
            framing = customFraming(p);
          } catch (e) {
            unifiedNote(s, dir, e.message);
            continue;
          }
          const kind = framing
            ? framing.jsId
              ? "JS " + framing.jsId
              : framing.luaId
                ? "Lua " + framing.luaId
                : "Custom TCP"
            : pduProtocol(p.sp, p.dp) ||
              (!decodeAsRule("tcp", p.sp, p.dp) && ps.some((q) => q.f.opcua) ? "OPC UA" : "");
          if (!kind) {
            continue;
          }
          if (unifiedRows.length >= UNIFIED_CAP) {
            unifiedNote(s, dir, "Global message limit reached");
            continue;
          }
          const size = ps.reduce((a, p) => a + Math.max(0, p.payloadEnd - p.payload), 0);
          if (size > UNIFIED_BYTES) {
            unifiedNote(s, dir, "32 MiB limit per direction");
            continue;
          }
          try {
            const work = await tcpBackground.read(s, dir, jobs, framing ? null : kind, p.sp, p.dp),
              stream = work.stream;
            if (stream.conflict) {
              unifiedNote(s, dir, "Conflicting TCP overlap");
              continue;
            }
            const idMap = new Map(ps.map((p) => [p.id, p]));
            const result =
              work.result ||
              (framing?.asyncProbe
                ? await reassembledPDUsAsync(stream, framing, p.sp, p.dp, (id) => idMap.get(id))
                : reassembledPDUs(stream, framing || kind, p.sp, p.dp, (id) => idMap.get(id)));
            const s7Assembled = kind === "S7COMM" ? s7CotpMessages(result.out) : null;
            if (result.notes.length) {
              unifiedNote(s, dir, result.notes.join(" | "));
            }
            for (const row of result.out) {
              if (unifiedRows.length >= UNIFIED_CAP) {
                unifiedNote(s, dir, "Global message limit reached");
                break;
              }
              const frames = [...new Set(row.ids.flatMap((id) => originalIds(idMap.get(id))))].sort(
                  (a, b) => a - b
                ),
                frame = frames.at(-1),
                buf = row.data.slice().buffer,
                pp = {
                  id: frame,
                  off: 0,
                  payload: 0,
                  payloadEnd: row.length,
                  sp: p.sp,
                  dp: p.dp,
                  src: p.src,
                  dst: p.dst,
                  ts: packets[frame - 1].ts,
                  luaStage: "pdu",
                  f: {
                    ...row.fields,
                    tcp: true,
                    "tcp.srcport": p.sp,
                    "tcp.dstport": p.dp,
                  },
                };
              const extra = await extraDissection(pp, buf);
              publishMessage({
                kind: "TCP PDU",
                protocol: kind,
                framing,
                stream: s,
                dir,
                frame,
                frames,
                segments: row.ids.length,
                length: row.length,
                offset: row.offset,
                sourceSpans: row.ids.some((id) => idMap.get(id)?.fragmentGroup)
                  ? psPhysicalTcpSpans(row.sourceSpans, idMap)
                  : undefined,
                transportFields: !packets[frame - 1].f.tcp
                  ? {
                      tcp: true,
                      "tcp.srcport": p.sp,
                      "tcp.dstport": p.dp,
                      "tcp.port": [p.sp, p.dp],
                    }
                  : undefined,
                uaRequest:
                  kind === "OPC UA" && row.length >= 24
                    ? new DataView(buf).getUint32(20, true)
                    : undefined,
                fields: { ...row.fields, ...extra },
                info: row.info,
              });
            }
            const assembled =
              s7Assembled ??
              (kind === "TLS"
                ? tlsHandshakeMessages(result.out)
                : kind === "OPC UA"
                  ? uaPlainMessages(
                      result.out,
                      4 * 1024 * 1024,
                      txSettings.uaPlain,
                      uaState,
                      true,
                      typeof liveLoading !== "undefined" && liveLoading
                        ? (body, service) => psUaServiceReplayCache.decode(body, service)
                        : undefined
                    )
                  : null);
            if (kind === "TLS" && typeof tlsKeyLog !== "undefined" && tlsKeyLog.size) {
              tlsDirections.push({
                dir,
                rows: result.out,
                hello: assembled?.out ?? [],
                idMap,
              });
            }
            if (assembled) {
              if (assembled.notes.length) {
                unifiedNote(s, dir, assembled.notes.join(" | "));
              }
              for (const msg of assembled.out) {
                if (
                  unifiedRows.length >= UNIFIED_CAP ||
                  appRetained + msg.data.length > 64 * 1024 * 1024
                ) {
                  unifiedNote(s, dir, "Application message storage limit");
                  break;
                }
                appRetained += msg.data.length;
                const frames = [
                    ...new Set(msg.ids.flatMap((id) => originalIds(idMap.get(id)))),
                  ].sort((a, b) => a - b),
                  frame = frames.at(-1),
                  isTLS = kind === "TLS";
                publishMessage({
                  kind:
                    kind === "S7COMM"
                      ? "S7 Message"
                      : isTLS
                        ? (msg.kind ?? "TLS Handshake")
                        : "OPC UA Message",
                  protocol: kind,
                  stream: s,
                  dir,
                  frame,
                  frames,
                  length: msg.data.length,
                  fields: msg.fields,
                  extra: msg.fields,
                  appData: msg.data,
                  uaDecoded: msg.decoded,
                  uaRequest: msg.request,
                  transportFields: !packets[frame - 1].f.tcp
                    ? {
                        tcp: true,
                        "tcp.srcport": p.sp,
                        "tcp.dstport": p.dp,
                        "tcp.port": [p.sp, p.dp],
                      }
                    : undefined,
                  uaSourceSpans:
                    kind === "OPC UA" ? psPhysicalTcpSpans(msg.sourceSpans, idMap) : undefined,
                  info:
                    kind === "S7COMM"
                      ? msg.info
                      : isTLS
                        ? (msg.info ??
                          msg.fields["tls.handshake.name"] ??
                          "Handshake type " + msg.fields["tls.handshake.type"])
                        : (msg.fields["opcua.message.service_name"] || "Unknown UA service") +
                          " · Request " +
                          msg.request,
                });
              }
            }
          } catch (e) {
            unifiedNote(s, dir, e.message);
          }
        }
        if (tlsDirections.length && typeof indexTlsDecryption === "function") {
          appRetained += await indexTlsDecryption(
            s,
            tlsDirections,
            Math.max(0, 64 * 1024 * 1024 - appRetained)
          );
        }
        if ((++n & 31) === 0) {
          await tick();
        }
      }
    } finally {
      tcpBackground.close();
    }
    mark("applicationReassembly");
    if (analysisOn("syslog")) {
      await indexSyslog();
    }
    mark("syslog");
    if (analysisOn("someip")) {
      await indexSomeipTp();
    }
    mark("someipTp");
    psOrderUnifiedMessages(unifiedRows, packets);
    virtualDirty = true;
    invalidatePostings();
    refreshRegistry();
    mark("registry");
    if (analysisOn("tcp")) {
      await indexTCPPerf();
    }
    mark("tcpPerformance");
    if (analysisOn("transactions")) {
      await indexTransactions();
    }
    mark("transactions");
    if (analysisOn("trdp")) {
      await indexTRDPAnalysis();
    }
    mark("trdpAnalysis");
    if (analysisOn("anomaly")) {
      await indexAnomalies();
    }
    mark("anomaliesAndCorrelation");
    for (const c of scanCaches) {
      psReplayScanEnd(c, true);
    }
    timing.ipDatagramCache = psIPReplayCache.stats();
    timing.tcpReplayCache = psTcpReplayCache.stats();
    timing.uaServiceReplayCache = psUaServiceReplayCache.stats();
    if (!analysisOn("transactions")) {
      psTransactionReplay.clear();
    }
    timing.transactionWork = psTransactionReplay.stats();
    if (typeof jsProject !== "undefined" && jsProject.replay) {
      timing.jsReplayCache = jsProject.replay.stats();
    }
    if (typeof luaIR !== "undefined" && luaIR?.replay) {
      timing.luaReplayCache = luaIR.replay.stats();
    } else if (typeof wasmoonReplay !== "undefined" && wasmoonReplay) {
      timing.luaReplayCache = wasmoonReplay.stats();
    }
    psUnifiedAppendCommit(unifiedTransport, packets, packetStores, needsTransport, ipGroups);
    perfStats.analysis = timing;
    updateLuaPduStatus();
    if (liveSelected && selectedMessage === liveSelected) {
      const replacement = psRebindLiveMessage(liveSelected, unifiedRows);
      if (replacement) {
        selectedMessage = replacement;
      } else if (typeof clearMessageSelection === "function") {
        clearMessageSelection();
      }
    }
  } finally {
    for (const c of scanCaches) {
      psReplayScanEnd(c);
    }
  }
}
let igmpGrid = null,
  igmpRows = [],
  igmpVisible = [],
  igmpSelected = null;
const igmpRecordNames = {
  1: "MODE_IS_INCLUDE",
  2: "MODE_IS_EXCLUDE",
  3: "CHANGE_TO_INCLUDE",
  4: "CHANGE_TO_EXCLUDE",
  5: "ALLOW_NEW_SOURCES",
  6: "BLOCK_OLD_SOURCES",
};
function igmpObservations(ps) {
  const rows = [];
  for (const p of ps) {
    const f = p.f;
    if (!f.igmp) {
      continue;
    }
    const t = f["igmp.type"],
      raw = f["igmp.records"];
    let records = [];
    if (t === 34) {
      for (const x of Array.isArray(raw) ? raw : raw ? [raw] : []) {
        try {
          const r = JSON.parse(x);
          records.push({
            group: r.group,
            kind: igmpRecordNames[r.type] || "Record " + r.type,
            sources: r.sources,
          });
        } catch {}
      }
      if (!records.length) {
        records.push({
          group: "—",
          kind: "Empty / incomplete report",
          sources: [],
        });
      }
    } else {
      records.push({
        group: f["igmp.group"] || "—",
        kind:
          {
            17: "Query",
            18: "IGMPv1 report",
            22: "IGMPv2 report",
            23: "Leave",
          }[t] || "Type " + t,
        sources: [],
      });
    }
    for (const r of records) {
      rows.push({
        recid: rows.length + 1,
        frame: p.id,
        capture: captures[p.file]?.name || "",
        utc: packetUtc(p) || "—",
        reporter: p.src,
        group: r.group,
        kind: r.kind,
        sources: r.sources.join(", "),
        truncated: !!f["igmp.truncated"],
      });
    }
  }
  return rows;
}
function igmpSelect(id) {
  igmpSelected = igmpRows[id - 1];
  if (!igmpSelected) {
    return;
  }
  $("igmpFilter").disabled = false;
  $("igmpDetail").textContent = JSON.stringify(igmpSelected, null, 2);
}
function igmpRender() {
  const q = $("igmpSearch").value.toLowerCase();
  igmpVisible = igmpRows.filter((r) =>
    [r.capture, r.reporter, r.group, r.kind, r.sources].join(" ").toLowerCase().includes(q)
  );
  igmpSelected = null;
  $("igmpFilter").disabled = true;
  $("igmpDetail").textContent = "Select a record.";
  tableRows(
    igmpGrid,
    igmpVisible
      .slice(0, 20000)
      .map((r) =>
        Object.fromEntries(
          Object.entries(r).map(([k, v]) => [k, typeof v === "string" ? escapeHtml(v) : v])
        )
      )
  );
  $("igmpStatus").textContent =
    igmpVisible.length.toLocaleString("en-US") +
    " records · " +
    new Set(igmpVisible.map((r) => r.frame)).size +
    " frames" +
    (igmpVisible.length > 20000 ? " · first 20,000 shown; CSV includes all" : "");
}
function igmpRebuild() {
  igmpRows = igmpObservations($("igmpScope").value === "view" ? view : packets);
  igmpRender();
}
$("igmpOpen").onclick = () => {
  if (busy) {
    return;
  }
  $("igmpDialog").showModal();
  igmpGrid?.destroy();
  igmpGrid = makeTable(
    "ps_igmp",
    "igmpGrid",
    [
      ["frame", "Frame", 75],
      ["utc", "UTC time", 245],
      ["reporter", "Reporter", 130],
      ["group", "Group", 130],
      ["kind", "Observation", 175],
      ["sources", "Source list", 0],
    ],
    (e) => igmpSelect(eventId(e)),
    (e) => igmpSelect(eventId(e))
  );
  igmpRebuild();
};
$("igmpClose").onclick = () => $("igmpDialog").close();
$("igmpDialog").onclose = () => {
  igmpGrid?.destroy();
  igmpGrid = null;
};
$("igmpSearch").oninput = igmpRender;
$("igmpScope").onchange = igmpRebuild;
$("igmpFilter").onclick = () => {
  if (igmpSelected) {
    const id = igmpSelected.frame;
    $("igmpDialog").close();
    analysisFilter("frame.number == " + id);
  }
};
$("igmpCsv").onclick = () => {
  const cols = ["frame", "capture", "utc", "reporter", "group", "kind", "sources", "truncated"];
  const quote = (x) => '"' + String(x ?? "").replace(/"/g, '""') + '"';
  download(
    "multicast-observations.csv",
    [cols.join(","), ...igmpVisible.map((r) => cols.map((k) => quote(r[k])).join(","))].join(
      "\r\n"
    ),
    "text/csv"
  );
};

let unifiedGrid = null,
  unifiedSelection = null;
function unifiedRender() {
  const search = $("unifiedSearch").value.toLowerCase(),
    visible = $("unifiedScope").value === "view" ? new Set(view.map((p) => p.id)) : null;
  const rows = unifiedRows.filter(
    (r) =>
      (!visible || r.frames.some((id) => visible.has(id))) &&
      [
        r.id,
        r.kind,
        r.protocol,
        r.app?.protocol,
        r.frame,
        r.stream?.id,
        r.info,
        r.app?.info,
        ...(r.pluginEvents?.comments.map((c) => c.text) ?? []),
        ...(r.pluginEvents?.experts.map((e) => e.message) ?? []),
      ]
        .join(" ")
        .toLowerCase()
        .includes(search)
  );
  unifiedGrid?.destroy();
  unifiedSelection = null;
  clearUnifiedTree();
  $("unifiedEvents").hidden = true;
  $("unifiedEvents").replaceChildren();
  $("unifiedDetail").textContent = "Select a message";
  for (const k of ["unifiedFilter", "unifiedExport", "unifiedFollow"]) {
    $(k).disabled = true;
  }
  unifiedGrid = makeTable(
    "ps_unified",
    "unifiedGrid",
    [
      ["recid", "Message", 80],
      ["kind", "Type", 110],
      ["protocol", "Protocol", 100],
      ["frame", "Completion frame", 120],
      ["frames", "Frames", 80],
      ["length", "Bytes", 80],
      ["stream", "Stream", 90],
      ["info", "Info", 0],
    ],
    (e) => unifiedSelect(eventId(e)),
    (e) => unifiedSelect(eventId(e))
  );
  tableRows(
    unifiedGrid,
    rows.map((r) => ({
      recid: r.id,
      kind: r.kind,
      protocol: escapeHtml(r.app ? psMessageProtocol(r) : r.protocol),
      frame: r.frame,
      frames: r.frames.length,
      length: r.length,
      stream: r.stream?.id ?? "—",
      info: escapeHtml(r.info || ""),
    }))
  );
  $("unifiedStatus").textContent =
    rows.length +
    " / " +
    unifiedRows.length +
    " messages · " +
    unifiedSkipped +
    " Direction / limit / error notes (details below)";
  $("unifiedNotes").textContent = unifiedNotes
    .map(
      (n) =>
        (n.stream == null ? "" : "TCP " + n.stream + " " + (n.dir ? "B→A" : "A→B") + ": ") + n.text
    )
    .join("\n");
}
let unifiedTreeGeneration = 0;
function clearUnifiedTree() {
  unifiedTreeGeneration++;
  $("unifiedTreePanel").hidden = true;
  $("unifiedTree").replaceChildren();
  $("unifiedTreeBytes").textContent = "";
}
async function unifiedBinary(r) {
  if (r.appData) {
    return r.appData;
  }
  if (r.tpData) {
    return r.tpData;
  }
  if (r.group) {
    return (await readReconstructed(r.group)).a;
  }
  if (!r.stream) {
    throw Error("Message stream unavailable");
  }
  const stream = await streamParts(r.stream, captures, r.dir, true);
  if (stream.conflict) {
    throw Error("TCP overlap conflict");
  }
  if (
    r.kind !== "TCP PDU" ||
    !Number.isSafeInteger(r.offset) ||
    !Number.isSafeInteger(r.length) ||
    r.offset < 0 ||
    r.length < 1 ||
    r.length > 32 * 1024 * 1024
  ) {
    throw Error("Invalid indexed message range");
  }
  const data = new Uint8Array(r.length);
  let at = 0,
    written = 0;
  for (const p of stream.parts) {
    if (p.gap) {
      if (r.protocol !== "OPC UA" || written || r.offset < at) {
        break;
      }
      continue;
    }
    if (!p.data?.length) {
      continue;
    }
    const end = at + p.data.length,
      start = Math.max(at, r.offset),
      stop = Math.min(end, r.offset + r.length);
    if (stop > start) {
      data.set(p.data.subarray(start - at, stop - at), written);
      written += stop - start;
      if (written === r.length) {
        return data;
      }
    }
    at = end;
  }
  throw Error("Indexed message range unavailable (missing stream bytes)");
}
function renderUnifiedTree(items, data, container) {
  items = psDetailArrayGroups(
    psVisibleTree(items).map((x) => ({
      ...x,
      v: x.value,
      rawKey: x.key ?? "",
      key: x.key,
    }))
  );
  const stack = [];
  for (let i = 0; i < items.length; i++) {
    const x = items[i];
    if (x.hidden) {
      continue;
    }
    while (stack.length && stack.at(-1).depth >= x.depth) {
      stack.pop();
    }
    const parent = stack.at(-1)?.element ?? container,
      hasChildren = items[i + 1]?.depth > x.depth;
    const row = document.createElement(hasChildren ? "details" : "div");
    if (hasChildren) {
      row.open = !x.defaultCollapsed;
    }
    row.style.marginLeft = "1em";
    row.dataset.depth = String(x.depth);
    row.dataset.key = x.key ?? "";
    row.dataset.offset = String(x.off);
    row.dataset.length = String(x.len);
    const title = document.createElement(hasChildren ? "summary" : "span");
    const label =
      (x.generated ? "[" + x.text + "]" : (x.displayKey ?? x.text)) +
      (x.value !== null && x.value !== undefined
        ? ": " +
          (psS7ReturnLabel(x.rawKey ?? x.key, x.value) ?? detailPreview(x.value, x.byteValue))
        : "") +
      (x.expert?.severity ? " [" + x.expert.severity + "]" : "");
    title.append(document.createTextNode(label));
    if (x.off >= 0 && x.len > 0) {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = "Bytes " + x.off + "–" + (x.off + x.len - 1);
      b.style.marginLeft = "0.5em";
      b.onclick = (e) => {
        e.preventDefault();
        e.stopPropagation();
        const end = Math.min(x.off + x.len, x.off + 4096);
        $("unifiedTreeBytes").textContent =
          "PDU offset " +
          x.off +
          " · " +
          x.len +
          " bytes\n" +
          Array.from(data.subarray(x.off, end), (v) => v.toString(16).padStart(2, "0")).join(" ") +
          (end < x.off + x.len ? " … (preview limited to 4096 bytes)" : "");
      };
      title.append(b);
    }
    row.append(title);
    parent.append(row);
    if (hasChildren) {
      stack.push({ depth: x.depth, element: row });
    }
  }
}
async function unifiedDetailItems(r, data) {
  if (r.kind === "OPC UA Message") {
    return uaServiceDetailItems(
      data,
      r.fields["opcua.message.security_assumption"],
      config.showOpcuaPasswords === true,
      true
    );
  }
  if (
    r.kind === "TCP PDU" &&
    ["OPC UA", "MODBUS", "MQTT", "SOME/IP", "DNS", "HTTP"].includes(r.protocol)
  ) {
    const p = r.stream?.packets.find((p) => streamDirection(r.stream, p) === r.dir);
    if (!p) {
      return [];
    }
    const items = [],
      group = (text) => items.push({ depth: 0, text, off: -1, len: 0 }),
      put = (key, value, off = -1, len = 0) => {
        if (off !== -2) {
          items.push({ depth: 1, key, text: key, value, off, len });
        }
      };
    nativeApplication(
      data,
      new DataView(data.buffer, data.byteOffset, data.byteLength),
      p.sp,
      p.dp,
      "TCP",
      put,
      group
    );
    // Only attach a service to a single complete chunk if the previously accepted
    // plaintext message has identical bytes, stream direction and original frames.
    if (r.protocol === "OPC UA") {
      const h = uaTcpHeader(data, 0);
      if (h?.chunk === "F" && h.length === data.length && ["MSG", "CLO", "OPN"].includes(h.type)) {
        let head = 16;
        try {
          if (h.type === "OPN") {
            head = uaOpenHeader(data).offset;
          }
        } catch {
          head = data.length;
        }
        const body = head + 8;
        if (body < data.length) {
          const request = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(
              head + 4,
              true
            ),
            candidates = unifiedRows.filter(
              (m) =>
                m.kind === "OPC UA Message" &&
                m.stream === r.stream &&
                m.dir === r.dir &&
                m.uaRequest === request &&
                m.fields["opcua.message.chunks"] === 1 &&
                m.appData?.length === data.length - body &&
                m.frames.length === r.frames.length &&
                m.frames.every((f, i) => f === r.frames[i]) &&
                m.appData.every((v, i) => v === data[body + i])
            );
          if (candidates.length === 1) {
            const m = candidates[0];
            items.push(
              ...uaServiceDetailItems(
                m.appData,
                m.fields["opcua.message.security_assumption"],
                config.showOpcuaPasswords === true,
                true
              ).map((f) => ({ ...f, off: f.off < 0 ? -1 : f.off + body }))
            );
          }
        }
      }
    }
    return items;
  }
  if (r.protocol === "QUIC" || r.protocol === "HTTP/3") {
    const items = [],
      group = (text) => items.push({ depth: 0, text, off: -1, len: 0 }),
      put = (key, value, off = -1, len = 0) =>
        items.push({ depth: 1, key, text: key, value, off, len });
    if (r.kind === "QUIC Packet") {
      quicFrames(data, put, group);
    } else if (r.kind === "QUIC TLS Handshake") {
      tlsHandshakeDecode(data, put, group, true);
    } else if (r.kind === "HTTP/3 Headers" && r.h3Headers) {
      group("Decoded QPACK · compressed representation ranges");
      for (const [i, h] of r.h3Headers.entries()) {
        put("http3.headers[" + i + "].name", h.name, h.off, h.len);
        put("http3.headers[" + i + "].value", h.value, h.off, h.len);
        put("http3.headers[" + i + "].representation", h.mode, h.off, h.len);
      }
    } else if (r.kind === "HTTP/3 Body") {
      group("Reassembled DATA");
      put("http3.body.length", data.length, 0, data.length);
    } else if (r.h3Positions) {
      group("HTTP/3 frame");
      for (const x of r.h3Positions) {
        put(...x);
      }
    }
    return items;
  }
  if (r.protocol === "HTTP/2") {
    const items = [],
      group = (text) => items.push({ depth: 0, text, off: -1, len: 0 }),
      put = (key, value, off = -1, len = 0) =>
        items.push({ depth: 1, key, text: key, value, off, len });
    if (r.kind === "HTTP/2 Frame") {
      h2FrameFields(data, put, group);
    } else if (r.kind === "HTTP/2 Preface") {
      group("HTTP/2 preface");
      put("http2.preface", true, 0, data.length);
    } else if (r.kind === "HTTP/2 Headers") {
      group("Decoded HPACK · ranges are compressed representations");
      for (const [i, h] of (r.h2Headers ?? []).entries()) {
        put("http2.headers[" + i + "].name", h.name, h.off, h.len);
        put("http2.headers[" + i + "].value", h.value, h.off, h.len);
        put("http2.headers[" + i + "].representation", h.mode, h.off, h.len);
      }
    } else if (r.kind === "HTTP/2 Body") {
      group("Reassembled DATA body");
      put("http2.body.length", data.length, 0, data.length);
    }
    return items;
  }

  if (r.protocol === "TLS") {
    const items = [],
      group = (text) => items.push({ depth: 0, text, off: -1, len: 0 }),
      put = (key, value, off = -1, len = 0) =>
        items.push({ depth: 1, key, text: key, value, off, len });
    if (r.kind === "TLS Handshake") {
      tlsHandshakeDecode(data, put, group, !!r.fields["tls.decrypted"]);
    } else if (r.kind === "TCP PDU") {
      nativeTLS(
        data,
        new DataView(data.buffer, data.byteOffset, data.byteLength),
        put,
        group,
        true
      );
    } else if (
      (r.kind === "TLS Alert" ||
        (r.kind === "TLS Plaintext" && r.fields["tls.decrypted.content_type"] === 21)) &&
      data.length === 2
    ) {
      group(r.fields["tls.decrypted"] ? "Authenticated TLS Alert" : "Plaintext TLS Alert");
      put("tls.alert.level", data[0], 0, 1);
      put("tls.alert.description", data[1], 1, 1);
    }
    return items;
  }

  if (r.protocol === "S7COMM" && (r.kind === "TCP PDU" || r.kind === "S7 Message")) {
    const items = [];
    const group = (text) => items.push({ depth: 0, text, off: -1, len: 0 });
    const put = (key, value, off = -1, len = 0) =>
      items.push({ depth: 1, key, text: key, value, off, len });
    if (r.kind === "S7 Message") {
      s7Decode(data, put, group);
    } else {
      nativeS7(
        data,
        new DataView(data.buffer, data.byteOffset, data.byteLength),
        put,
        group,
        !!r.fields.s7comm
      );
    }
    return items;
  }

  if (r.kind === "IP Datagram" && r.app) {
    const p = r.transport,
      m = {
        id: r.frame,
        proto: "udp",
        sp: p.sp,
        dp: p.dp,
        src: p.src,
        dst: p.dst,
        ts: packets[r.frame - 1]?.ts,
        stage: "datagram",
        reconstructed: true,
        bytes: data,
      },
      items = [];
    for (const d of r.app.decoders) {
      if (d.engine === "native-trdp") {
        const dv = new DataView(data.buffer, data.byteOffset, data.byteLength),
          group = (text) => items.push({ depth: 0, text, off: -1, len: 0 }),
          put = (key, value, off = -1, len = 0) =>
            items.push({ depth: 1, key, text: key, value, off, len });
        if (p.f["trdp.md"]) {
          extendedApplication(data, dv, 17225, 17225, "UDP", put, group, "TRDP MD");
        } else if (data.length >= 40) {
          group("TRDP PD");
          for (const [k, o, n] of [
            ["sequence", 0, 4],
            ["version", 4, 2],
            ["msgtype", 6, 2],
            ["comid", 8, 4],
            ["dataset_length", 20, 4],
          ]) {
            put("trdp." + k, n === 2 ? dv.getUint16(o) : dv.getUint32(o), o, n);
          }
        }
        const start = p.f["trdp.md"] ? 116 : 40,
          len = p.f["trdp.dataset_length"];
        if (len > 0 && start + len <= data.length) {
          put(
            "trdp.dataset_bytes",
            infraHex(data.subarray(start, start + Math.min(len, 256))) + (len > 256 ? " …" : ""),
            start,
            len
          );
        }
        if (xmlProject.telegrams.size) {
          group("TRDP XML Dataset");
          for (const x of decodeXmlData(
            xmlProject,
            { ...p, off: 0, payload: 0, payloadEnd: data.length },
            data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength),
            true
          )) {
            put(x.key, x.v, x.off, x.len);
          }
        }
      } else if (d.engine === "lua") {
        items.push(...(await psLuaDetail(m)));
      } else {
        const route = psJsRoute(jsProject, "udp", m.sp, m.dp);
        if (!route || route.id !== d.id) {
          throw Error("JavaScript UDP decoder no longer available");
        }
        let error = "";
        const tree = route.run(
          new DataView(data.buffer, data.byteOffset, data.byteLength),
          m,
          "datagram",
          (k, v) => {
            if (k.endsWith(".error")) {
              error = v;
            }
          },
          true
        );
        if (error) {
          throw Error(error);
        }
        items.push(...(tree || []));
      }
    }
    return items;
  }
  if (!r.framing?.jsId && !r.framing?.luaId) {
    return [];
  }
  const p = r.stream?.packets.find((p) => streamDirection(r.stream, p) === r.dir);
  if (!p) {
    return [];
  }
  const m = {
    id: r.frame,
    sp: p.sp,
    dp: p.dp,
    src: p.src,
    dst: p.dst,
    ts: packets[r.frame - 1]?.ts,
    stage: r.kind === "UDP Message" ? "message" : "pdu",
    reconstructed: true,
  };
  if (r.framing.jsId) {
    const route = psJsRoute(jsProject, r.kind === "UDP Message" ? "udp" : "tcp", m.sp, m.dp);
    let error = "";
    const items = route?.run(
      new DataView(data.buffer, data.byteOffset, data.byteLength),
      m,
      m.stage,
      (k, v) => {
        if (k.endsWith(".error")) {
          error = v;
        }
      },
      true
    );
    if (error) {
      throw Error(error);
    }
    return items || [];
  }
  return psLuaDetail({
    ...m,
    proto: r.kind === "UDP Message" ? "udp" : "tcp",
    bytes: data,
  });
}
async function showUnifiedTree(r) {
  clearUnifiedTree();
  if (
    !r.app &&
    !r.framing?.jsId &&
    !r.framing?.luaId &&
    ![
      "S7COMM",
      "TLS",
      "HTTP/2",
      "QUIC",
      "HTTP/3",
      "OPC UA",
      "MODBUS",
      "MQTT",
      "SOME/IP",
      "DNS",
      "HTTP",
    ].includes(r.protocol)
  ) {
    return;
  }
  const token = unifiedTreeGeneration;
  $("unifiedTreePanel").hidden = false;
  $("unifiedTree").textContent = "Decoding selected PDU …";
  try {
    const data = psMessageBytes(r, await unifiedBinary(r));
    if (token !== unifiedTreeGeneration || unifiedSelection !== r) {
      return;
    }
    const items = await unifiedDetailItems(r, data);
    if (token !== unifiedTreeGeneration || unifiedSelection !== r) {
      return;
    }
    const el = $("unifiedTree");
    el.replaceChildren();
    if (items?.length) {
      renderUnifiedTree(items, data, el);
    } else {
      el.textContent = "No structured detail available for this decoder.";
    }
  } catch (e) {
    if (token === unifiedTreeGeneration && unifiedSelection === r) {
      $("unifiedTree").textContent = "Detail decode: " + e.message;
    }
  }
}

function unifiedSelect(id) {
  const r = unifiedRows.find((x) => x.id === id);
  if (!r) {
    return;
  }
  unifiedSelection = r;
  const panel = $("unifiedEvents");
  panel.replaceChildren();
  panel.hidden = !r.pluginEvents;
  if (r.pluginEvents) {
    panel.append(node("h3", { text: "Plugin comments & expert info" }));
    for (const c of r.pluginEvents.comments) {
      panel.append(node("p", { text: c.engine + ": " + c.text }));
    }
    for (const e of r.pluginEvents.experts) {
      panel.append(
        node(
          "p",
          {},
          node("strong", {
            text: e.severity + " · " + e.group + " · " + e.engine + ": ",
            class: "rc22" + rc85Severity(e.severity),
          }),
          node("span", { text: e.message })
        )
      );
    }
    if (r.pluginEvents.commentProjectionLimited || r.pluginEvents.expertProjectionLimited) {
      panel.append(
        node("p", {
          text: "Frame projection limit reached. Additional events are retained on this message.",
        })
      );
    }
  }
  $("unifiedDetail").textContent = JSON.stringify(
    {
      message: r.id,
      type: r.kind,
      protocol: r.protocol,
      applicationProtocol: r.app?.protocol,
      applicationLength: r.app?.length,
      frame: r.frame,
      frames: r.frames,
      stream: r.stream?.id,
      offset: r.offset,
      length: r.length,
      sourceSpans: r.sourceSpans ?? r.uaSourceSpans,
      decoded: r.uaDecoded,
      pluginEvents: r.pluginEvents,
      fields: r.uaDecoded
        ? Object.fromEntries(
            Object.entries(r.fields).filter(
              ([k]) => !k.startsWith("opcua.header.") && !k.startsWith("opcua.parameters.")
            )
          )
        : r.fields,
    },
    null,
    2
  );
  $("unifiedFilter").disabled = $("unifiedExport").disabled = false;
  $("unifiedFollow").disabled = !r.stream;
  void showUnifiedTree(r);
}
function wipeTlsKeys() {
  for (const v of tlsKeyLog.values()) {
    v.fill(0);
  }
  tlsKeyLog.clear();
}
async function refreshTlsKeys() {
  if (busy) {
    return;
  }
  setBusy(true);
  try {
    selectedMessage = null;
    selected = null;
    $("hex").psBytes = null;
    $("hex").textContent = "";
    setDetailGroups([]);
    await indexUnified();
    if (!(await applyFilter(false, false))) {
      $("filter").value = "";
      await applyFilter(false, false);
    }
    if ($("unifiedDialog").open) {
      unifiedRender();
    }
    $("tlsKeyStatus").textContent = tlsKeyLog.size
      ? tlsKeyLog.size +
        " TLS secrets loaded · " +
        unifiedRows.filter((r) => r.kind === "TLS Plaintext").length +
        " authenticated TLS records · " +
        unifiedRows.filter((r) => r.kind === "QUIC Packet" && r.fields["quic.epoch"] !== "Initial")
          .length +
        " protected QUIC packets"
      : "No keys loaded. Secret-derived rows cleared; public Initial analysis remains.";
  } finally {
    setBusy(false);
  }
}
$("tlsKeyOpen").onclick = () => {
  if (!busy) {
    $("tlsKeyDialog").showModal();
  }
};
$("tlsKeyClose").onclick = () => $("tlsKeyDialog").close();
$("tlsKeyInput").onchange = async () => {
  const f = $("tlsKeyInput").files?.[0];
  $("tlsKeyInput").value = "";
  if (!f || busy) {
    return;
  }
  try {
    if (f.size > 8 * 1024 * 1024) {
      throw Error("Key log exceeds 8 MiB");
    }
    const parsed = tlsKeyLogParse(await f.text());
    if (busy) {
      throw Error("Analysis is busy; retry import");
    }
    if (!parsed.keys.size) {
      throw Error("No supported TLS master or traffic secrets");
    }
    wipeTlsKeys();
    tlsKeyLog = parsed.keys;
    await refreshTlsKeys();
    if (parsed.skipped) {
      $("tlsKeyStatus").textContent += " · " + parsed.skipped + " unsupported lines ignored";
    }
  } catch (e) {
    $("tlsKeyStatus").textContent = "TLS key log: " + e.message;
  }
};
$("tlsKeyClear").onclick = async () => {
  if (busy) {
    return;
  }
  wipeTlsKeys();
  await refreshTlsKeys();
};
$("unifiedOpen").onclick = () => {
  if (!busy) {
    if (!["ip", "application", "someip"].some(analysisOn)) {
      status("Reassembly disabled in Settings → Performance & Storage");
      return;
    }
    $("unifiedDialog").showModal();
    unifiedRender();
  }
};
$("unifiedClose").onclick = () => {
  clearUnifiedTree();
  $("unifiedDialog").close();
  unifiedGrid?.destroy();
  unifiedGrid = null;
};
$("unifiedSearch").oninput = $("unifiedScope").onchange = unifiedRender;
$("unifiedFilter").onclick = () => {
  if (unifiedSelection) {
    $("unifiedDialog").close();
    analysisFilter("reassembly.message == " + unifiedSelection.id);
  }
};
$("unifiedFollow").onclick = () => {
  if (unifiedSelection?.stream) {
    $("unifiedDialog").close();
    followOpen(unifiedSelection.stream);
  }
};
$("unifiedExport").onclick = async () => {
  const r = unifiedSelection;
  if (!r) {
    return;
  }
  try {
    const data = await unifiedBinary(r);
    download("reassembly-" + r.id + ".bin", data, "application/octet-stream");
  } catch (e) {
    $("unifiedStatus").textContent = e.message;
  }
};
