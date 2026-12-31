// Transport stream index: stable IDs, separate captures, SYN-based TCP incarnations.
Object.assign(BASE_FIELDS, {
  "tcp.stream": "TCP stream ID",
  "udp.stream": "UDP stream ID",
  "tcp.flags.syn": "SYN flag",
  "tcp.flags.ack": "ACK flag",
  "tcp.flags.fin": "FIN flag",
  "tcp.flags.reset": "RST flag",
  "tcp.window_size_value": "TCP advertised window",
  "frame.capture_id": "Capture ID",
});
function streamHeaderTiming(s, p) {
  const k = s.kind,
    f = p.f;
  fieldSet(f, k + ".stream.pnum", s.packets.length + 1);
  if (Number.isFinite(p.ts)) {
    const first = (s.headerFirst ??= p.ts);
    fieldSet(f, k + ".time_relative", p.ts - first);
    fieldSet(f, k + ".time_delta", s.headerLast === undefined ? 0 : p.ts - s.headerLast);
    s.headerLast = p.ts;
  }
  if (k === "tcp") {
    const flags = f["tcp.flags"],
      dir = streamDirection(s, p),
      ws = (s.headerScale ??= [null, null]);
    if (flags & 2) {
      ws[dir] = f["tcp.options.wscale.shift"] ?? -1;
    }
    const raw = f["tcp.window_size_value"];
    if (raw !== undefined) {
      fieldSet(
        f,
        "tcp.window_size",
        raw *
          (flags & 2 || ws[0] === null || ws[1] === null || ws[0] < 0 || ws[1] < 0
            ? 1
            : 2 ** ws[dir])
      );
    }
  }
}
function transportIndex(analysisOnly = false) {
  const active = new Map(),
    flows = new Map();
  let tcp = 0,
    udp = 0,
    last = null;
  return {
    flows,
    clear() {
      active.clear();
      flows.clear();
      tcp = udp = 0;
      last = null;
    },
    add(p) {
      if (!analysisOnly) {
        fieldSet(p.f, "frame.capture_id", p.file);
        if (p.interfaceKey != null) {
          const [section, id] = p.interfaceKey.split(":").map(Number);
          fieldSet(p.f, "frame.section_number", section + 1);
          fieldSet(p.f, "frame.interface_id", id);
          if (p.interfaceName !== undefined) {
            fieldSet(p.f, "frame.interface_name", p.interfaceName);
          }
        }
      }
      const kind = p.f.tcp ? "tcp" : p.f.udp ? "udp" : null;
      if (!kind) {
        return;
      }
      const src = p.src,
        dst = p.dst,
        sp = p.sp,
        dp = p.dp,
        file = p.file,
        iface = analysisOnly ? (p.interfaceKey ?? p.link) : null,
        vlan = analysisOnly ? p.f["vlan.id"] : null;
      if (
        kind === "udp" &&
        last &&
        last.file === file &&
        last.src === src &&
        last.dst === dst &&
        last.sp === sp &&
        last.dp === dp &&
        last.iface === iface &&
        last.vlan === vlan
      ) {
        if (!analysisOnly) {
          fieldSet(p.f, "udp.stream", last.s.id);
          streamHeaderTiming(last.s, p);
        }
        last.s.packets.push(p);
        return last.s;
      }
      const ep = (ip, port) => (ip.includes(":") ? "[" + ip + "]:" + port : ip + ":" + port),
        a = ep(p.src, p.sp),
        b = ep(p.dst, p.dp),
        pair = JSON.stringify([
          p.file,
          kind,
          ...(analysisOnly ? [p.interfaceKey ?? p.link, p.f["vlan.id"]] : []),
          ...[a, b].sort(),
        ]);
      let s = active.get(pair);
      const flags = p.f["tcp.flags"] || 0,
        syn = kind === "tcp" && flags & 2 && !(flags & 16),
        seq = p.f["tcp.seq"];
      if (!s || (syn && (s.closed || s.syn !== seq || s.a !== a))) {
        const reused = !!(s && syn && s.syn !== null && (s.syn !== seq || s.a !== a));
        if (reused && !analysisOnly) {
          fieldSet(p.f, "tcp.analysis.reused_ports", true);
        }
        s = {
          kind,
          id: kind === "tcp" ? tcp++ : udp++,
          file: p.file,
          a,
          b,
          syn: syn ? seq : null,
          closed: false,
          fin: new Set(),
          packets: [],
        };
        active.set(pair, s);
        flows.set(kind + ":" + s.id, s);
      }
      if (kind === "tcp") {
        if (flags & 1) {
          s.fin.add(a);
        }
        if (flags & 4 || s.fin.size === 2) {
          s.closed = true;
        }
      }
      if (!analysisOnly) {
        fieldSet(p.f, kind + ".stream", s.id);
        streamHeaderTiming(s, p);
        if (kind === "tcp") {
          tcpExpert(s, p);
        }
      }
      s.packets.push(p);
      if (kind === "udp") {
        last = { src, dst, sp, dp, file, iface, vlan, s };
      }
      return s;
    },
  };
}
const PS_UNIFIED_STREAM_FIELDS = new Set(["reassembly.tcp.stream", "reassembly.udp.stream"]);
function psUnifiedAppendStart(index, packets, stores, needsTransport, ipGroups, appendOnly) {
  const snap = index.appendSnapshot;
  if (
    !appendOnly ||
    !needsTransport ||
    ipGroups.length ||
    !snap ||
    snap.packets !== packets ||
    snap.stores !== stores ||
    snap.count > packets.length
  ) {
    return null;
  }
  if (snap.count && (packets[0] !== snap.first || packets[snap.count - 1] !== snap.last)) {
    return null;
  }
  return snap.count;
}
function psUnifiedAppendCommit(index, packets, stores, needsTransport, ipGroups) {
  index.appendSnapshot =
    needsTransport && !ipGroups.length
      ? {
          packets,
          stores,
          count: packets.length,
          first: packets[0],
          last: packets.at(-1),
        }
      : null;
}
function psUnifiedAppendPacket(index, p, stores, keys, columns) {
  const flow = index.add(p);
  if (!flow) {
    return;
  }
  const key = "reassembly." + flow.kind + ".stream";
  let col = columns.get(key);
  if (!col) {
    col = stores.fields.ensure(key, flow.id);
    columns.set(key, col);
    keys.add(key);
  }
  col.set(p.id - 1, flow.id);
}
function psSelectionRecordId(frame, message, sdu) {
  return message
    ? psMessageRecordId(message.id) + (sdu == null ? "" : "_sdu_" + sdu)
    : frame
      ? sdu == null
        ? frame
        : psSduRecordId(frame, sdu)
      : null;
}
function psFrameRowVisible(view, typed, id) {
  return view.some((p) => p.id === id) && (!typed || !typed.has(id) || typed.get(id).includes(id));
}
function psMessageRecordId(id) {
  return "msg_" + id;
}
function psMessageId(recid) {
  const m = /^msg_([1-9]\d*)(?:_sdu_\d+)?$/.exec(String(recid));
  return m && Number.isSafeInteger(Number(m[1])) ? Number(m[1]) : null;
}
function psSduIndex(recid) {
  const m = /_sdu_(\d+)$/.exec(String(recid));
  return m ? Number(m[1]) : null;
}
// Rebuilds assign fresh message IDs. Rebind only an unambiguous immutable message;
// never use ID alone (an earlier gap can change every subsequent ID).
function psRebindLiveMessage(previous, rows) {
  if (!previous || !psIsApplicationMessage(previous)) {
    return null;
  }
  let found = null;
  for (const r of rows) {
    if (
      r.kind !== previous.kind ||
      r.protocol !== previous.protocol ||
      r.frame !== previous.frame ||
      r.dir !== previous.dir ||
      r.length !== previous.length ||
      r.uaRequest !== previous.uaRequest ||
      r.frames.length !== previous.frames.length ||
      !r.frames.every((id, i) => id === previous.frames[i])
    ) {
      continue;
    }
    if (r.appData || previous.appData) {
      if (
        !r.appData ||
        !previous.appData ||
        r.appData.length !== previous.appData.length ||
        !r.appData.every((v, i) => v === previous.appData[i])
      ) {
        continue;
      }
    } else if (
      r.offset !== previous.offset ||
      r.app?.offset !== previous.app?.offset ||
      r.app?.length !== previous.app?.length
    ) {
      continue;
    }
    if (found) {
      return null;
    }
    found = r;
  }
  return found;
}
function psIsApplicationMessage(r) {
  return !!r && (r.kind !== "IP Datagram" || !!r.app);
}
function psMessageBytes(r, data) {
  if (r.kind === "IP Datagram" && r.app) {
    const { offset, length } = r.app;
    if (
      !Number.isSafeInteger(offset) ||
      !Number.isSafeInteger(length) ||
      offset < 0 ||
      length < 0 ||
      offset + length > data.byteLength
    ) {
      throw Error("Invalid reconstructed UDP payload range");
    }
    return data.subarray(offset, offset + length);
  }
  return data;
}
function psMessagePrefix(r) {
  return r.kind === "TCP PDU" ? "pdu." : "reassembled.";
}
function psMessageProtocol(r) {
  if (r.protocol === "S7COMM") {
    return r.fields?.s7comm ? "S7COMM" : r.fields?.cotp ? "COTP" : "TPKT";
  }
  return String(
    r.fields?.["js._columns.protocol"] ??
      r.fields?.["lua._columns.protocol"] ??
      r.app?.protocol ??
      r.protocol ??
      r.kind
  ).replace(/^(?:JS|Lua) /, "");
}
function psMessageInfo(r) {
  return String(
    r.fields?.["js._columns.info"] ??
      r.fields?.["lua._columns.info"] ??
      r.app?.info ??
      r.info ??
      r.kind
  );
}
function psMessageField(r, p, k) {
  if (k === "frame.type") {
    return "pdu";
  }
  if (k === "frame.virtual") {
    return true;
  }
  // Annotation filters on virtual rows refer to that specific message, not sibling PDUs.
  if (
    k === "comment" ||
    k === "frame.plugin_comment" ||
    (typeof k === "string" && k.startsWith("frame.plugin_comment."))
  ) {
    const comments = r.pluginEvents?.comments ?? [],
      own = comments.map((c) => "[" + c.engine + "] " + c.text).join("\n");
    if (k === "comment") {
      return [p.f["frame.comment"], own].filter(Boolean).join("\n") || undefined;
    }
    if (k === "frame.plugin_comment" || k === "frame.plugin_comment.reassembled") {
      return own || undefined;
    }
    return comments.find(
      (c) =>
        c.engine ===
        (k === "frame.plugin_comment.lua"
          ? "Lua"
          : k === "frame.plugin_comment.js"
            ? "JavaScript"
            : null)
    )?.text;
  }
  if (
    k === "expert.plugin" ||
    (typeof k === "string" &&
      (k.startsWith("expert.plugin.") ||
        k.startsWith("expert.reassembly.") ||
        k === "expert.packet.key"))
  ) {
    const events = r.pluginEvents?.experts ?? [];
    if (!events.length) {
      return undefined;
    }
    if (k === "expert.plugin") {
      return true;
    }
    if (k === "expert.reassembly.message") {
      return [r.id];
    }
    if (k === "expert.plugin.key" || k === "expert.reassembly.key") {
      return [...new Set(events.map(psExpertKey))];
    }
    const field = k.slice("expert.plugin.".length);
    if (["severity", "group", "protocol", "message", "engine"].includes(field)) {
      return [...new Set(events.map((e) => e[field]))];
    }
    return undefined;
  }
  if (k === "reassembly.message") {
    return r.id;
  }
  if (k === "reassembly.protocol") {
    return r.protocol;
  }
  if (k === "reassembly.complete") {
    return true;
  }
  if (k === "tcp.reassembled.count") {
    return r.kind === "TCP PDU" ? 1 : undefined;
  }
  if (k === "tcp.reassembled.length") {
    return r.kind === "TCP PDU" ? r.length : undefined;
  }
  if (k === "tcp.reassembled.segments") {
    return r.kind === "TCP PDU" ? r.segments : undefined;
  }
  if (k === "tcp.reassembled.frames") {
    return r.kind === "TCP PDU" ? r.frames : undefined;
  }
  const prefix = psMessagePrefix(r);
  if (typeof k === "string" && (k.startsWith("pdu.") || k.startsWith("reassembled."))) {
    if (k.startsWith("reassembled.ip.") || k.startsWith("reassembled.ipv6.")) {
      return p.f[k];
    }
    return k.startsWith(prefix) ? r.fields?.[k.slice(prefix.length)] : undefined;
  }
  // OPC UA wire chunks and unrelated virtual rows must not inherit decoded service fields from the completion frame.
  if (typeof k === "string" && /^opcua(?:\.|$)/.test(k)) {
    return r.fields?.[k];
  }
  if (
    (r.protocol === "QUIC" || r.protocol === "HTTP/3") &&
    /^(?:quic|http3|tls)(?:\.|$)/.test(k) &&
    !["http3.response_time", "http3.response_in", "http3.response_to"].includes(k)
  ) {
    return r.fields?.[k];
  }
  if (
    r.protocol === "HTTP/2" &&
    /^(?:http2)(?:\.|$)/.test(k) &&
    !["http2.response_time", "http2.response_in", "http2.response_to"].includes(k)
  ) {
    return r.fields?.[k];
  }
  if (
    r.protocol === "TLS" &&
    /^(?:tls)(?:\.|$)/.test(k) &&
    ![
      "tls.handshake.response_time",
      "tls.handshake.response_in",
      "tls.handshake.response_to",
      "tls.decryption.status",
    ].includes(k)
  ) {
    return r.fields?.[k];
  }
  if (
    r.protocol === "S7COMM" &&
    /^(?:s7comm|cotp|tpkt)(?:\.|$)/.test(k) &&
    !["s7comm.response_time", "s7comm.response_in", "s7comm.response_to"].includes(k)
  ) {
    return r.fields?.[k];
  }
  if (r.fields && Object.hasOwn(r.fields, k)) {
    return r.fields[k];
  }
  if (r.transportFields && Object.hasOwn(r.transportFields, k)) {
    return r.transportFields[k];
  }
  if (
    typeof k === "string" &&
    !/^(?:frame|eth|vlan|ip|ipv6|arp|tcp|udp|icmp|icmpv6|data)(?:\.|$)/.test(k) &&
    (p.f["pdu." + k] !== undefined || p.f["reassembled." + k] !== undefined)
  ) {
    return undefined;
  }
  return p.f[k];
}
function psMessageFieldView(r, p) {
  return new Proxy(Object.create(null), {
    get: (_, k) => psMessageField(r, p, k),
  });
}
function psMessageColumnValue(r, p, key, registry, captureName) {
  switch (key) {
    case "@number":
      return "↳ M" + r.id;
    case "@protocol":
      return psMessageProtocol(r);
    case "@length":
      return r.app?.length ?? r.length;
    case "@info":
      return (
        psMessageInfo(r) + " · " + r.frames.length + " frame" + (r.frames.length === 1 ? "" : "s")
      );
    case "@time":
    case "@source":
    case "@destination":
    case "@capture":
    case "frame.time_utc":
    case "frame.time_corrected_utc":
      return columnValue(p, key, registry, captureName, true);
    default:
      return registry.compiled.has(key)
        ? registry.compiled.get(key)(psMessageFieldView(r, p))
        : psRegistryField(psMessageFieldView(r, p), key, registry.known);
  }
}
function psMessageRowsByFrame(messages, enabled = true) {
  if (!enabled || !messages.length) {
    return null;
  }
  const byFrame = new Map();
  for (const r of messages) {
    if (!psIsApplicationMessage(r)) {
      continue;
    }
    let list = byFrame.get(r.frame);
    if (!list) {
      byFrame.set(r.frame, (list = []));
    }
    list.push(r);
  }
  return byFrame.size ? byFrame : null;
}
function psMessageVisible(r, p, fn) {
  return !fn || hasPayloadPlan(fn.plan) || fn(psMessageFieldView(r, p));
}
function streamDirection(s, p) {
  const a = p.src.includes(":") ? "[" + p.src + "]:" + p.sp : p.src + ":" + p.sp;
  return a === s.a ? 0 : 1;
}
