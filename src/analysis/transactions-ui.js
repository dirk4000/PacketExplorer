// Keep the historical storage key so existing profiles retain their transaction rules.
const txKey = "packetscope.transaction.v1",
  txRows = [],
  txKeys = new Set();
let txSettings = { timeout: 1000, uaPlain: false, rules: [] };
try {
  const x = JSON.parse(localStorage.getItem(txKey) || "null");
  if (x && Array.isArray(x.rules) && Number.isFinite(x.timeout) && x.timeout > 0) {
    txSettings = x;
  }
} catch {}
let txGrid = null,
  txSelected = null,
  txError = "",
  txVisible = [];
function resetTransactions() {
  for (const k of txKeys) {
    packetStores.fields.columns.get(k)?.reset();
  }
  txKeys.clear();
  txRows.length = 0;
  txError = "";
}
function txAppend(p, k, v) {
  if (!p || v == null) {
    return;
  }
  txKeys.add(k);
  const old = p.f[k];
  fieldSet(p.f, k, old === undefined ? v : [...(Array.isArray(old) ? old : [old]), v]);
}
function txMessages(rules) {
  const out = [],
    ip = new Map(unifiedRows.filter((r) => r.group && r.transport?.f.udp).map((r) => [r.frame, r]));
  for (const s of unifiedTransport.flows.values()) {
    if (s.kind !== "udp") {
      continue;
    }
    for (const p of s.packets) {
      const r = ip.get(p.id),
        f = r ? { ...r.fields, ...r.extra } : p.f;
      if (f["someip.tp"]) {
        continue;
      }
      if (!rules.length && !f.dns && !f.someip && !f.snmp && !f["trdp.md"]) {
        continue;
      }
      out.push({
        file: s.file,
        flow: "udp:" + s.id,
        dir: streamDirection(s, p),
        frame: p.id,
        frames: originalIds(p),
        ts: packets[p.id - 1].ts,
        fields: f,
        sp: p.sp,
        dp: p.dp,
      });
    }
  }
  for (const r of unifiedRows) {
    if (r.kind === "HTTP/3 Headers") {
      const s = r.stream,
        p = s.packets.find((p) => streamDirection(s, p) === r.dir);
      out.push({
        file: s.file,
        flow: "quic:" + s.id,
        dir: r.dir,
        frame: r.frame,
        frames: r.frames,
        ts: packets[r.frame - 1].ts,
        fields: r.fields,
        sp: p.sp,
        dp: p.dp,
      });
      continue;
    }
    if (r.kind === "SOME/IP TP") {
      const s = r.tpFlow,
        p = r.tpSource;
      out.push({
        file: s.file,
        flow: "udp:" + s.id,
        dir: r.tpDir,
        frame: r.frame,
        frames: r.frames,
        ts: packets[r.frame - 1].ts,
        fields: {
          ...r.fields,
          udp: true,
          "udp.srcport": p.sp,
          "udp.dstport": p.dp,
          "ip.src": p.f["ip.src"],
          "ip.dst": p.f["ip.dst"],
        },
        sp: p.sp,
        dp: p.dp,
      });
      continue;
    }
    if (
      r.kind !== "TCP PDU" &&
      r.kind !== "OPC UA Message" &&
      r.kind !== "S7 Message" &&
      r.kind !== "TLS Handshake" &&
      r.kind !== "HTTP/2 Headers"
    ) {
      continue;
    }
    if (r.kind === "TCP PDU" && ["MSG", "OPN", "CLO"].includes(r.fields["opcua.message_type"])) {
      continue;
    }
    const s = r.stream,
      p = s.packets.find((p) => streamDirection(s, p) === r.dir);
    out.push({
      file: s.file,
      flow: "tcp:" + s.id,
      dir: r.dir,
      frame: r.frame,
      frames: r.frames,
      ts: packets[r.frame - 1].ts,
      offset: r.offset,
      fields: {
        ...r.fields,
        tcp: true,
        "tcp.srcport": p.sp,
        "tcp.dstport": p.dp,
        "ip.src": p.f["ip.src"],
        "ip.dst": p.f["ip.dst"],
        "ipv6.src": p.f["ipv6.src"],
        "ipv6.dst": p.f["ipv6.dst"],
      },
      sp: p.sp,
      dp: p.dp,
      uaRequest: r.uaRequest,
    });
  }
  return out.sort(
    (a, b) =>
      a.file - b.file || a.ts - b.ts || a.frame - b.frame || (a.offset ?? 0) - (b.offset ?? 0)
  );
}
function txRuleCatalog() {
  const known = new Map(
    [...registry.known].filter(
      ([k]) =>
        !k.startsWith("transaction.") &&
        k !== "anomaly" &&
        !k.startsWith("anomaly.") &&
        k !== "correlation" &&
        !k.startsWith("correlation.") &&
        !k.startsWith("filter.id.") &&
        !k.startsWith("virtual.") &&
        !k.startsWith("pdu.") &&
        !k.startsWith("reassembled.")
    )
  );
  return known;
}
async function indexTransactions() {
  resetTransactions();
  if (!analysisOn("transactions")) {
    psTransactionReplay.clear();
    return;
  }
  try {
    const rules = transactionRules(txSettings.rules, txRuleCatalog());
    if (
      !rules.length &&
      !unifiedRows.length &&
      !["dns", "someip", "snmp", "trdp.md"].some((k) => packetStores.fields.columns.has(k))
    ) {
      psTransactionReplay.clear("empty");
      return;
    }
    const ends = new Map();
    for (const p of packets) {
      if (Number.isFinite(p.ts)) {
        ends.set(p.file, Math.max(ends.get(p.file) ?? -Infinity, p.ts));
      }
    }
    const messages = txMessages(rules),
      tlsSessions = tlsSessionInfo(unifiedRows);
    for (const r of psTransactionRows(
      messages,
      rules,
      ends,
      txSettings.timeout,
      txSettings.uaPlain,
      typeof liveLoading !== "undefined" && liveLoading
    )) {
      if (r.protocol === "TLS Hello") {
        r.tlsSession = tlsSessions.get((r.request ?? r.response)?.flow);
      }
      txRows.push(r);
      if (r.protocol === "HTTP/3" && r.request && r.response && !r.ambiguous) {
        txAppend(packets[r.request.frame - 1], "http3.response_in", r.response.frame);
        txAppend(packets[r.response.frame - 1], "http3.response_to", r.request.frame);
        txAppend(packets[r.response.frame - 1], "http3.response_time", r.latency / 1000);
      }
      if (r.protocol === "HTTP/2" && r.request && r.response && !r.ambiguous) {
        txAppend(packets[r.request.frame - 1], "http2.response_in", r.response.frame);
        txAppend(packets[r.response.frame - 1], "http2.response_to", r.request.frame);
        txAppend(packets[r.response.frame - 1], "http2.response_time", r.latency / 1000);
      }
      if (r.protocol === "TLS Hello" && r.request && r.response && !r.ambiguous) {
        txAppend(packets[r.request.frame - 1], "tls.handshake.response_in", r.response.frame);
        txAppend(packets[r.response.frame - 1], "tls.handshake.response_to", r.request.frame);
        txAppend(packets[r.response.frame - 1], "tls.handshake.response_time", r.latency / 1000);
      }
      if (r.protocol === "S7comm" && r.request && r.response && !r.ambiguous) {
        txAppend(packets[r.request.frame - 1], "s7comm.response_in", r.response.frame);
        txAppend(packets[r.response.frame - 1], "s7comm.response_to", r.request.frame);
        txAppend(packets[r.response.frame - 1], "s7comm.response_time", r.latency / 1000);
      }
      if (r.protocol === "DNS" && r.request && r.response && !r.ambiguous) {
        txAppend(packets[r.request.frame - 1], "dns.response_in", r.response.frame);
        txAppend(packets[r.response.frame - 1], "dns.response_to", r.request.frame);
        txAppend(packets[r.response.frame - 1], "dns.time", r.latency / 1000);
      }
      for (const [role, m] of [
        ["Request", r.request],
        ["Response", r.response],
      ]) {
        if (m) {
          for (const id of m.frames) {
            const p = packets[id - 1];
            txAppend(p, "transaction.id", r.id);
            txAppend(p, "transaction.role", role);
            txAppend(p, "transaction.protocol", r.protocol);
            txAppend(p, "transaction.status", r.status);
            txAppend(p, "transaction.ambiguous", !!r.ambiguous);
            if (r.multicast) {
              if (p) {
                txKeys.add("transaction.multicast");
                txKeys.add("transaction.reply_count");
                fieldSet(p.f, "transaction.multicast", true);
                fieldSet(p.f, "transaction.reply_count", r.replyCount);
                if (r.replySource) {
                  txAppend(p, "transaction.reply_source", r.replySource);
                }
              }
            }
          }
          const p = packets[m.frame - 1];
          txAppend(p, "transaction.key", r.key);
          txAppend(p, "transaction.request_frame", r.request?.frame);
          txAppend(p, "transaction.response_frame", r.response?.frame);
          txAppend(p, "transaction.timeout", ["Late", "Timeout"].includes(r.status));
          if (role === "Response") {
            txAppend(p, "transaction.response_time", r.latency);
          }
        }
      }
    }
  } catch (e) {
    txError = e.message;
    psTransactionReplay.clear("error");
  }
  virtualDirty = true;
  invalidatePostings();
  refreshRegistry();
}
const txFormat = (n) => (n == null ? "—" : Number(n).toFixed(3));
function s7TxSummary(r) {
  if (r.protocol !== "S7comm") {
    return null;
  }
  const f = r.response?.fields,
    q = r.request?.fields,
    fn = q?.["s7comm.function_name"] ?? f?.["s7comm.function_name"] ?? "—",
    codes = [].concat(f?.["s7comm.return_code"] ?? []),
    header = f && (f["s7comm.error_class"] || f["s7comm.error_code"]),
    result = !f
      ? "—"
      : header
        ? "Header error"
        : f["s7comm.malformed"]
          ? "Malformed"
          : codes.some((c) => c !== 255)
            ? "Item error"
            : codes.length
              ? "Success"
              : f["s7comm.decode_status"] === "Complete"
                ? "Complete"
                : "Acknowledged";
  return {
    service: fn,
    result,
    pduReference: q?.["s7comm.pdu_ref"] ?? f?.["s7comm.pdu_ref"],
    errorClass: f?.["s7comm.error_class"],
    errorCode: f?.["s7comm.error_code"],
    returnCodes: codes,
    db: q?.["s7comm.db"],
    address: q?.["s7comm.address"],
  };
}
function tlsTxSummary(r) {
  if (r.protocol !== "TLS Hello") {
    return null;
  }
  const q = r.request?.fields,
    f = r.response?.fields;
  return {
    serverName: q?.["tls.handshake.extensions_server_name"],
    offeredALPN: q?.["tls.handshake.alpn"],
    selectedALPN: r.tlsSession?.selectedALPN ?? f?.["tls.handshake.alpn"],
    version: f?.["tls.handshake.negotiated_version"],
    cipher: f?.["tls.handshake.selected_cipher_name"],
    helloRetry: !!f?.["tls.handshake.hello_retry_request"],
    session: r.tlsSession,
  };
}
function h2TxSummary(r) {
  if (!["HTTP/2", "HTTP/3"].includes(r.protocol)) {
    return null;
  }
  const k = r.protocol === "HTTP/2" ? "http2." : "http3.",
    q = r.request?.fields,
    f = r.response?.fields;
  return {
    stream: q?.[k + "streamid"] ?? f?.[k + "streamid"],
    method: q?.[k + "headers.method"],
    path: q?.[k + "headers.path"],
    authority: q?.[k + "headers.authority"],
    status: f?.[k + "headers.status"],
    contentType: f?.[k + "headers.content_type"],
  };
}
function txPlain(r) {
  const msg = (m) =>
    m
      ? {
          capture: m.file,
          flow: m.flow,
          direction: m.dir,
          frame: m.frame,
          frames: m.frames,
          time: m.ts,
          offset: m.offset,
        }
      : null;
  return {
    id: r.id,
    protocol: r.protocol,
    key: r.key,
    status: r.status,
    ambiguous: !!r.ambiguous,
    multicast: !!r.multicast,
    replyCount: r.replyCount ?? null,
    replySource: r.replySource ?? null,
    latencyMs: r.latency,
    timeoutMs: r.timeoutMs,
    s7: s7TxSummary(r) ?? undefined,
    tls: tlsTxSummary(r) ?? undefined,
    http2: r.protocol === "HTTP/2" ? h2TxSummary(r) : undefined,
    http3: r.protocol === "HTTP/3" ? h2TxSummary(r) : undefined,
    request: msg(r.request),
    response: msg(r.response),
  };
}
function txPlot(rows) {
  const c = $("txPlot"),
    d = c.getContext("2d"),
    w = (c.width = Math.max(280, c.clientWidth || 900)),
    h = (c.height = 160),
    a = rows.filter((r) => Number.isFinite(r.latency));
  d.clearRect(0, 0, w, h);
  d.fillStyle = "#8094a6";
  d.font = "12px sans-serif";
  if (!a.length) {
    d.fillText("No measured response times", 10, 20);
    return;
  }
  const max = Math.max(
      0.001,
      a.reduce((m, r) => Math.max(m, r.latency), 0)
    ),
    mode = $("txChartMode").value;
  d.strokeStyle = "#8194a6";
  d.beginPath();
  d.moveTo(55, 10);
  d.lineTo(55, 130);
  d.lineTo(w - 12, 130);
  d.stroke();
  d.fillText("0", 30, 130);
  if (mode === "hist") {
    const bins = new Uint32Array(20);
    for (const r of a) {
      bins[Math.min(19, Math.floor((r.latency / max) * 20))]++;
    }
    const peak = Math.max(...bins);
    d.fillText(String(peak), 5, 16);
    d.fillText(max.toFixed(2) + " ms", w - 90, 150);
    d.fillStyle = "#397ead";
    bins.forEach((v, i) => {
      const bw = (w - 67) / 20,
        bh = (v / peak) * 115;
      d.fillRect(56 + i * bw, 130 - bh, bw - 2, bh);
    });
  } else {
    d.fillText(max.toFixed(2) + " ms", 2, 16);
    d.fillText("Transaction (chronological order)", w - 230, 150);
    d.fillStyle = "#397ead";
    a.forEach((r, i) => {
      const x = 56 + (i / Math.max(1, a.length - 1)) * (w - 69),
        y = 130 - (r.latency / max) * 115;
      d.fillRect(x - 1, y - 1, 3, 3);
    });
  }
}
function txRender() {
  const proto = $("txProtocol"),
    old = proto.value,
    types = [...new Set(txRows.map((r) => r.protocol))].sort();
  proto.replaceChildren(new Option("All protocols", "all"), ...types.map((t) => new Option(t, t)));
  if (types.includes(old)) {
    proto.value = old;
  }
  const scope = $("txScope").value === "view" ? new Set(view.map((p) => p.id)) : null,
    st = $("txStatusFilter").value;
  txVisible = txRows.filter(
    (r) =>
      (proto.value === "all" || proto.value === r.protocol) &&
      (st === "all" || st === r.status) &&
      (!scope ||
        [...(r.request?.frames || []), ...(r.response?.frames || [])].some((id) => scope.has(id)))
  );
  const stats = transactionStats(txVisible);
  $("txSummary").textContent =
    `${stats.count} transactions · ${stats.matched} Matched · ${stats.late} Late · ${stats.timeout} Timeout · ${stats.pending} Pending · ${stats.orphan} Orphan | Response time ms: Min ${txFormat(stats.min)} · Ø ${txFormat(stats.mean)} · P50 ${txFormat(stats.p50)} · P95 ${txFormat(stats.p95)} · P99 ${txFormat(stats.p99)} · Max ${txFormat(stats.max)}`;
  $("txWarning").textContent =
    txError ||
    "(?) = ambiguous concurrently open IDs (FIFO assumption); time from complete request to complete response. Timeout = observed capture interval, not proof of network failure.";
  txGrid?.destroy();
  txGrid = makeTable(
    "ps_tx",
    "txGrid",
    [
      ["recid", "ID", 65],
      ["protocol", "Protocol / Rule", 160],
      ["status", "Status", 90],
      ["request", "Request frame", 100],
      ["response", "Response frame", 110],
      ["latency", "Latency ms", 100],
      ["deadline", "Deadline ms", 100],
      ...(txVisible.some((r) => ["HTTP/2", "HTTP/3"].includes(r.protocol))
        ? [
            ["h2stream", "HTTP stream", 80],
            ["h2method", "Method", 90],
            ["h2path", "Target", 180],
            ["h2status", "HTTP status", 90],
          ]
        : []),
      ...(txVisible.some((r) => r.protocol === "TLS Hello")
        ? [
            ["sni", "TLS server name", 155],
            ["tlsversion", "TLS version", 85],
            ["alpn", "ALPN", 100],
            ["cipher", "TLS cipher", 180],
          ]
        : []),
      ...(txVisible.some((r) => r.protocol === "S7comm")
        ? [
            ["service", "S7 service", 140],
            ["s7result", "S7 result", 110],
          ]
        : []),
      ["key", "Correlation key", 0],
    ],
    (e) => txSelect(eventId(e)),
    (e) => txSelect(eventId(e))
  );
  tableRows(
    txGrid,
    txVisible.map((r) => ({
      recid: r.id,
      protocol: escapeHtml(r.protocol),
      status: r.status + (r.ambiguous ? " (?)" : ""),
      request: r.request?.frame ?? "—",
      response: r.response?.frame ?? "—",
      latency: txFormat(r.latency),
      deadline: r.timeoutMs,
      h2stream: h2TxSummary(r)?.stream ?? "—",
      h2method: escapeHtml(h2TxSummary(r)?.method ?? "—"),
      h2path: escapeHtml(h2TxSummary(r)?.path ?? "—"),
      h2status: h2TxSummary(r)?.status ?? "—",
      sni: escapeHtml(tlsTxSummary(r)?.serverName ?? "—"),
      tlsversion:
        { 771: "1.2", 772: "1.3", 770: "1.1", 769: "1.0" }[tlsTxSummary(r)?.version] ?? "—",
      alpn: escapeHtml(tlsTxSummary(r)?.selectedALPN ?? "—"),
      cipher: escapeHtml(tlsTxSummary(r)?.cipher ?? "—"),
      service: s7TxSummary(r)?.service ?? "—",
      s7result: s7TxSummary(r)?.result ?? "—",
      key: escapeHtml(r.key),
    }))
  );
  txSelected = null;
  $("txDetail").textContent = "Select a transaction";
  $("txFilter").disabled = true;
  txPlot(txVisible);
}
function txSelect(id) {
  txSelected = txRows[id - 1];
  if (!txSelected) {
    return;
  }
  $("txDetail").textContent = JSON.stringify(txPlain(txSelected), null, 2);
  $("txFilter").disabled = false;
}
$("txOpen").onclick = () => {
  if (busy) {
    return;
  }
  if (!analysisOn("transactions")) {
    status("Analysis disabled in Settings → Performance & Storage");
    return;
  }
  $("txTimeout").value = txSettings.timeout;
  $("txUA").checked = !!txSettings.uaPlain;
  $("txRules").value = JSON.stringify(txSettings.rules, null, 2);
  $("txDialog").showModal();
  txRender();
};
$("txClose").onclick = () => {
  $("txDialog").close();
  txGrid?.destroy();
  txGrid = null;
};
for (const k of ["txProtocol", "txScope", "txStatusFilter", "txChartMode"]) {
  $(k).onchange = txRender;
}
$("txRun").onclick = async () => {
  try {
    const rules = JSON.parse($("txRules").value),
      timeout = Number($("txTimeout").value);
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw Error("Timeout must be > 0");
    }
    transactionRules(rules, txRuleCatalog());
    const changedPlain = txSettings.uaPlain !== $("txUA").checked;
    txSettings = { timeout, uaPlain: $("txUA").checked, rules };
    try {
      localStorage.setItem(txKey, JSON.stringify(txSettings));
    } catch (e) {
      $("txWarning").textContent = e.message;
    }
    setBusy(true);
    try {
      if (changedPlain) {
        await indexUnified();
      } else {
        await indexTransactions();
        await indexAnomalies();
      }
      await applyFilter(false, false);
      txRender();
    } finally {
      setBusy(false);
    }
  } catch (e) {
    $("txWarning").textContent = e.message;
  }
};
$("txFilter").onclick = () => {
  if (txSelected) {
    $("txDialog").close();
    analysisFilter("transaction.id == " + txSelected.id);
  }
};
$("txCSV").onclick = () => {
  const esc = (x) => '"' + String(x ?? "").replaceAll('"', '""') + '"';
  download(
    "transactions.csv",
    [
      "id,protocol,status,ambiguous,request_frame,response_frame,latency_ms,timeout_ms,key",
      ...txVisible.map((r) =>
        [
          r.id,
          r.protocol,
          r.status,
          !!r.ambiguous,
          r.request?.frame,
          r.response?.frame,
          r.latency,
          r.timeoutMs,
          r.key,
        ]
          .map(esc)
          .join(",")
      ),
    ].join("\n"),
    "text/csv"
  );
};
$("txJSON").onclick = () =>
  download(
    "transactions.json",
    JSON.stringify(
      {
        settings: txSettings,
        stats: transactionStats(txVisible),
        transactions: txVisible.map(txPlain),
      },
      null,
      2
    ),
    "application/json"
  );

const tcpPerfRows = [],
  tcpPerfKeys = new Set();
let tcpPerfGrid = null,
  tcpPerfSelected = null,
  tcpPerfData = [],
  tcpPerfZoom = null,
  tcpPerfCursor = null,
  tcpPerfDrag = null,
  tcpPerfAxes = null;
function resetTCPPerf() {
  for (const k of tcpPerfKeys) {
    packetStores.fields.columns.get(k)?.reset();
  }
  tcpPerfKeys.clear();
  tcpPerfRows.length = 0;
  tcpPerfSelected = null;
  tcpPerfData = [];
  tcpPerfZoom = null;
  tcpPerfCursor = null;
}
async function indexTCPPerf() {
  resetTCPPerf();
  if (!analysisOn("tcp")) {
    return;
  }
  status("TCP Performance · sequences, ACKs and windows …");
  let n = 0;
  const t = performance.now();
  for (const s of unifiedTransport.flows.values()) {
    if (s.kind !== "tcp") {
      continue;
    }
    const r = tcpPerfStream(
      s,
      (p, metrics) => {
        const f = packets[p.id - 1].f;
        if (metrics["tcp.analysis.keep_alive"]) {
          for (const k of [
            "tcp.analysis.retransmission",
            "tcp.analysis.out_of_order",
            "tcp.analysis.lost_segment",
          ]) {
            fieldSet(f, k, undefined);
          }
        }
        if (metrics["tcp.analysis.keep_alive_ack"]) {
          fieldSet(f, "tcp.analysis.duplicate_ack", undefined);
        }
        for (const [k, v] of Object.entries(metrics)) {
          fieldSet(f, k, v);
          tcpPerfKeys.add(k);
        }
      },
      (p) => packets[p.id - 1].ts
    );
    tcpPerfRows.push(r);
    if ((++n & 31) === 0) {
      await tick();
    }
  }
  perfStats.tcpAnalysis = { streams: n, ms: performance.now() - t };
  virtualDirty = true;
  invalidatePostings();
  refreshRegistry();
}
const tcpPfmt = (v, places = 2) => (Number.isFinite(v) ? v.toFixed(places) : "—");
function tcpPerfIssue(r, kind) {
  return (
    kind === "all" ||
    (kind === "retrans" && r.dirs.some((d) => d.retransFrames > 0)) ||
    (kind === "window" && r.dirs.some((d) => d.zero > 0 || d.full > 0)) ||
    (kind === "partial" && !r.dirs.every((d) => d.syn))
  );
}
function tcpPerfRender() {
  const q = $("tcpPerfSearch").value.trim().toLowerCase(),
    visible =
      $("tcpPerfScope").value === "view"
        ? new Set(view.map((p) => p.f["reassembly.tcp.stream"]).filter((v) => v !== undefined))
        : null,
    kind = $("tcpPerfIssues").value;
  const rows = tcpPerfRows.filter(
    (r) =>
      (!visible || visible.has(r.id)) &&
      tcpPerfIssue(r, kind) &&
      [r.id, r.a, r.b, captures[r.file]?.name].join(" ").toLowerCase().includes(q)
  );
  if (!tcpPerfGrid) {
    tcpPerfGrid = makeTable(
      "ps_tcp_perf",
      "tcpPerfGrid",
      [
        ["stream", "Stream", 65],
        ["endpoints", "Endpoints", 0],
        ["count", "Segments", 82],
        ["unique", "Unique B", 90],
        ["acked", "ACKed B", 90],
        ["retrans", "Retrans. seg.", 100],
        ["rtt", "Ø RTT ms", 90],
        ["flight", "Peak flight B", 105],
        ["flags", "Capture", 125],
      ],
      (e) => tcpPerfSelect(eventId(e)),
      (e) => tcpPerfSelect(eventId(e))
    );
  }
  let segments = 0,
    retrans = 0,
    problems = 0;
  tableRows(
    tcpPerfGrid,
    rows.map((r) => {
      const sum = (k) => r.dirs.reduce((n, d) => n + d[k], 0),
        count = sum("packets"),
        ret = sum("retransFrames");
      segments += count;
      retrans += ret;
      if (ret || tcpPerfIssue(r, "window")) {
        problems++;
      }
      return {
        recid: r.id + 1,
        stream: r.id,
        endpoints: escapeHtml(r.a + " ↔ " + r.b),
        count,
        unique: sum("unique"),
        acked: sum("acked"),
        retrans: ret,
        rtt: sum("rtts") ? Number(tcpPfmt(sum("rttSum") / sum("rtts"))) : "",
        flight: Math.max(...r.dirs.map((d) => d.peak)),
        flags:
          (r.limited ? "LIMIT · " : "") +
          (r.dirs.every((d) => d.syn) ? "Handshake" : "Partial capture"),
      };
    })
  );
  $("tcpPerfSummary").textContent =
    fmt(rows.length) +
    " of " +
    fmt(tcpPerfRows.length) +
    " streams  ·  " +
    fmt(segments) +
    " segments  ·  " +
    fmt(retrans) +
    " retransmitted segments  ·  " +
    fmt(problems) +
    " streams with retransmissions or window problems";
  if (rows.length) {
    const target = rows.find((r) => r === tcpPerfSelected) || rows[0];
    tcpPerfSelect(target.id + 1);
    tcpPerfGrid.select?.(target.id + 1);
  } else {
    tcpPerfSelected = null;
    tcpPerfData = [];
    tcpPerfZoom = null;
    tcpPerfCursor = null;
    $("tcpPerfSelectedTitle").textContent = "No matching TCP streams";
    $("tcpPerfDetails").replaceChildren();
    $("tcpPerfQuality").textContent = "";
    $("tcpPerfCursor").textContent = "";
    for (const id of ["tcpPerfFilter", "tcpPerfCSV", "tcpPerfGoto"]) {
      $(id).disabled = true;
    }
    tcpPerfDraw();
  }
}
let tcpPerfNearest = null;
function tcpPerfClearCursor() {
  tcpPerfCursor = null;
  tcpPerfNearest = null;
  $("tcpPerfGoto").disabled = true;
  $("tcpPerfCursor").textContent = "Click chart to select nearest frame";
}
function tcpPerfSelect(id) {
  const target = tcpPerfRows.find((r) => r.id === Number(id) - 1);
  if (!target) {
    return;
  }
  if (target === tcpPerfSelected && tcpPerfData.length) {
    return;
  }
  tcpPerfSelected = target;
  const s = unifiedTransport.flows.get("tcp:" + target.id);
  if (!s) {
    return;
  }
  tcpPerfData = [];
  for (const p of s.packets) {
    const packet = packets[p.id - 1];
    if (Number.isFinite(packet.ts) && packet.f["tcp.analysis.direction"] !== undefined) {
      tcpPerfData.push({
        id: p.id,
        t: packet.ts - target.first,
        dir: streamDirection(s, p),
        len: p.f["tcp.len"] || 0,
        f: packet.f,
      });
    }
  }
  $("tcpPerfSelectedTitle").textContent =
    "Stream " + target.id + "  ·  " + target.a + " ↔ " + target.b;
  $("tcpPerfDirection").options[0].text = "A → B: " + s.a + " → " + s.b;
  $("tcpPerfDirection").options[1].text = "B → A: " + s.b + " → " + s.a;
  tcpPerfZoom = null;
  tcpPerfClearCursor();
  $("tcpPerfFilter").disabled = $("tcpPerfCSV").disabled = false;
  tcpPerfDetails();
  tcpPerfDraw();
}
function tcpPerfMetrics(r, dir, data) {
  const d = r.dirs[dir],
    dt = r.last - r.first,
    rs = data
      .filter((p) => p.dir !== dir)
      .map((p) => p.f["tcp.analysis.rtt_ms"])
      .filter(Number.isFinite)
      .sort((a, b) => a - b),
    pct = (p) => (rs.length ? rs[Math.max(0, Math.ceil(rs.length * p) - 1)] : null),
    rate = (n) => (dt > 0 ? tcpPfmt((n * 8) / dt / 1000) + " kbit/s" : "—"),
    ms = (n) => (Number.isFinite(n) ? tcpPfmt(n) + " ms" : "—");
  return [
    ["Traffic", null],
    ["Segments", fmt(d.packets)],
    ["Payload / unique", fmt(d.wire) + " / " + fmt(d.unique) + " B"],
    ["Acknowledged", fmt(d.acked) + " B"],
    ["Avg throughput", rate(d.wire)],
    ["Avg goodput", rate(d.acked)],
    ["RTT", null],
    ["Samples", fmt(d.rtts)],
    ["Min / mean", ms(d.rttMin) + " / " + ms(d.rttSum / (d.rtts || NaN))],
    ["P50 / P95", ms(pct(0.5)) + " / " + ms(pct(0.95))],
    ["P99 / max", ms(pct(0.99)) + " / " + ms(d.rttMax)],
    ["Transport", null],
    ["Peak in flight", fmt(d.peak) + " B"],
    ["Retransmissions", fmt(d.retransFrames) + " (" + fmt(d.retrans) + " B)", d.retransFrames > 0],
    ["Fast retrans. candidates", fmt(d.fast), d.fast > 0],
    ["Duplicate ACKs sent", fmt(d.dups), d.dups > 0],
    ["Zero window sent", fmt(d.zero), d.zero > 0],
    ["Window full", fmt(d.full), d.full > 0],
    ["ACK for unseen data", fmt(d.unseen), d.unseen > 0],
  ];
}
function tcpPerfDetails() {
  const r = tcpPerfSelected;
  if (!r) {
    return;
  }
  const dir = Number($("tcpPerfDirection").value),
    host = $("tcpPerfDetails");
  host.replaceChildren();
  for (const [label, value, issue] of tcpPerfMetrics(r, dir, tcpPerfData)) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    if (value === null) {
      dt.className = "tcpMetricGroup";
      host.append(dt);
      continue;
    }
    const dd = document.createElement("dd");
    dd.textContent = value;
    if (issue) {
      dd.className = "tcpMetricIssue";
    }
    host.append(dt, dd);
  }
  $("tcpPerfQuality").textContent =
    (r.limited ? "WARNING: interval limit reached; results incomplete. " : "") +
    (r.dirs.every((d) => d.syn)
      ? "Both SYNs observed."
      : "Incomplete handshake; window scale unknown.");
}
function tcpPerfDraw() {
  const c = $("tcpPerfPlot"),
    d = c.getContext("2d"),
    w = (c.width = Math.max(260, c.clientWidth || 900)),
    h = (c.height = Math.max(208, c.clientHeight || 270)),
    dir = Number($("tcpPerfDirection").value),
    mode = $("tcpPerfMode").value,
    a = tcpPerfData,
    k = (x) => "tcp.analysis." + x;
  const full = tcpPerfSelected && [
    0,
    Math.max(0.000001, tcpPerfSelected.last - tcpPerfSelected.first),
  ];
  syncTimePan(
    "tcpPerfPan",
    mode === "hist" || !a.length ? null : full,
    tcpPerfZoom || full,
    (l, h) => {
      tcpPerfZoom = [l, h];
      tcpPerfDraw();
    }
  );
  d.clearRect(0, 0, w, h);
  d.font = "12px sans-serif";
  d.fillStyle = "#8094a6";
  if (!a.length) {
    d.fillText("No measurements", 12, 20);
    $("tcpPerfLegend").replaceChildren();
    tcpPerfAxes = null;
    return;
  }
  const left = 72,
    right = w - 18,
    top = 22,
    bottom = h - 38,
    duration = Math.max(0.000001, tcpPerfSelected.last - tcpPerfSelected.first);
  let [lo, hi] = tcpPerfZoom || [0, duration];
  const lines = [],
    series = (name, color) => {
      const arr = [];
      lines.push({ name, color, arr });
      return arr;
    };
  let unit = "",
    xlabel = "Time relative to stream start (s)",
    hist = false;
  const add = (arr, p, v) => {
    if (Number.isFinite(v)) {
      arr.push({ x: p.t, y: v, id: p.id });
    }
  };
  if (mode === "seq") {
    unit = "relative Seq / ACK";
    const x = series("Sequence", "#398dcc"),
      y = series("ACK", "#22a477"),
      z = series("Retransmission", "#e0665d");
    for (const p of a) {
      if (p.dir === dir) {
        add(x, p, p.f[k("seq_relative")]);
        if (p.f[k("retransmitted_bytes")] > 0) {
          add(z, p, p.f[k("seq_relative")]);
        }
      } else {
        add(y, p, p.f[k("ack_relative")]);
      }
    }
  } else if (mode === "flight") {
    unit = "Bytes";
    const x = series("Observed bytes in flight", "#398dcc");
    for (const p of a) {
      add(x, p, p.f[k(p.dir === dir ? "bytes_in_flight" : "peer_bytes_in_flight")]);
    }
  } else if (mode === "win") {
    unit = "Bytes";
    const x = series("Effective window advertised by receiver", "#22a477");
    for (const p of a) {
      if (p.dir !== dir) {
        add(x, p, p.f[k("window_size")]);
      }
    }
  } else if (mode === "rtt" || mode === "hist") {
    unit = "ms";
    const x = series("RTT", "#398dcc");
    for (const p of a) {
      if (p.dir !== dir) {
        add(x, p, p.f[k("rtt_ms")]);
      }
    }
    if (mode === "hist") {
      hist = true;
      unit = "Samples";
      xlabel = "RTT (ms)";
      const vals = x.filter((p) => p.x >= lo && p.x <= hi);
      const max = Math.max(
          0.001,
          vals.reduce((m, p) => Math.max(m, p.y), 0)
        ),
        bins = new Uint32Array(24);
      for (const p of vals) {
        bins[Math.min(23, Math.floor((p.y / max) * 24))]++;
      }
      x.length = 0;
      bins.forEach((v, i) => x.push({ x: ((i + 0.5) * max) / 24, y: v }));
      lo = 0;
      hi = max;
    }
  } else {
    unit = "kbit/s";
    const interval = Math.max(0.001, Number($("tcpPerfBin").value) / 1000 || 0.1),
      step = Math.max(interval, duration / 100000),
      buckets = new Map();
    for (const p of a) {
      const i = Math.floor(p.t / step),
        b = buckets.get(i) || [0, 0];
      if (p.dir === dir) {
        b[0] += p.len;
      } else {
        b[1] += p.f[k("acked_bytes")] || 0;
      }
      buckets.set(i, b);
    }
    const x = series("Captured payload", "#398dcc"),
      y = series("ACKed goodput", "#22a477");
    for (const [i, b] of [...buckets].sort((a, b) => a[0] - b[0])) {
      if (i > 0 && !buckets.has(i - 1)) {
        x.push({ x: (i - 1) * step, y: 0 });
        y.push({ x: (i - 1) * step, y: 0 });
      }
      x.push({ x: i * step, y: (b[0] * 8) / step / 1000 });
      y.push({ x: i * step, y: (b[1] * 8) / step / 1000 });
      if (!buckets.has(i + 1)) {
        x.push({ x: (i + 1) * step, y: 0 });
        y.push({ x: (i + 1) * step, y: 0 });
      }
    }
    unit += " / " + tcpPfmt(step * 1000, 1) + " ms bin";
  }
  let ymin = 0,
    ymax = 0,
    has = false;
  for (const line of lines) {
    for (const p of line.arr) {
      if (p.x >= lo && p.x <= hi) {
        has = true;
        ymin = Math.min(ymin, p.y);
        ymax = Math.max(ymax, p.y);
      }
    }
  }
  if (ymax === ymin) {
    ymax = ymin + 1;
  }
  const X = (x) => left + ((x - lo) / (hi - lo)) * (right - left),
    Y = (y) => bottom - ((y - ymin) / (ymax - ymin)) * (bottom - top);
  tcpPerfAxes = { lo, hi, left, right, top, bottom, hist, lines };
  d.strokeStyle = "#8194a650";
  for (let i = 0, steps = w < 460 ? 3 : 5; i <= steps; i++) {
    const y = top + ((bottom - top) * i) / steps,
      x = left + ((right - left) * i) / steps;
    d.beginPath();
    d.moveTo(left, y);
    d.lineTo(right, y);
    d.stroke();
    d.fillText(
      tcpPfmt(ymax - ((ymax - ymin) * i) / (w < 460 ? 3 : 5), ymax < 10 ? 2 : 0),
      3,
      y + 4
    );
    d.fillText(tcpPfmt(lo + ((hi - lo) * i) / (w < 460 ? 3 : 5), 3), x - 15, bottom + 17);
  }
  d.fillText(unit, 4, 12);
  d.fillText(xlabel, left, bottom + 33, right - left);
  d.save();
  d.beginPath();
  d.rect(left, top, right - left, bottom - top);
  d.clip();
  for (const line of lines) {
    d.strokeStyle = d.fillStyle = line.color;
    d.lineWidth = 1.5;
    if (hist) {
      const bw = (right - left) / 24;
      for (const p of line.arr) {
        d.fillRect(X(p.x) - bw / 2 + 1, Y(p.y), bw - 2, bottom - Y(p.y));
      }
      continue;
    }
    const points = line.arr.filter((p) => p.x >= lo && p.x <= hi);
    if (mode === "rtt" || line.name === "Retransmission") {
      for (const p of points) {
        d.fillRect(X(p.x) - 2, Y(p.y) - 2, 4, 4);
      }
    } else {
      d.beginPath();
      let prev = null;
      for (const p of points) {
        if (!prev) {
          d.moveTo(X(p.x), Y(p.y));
        } else {
          d.lineTo(X(p.x), Y(prev.y));
          d.lineTo(X(p.x), Y(p.y));
        }
        prev = p;
      }
      d.stroke();
      if (points.length === 1) {
        d.fillRect(X(points[0].x) - 2, Y(points[0].y) - 2, 4, 4);
      }
    }
  }
  if (tcpPerfCursor !== null && !hist) {
    d.strokeStyle = "#df9b32";
    d.beginPath();
    d.moveTo(X(tcpPerfCursor), top);
    d.lineTo(X(tcpPerfCursor), bottom);
    d.stroke();
  }
  d.restore();
  const legend = $("tcpPerfLegend");
  legend.replaceChildren();
  for (const line of lines) {
    const span = document.createElement("span"),
      swatch = document.createElement("i");
    swatch.style.backgroundColor = line.color;
    span.append(swatch, document.createTextNode(line.name));
    legend.append(span);
  }
  if (!has) {
    d.fillStyle = "#8094a6";
    d.fillText("No measurements in time range", left + 10, top + 24);
  }
}
$("tcpPerfOpen").onclick = () => {
  if (busy) {
    return;
  }
  if (!analysisOn("tcp")) {
    status("Analysis disabled in Settings → Performance & Storage");
    return;
  }
  $("tcpPerfDialog").showModal();
  tcpPerfRender();
};
$("tcpPerfClose").onclick = () => $("tcpPerfDialog").close();
$("tcpPerfDialog").addEventListener("close", () => {
  tcpPerfGrid?.destroy();
  tcpPerfGrid = null;
  tcpPerfSelected = null;
  tcpPerfData = [];
  tcpPerfAxes = null;
  tcpPerfClearCursor();
});
let tcpPerfSearchTimer;
$("tcpPerfSearch").oninput = () => {
  clearTimeout(tcpPerfSearchTimer);
  tcpPerfSearchTimer = setTimeout(() => {
    if ($("tcpPerfDialog").open) {
      tcpPerfRender();
    }
  }, 120);
};
$("tcpPerfScope").onchange = $("tcpPerfIssues").onchange = tcpPerfRender;
$("tcpPerfDirection").onchange = () => {
  tcpPerfDetails();
  tcpPerfClearCursor();
  tcpPerfDraw();
};
$("tcpPerfMode").onchange = () => {
  $("tcpPerfBinLabel").hidden = $("tcpPerfMode").value !== "rate";
  tcpPerfClearCursor();
  tcpPerfDraw();
};
$("tcpPerfBin").onchange = tcpPerfDraw;
$("tcpPerfReset").onclick = () => {
  tcpPerfZoom = null;
  tcpPerfClearCursor();
  tcpPerfDraw();
};
$("tcpPerfFilter").onclick = () => {
  if (tcpPerfSelected) {
    $("tcpPerfDialog").close();
    analysisFilter("reassembly.tcp.stream == " + tcpPerfSelected.id);
  }
};
$("tcpPerfGoto").onclick = () => {
  if (tcpPerfNearest !== null) {
    const frame = tcpPerfNearest;
    $("tcpPerfDialog").close();
    jumpTimeline(frame);
  }
};
if (typeof ResizeObserver !== "undefined") {
  let pending = 0;
  const obs = new ResizeObserver(() => {
    if (!$("tcpPerfDialog").open) {
      return;
    }
    cancelAnimationFrame(pending);
    pending = requestAnimationFrame(() => {
      if ($("tcpPerfDialog").open) {
        tcpPerfDraw();
      }
    });
  });
  obs.observe($("tcpPerfDialog"));
  obs.observe($("tcpPerfPlot"));
}
const tcpPC = $("tcpPerfPlot");
function tcpPerfX(e) {
  const a = tcpPerfAxes;
  if (!a) {
    return null;
  }
  const r = tcpPC.getBoundingClientRect(),
    x = ((e.clientX - r.left) * tcpPC.width) / r.width;
  return a.lo + Math.max(0, Math.min(1, (x - a.left) / (a.right - a.left))) * (a.hi - a.lo);
}
tcpPC.addEventListener(
  "wheel",
  (e) => {
    if (!tcpPerfAxes || tcpPerfAxes.hist) {
      return;
    }
    e.preventDefault();
    const x = tcpPerfX(e),
      { lo, hi } = tcpPerfAxes,
      max = Math.max(0.000001, tcpPerfSelected.last - tcpPerfSelected.first),
      factor = e.deltaY < 0 ? 0.65 : 1.55,
      span = Math.min(max, Math.max(Math.min(max, 1e-6), (hi - lo) * factor)),
      l = Math.max(0, Math.min(max - span, x - ((x - lo) / (hi - lo)) * span));
    tcpPerfZoom = [l, l + span];
    tcpPerfDraw();
  },
  { passive: false }
);
tcpPC.onpointerdown = (e) => {
  if (tcpPerfAxes && !tcpPerfAxes.hist) {
    tcpPerfDrag = { x: tcpPerfX(e), client: e.clientX };
    tcpPC.setPointerCapture(e.pointerId);
  }
};
tcpPC.onpointerup = (e) => {
  if (!tcpPerfDrag) {
    return;
  }
  const x = tcpPerfX(e),
    a = tcpPerfDrag;
  tcpPerfDrag = null;
  if (Math.abs(e.clientX - a.client) > 6 && x !== a.x) {
    tcpPerfZoom = [Math.min(x, a.x), Math.max(x, a.x)];
    tcpPerfDraw();
    return;
  }
  tcpPerfCursor = x;
  let nearest = null,
    dist = Infinity;
  for (const p of tcpPerfData) {
    const z = Math.abs(p.t - x);
    if (z < dist) {
      dist = z;
      nearest = p;
    }
  }
  tcpPerfNearest = nearest?.id ?? null;
  $("tcpPerfGoto").disabled = tcpPerfNearest === null;
  $("tcpPerfCursor").textContent =
    "Cursor " +
    tcpPfmt(x, 6) +
    " s" +
    (nearest ? " · nearest frame " + nearest.id + " · " + tcpPfmt(nearest.t, 6) + " s" : "");
  tcpPerfDraw();
};
tcpPC.onpointercancel = () => {
  tcpPerfDrag = null;
};
$("tcpPerfCSV").onclick = () => {
  if (!tcpPerfSelected) {
    return;
  }
  const keys = [
    "seq_relative",
    "ack_relative",
    "rtt_ms",
    "acks_frame",
    "bytes_in_flight",
    "peer_bytes_in_flight",
    "new_bytes",
    "retransmitted_bytes",
    "acked_bytes",
    "duplicate_ack_count",
    "window_size",
    "window_full",
    "fast_retransmission",
    "ack_unseen",
  ];
  download(
    "tcp-stream-" + tcpPerfSelected.id + ".csv",
    [
      "frame,time_s,direction,payload_bytes," + keys.join(","),
      ...tcpPerfData.map((p) =>
        [p.id, p.t, p.dir, p.len, ...keys.map((k) => p.f["tcp.analysis." + k] ?? "")].join(",")
      ),
    ].join("\n"),
    "text/csv"
  );
};

const trdpAnalysisRows = [],
  trdpAnalysisKeys = new Set(),
  trdpAnalysisStorage = "packetscope.trdp.analysis.v1";
let trdpAnalysisSettings = { cycle: 0, timeout: 0, tolerance: 10 };
try {
  const v = JSON.parse(localStorage.getItem(trdpAnalysisStorage) || "null");
  if (v && ["cycle", "timeout", "tolerance"].every((k) => Number.isFinite(v[k]) && v[k] >= 0)) {
    trdpAnalysisSettings = v;
  }
} catch {}
let trdpAnalysisGrid = null,
  trdpAnalysisSelected = null,
  trdpAnalysisVisible = [],
  trdpAnalysisZoom = null,
  trdpAnalysisAxes = null,
  trdpAnalysisCursor = null,
  trdpAnalysisDrag = null,
  trdpAnalysisData = [];
function resetTRDPAnalysis() {
  for (const k of trdpAnalysisKeys) {
    packetStores.fields.columns.get(k)?.reset();
  }
  trdpAnalysisKeys.clear();
  trdpAnalysisRows.length = 0;
  trdpAnalysisVisible = [];
  trdpAnalysisSelected = null;
  trdpAnalysisData = [];
  trdpAnalysisZoom = null;
  trdpAnalysisCursor = null;
}
function trdpAnalysisEvents() {
  const ip = new Map(
    unifiedRows
      .filter((r) => r.group && r.transport?.f.udp && r.fields.trdp && !r.fields["trdp.md"])
      .map((r) => [r.frame, r])
  );
  return (function* () {
    for (const p of packets) {
      const r = ip.get(p.id),
        q = r?.transport || p,
        f = r?.fields || p.f;
      if (!f.trdp || f["trdp.md"] || !f.udp) {
        continue;
      }
      yield {
        id: p.id,
        file: p.file,
        iface: p.interfaceKey ?? p.link,
        vlan: f["vlan.id"] ?? p.f["vlan.id"] ?? null,
        src: q.src,
        dst: q.dst,
        sp: q.sp,
        dp: q.dp,
        comid: f["trdp.comid"],
        type: f["trdp.msgtype"],
        seq: f["trdp.sequence"],
        length: f["trdp.dataset_length"],
        available: Math.max(0, q.payloadEnd - q.payload - 40),
        ts: p.ts,
        xmlError: !!(f["trdp.xml.error"] || f["trdp.xml.warning"]),
      };
    }
  })();
}
async function indexTRDPAnalysis() {
  resetTRDPAnalysis();
  if (!analysisOn("trdp")) {
    return;
  }
  if (!packets.length) {
    return;
  }
  if (!packetStores.fields.columns.has("trdp") && !unifiedRows.some((r) => r.transport?.f.trdp)) {
    return;
  }
  status("TRDP · cycle, sequence and XML comparison …");
  await tick();
  const t = performance.now(),
    ends = new Map();
  for (const p of packets) {
    if (Number.isFinite(p.ts)) {
      const k = trdpScopeKey({ file: p.file, iface: p.interfaceKey ?? p.link });
      ends.set(k, Math.max(ends.get(k) ?? -Infinity, p.ts));
    }
  }
  const fragments = new Map(
    unifiedRows.filter((r) => r.group && r.transport?.f.udp).map((r) => [r.frame, r.frames])
  );
  const rows = trdpAnalyze(
    trdpAnalysisEvents(),
    xmlProject.telegrams,
    ends,
    trdpAnalysisSettings,
    (id, metrics) => {
      for (const [k, v] of Object.entries(metrics)) {
        const key = TRDP_A + k;
        trdpAnalysisKeys.add(key);
        fieldSet(packets[id - 1].f, key, v);
        if (k === "stream") {
          for (const frame of fragments.get(id) || []) {
            if (frame !== id) {
              fieldSet(packets[frame - 1].f, key, v);
            }
          }
        }
      }
    }
  );
  for (const r of rows) {
    trdpAnalysisRows.push(r);
  }
  perfStats.trdpAnalysis = { streams: rows.length, ms: performance.now() - t };
  virtualDirty = true;
  invalidatePostings();
  refreshRegistry();
}
const trdpN = (n) => (Number.isFinite(n) ? n.toFixed(3) : "—");
const trdpIssues = (r) =>
  r.gapEvents +
  r.duplicates +
  r.backward +
  r.largeJumps +
  r.bursts +
  r.violations +
  r.timeouts +
  Number(r.tailTimeout) +
  r.lengthMismatch +
  r.truncated +
  r.datasetErrors +
  r.timeRegressions +
  Number(r.xml === "Unknown") +
  Number(r.ambiguous);
const trdpType = (t) => String.fromCharCode(t >> 8, t & 255);
const trdpCSV = (v) => '"' + String(v ?? "").replaceAll('"', '""') + '"';
function trdpAnalysisRender() {
  const q = $("trdpAnalysisSearch").value.toLowerCase(),
    scope =
      $("trdpAnalysisScope").value === "view"
        ? new Set(view.map((p) => p.f[TRDP_A + "stream"]).filter((v) => v !== undefined))
        : null,
    issues = $("trdpAnalysisIssues").value;
  trdpAnalysisVisible = trdpAnalysisRows.filter(
    (r) =>
      (!scope || scope.has(r.id)) &&
      (issues === "all" || (issues === "issues" ? trdpIssues(r) > 0 : r.xml === "Unknown")) &&
      [r.comid, r.src, r.dst, r.name, captures[r.file]?.name].join(" ").toLowerCase().includes(q)
  );
  const old = trdpAnalysisSelected?.id;
  trdpAnalysisGrid?.destroy();
  trdpAnalysisGrid = makeTable(
    "ps_trdp_analysis",
    "trdpAnalysisGrid",
    [
      ["comid", "ComID", 75],
      ["src", "Source", 135],
      ["dst", "Destination", 135],
      ["type", "Type", 55],
      ["file", "Capture / Iface", 150],
      ["count", "PDs", 65],
      ["nom", "Nominal ms", 75],
      ["mean", "Ø ms", 75],
      ["p99", "P99 ms", 80],
      ["gap", "Gap cand.", 85],
      ["unresolved", "Unobs.", 75],
      ["dup", "Dup", 60],
      ["timeout", "Timeout", 75],
      ["xml", "XML", 90],
      ["issues", "Hints", 0],
    ],
    (e) => trdpAnalysisSelect(eventId(e)),
    (e) => trdpAnalysisSelect(eventId(e))
  );
  tableRows(
    trdpAnalysisGrid,
    trdpAnalysisVisible.map((r) => ({
      recid: r.id,
      comid: r.comid,
      src: escapeHtml(r.src),
      dst: escapeHtml(r.dst),
      type: trdpType(r.type),
      file: escapeHtml((captures[r.file]?.name || "") + " / " + r.iface),
      count: r.ids.length,
      nom: trdpN(r.nominal),
      mean: trdpN(r.cycleStats.mean),
      p99: trdpN(r.cycleStats.p99),
      gap: r.gaps,
      unresolved: r.unresolved,
      dup: r.duplicates,
      timeout: r.timeouts + Number(r.tailTimeout),
      xml: r.ambiguous ? "Ambiguous" : r.xml,
      issues: trdpIssues(r),
    }))
  );
  $("trdpAnalysisSummary").textContent =
    `${trdpAnalysisVisible.length} / ${trdpAnalysisRows.length} PD streams · ${trdpAnalysisVisible.reduce((n, r) => n + r.ids.length, 0)} PDs · ${trdpAnalysisVisible.reduce((n, r) => n + r.gaps, 0)} sequence gap candidates · ${txRows.filter((r) => r.protocol.startsWith("TRDP MD")).length} MD transactions (all captures)`;
  const seen = new Set(trdpAnalysisRows.map((r) => r.comid));
  $("trdpAnalysisMissing").textContent = xmlProject.telegrams.size
    ? [...xmlProject.telegrams]
        .filter(([id]) => !seen.has(id))
        .map(([id, t]) => id + " · " + t.name + " · " + t.dataset)
        .join("\n") || "All configured ComIDs observed as PD."
    : "No active XML configuration";
  if (trdpAnalysisVisible.length) {
    trdpAnalysisSelect(
      trdpAnalysisVisible.find((r) => r.id === old)?.id ?? trdpAnalysisVisible[0].id
    );
  } else {
    trdpAnalysisSelected = null;
    trdpAnalysisData = [];
    $("trdpAnalysisDetail").textContent = "No PD streams";
    $("trdpAnalysisFilter").disabled =
      $("trdpAnalysisErrors").disabled =
      $("trdpAnalysisCSV").disabled =
        true;
    trdpAnalysisDraw();
  }
}
function trdpAnalysisSelect(id) {
  const r = trdpAnalysisRows.find((r) => r.id === Number(id));
  if (!r) {
    return;
  }
  trdpAnalysisSelected = r;
  trdpAnalysisZoom = null;
  trdpAnalysisCursor = null;
  $("trdpAnalysisCursor").textContent = "";
  $("trdpAnalysisFilter").disabled =
    $("trdpAnalysisErrors").disabled =
    $("trdpAnalysisCSV").disabled =
      false;
  const opts = [...xmlProject.catalog.keys()].filter(
      (k) => k.startsWith("trdp.data.c" + r.comid + ".") && !k.endsWith(".raw")
    ),
    sel = $("trdpAnalysisSignal"),
    old = sel.value;
  sel.replaceChildren(new Option("Select XML signal", ""), ...opts.map((k) => new Option(k, k)));
  if (opts.includes(old)) {
    sel.value = old;
  }
  const stats = (name, s) =>
    `${name}: n=${s.n} · Min ${trdpN(s.min)} · Ø ${trdpN(s.mean)} · P50 ${trdpN(s.p50)} · P95 ${trdpN(s.p95)} · P99 ${trdpN(s.p99)} · Max ${trdpN(s.max)} ms`;
  $("trdpAnalysisDetail").textContent =
    `ComID ${r.comid} · ${r.name} · ${r.src}:${r.sp} → ${r.dst}:${r.dp} · ${trdpType(r.type)} · VLAN ${r.vlan ?? "—"}\nNominal cycle ${trdpN(r.nominal)} ms (${r.nominalSource}) · Timeout ${trdpN(r.timeout)} ms · XML ${r.xml}${r.ambiguous ? " (conflicting timing parameters)" : ""} · Expected dataset ${r.expected ?? "—"} B\n${stats("Arrival", r.arrivalStats)}\n${stats("Cycle", r.cycleStats)}\n${stats("Jitter", r.jitterStats)}\n${r.gaps} sequence IDs at forward gaps (${r.gapEvents} jumps) · ${r.recovered} later observed · ${r.unresolved} still unobserved${r.gapTrackingLimited ? " (tracking limit)" : ""} · ${r.duplicates} duplicates · ${r.backward} backward · ${r.resets} restart candidates · ${r.largeJumps} large jumps · ${r.wraps} wraps\n${r.violations} cycle violations · ${r.bursts} burst candidates · ${r.timeouts} timeout/recovery · ${r.tailTimeout ? "Timeout at capture end" : "No observed tail timeout"} · ${r.timeRegressions} timestamp regressions\n${r.lengthMismatch} length mismatches · ${r.truncated} truncated datasets · ${r.datasetErrors} XML decode issues`;
  trdpAnalysisPrepare();
}
function trdpAnalysisPrepare() {
  const r = trdpAnalysisSelected,
    mode = $("trdpAnalysisMode").value,
    sig = $("trdpAnalysisSignal");
  sig.disabled = mode !== "signal";
  trdpAnalysisData = [];
  if (!r) {
    trdpAnalysisDraw();
    return;
  }
  let lastVal,
    changeTime = null;
  for (const id of r.ids) {
    const p = packets[id - 1],
      f = p.f;
    if (!Number.isFinite(p.ts) || r.first === null) {
      continue;
    }
    let y;
    if (mode === "signal") {
      const v = f[sig.value] ?? f["reassembled." + sig.value];
      if (v === undefined || v === null || typeof v === "object" || !sig.value) {
        changeTime = null;
        continue;
      }
      if (changeTime === null || !Object.is(v, lastVal) || p.ts < changeTime) {
        changeTime = p.ts;
        lastVal = v;
      }
      y = (p.ts - changeTime) * 1000;
    } else if (mode === "seq") {
      y = f["trdp.sequence"] ?? f["reassembled.trdp.sequence"];
    } else if (mode === "hist") {
      y = f[TRDP_A + "cycle_ms"];
    } else if (mode === "gap" || mode === "gap_unresolved") {
      y = f[TRDP_A + mode] ?? 0;
    } else {
      y = f[TRDP_A + mode];
    }
    if (Number.isFinite(y)) {
      trdpAnalysisData.push({ id, x: p.ts - r.first, y });
    }
  }
  trdpAnalysisDraw();
}
function trdpAnalysisDraw() {
  const c = $("trdpAnalysisPlot"),
    d = c.getContext("2d"),
    w = (c.width = Math.max(500, c.clientWidth || 900)),
    h = (c.height = 280),
    r = trdpAnalysisSelected,
    mode = $("trdpAnalysisMode").value,
    a = trdpAnalysisData;
  const full = r && [0, Math.max(0.000001, (r.last ?? 0) - (r.first ?? 0))];
  syncTimePan(
    "trdpAnalysisPan",
    mode === "hist" || !a.length ? null : full,
    trdpAnalysisZoom || full,
    (l, h) => {
      trdpAnalysisZoom = [l, h];
      trdpAnalysisDraw();
    }
  );
  d.clearRect(0, 0, w, h);
  d.font = "12px sans-serif";
  d.fillStyle = "#60748a";
  trdpAnalysisAxes = null;
  if (!a.length || !r) {
    d.fillText("No measurements for this selection", 12, 20);
    return;
  }
  const left = 76,
    right = w - 20,
    top = 18,
    bottom = h - 36;
  let lo = 0,
    hi = Math.max(0.000001, (r.last ?? 0) - (r.first ?? 0)),
    mn = Infinity,
    mx = -Infinity;
  if (mode === "hist") {
    for (const p of a) {
      mn = Math.min(mn, p.y);
      mx = Math.max(mx, p.y);
    }
    if (mn === mx) {
      mn = Math.max(0, mn - 0.5);
      mx += 0.5;
    }
    const bins = new Uint32Array(30);
    for (const p of a) {
      bins[Math.min(29, Math.max(0, Math.floor(((p.y - mn) / (mx - mn)) * 30)))]++;
    }
    const max = Math.max(...bins);
    d.fillStyle = "#397ead";
    bins.forEach((v, i) => {
      const bw = (right - left) / 30,
        bh = (v / max) * (bottom - top);
      d.fillRect(left + i * bw, bottom - bh, Math.max(1, bw - 1), bh);
    });
    d.fillStyle = "#60748a";
    d.fillText(trdpN(mn) + " ms", left, bottom + 20);
    d.fillText(trdpN(mx) + " ms", right - 65, bottom + 20);
    d.fillText(String(max), 12, top + 10);
    d.fillText("Cycle histogram · " + a.length + " samples", left, 12);
    return;
  }
  if (trdpAnalysisZoom) {
    [lo, hi] = trdpAnalysisZoom;
  }
  for (const p of a) {
    if (p.x >= lo && p.x <= hi) {
      mn = Math.min(mn, p.y);
      mx = Math.max(mx, p.y);
    }
  }
  const ref =
    mode === "cycle_ms" || mode === "delta_ms" ? r.nominal : mode === "jitter_ms" ? 0 : null;
  if (Number.isFinite(ref)) {
    mn = Math.min(mn, ref);
    mx = Math.max(mx, ref);
  }
  if (!Number.isFinite(mn)) {
    mn = 0;
    mx = 1;
  }
  if (mn === mx) {
    mn -= 0.5;
    mx += 0.5;
  }
  const X = (x) => left + ((x - lo) / (hi - lo)) * (right - left),
    Y = (y) => bottom - ((y - mn) / (mx - mn)) * (bottom - top);
  for (let i = 0; i <= 4; i++) {
    const y = top + ((bottom - top) * i) / 4;
    d.strokeStyle = "#dce4ec";
    d.beginPath();
    d.moveTo(left, y);
    d.lineTo(right, y);
    d.stroke();
    d.fillStyle = "#60748a";
    d.fillText((mx - ((mx - mn) * i) / 4).toPrecision(5), 5, y + 4);
    d.fillText(
      (lo + ((hi - lo) * i) / 4).toFixed(4),
      left + ((right - left) * i) / 4 - 15,
      bottom + 18
    );
  }
  d.fillText(
    "Time relative to first PD (s) · " +
      (mode === "seq" || mode === "gap" || mode === "gap_unresolved" ? "counter" : "ms"),
    left,
    h - 4
  );
  if (Number.isFinite(ref)) {
    d.strokeStyle = "#16836d";
    d.setLineDash([5, 4]);
    d.beginPath();
    d.moveTo(left, Y(ref));
    d.lineTo(right, Y(ref));
    d.stroke();
    d.setLineDash([]);
  }
  d.fillStyle = "#1169bd";
  for (const p of a) {
    if (p.x >= lo && p.x <= hi) {
      d.fillRect(X(p.x) - 1, Y(p.y) - 1, 3, 3);
    }
  }
  if (trdpAnalysisCursor !== null && trdpAnalysisCursor >= lo && trdpAnalysisCursor <= hi) {
    d.strokeStyle = "#b34816";
    d.beginPath();
    d.moveTo(X(trdpAnalysisCursor), top);
    d.lineTo(X(trdpAnalysisCursor), bottom);
    d.stroke();
  }
  trdpAnalysisAxes = { left, right, lo, hi };
}
function trdpAnalysisX(e) {
  const a = trdpAnalysisAxes,
    c = $("trdpAnalysisPlot");
  if (!a) {
    return null;
  }
  const r = c.getBoundingClientRect(),
    x = ((e.clientX - r.left) * c.width) / r.width;
  return a.lo + Math.max(0, Math.min(1, (x - a.left) / (a.right - a.left))) * (a.hi - a.lo);
}
$("trdpAnalysisOpen").onclick = () => {
  if (busy) {
    return;
  }
  if (!analysisOn("trdp")) {
    status("Analysis disabled in Settings → Performance & Storage");
    return;
  }
  $("trdpCycle").value = trdpAnalysisSettings.cycle;
  $("trdpTimeout").value = trdpAnalysisSettings.timeout;
  $("trdpTolerance").value = trdpAnalysisSettings.tolerance;
  $("trdpAnalysisDialog").showModal();
  trdpAnalysisRender();
};
$("trdpAnalysisClose").onclick = () => {
  $("trdpAnalysisDialog").close();
  trdpAnalysisGrid?.destroy();
  trdpAnalysisGrid = null;
};
$("trdpAnalysisSearch").oninput = trdpAnalysisRender;
for (const k of ["trdpAnalysisScope", "trdpAnalysisIssues"]) {
  $(k).onchange = trdpAnalysisRender;
}
$("trdpAnalysisRun").onclick = async () => {
  if (busy) {
    return;
  }
  const s = {
    cycle: Number($("trdpCycle").value),
    timeout: Number($("trdpTimeout").value),
    tolerance: Number($("trdpTolerance").value),
  };
  if (!Object.values(s).every((v) => Number.isFinite(v) && v >= 0)) {
    alert("Nonnegative numbers required");
    return;
  }
  trdpAnalysisSettings = s;
  try {
    localStorage.setItem(trdpAnalysisStorage, JSON.stringify(s));
  } catch {}
  setBusy(true);
  try {
    await indexTRDPAnalysis();
    await indexAnomalies();
    await applyFilter(false, false);
    trdpAnalysisRender();
  } finally {
    setBusy(false);
  }
};
$("trdpAnalysisMode").onchange = () => {
  trdpAnalysisZoom = null;
  trdpAnalysisCursor = null;
  trdpAnalysisPrepare();
};
$("trdpAnalysisSignal").onchange = trdpAnalysisPrepare;
$("trdpAnalysisReset").onclick = () => {
  trdpAnalysisZoom = null;
  trdpAnalysisCursor = null;
  $("trdpAnalysisCursor").textContent = "";
  trdpAnalysisDraw();
};
$("trdpAnalysisFilter").onclick = () => {
  if (trdpAnalysisSelected) {
    $("trdpAnalysisDialog").close();
    analysisFilter(TRDP_A + "stream == " + trdpAnalysisSelected.id);
  }
};
$("trdpAnalysisErrors").onclick = () => {
  if (trdpAnalysisSelected) {
    const flags = [
      "gap",
      "duplicate",
      "backward",
      "large_jump",
      "burst",
      "cycle_violation",
      "timeout_gap",
      "timeout_end",
      "xml_unknown",
      "xml_ambiguous",
      "length_mismatch",
      "dataset_truncated",
      "dataset_error",
      "timestamp_regression",
    ];
    $("trdpAnalysisDialog").close();
    analysisFilter(
      TRDP_A +
        "stream == " +
        trdpAnalysisSelected.id +
        " && (" +
        flags.map((k) => TRDP_A + k).join(" || ") +
        ")"
    );
  }
};
$("trdpAnalysisMD").onclick = () => {
  $("trdpAnalysisDialog").close();
  $("txOpen").click();
  if ([...$("txProtocol").options].some((o) => o.value === "TRDP MD")) {
    $("txProtocol").value = "TRDP MD";
    txRender();
  }
};
$("trdpAnalysisCSV").onclick = () => {
  const r = trdpAnalysisSelected;
  if (!r) {
    return;
  }
  const keys = [
    "delta_ms",
    "cycle_ms",
    "nominal_ms",
    "jitter_ms",
    "sequence_step",
    "gap",
    "gap_recovered",
    "gap_unresolved",
    "gap_tracking_limited",
    "duplicate",
    "backward",
    "reset_candidate",
    "large_jump",
    "wrap",
    "burst",
    "timeout_gap",
    "timeout_end",
    "silence_ms",
    "length_mismatch",
    "dataset_truncated",
    "dataset_error",
  ];
  download(
    "trdp-stream-" + r.id + ".csv",
    [
      "frame,time_epoch,sequence," + keys.join(","),
      ...r.ids.map((id) => {
        const p = packets[id - 1];
        return [
          id,
          p.ts,
          p.f["trdp.sequence"] ?? p.f["reassembled.trdp.sequence"],
          ...keys.map((k) => p.f[TRDP_A + k] ?? ""),
        ].join(",");
      }),
    ].join("\n"),
    "text/csv"
  );
};
$("trdpAnalysisSummaryCSV").onclick = () => {
  const keys = [
    "id",
    "file",
    "iface",
    "vlan",
    "src",
    "dst",
    "sp",
    "dp",
    "comid",
    "type",
    "nominal",
    "nominalSource",
    "timeout",
    "xml",
    "expected",
    "gaps",
    "gapEvents",
    "recovered",
    "unresolved",
    "gapTrackingLimited",
    "duplicates",
    "backward",
    "resets",
    "bursts",
    "violations",
    "timeouts",
    "tailTimeout",
    "lengthMismatch",
    "truncated",
    "datasetErrors",
  ];
  download(
    "trdp-communication-matrix.csv",
    [
      keys.join(",") + ",packets,cycle_mean_ms,cycle_p95_ms,cycle_p99_ms",
      ...trdpAnalysisVisible.map((r) =>
        [
          ...keys.map((k) => (k === "file" ? captures[r.file]?.name : r[k])),
          r.ids.length,
          r.cycleStats.mean,
          r.cycleStats.p95,
          r.cycleStats.p99,
        ]
          .map(trdpCSV)
          .join(",")
      ),
    ].join("\n"),
    "text/csv"
  );
};
