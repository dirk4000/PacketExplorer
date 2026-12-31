// Analysis tools: dialogs leave the main packet list compact.
let transport = transportIndex(),
  analysisGrid = null,
  analysisRows = [],
  analysisSelection = null,
  analysisMode = "conversations",
  currentStream = null,
  comparisonGrid = null,
  comparisonRows = [],
  comparisonSelected = null;
const pick = (id, options) => {
  $(id).replaceChildren(...options.map(([v, t]) => new Option(t, v)));
};
function makeTable(name, host, cols, click, dbl) {
  const g = new W2Grid({
    name,
    recordHeight: 26,
    multiSelect: false,
    show: { toolbar: false, footer: false, columnHeaders: true },
    columns: cols.map(([field, text, size]) => ({
      field,
      text,
      size: size ? size + "px" : "100%",
      sortable: true,
      resizable: true,
    })),
    records: [],
    onClick: click,
    onDblClick: dbl,
  });
  g.render("#" + host);
  const el = $(host);
  if (typeof peProtectReadOnlyGrid === "function") {
    peProtectReadOnlyGrid(g, el);
  }
  if (typeof peBindTouchColumns === "function") {
    peBindTouchColumns(g, el);
  }
  if (el && typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(() => {
      if (el.clientWidth && el.clientHeight) {
        g.resize?.();
      }
    });
    observer.observe(el);
    const destroy = g.destroy.bind(g);
    g.destroy = (...args) => {
      observer.disconnect();
      return destroy(...args);
    };
  }
  return g;
}
function tableRows(g, rows) {
  g.selectNone();
  g.records = rows;
  g.total = rows.length;
  if (g.last) {
    g.last.searchIds = [];
    g.last.idCache = {};
    g.last.scrollTop = 0;
  }
  if (g.sortData?.length) {
    g.localSort?.(true, true);
  }
  g.refresh();
}
const eventId = (e) => Number(e.detail?.recid ?? e.recid);
function analysisBuild() {
  const visible = $("statScope").value === "view",
    ids = visible ? new Set(view.map((p) => p.id)) : null;
  analysisRows = [];
  const sums = new Map();
  if (analysisMode === "conversations") {
    for (const s of transport.flows.values()) {
      const ps = ids ? s.packets.filter((p) => ids.has(p.id)) : s.packets;
      if (!ps.length) {
        continue;
      }
      let ab = 0,
        ba = 0,
        abBytes = 0,
        baBytes = 0;
      for (const p of ps) {
        if (streamDirection(s, p) === 0) {
          ab++;
          abBytes += p.len;
        } else {
          ba++;
          baBytes += p.len;
        }
      }
      analysisRows.push({
        recid: analysisRows.length + 1,
        stream: s,
        kind: s.kind.toUpperCase(),
        sid: s.id,
        a: s.a,
        b: s.b,
        packets: ps.length,
        bytes: abBytes + baBytes,
        ab,
        ba,
        abBytes,
        baBytes,
        capture: captures[s.file].name,
        first: ps[0].id,
      });
    }
  } else {
    for (const p of visible ? view : packets) {
      if (!p.f.ip && !p.f.ipv6) {
        continue;
      }
      for (const [ip, tx] of [
        [p.src, true],
        [p.dst, false],
      ]) {
        const key = JSON.stringify([p.file, ip]);
        let r = sums.get(key);
        if (!r) {
          r = {
            recid: sums.size + 1,
            a: ip,
            file: p.file,
            capture: captures[p.file].name,
            ab: 0,
            ba: 0,
            abBytes: 0,
            baBytes: 0,
            packets: 0,
            bytes: 0,
            first: p.id,
          };
          sums.set(key, r);
        }
        r.packets++;
        r.bytes += p.len;
        if (tx) {
          r.ab++;
          r.abBytes += p.len;
        } else {
          r.ba++;
          r.baBytes += p.len;
        }
      }
    }
    analysisRows = [...sums.values()];
  }
}
function analysisRender() {
  const q = $("statSearch").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const rows = analysisRows.filter((r) =>
    q.every((t) =>
      [r.a, r.b, r.kind, r.sid, r.capture, r.packets, r.bytes].join(" ").toLowerCase().includes(t)
    )
  );
  analysisSelection = null;
  tableRows(
    analysisGrid,
    rows.map(({ stream, ...r }) => ({
      ...r,
      a: escapeHtml(r.a),
      b: escapeHtml(r.b),
      capture: escapeHtml(r.capture),
    }))
  );
  $("statCount").textContent = fmt(rows.length) + " / " + fmt(analysisRows.length) + " entries";
  $("statFollow").disabled = true;
  $("statFilter").disabled = true;
}
function analysisSelect(e) {
  analysisSelection = analysisRows.find((r) => r.recid === eventId(e));
  $("statFollow").disabled = !analysisSelection?.stream;
  $("statFilter").disabled = !analysisSelection;
}
function analysisOpen(mode = "conversations") {
  if (busy) {
    return;
  }
  analysisMode = mode;
  $("statMode").value = mode;
  $("statDialog").showModal();
  analysisSetup();
}
function analysisSetup() {
  analysisMode = $("statMode").value;
  analysisGrid?.destroy();
  const cols =
    analysisMode === "conversations"
      ? [
          ["kind", "Protocol", 85],
          ["sid", "Stream", 75],
          ["a", "Endpoint A", 190],
          ["b", "Endpoint B", 190],
          ["packets", "packets", 90],
          ["bytes", "Bytes", 105],
          ["ab", "A → B", 85],
          ["ba", "B → A", 85],
          ["abBytes", "Bytes A → B", 115],
          ["baBytes", "Bytes B → A", 115],
          ["capture", "Capture", 0],
        ]
      : [
          ["a", "IP address", 190],
          ["packets", "packets", 100],
          ["bytes", "Bytes", 110],
          ["ab", "TX packets", 100],
          ["ba", "RX packets", 100],
          ["abBytes", "TX Bytes", 110],
          ["baBytes", "RX Bytes", 110],
          ["capture", "Capture", 0],
        ];
  analysisGrid = makeTable("ps_stats", "statGrid", cols, analysisSelect, (e) => {
    analysisSelect(e);
    if (analysisSelection?.stream) {
      $("statDialog").close();
      followOpen(analysisSelection.stream);
    }
  });
  analysisBuild();
  analysisRender();
}
async function analysisFilter(expr) {
  $("filter").value = expr;
  const ok = await applyFilter();
  if (ok && profile().base) {
    status(
      "Stream/endpoint filter active · Profile base filter remains in effect. Select the default view for all packets."
    );
  }
  return ok;
}
$("statistics").onclick = () => analysisOpen();
$("statMode").onchange = analysisSetup;
$("statScope").onchange = () => {
  analysisBuild();
  analysisRender();
};
$("statSearch").oninput = analysisRender;
$("statClose").onclick = () => $("statDialog").close();
$("statDialog").onclose = () => {
  analysisGrid?.destroy();
  analysisGrid = null;
};
$("statFollow").onclick = () => {
  const s = analysisSelection?.stream;
  if (s) {
    $("statDialog").close();
    followOpen(s);
  }
};
$("statFilter").onclick = () => {
  const r = analysisSelection;
  if (!r) {
    return;
  }
  const expr = r.stream
    ? r.stream.kind + ".stream == " + r.stream.id
    : "frame.capture_id == " +
      r.file +
      " && " +
      (r.a.includes(":") ? "ipv6.addr" : "ip.addr") +
      " == " +
      JSON.stringify(r.a);
  $("statDialog").close();
  analysisFilter(expr);
};
let streamResult = [];
const STREAM_PREVIEW = 256 * 1024;
let streamRequest = 0;
async function followOpen(s) {
  if (!s) {
    return;
  }
  const token = ++streamRequest;
  try {
    status("Reconstructing stream …");
    const result = await Promise.all([0, 1].map((d) => streamParts(s, captures, d, true)));
    if (
      token !== streamRequest ||
      (s.unified ? unifiedTransport : transport).flows.get(s.kind + ":" + s.id) !== s
    ) {
      return;
    }
    if (!(await analysisFilter((s.unified ? "reassembly." : "") + s.kind + ".stream == " + s.id))) {
      return;
    }
    if (
      token !== streamRequest ||
      (s.unified ? unifiedTransport : transport).flows.get(s.kind + ":" + s.id) !== s
    ) {
      return;
    }
    currentStream = s;
    streamResult = result;
    $("streamTitle").textContent =
      (s.unified ? "Unified " : "") +
      "Follow " +
      s.kind.toUpperCase() +
      " Stream " +
      s.id +
      " · " +
      captures[s.file].name;
    $("filter").focus?.({ preventScroll: true });
    $("streamDialog").showModal();
    followRender();
  } catch (e) {
    status("Stream: " + e.message);
  }
}

let pduSelected = null;
$("pduOpen").onclick = () => {
  if (currentStream?.kind !== "tcp") {
    status("PDU reassembly is only available for TCP");
    return;
  }
  const p = currentStream.packets[0],
    k = pduProtocol(p.sp, p.dp);
  if (k) {
    $("pduKind").value = k;
  }
  $("pduDialog").showModal();
  pduRender();
};
$("pduClose").onclick = () => $("pduDialog").close();
$("pduRun").onclick = pduRender;
function pduRender() {
  const host = $("pduList"),
    kind = $("pduKind").value;
  host.replaceChildren();
  $("pduDetails").textContent = "Select a message";
  pduSelected = null;
  $("pduExport").disabled = $("pduFilter").disabled = true;
  const notes = [];
  let count = 0;
  if (!currentStream || !streamResult) {
    return;
  }
  for (let dir = 0; dir < 2; dir++) {
    const p = currentStream.packets.find((x) => streamDirection(currentStream, x) === dir);
    if (!p) {
      continue;
    }
    const stream = streamResult[dir];
    try {
      if (stream.conflict) {
        notes.push("Conflicting TCP overlap");
        continue;
      }
      const result = reassembledPDUs(stream, kind, p.sp, p.dp);
      notes.push(...result.notes.map((x) => (dir ? "B → A: " : "A → B: ") + x));
      if (stream.overlap) {
        notes.push(
          (dir ? "B → A: " : "A → B: ") +
            stream.overlap +
            " overlapping bytes; no conflicting data detected."
        );
      }
      count += result.out.length;
      for (const row of result.out) {
        const button = document.createElement("button");
        button.style.cssText = "display:block;width:100%;text-align:left;margin:3px 0";
        button.textContent =
          (dir ? "B → A" : "A → B") +
          " · Offset " +
          row.offset +
          " · " +
          row.length +
          " B · " +
          row.ids.length +
          " packet(s) · " +
          row.info;
        button.onclick = () => {
          pduSelected = currentStream.unified
            ? { ...row, ids: messageIds(currentStream, row.ids) }
            : row;
          $("pduExport").disabled = $("pduFilter").disabled = false;
          $("pduDetails").textContent =
            JSON.stringify(
              {
                offset: row.offset,
                length: row.length,
                frames: pduSelected.ids,
                sourceSpans: psPhysicalTcpSpans(
                  row.sourceSpans,
                  new Map(currentStream.packets.map((p) => [p.id, p]))
                ),
                fields: row.fields,
              },
              null,
              2
            ) +
            "\n\n" +
            Array.from(row.data.subarray(0, 4096), (b) => hex2[b]).join(" ") +
            (row.length > 4096 ? " …" : "");
        };
        host.append(button);
      }
    } catch (e) {
      notes.push(e.message);
    }
  }
  $("pduStatus").textContent =
    count + " messages / Records · " + (notes.join(" | ") || "No gaps in the analyzed range.");
}
$("pduExport").onclick = () => {
  if (pduSelected) {
    download("tcp-pdu.bin", pduSelected.data, "application/octet-stream");
  }
};
$("pduFilter").onclick = () => {
  if (!pduSelected) {
    return;
  }
  const ids = pduSelected.ids;
  if (ids.length > 200) {
    status("Too many frames for an individual filter; use stream filter");
    return;
  }
  $("pduDialog").close();
  $("streamDialog").close();
  analysisFilter(ids.map((x) => "frame.number == " + x).join(" || "));
};

function followRender() {
  if (!currentStream) {
    return;
  }
  const mode = $("streamFormat").value,
    dir = $("streamDir").value,
    host = $("streamBody");
  host.replaceChildren();
  let budget = STREAM_PREVIEW;
  for (const d of [0, 1]) {
    if (dir !== "both" && Number(dir) !== d) {
      continue;
    }
    const r = streamResult[d],
      heading = node("strong", {
        text:
          (d
            ? currentStream.b + " → " + currentStream.a
            : currentStream.a + " → " + currentStream.b) +
          " · " +
          fmt(r.bytes) +
          " Bytes · " +
          fmt(r.gaps) +
          " missing · " +
          fmt(r.overlap) +
          " overlap" +
          (r.conflict ? " · CONFLICTING OVERLAP — ambiguous bytes" : "") +
          (currentStream.kind === "udp" ? " · " + r.datagrams + " datagrams" : ""),
      });
    const pre = node("pre", {
      class: "streamData " + (d ? "streamB" : "streamA"),
    });
    const decoder = new TextDecoder();
    let lines = [];
    for (const part of r.parts) {
      if (part.gap) {
        if (mode === "utf8") {
          lines.push(decoder.decode());
        }
        lines.push("\n[ gap: " + part.gap + " Bytes ]\n");
        continue;
      }
      if (budget <= 0) {
        break;
      }
      const a = part.data.subarray(0, budget);
      budget -= a.length;
      if (currentStream.kind === "udp") {
        lines.push("\n[ Datagram · Packet " + part.id + " · " + part.data.length + " Bytes ]\n");
      }
      if (mode === "hex") {
        for (let i = 0; i < a.length; i += 16) {
          const b = a.subarray(i, i + 16);
          lines.push(
            (part.offset + i).toString(16).padStart(8, "0") +
              "  " +
              Array.from(b, (v) => hex2[v])
                .join(" ")
                .padEnd(47) +
              "  " +
              Array.from(b, (v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : ".")).join("") +
              "\n"
          );
        }
      } else if (mode === "utf8") {
        lines.push(decoder.decode(a, { stream: currentStream.kind === "tcp" }));
      } else {
        lines.push(
          Array.from(a, (v) =>
            v === 10
              ? "\n"
              : v === 13
                ? "\r"
                : v === 9
                  ? "\t"
                  : v >= 32 && v < 127
                    ? String.fromCharCode(v)
                    : "."
          ).join("")
        );
      }
    }
    if (mode === "utf8") {
      lines.push(decoder.decode());
    }
    pre.textContent =
      lines.join("") +
      (budget <= 0 ? "\n[ Preview limited – export contains all observed bytes ]" : "");
    host.append(heading, pre);
  }
  $("streamInfo").textContent =
    fmt(currentStream.packets.length) +
    " packets · full stream preview; packet list filtered by stream ID (profile/file scope retained). " +
    (currentStream.kind === "tcp"
      ? "Sorted by sequence, overlaps removed; gaps marked."
      : "Datagram boundaries are preserved.");
  $("streamExportA").disabled = dir === "1";
  $("streamExportB").disabled = dir === "0";
}
function followPreviewText() {
  return [
    $("streamTitle").textContent,
    $("streamInfo").textContent,
    ...Array.from($("streamBody").children, (n) => n.textContent),
  ].join("\n\n");
}
function exportStream(d) {
  const r = streamResult[d];
  if (!r) {
    return;
  }
  if (
    r.conflict &&
    !confirm(
      "Conflicting TCP overlap: export contains one ambiguous reconstruction, not validated application data. Continue?"
    )
  ) {
    return;
  }
  if (
    r.gaps &&
    !confirm(
      "Export contains observed bytes only, without placeholders for " +
        r.gaps +
        " missing bytes. Continue?"
    )
  ) {
    return;
  }
  download(
    currentStream.kind + "-" + currentStream.id + "-" + (d ? "B-A" : "A-B") + ".bin",
    new Blob(r.parts.filter((p) => p.data).map((p) => p.data)),
    "application/octet-stream"
  );
}
$("streamDir").onchange = $("streamFormat").onchange = followRender;
$("streamClose").onclick = () => $("streamDialog").close();
$("streamExportA").onclick = () => exportStream(0);
$("streamExportB").onclick = () => exportStream(1);
$("streamFilter").onclick = () => {
  $("streamDialog").close();
  $("filter").focus?.({ preventScroll: true });
};
$("streamCopy").onclick = () => copyField(followPreviewText());
$("streamExportText").onclick = () =>
  download(
    currentStream.kind + "-" + currentStream.id + "-preview.txt",
    followPreviewText(),
    "text/plain;charset=utf-8"
  );
function packetMenu(e) {
  const row = e.target.closest('tr[recid],tr[id*="_rec_"]');
  if (!row) {
    return;
  }
  const recid = row.getAttribute("recid") ?? row.id.split("_rec_").pop(),
    mid = psMessageId(recid),
    id = psPhysicalSduId(recid)?.[0] ?? Number(recid);
  if (mid !== null) {
    const r = unifiedRows[mid - 1];
    if (!psIsApplicationMessage(r)) {
      return;
    }
    showContext(
      e,
      [
        ["Go to completion frame", () => jumpTimeline(r.frame)],
        ["Filter contributing frames", () => analysisFilter("reassembly.message == " + r.id)],
        ["Follow stream", () => followOpen(r.stream), !r.stream],
        ["Copy message ID", () => copyField(String(r.id))],
        [
          "Export message bytes",
          async () => {
            try {
              download(
                "message-" + r.id + ".bin",
                psMessageBytes(r, await unifiedBinary(r)),
                "application/octet-stream"
              );
            } catch (e) {
              status(e.message);
            }
          },
        ],
      ],
      "Message M" + r.id
    );
    return;
  }
  const p = packets[id - 1];
  if (!p) {
    return;
  }
  const kind =
      p.f["reassembly.tcp.stream"] !== undefined
        ? "tcp"
        : p.f["reassembly.udp.stream"] !== undefined
          ? "udp"
          : p.f.tcp
            ? "tcp"
            : p.f.udp
              ? "udp"
              : null,
    unified = kind && p.f["reassembly." + kind + ".stream"] !== undefined,
    s = kind
      ? unified
        ? unifiedTransport.flows.get(kind + ":" + p.f["reassembly." + kind + ".stream"])
        : transport.flows.get(kind + ":" + p.f[kind + ".stream"])
      : null;
  showContext(
    e,
    [
      [
        kind ? "Follow " + kind.toUpperCase() + " Stream" : "Follow Stream",
        () => followOpen(s),
        !s,
      ],
      [
        "Filter stream",
        () => analysisFilter((unified ? "reassembly." : "") + kind + ".stream == " + s.id),
        !s,
      ],
      ["Conversations", () => analysisOpen()],
      ["Endpoints", () => analysisOpen("endpoints")],
      ["", () => {}],
      ["Set time reference", () => setReference(p), !Number.isFinite(p.ts) || referenceFrame === p],
      ["Clear time reference", () => setReference(null), !referenceFrame],
      ["", () => {}],
      [
        p.f["frame.comment"] ? "Edit packet comment" : "Add packet comment",
        () => editPacketComment(p),
      ],
      ["Remove packet comment", () => changeAnnotation(p, "comment", ""), !p.f["frame.comment"]],
      ["Show commented packets", () => analysisFilter("comment")],
      ["", () => {}],
      [p.f["frame.bookmarked"] ? "Remove bookmark" : "Add bookmark", () => bookmarkPacket(p)],
      [
        "Bookmarks & Comments",
        () => {
          basicOpen("bookmarks");
          $("basicScope").value = "all";
          basicRender();
        },
      ],
      ["Copy packet number", () => copyField(String(id))],
      [
        "Export packet bytes",
        () =>
          download(
            "packet-" + id + ".bin",
            rawBlob(captures[p.file], p.off, p.cap),
            "application/octet-stream"
          ),
      ],
    ],
    "Packet " + id
  );
}
$("grid").addEventListener("contextmenu", packetMenu, true);
