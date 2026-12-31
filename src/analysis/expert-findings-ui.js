// RC22: on-demand grouped expert findings, with exact display-filter predicates.
const RC22_EXPERT_RULES = [
  ["Error", "Frame", "Capture truncated", "frame.cap_len < frame.len"],
  ...["ip", "tcp", "udp"].map((k) => [
    "Error",
    k.toUpperCase(),
    "Bad checksum",
    k + ".checksum.status == 0",
  ]),
  ["Error", "UDP", "Invalid UDP length", "udp.length.bad == 1"],
  ...RC20_EXPERT_MARKS.map((k) => [
    /keep_alive|window_update/.test(k) ? "Note" : "Warning",
    "TCP",
    k.split(".").pop().replaceAll("_", " "),
    k + " == 1",
  ]),
  ["Warning", "TCP", "Reset", "tcp.flags.reset == 1"],
  ["Error", "Reassembly", "Conflicting fragments", "ip.reassembly.conflict == 1"],
  ["Warning", "Reassembly", "Missing fragment bytes", "ip.reassembly.missing > 0"],
  ["Warning", "Reassembly", "Truncated fragments", "ip.reassembly.truncated == 1"],
  ["Warning", "DNS", "Nonzero response code", "dns.flags.rcode > 0"],
  ["Warning", "DHCP", "NAK", "dhcp.option.dhcp == 6"],
  ["Warning", "ICMP", "Destination unreachable", "icmp.type == 3"],
  ["Warning", "ICMPv6", "Destination unreachable", "icmpv6.type == 1"],
  ["Warning", "OPC UA", "Bad service result", "opcua.service_result & 0x80000000"],
  ["Warning", "OPC UA", "Bad operation status", "opcua.result_status_code & 0x80000000"],
  ["Warning", "Modbus", "Exception response", "modbus.exception_code > 0"],
  ["Warning", "SNMP", "Error status", "snmp.error_status > 0"],
  ["Warning", "Industrial Timing", "Late arrival interval", "timing.late == true"],
  ["Warning", "Industrial Timing", "Early arrival interval", "timing.early == true"],
  [
    "Warning",
    "Industrial Timing",
    "Unobserved counter slot candidate",
    "timing.gap_unobserved > 0",
  ],
  ["Warning", "Industrial Timing", "Timestamp regression", "timing.timestamp_regression == true"],
  ["Warning", "PN-RT", "DataValid bit clear", "pn_rt.ds_valid == false"],
  ["Warning", "PN-RT", "Transfer status nonzero", "pn_rt.transfer_status > 0"],
  ["Warning", "PN-DCP", "Block error", "pn_dcp.block_error > 0"],
  ["Warning", "PN-DCP", "Malformed block", "pn_dcp.malformed == true"],
  ["Warning", "EtherCAT", "Malformed datagram chain", "ecat.malformed == true"],
  ...["dhcpv6", "igmp", "mld", "lldp", "stp", "lacp", "pn_dcp", "pn_mrp", "pn_rt", "ecat"].map(
    (k) => ["Warning", k, "Truncated structure", k + ".truncated == 1"]
  ),
  ...AN_DIAG.filter(([k, c]) => c === "TRDP").map(([k, c, d, n, u]) => [
    n >= 80 ? "Error" : "Warning",
    c,
    d,
    k + (k === "trdp.analysis.dataset_error" ? "" : " > 0"),
  ]),
];
let rc22ExpertRows = [],
  rc22ExpertGeneration = 0,
  rc22ExpertSelection = null,
  rc22ExpertGroup = null,
  rc22ExpertPage = 0;
const rc85Severity = (s) =>
  ({
    ERROR: "Error",
    WARN: "Warning",
    WARNING: "Warning",
    NOTE: "Note",
    CHAT: "Chat",
  })[s] || "Unspecified";
function rc85BuiltinGroup(r) {
  if (/checksum/i.test(r.label)) {
    return "CHECKSUM";
  }
  if (r.protocol === "Reassembly") {
    return "REASSEMBLE";
  }
  if (/truncat|malform|invalid/i.test(r.label)) {
    return "MALFORMED";
  }
  if (
    ["TCP", "TRDP", "Industrial Timing"].includes(r.protocol) &&
    /sequence|gap|window|arrival|reset|retransmission|ack|counter|cycle|timestamp|segment|out of order/i.test(
      r.label
    )
  ) {
    return "SEQUENCE";
  }
  return "PROTOCOL";
}
function rc85PluginGroup(e, p, capture) {
  const key = psExpertKey(e);
  return {
    file: p.file,
    capture,
    severity: rc85Severity(e.severity),
    group: e.group,
    engine: e.engine,
    protocol: e.protocol,
    label: e.message,
    expr:
      (e.messageId ? "expert.reassembly.key" : "expert.packet.key") + " == " + JSON.stringify(key),
    identity: e.messageId ? "message:" + key : key,
    reconstructed: !!e.messageId,
    messageId: e.messageId,
  };
}
function rc85ExpertAccumulate(groups, r, p) {
  const key = JSON.stringify([p.file, r.engine, r.identity ?? r.expr]);
  let v = groups.get(key);
  if (!v) {
    v = {
      ...r,
      count: 0,
      first: p.id,
      frames: [],
      ...(r.reconstructed ? { occurrences: [] } : {}),
    };
    groups.set(key, v);
  }
  if (r.reconstructed) {
    v.count++;
    v.occurrences.push({ frame: p.id, messageId: r.messageId });
    if (v.frames.at(-1) !== p.id) {
      v.frames.push(p.id);
    }
  } else if (v.frames.at(-1) !== p.id) {
    v.count++;
    v.frames.push(p.id);
  }
  return v;
}
function rc85ExpertCsv(rows, occurrences = false) {
  const escape = (v) => {
    v = String(v ?? "");
    if (/^\s*[=+@\-]|^[\t\r]/.test(v)) {
      v = "'" + v;
    }
    return '"' + v.replaceAll('"', '""') + '"';
  };
  const header = occurrences
    ? ["Severity", "Group", "Source", "Protocol", "Finding", "Capture", "Frame", "Message"]
    : [
        "Severity",
        "Group",
        "Source",
        "Protocol",
        "Finding",
        "Capture",
        "Count",
        "First frame",
        "Scope",
      ];
  const out = [header.map(escape).join(",")];
  for (const r of rows) {
    const base = [r.severity, r.group, r.engine, r.protocol, r.label, r.capture];
    if (occurrences) {
      for (const o of r.occurrences ?? r.frames.map((frame) => ({ frame }))) {
        out.push([...base, o.frame, o.messageId ?? ""].map(escape).join(","));
      }
    } else {
      out.push(
        [...base, r.count, r.first, r.reconstructed ? "Reassembled message" : "Packet"]
          .map(escape)
          .join(",")
      );
    }
  }
  return "\ufeff" + out.join("\r\n");
}
function rc85ExpertFiltered() {
  const file = $("expertCapture").value,
    sev = $("expertSeverity").value,
    group = $("expertGroup").value,
    engine = $("expertEngine").value,
    q = $("expertSearch").value.toLowerCase();
  return rc22ExpertRows.filter(
    (r) =>
      (file === "" || String(r.file) === file) &&
      (sev === "all" || r.severity === sev) &&
      (!group || r.group === group) &&
      (!engine || r.engine === engine) &&
      [r.protocol, r.label, r.capture, r.expr, r.group, r.engine, r.severity]
        .join(" ")
        .toLowerCase()
        .includes(q)
  );
}
function rc85ExpertJump(id) {
  if (busy) {
    return;
  }
  $("expertOverview").close();
  jumpTimeline(id);
}
function rc88ExpertMessage(frame, id, group) {
  if (busy) {
    return;
  }
  const r = unifiedRows[id - 1];
  if (
    group.epoch !== unifiedEpoch ||
    !r ||
    r.frame !== frame ||
    !r.pluginEvents?.experts.some((e) => "message:" + psExpertKey(e) === group.identity)
  ) {
    $("expertAction").textContent = "Message changed; refresh Expert Info.";
    return;
  }
  $("expertOverview").close();
  $("unifiedSearch").value = "";
  $("unifiedScope").value = "all";
  $("unifiedDialog").showModal();
  unifiedRender();
  unifiedGrid?.select(id);
  unifiedGrid?.scrollIntoView(id);
  unifiedSelect(id);
}
function rc22ExpertRender() {
  const rows = rc85ExpertFiltered(),
    focused = rc22ExpertGroup && rows.includes(rc22ExpertGroup) ? rc22ExpertGroup : null;
  if (!focused) {
    rc22ExpertGroup = null;
  }
  const total = focused ? (focused.occurrences ?? focused.frames).length : rows.length,
    limit = 200,
    pages = Math.max(1, Math.ceil(total / limit));
  rc22ExpertPage = Math.min(Math.max(0, rc22ExpertPage), pages - 1);
  const begin = rc22ExpertPage * limit,
    t = $("expertTable");
  $("expertBack").hidden = !focused;
  $("expertPrev").disabled = rc22ExpertPage === 0;
  $("expertNext").disabled = rc22ExpertPage + 1 >= pages;
  $("expertPage").textContent = rc22ExpertPage + 1 + " / " + pages;
  t.replaceChildren(
    node(
      "tr",
      {},
      ...[
        "Severity",
        "Group",
        "Source",
        "Protocol",
        "Finding",
        "Capture",
        ...(focused ? ["Frame", "Message"] : ["Count", "First frame", "Scope"]),
        "Action",
      ].map((text) => node("th", { text }))
    )
  );
  const append = (r, id, messageId) => {
    const cells = [
      r.group,
      r.engine,
      r.protocol,
      r.label,
      r.capture,
      ...(focused
        ? [String(id), messageId ? "#" + messageId : "—"]
        : [fmt(r.count), String(id), r.reconstructed ? "Reassembled" : "Packet"]),
    ];
    const tr = node(
      "tr",
      {},
      node("td", { text: r.severity, class: "rc22" + r.severity }),
      ...cells.map((text) => node("td", { text })),
      node(
        "td",
        {},
        button("Go to frame", () => rc85ExpertJump(id)),
        ...(messageId ? [button("Open message", () => rc88ExpertMessage(id, messageId, r))] : []),
        ...(!focused
          ? [
              button(r.reconstructed ? "Messages" : "Frames", () => {
                rc22ExpertGroup = r;
                rc22ExpertPage = 0;
                rc22ExpertRender();
              }),
            ]
          : []),
        button("Apply filter", () => rc22ExpertApply(r))
      )
    );
    tr.ondblclick = (e) => {
      if (!e.target.closest("button")) {
        rc85ExpertJump(id);
      }
    };
    tr.oncontextmenu = (e) => {
      e.preventDefault();
      rc22ExpertSelection = r;
      const m = $("expertMenu");
      m.hidden = false;
      m.style.left = Math.max(0, Math.min(e.clientX, innerWidth - 190)) + "px";
      m.style.top = Math.max(0, Math.min(e.clientY, innerHeight - 65)) + "px";
    };
    t.append(tr);
  };
  if (focused) {
    for (const o of (focused.occurrences ?? focused.frames.map((frame) => ({ frame }))).slice(
      begin,
      begin + limit
    )) {
      append(focused, o.frame, o.messageId);
    }
  } else {
    for (const r of rows.slice(begin, begin + limit)) {
      append(r, r.first);
    }
  }
  $("expertAction").textContent = focused
    ? fmt(total) + (focused.reconstructed ? " messages · " : " frames · ") + focused.label
    : fmt(rows.length) +
      " finding groups · " +
      fmt(rows.reduce((n, r) => n + r.count, 0)) +
      " packet/message findings";
}
async function rc22ExpertApply(r) {
  if (busy) {
    $("expertAction").textContent = "Capture processing is in progress.";
    return;
  }
  const expr = "frame.capture_id == " + r.file + " && (" + r.expr + ")";
  $("expertMenu").hidden = true;
  $("expertOverview").close();
  await analysisFilter(expr);
}
async function rc22ExpertScan() {
  const gen = ++rc22ExpertGeneration;
  rc22ExpertRows = [];
  rc22ExpertGroup = null;
  rc22ExpertPage = 0;
  const ps = packets.slice();
  const rules = [],
    missing = [];
  for (const [severity, protocol, label, expr] of RC22_EXPERT_RULES) {
    try {
      const rule = {
        severity,
        protocol,
        label,
        expr,
        engine: "Built-in",
        fn: registry.compileView(expr),
      };
      rule.group = rc85BuiltinGroup(rule);
      rules.push(rule);
    } catch (e) {
      missing.push(expr);
    }
  }
  const groups = new Map();
  $("expertSummary").textContent = "Scanning loaded packets …";
  $("expertCsv").disabled = true;
  rc22ExpertRender();
  for (let i = 0; i < ps.length; i++) {
    const p = ps[i],
      capture = captures[p.file]?.name ?? String(p.file);
    for (const r of rules) {
      if (!r.fn(p.f)) {
        continue;
      }
      const { fn, ...info } = r;
      rc85ExpertAccumulate(groups, { ...info, capture, file: p.file }, p);
    }
    for (const engine of ["lua", "js"]) {
      if (p.f["expert.plugin.raw." + engine]) {
        for (const x of psExpertRead(p.f, engine)) {
          const e = { ...x, engine: engine === "lua" ? "Lua" : "JavaScript" };
          rc85ExpertAccumulate(groups, rc85PluginGroup(e, p, capture), p);
        }
      }
    }
    for (const e of psReconstructedExpertRead(p.f)) {
      rc85ExpertAccumulate(groups, { ...rc85PluginGroup(e, p, capture), epoch: unifiedEpoch }, p);
    }
    if ((i & 8191) === 8191) {
      $("expertSummary").textContent = "Scanned " + fmt(i + 1) + " / " + fmt(ps.length);
      await tick();
      if (gen !== rc22ExpertGeneration || !$("expertOverview").open) {
        return;
      }
    }
  }
  if (gen !== rc22ExpertGeneration) {
    return;
  }
  const order = ["Error", "Warning", "Note", "Chat", "Unspecified"];
  rc22ExpertRows = [...groups.values()].sort(
    (a, b) =>
      order.indexOf(a.severity) - order.indexOf(b.severity) ||
      b.count - a.count ||
      a.file - b.file ||
      a.first - b.first
  );
  const group = $("expertGroup"),
    prior = group.value;
  group.replaceChildren(
    node("option", { value: "", text: "All" }),
    ...[...new Set(rc22ExpertRows.map((r) => r.group))]
      .sort()
      .map((g) => node("option", { value: g, text: g }))
  );
  if ([...group.options].some((o) => o.value === prior)) {
    group.value = prior;
  }
  $("expertSummary").textContent =
    fmt(ps.length) +
    " loaded packets scanned · " +
    rules.length +
    " built-in rules + plugin findings" +
    (missing.length ? " · " + missing.length + " unavailable rules" : "") +
    " · snapshot, Refresh after live changes";
  $("expertCsv").disabled = false;
  rc22ExpertRender();
}
$("expertOverviewOpen").onclick = () => {
  if (busy) {
    return;
  }
  const sel = $("expertCapture");
  sel.replaceChildren(
    node("option", { value: "", text: "All captures" }),
    ...captures.map((c) => node("option", { value: String(c.id), text: c.name }))
  );
  $("expertOverview").showModal();
  rc22ExpertScan();
};
$("expertClose").onclick = () => $("expertOverview").close();
$("expertOverview").onclose = () => {
  rc22ExpertGeneration++;
  $("expertMenu").hidden = true;
};
$("expertRefresh").onclick = () => {
  if (!busy) {
    rc22ExpertScan();
  }
};
$("expertCapture").onchange =
  $("expertSeverity").onchange =
  $("expertGroup").onchange =
  $("expertEngine").onchange =
  $("expertSearch").oninput =
    () => {
      $("expertMenu").hidden = true;
      rc22ExpertGroup = null;
      rc22ExpertPage = 0;
      rc22ExpertRender();
    };
$("expertMenuApply").onclick = () => {
  if (rc22ExpertSelection) {
    rc22ExpertApply(rc22ExpertSelection);
  }
};
$("expertMenuClose").onclick = () => ($("expertMenu").hidden = true);
$("expertPrev").onclick = () => {
  rc22ExpertPage--;
  rc22ExpertRender();
};
$("expertNext").onclick = () => {
  rc22ExpertPage++;
  rc22ExpertRender();
};
$("expertBack").onclick = () => {
  rc22ExpertGroup = null;
  rc22ExpertPage = 0;
  rc22ExpertRender();
};
$("expertCsv").onclick = () =>
  download(
    "expert-info.csv",
    rc85ExpertCsv(rc22ExpertGroup ? [rc22ExpertGroup] : rc85ExpertFiltered(), !!rc22ExpertGroup),
    "text/csv;charset=utf-8"
  );
$("filterReferenceOpen").onclick = () => {
  openHelp();
  showHelpTopic("fields");
  $("helpFieldSearch").focus();
};
