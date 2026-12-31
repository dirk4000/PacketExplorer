// Cross-capture identity tracking: never guess which repeated packet is the match.
let ptGrid = null,
  ptRows = [],
  ptShown = [],
  ptSelected = null,
  ptRun = 0,
  ptBusy = false,
  ptResult = null;
const ptText = (x) => (Number.isFinite(x) ? Number(x.toFixed(6)).toString() : "—");
function ptDelta(p, a, corrected) {
  return (
    referenceSeconds(p, a) * 1000 +
    (corrected
      ? syncCorrection(p, syncModels.get(p.file)) - syncCorrection(a, syncModels.get(a.file))
      : 0)
  );
}
function ptSharedClock(a, b) {
  return syncRoot !== null && syncModels.has(a) && syncModels.has(b);
}
async function ptTrack({
  source,
  ids,
  mode,
  pred,
  limit = 50000,
  cancel = () => false,
  progress = () => {},
  yieldFn = tick,
}) {
  const groups = new Map(),
    coverage = new Map(ids.map((id) => [id, { min: Infinity, max: -Infinity, count: 0 }])),
    selected = new Set(ids);
  let scanned = 0,
    eligible = 0;
  for (const p of source) {
    if (cancel()) {
      throw Error("Cancelled.");
    }
    if (selected.has(p.file)) {
      const c = coverage.get(p.file);
      if (Number.isFinite(p.ts)) {
        const t = syncTime(p);
        c.min = Math.min(c.min, t);
        c.max = Math.max(c.max, t);
        c.count++;
      }
      if (pred(p.f)) {
        const key = syncKey(p, mode);
        if (key !== null) {
          eligible++;
          let g = groups.get(key);
          if (!g) {
            if (groups.size >= limit) {
              throw Error(
                "More than " + fmt(limit) + " packet identities. Narrow the traffic filter."
              );
            }
            groups.set(key, (g = new Map()));
          }
          let slot = g.get(p.file);
          if (slot) {
            slot.count++;
            if (slot.examples.length < 8) {
              slot.examples.push(p);
            }
          } else {
            g.set(p.file, { count: 1, examples: [p] });
          }
        }
      }
    }
    if ((++scanned & 4095) === 0) {
      progress("Scanning packet headers", scanned, source.length);
      await yieldFn();
    }
  }
  let rows = [],
    done = 0;
  for (const [key, g] of groups) {
    if (cancel()) {
      throw Error("Cancelled.");
    }
    const anchorId = ids.find((id) => g.get(id)?.count === 1),
      anchor = g.get(anchorId)?.examples[0],
      ref = g.get(ids[0]);
    let anchorBytes = null;
    const obs = [];
    let matched = 0,
      missing = 0,
      outside = 0,
      ambiguous = 0,
      mismatch = 0,
      unknown = 0;
    for (const id of ids) {
      const slot = g.get(id),
        p = slot?.examples[0];
      let status,
        raw = null,
        corrected = null;
      if (!slot) {
        const c = coverage.get(id);
        if (anchor && ptSharedClock(anchor.file, id) && c.count) {
          const t = syncTime(anchor);
          status = t < c.min || t > c.max ? "Outside observed span" : "Not observed";
          if (status === "Outside observed span") {
            outside++;
          } else {
            missing++;
          }
        } else {
          status = "Not observed (clock unknown)";
          unknown++;
        }
      } else if (slot.count > 1) {
        status = "Ambiguous";
        ambiguous++;
      } else if (!anchor) {
        status = "Ambiguous";
        ambiguous++;
      } else if (p === anchor) {
        status = "Anchor";
        matched++;
      } else {
        const n = anchor.payloadEnd - anchor.payload,
          m = p.payloadEnd - p.payload;
        if (!Number.isSafeInteger(n) || n < 0 || m !== n) {
          status = "Payload mismatch";
          mismatch++;
        } else {
          if (n) {
            if (anchorBytes === null) {
              anchorBytes = await rawBytes(captures[anchor.file], anchor.off + anchor.payload, n);
            }
            const bytes = await rawBytes(captures[id], p.off + p.payload, n);
            status =
              anchorBytes.length === n &&
              bytes.length === n &&
              anchorBytes.every((v, i) => v === bytes[i])
                ? "Matched"
                : "Payload mismatch";
          } else {
            status = "Matched";
          }
          if (status === "Matched") {
            matched++;
            raw = ptDelta(p, anchor, false);
            if (ptSharedClock(p.file, anchor.file)) {
              corrected = ptDelta(p, anchor, true);
            }
          } else {
            mismatch++;
          }
        }
      }
      obs.push({
        id,
        status,
        p,
        count: slot?.count || 0,
        examples: slot?.examples || [],
        raw,
        corrected,
      });
    }
    const f = (anchor || [...g.values()][0].examples[0]).f;
    const label =
      mode === "ptp"
        ? `PTP · ${f["ptp.source_clock"]} · Type ${f["ptp.message_type"]} · Seq ${f["ptp.sequence_id"]}`
        : mode === "ntp"
          ? `NTP ${f["ntp.mode"] === 3 ? "request" : "response"} · ${f["ntp.transmit_timestamp"]}`
          : mode === "trdp"
            ? `ComID ${f["trdp.comid"]} · Seq ${f["trdp.sequence"]}`
            : `${f["tcp.srcport"]} → ${f["tcp.dstport"]} · Seq ${f["tcp.seq"]}`;
    const state = ambiguous
      ? "Ambiguous"
      : mismatch
        ? "Payload mismatch"
        : !ref
          ? "Reference not observed"
          : missing
            ? "Not observed"
            : unknown
              ? "Clock unknown"
              : outside
                ? "Outside observed span"
                : "Matched everywhere";
    rows.push({
      id: rows.length + 1,
      key,
      label,
      state,
      anchor,
      obs,
      matched,
      missing,
      outside,
      unknown,
      ambiguous,
      mismatch,
    });
    if ((++done & 127) === 0) {
      progress("Verifying packet payloads", done, groups.size);
      await yieldFn();
    }
  }
  return { rows, eligible, coverage, ids, mode };
}
function ptStatus(t) {
  $("ptStatus").textContent = t;
}
function ptSetBusy(b) {
  ptBusy = b;
  for (const id of [
    "ptRef",
    "ptTargets",
    "ptMode",
    "ptFilter",
    "ptScan",
    "ptState",
    "ptSearch",
    "ptCsv",
    "ptClose",
  ]) {
    $(id).disabled = b;
  }
  $("ptCancel").disabled = !b;
}
function ptRender() {
  const q = $("ptSearch").value.toLowerCase(),
    s = $("ptState").value;
  ptShown = ptRows.filter(
    (r) =>
      (s === "all" || (s === "issues" ? r.state !== "Matched everywhere" : r.state === s)) &&
      (!q ||
        [r.label, r.state, r.key, ...r.obs.map((o) => captures[o.id]?.name)]
          .join(" ")
          .toLowerCase()
          .includes(q))
  );
  ptSelected = null;
  tableRows(
    ptGrid,
    ptShown.map((r) => ({
      recid: r.id,
      id: r.id,
      identity: escapeHtml(r.label),
      state: r.state,
      matched: r.matched,
      missing: r.missing + r.unknown,
      ambiguous: r.ambiguous,
      mismatch: r.mismatch,
      delta: r.obs.some((o) => o.corrected !== null)
        ? Math.max(...r.obs.filter((o) => o.corrected !== null).map((o) => Math.abs(o.corrected)))
        : null,
    }))
  );
  $("ptDetail").replaceChildren(
    node("p", {
      text: "Select a packet identity to inspect every observation point.",
    })
  );
  $("ptFrames").disabled = true;
  $("ptCsv").disabled = !ptShown.length;
  $("ptSummary").textContent =
    fmt(ptRows.length) +
    " identities · " +
    fmt(ptRows.filter((r) => r.state === "Matched everywhere").length) +
    " matched everywhere · " +
    fmt(ptRows.filter((r) => r.state !== "Matched everywhere").length) +
    " other · " +
    fmt(ptShown.length) +
    " shown";
  ptSummaryStats();
}
function ptSelect(id) {
  const r = ptRows[id - 1];
  if (!r) {
    return;
  }
  ptSelected = r;
  const h = $("ptDetail");
  h.replaceChildren(
    node("h3", { text: r.label }),
    node("p", {
      text: r.state + " · " + r.matched + " unique identical observations",
    })
  );
  const graph = node("div", { class: "ptPath" });
  for (const o of r.obs) {
    const isGood = ["Anchor", "Matched"].includes(o.status);
    const card = node(
      "div",
      { class: "ptPoint" + (isGood ? "" : " ptIssue") },
      node("strong", { text: captures[o.id]?.name || String(o.id) }),
      node("span", { text: o.status }),
      node("small", {
        text: o.p ? "Frame #" + o.p.id + " · " + packetUtc(o.p) : "No eligible observation",
      })
    );
    if (o.count > 1) {
      card.append(
        node("small", {
          text: o.count + " observations; identity is not unique (up to 8 shown)",
        })
      );
    }
    if (o.raw !== null) {
      card.append(
        node("small", {
          text: "Original Δ to anchor " + ptText(o.raw) + " ms",
        }),
        node("small", {
          text: "Aligned Δ to anchor " + ptText(o.corrected) + " ms",
        })
      );
    }
    if (o.p && syncModels.has(o.id)) {
      card.append(node("small", { text: "Corrected UTC: " + scopeDate(syncTime(o.p)) }));
    }
    for (const p of o.examples) {
      const b = node("button", { text: "Go to frame #" + p.id });
      b.onclick = () => ptJump(p);
      card.append(b);
    }
    graph.append(card);
  }
  h.append(
    graph,
    node("p", {
      text: "Capture order is user-selected, not an inferred network route. Aligned differences are residuals, not independent one-way delay measurements. Missing observations may reflect capture scope, filtering or loss.",
    })
  );
  $("ptFrames").disabled = false;
}
async function ptUseFilter(expr) {
  $("ptDialog").close();
  const standard = config.profiles.find((p) => !p.base);
  if (standard && profile().base) {
    await switchProfile(standard.id);
  }
  $("fileFilter").value = "";
  await analysisFilter(expr);
}
async function ptJump(p) {
  await ptUseFilter("frame.number == " + p.id);
  if (view.some((x) => x.id === p.id)) {
    jumpTimeline(p.id);
  } else {
    selectPacket(p.id);
  }
}
async function ptScan() {
  if (ptBusy) {
    return;
  }
  const run = ++ptRun;
  ptRows = [];
  ptResult = null;
  ptRender();
  ptSetBusy(true);
  try {
    const a = Number($("ptRef").value),
      targets = [...$("ptTargets").selectedOptions]
        .map((x) => Number(x.value))
        .filter((x) => x !== a),
      ids = [a, ...targets];
    if (!captures.some((c) => c.id === a) || ids.length < 2 || ids.length > 8) {
      throw Error("Select one reference and 1–7 target captures.");
    }
    const mode = $("ptMode").value,
      pred = registry.compileView($("ptFilter").value.trim());
    ptResult = await ptTrack({
      source: packets,
      ids,
      mode,
      pred,
      cancel: () => run !== ptRun,
      progress: (phase, n, total) => {
        ptStatus(phase + " · " + fmt(n) + " / " + fmt(total));
        $("ptProgress").max = Math.max(1, total);
        $("ptProgress").value = n;
      },
    });
    if (run !== ptRun) {
      throw Error("Cancelled.");
    }
    ptRows = ptResult.rows;
    ptRender();
    ptStatus(
      fmt(ptResult.eligible) +
        " eligible observations. Loaded model only; compare capture scopes and clock alignment."
    );
  } catch (e) {
    ptResult = null;
    ptRows = [];
    ptRender();
    ptStatus(e.message);
  } finally {
    ptSetBusy(false);
    $("ptCsv").disabled = !ptShown.length;
    $("ptProgress").value = 0;
  }
}
function ptSummaryStats() {
  const h = $("ptStats");
  h.replaceChildren();
  if (!ptResult) {
    return;
  }
  for (const id of ptResult.ids) {
    const counts = new Map(),
      d = [],
      raw = [];
    for (const r of ptShown) {
      const o = r.obs.find((x) => x.id === id);
      if (!o) {
        continue;
      }
      counts.set(o.status, (counts.get(o.status) || 0) + 1);
      if (r.anchor?.file === ptResult.ids[0]) {
        if (o.corrected !== null) {
          d.push(o.corrected);
        }
        if (o.raw !== null) {
          raw.push(o.raw);
        }
      }
    }
    const abs = d.map(Math.abs).sort((a, b) => a - b);
    h.append(
      node(
        "tr",
        {},
        ...[
          captures[id]?.name,
          (counts.get("Anchor") || 0) + (counts.get("Matched") || 0),
          counts.get("Not observed") || 0,
          counts.get("Not observed (clock unknown)") || 0,
          counts.get("Outside observed span") || 0,
          counts.get("Ambiguous") || 0,
          counts.get("Payload mismatch") || 0,
          raw.length ? ptText(syncMedian(raw)) : "—",
          d.length ? ptText(syncMedian(d)) : "—",
          abs.length ? ptText(abs[Math.ceil(abs.length * 0.95) - 1]) : "—",
        ].map((v) => node("td", { text: String(v ?? "") }))
      )
    );
  }
}
function ptReset() {
  ptRows = [];
  ptShown = [];
  ptSelected = null;
  ptResult = null;
  if (ptGrid) {
    ptRender();
  }
  ptStatus("Select captures, then run tracking.");
}
$("ptOpen").onclick = () => {
  if (busy) {
    return;
  }
  $("ptRef").replaceChildren(...captures.map((c) => new Option(c.name, String(c.id))));
  if (syncRoot !== null) {
    $("ptRef").value = String(syncRoot);
  }
  $("ptTargets").replaceChildren(
    ...captures
      .filter((c) => String(c.id) !== $("ptRef").value)
      .map((c) => new Option(c.name, String(c.id), false, true))
  );
  $("ptDialog").showModal();
  ptGrid = makeTable(
    "ps_tracking",
    "ptGrid",
    [
      ["id", "ID", 52],
      ["identity", "Packet identity", 210],
      ["state", "Result", 160],
      ["matched", "Identical", 76],
      ["missing", "Absent*", 72],
      ["ambiguous", "Ambig.", 72],
      ["mismatch", "Mismatch", 76],
      ["delta", "Max |aligned Δ| ms", 0],
    ],
    (e) => ptSelect(eventId(e)),
    (e) => ptSelect(eventId(e))
  );
  ptReset();
};
$("ptRef").onchange = () => {
  $("ptTargets").replaceChildren(
    ...captures
      .filter((c) => String(c.id) !== $("ptRef").value)
      .map((c) => new Option(c.name, String(c.id), false, true))
  );
  ptReset();
};
for (const id of ["ptTargets", "ptMode", "ptFilter"]) {
  $(id).onchange = ptReset;
}
$("ptScan").onclick = ptScan;
$("ptCancel").onclick = () => {
  ptRun++;
  ptStatus("Cancelling …");
};
$("ptClose").onclick = () => {
  if (!ptBusy) {
    $("ptDialog").close();
  }
};
$("ptDialog").oncancel = (e) => {
  if (ptBusy) {
    e.preventDefault();
  }
};
$("ptDialog").onclose = () => {
  ptGrid?.destroy();
  ptGrid = null;
  ptRows = [];
  ptShown = [];
  ptResult = null;
  ptSelected = null;
};
$("ptState").onchange = ptRender;
$("ptSearch").oninput = ptRender;
$("ptFrames").onclick = () => {
  if (ptSelected) {
    const ids = ptSelected.obs.flatMap((o) => o.examples.map((p) => p.id));
    if (ids.length) {
      ptUseFilter(ids.map((id) => "frame.number == " + id).join(" || "));
    }
  }
};
$("ptCsv").onclick = () => {
  const esc = (v) =>
    '"' +
    String(v ?? "")
      .replace(/^[=+@\-\t\r]/, (m) => (typeof v === "number" ? m : "'" + m))
      .replace(/"/g, '""') +
    '"';
  const lines = [
    "identity_id,identity,result,capture,status,observations,example_frames,original_utc,corrected_utc,raw_delta_ms,aligned_delta_ms",
  ];
  for (const r of ptShown) {
    for (const o of r.obs) {
      lines.push(
        [
          r.id,
          r.label,
          r.state,
          captures[o.id]?.name,
          o.status,
          o.count,
          o.examples.map((p) => p.id).join(";"),
          o.p ? packetUtc(o.p) : "",
          o.p && syncModels.has(o.id) ? scopeDate(syncTime(o.p)) : "",
          o.raw,
          o.corrected,
        ]
          .map(esc)
          .join(",")
      );
    }
  }
  download("packet-tracking.csv", lines.join("\r\n"), "text/csv;charset=utf-8");
};
