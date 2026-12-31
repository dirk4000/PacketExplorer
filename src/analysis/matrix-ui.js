// Communication Matrix: scope, absolute time selection and reference comparison.
let mxData = null,
  mxOpt = null,
  mxSource = [],
  mxBounds = null,
  mxBins = [],
  mxSel = null,
  mxRun = 0,
  mxZoom = 1,
  mxBase = "",
  mxFile = "",
  mxDrag = null,
  mxScanning = false;
const mxName = (n) => topoName(n),
  mxFmt = (n) =>
    n == null
      ? "—"
      : Number.isInteger(n)
        ? fmt(n)
        : n.toLocaleString("en-US", { maximumFractionDigits: 2 });
function mxStatus(s) {
  $("mxStatus").textContent = s;
}
function mxRange() {
  const start = scopeParse($("mxFrom").value),
    end = scopeParse($("mxTo").value);
  if (
    (start !== null && !Number.isFinite(start)) ||
    (end !== null && !Number.isFinite(end)) ||
    (start !== null && end !== null && start > end)
  ) {
    throw Error("Enter valid ISO 8601 start and end times.");
  }
  return { start, end };
}
function mxSetRange(a, b) {
  $("mxFrom").value = Number.isFinite(a) ? scopeDate(a) : "";
  $("mxTo").value = Number.isFinite(b) ? scopeDate(b) : "";
  mxDrawTime();
}
function mxDrawTime() {
  const svg = $("mxPlot");
  svg.replaceChildren();
  if (!mxBounds) {
    $("mxTimeLabel").textContent = "No timestamped packets in this scope.";
    return;
  }
  const { min, max } = mxBounds,
    span = max - min || 1,
    peak = Math.max(1, ...mxBins);
  let range;
  try {
    range = mxRange();
  } catch {
    range = { start: null, end: null };
  }
  const a = Math.max(0, Math.min(1000, (((range.start ?? min) - min) / span) * 1000)),
    b = Math.max(0, Math.min(1000, (((range.end ?? max) - min) / span) * 1000));
  const selected = range.start !== null || range.end !== null;
  if (selected) {
    svg.append(
      topoSvg("rect", {
        x: a,
        y: 0,
        width: Math.max(1, b - a),
        height: 70,
        fill: "#fff0db",
      })
    );
  }
  for (let i = 0; i < mxBins.length; i++) {
    const x = (i * 1000) / mxBins.length,
      w = 1000 / mxBins.length,
      h = (66 * mxBins[i]) / peak;
    if (h) {
      svg.append(
        topoSvg("rect", {
          x,
          y: 70 - h,
          width: Math.max(1, w - 0.7),
          height: h,
          fill: selected && x + w > a && x < b ? "#d97706" : "#438dc9",
        })
      );
    }
  }
  if (referenceFrame && referenceFrame.ts >= min && referenceFrame.ts <= max) {
    const x = ((referenceFrame.ts - min) / span) * 1000;
    svg.append(
      topoSvg("line", {
        x1: x,
        x2: x,
        y1: 0,
        y2: 70,
        stroke: "#9a3412",
        "stroke-width": 2,
        "vector-effect": "non-scaling-stroke",
      })
    );
  }
  if (selected) {
    svg.append(
      topoSvg("rect", {
        x: a,
        y: 0,
        width: Math.max(1, b - a),
        height: 70,
        fill: "none",
        stroke: "#b45309",
        "stroke-width": 1.5,
        "vector-effect": "non-scaling-stroke",
      })
    );
  }
  $("mxTimeLabel").textContent = scopeDate(min) + "  —  " + scopeDate(max) + " · " + mxZoom + "×";
}
function mxZoomTo(z, anchor = 0.5) {
  const box = $("mxPlotScroll"),
    w = box.clientWidth || 1,
    old = mxZoom,
    frac = (box.scrollLeft + anchor * w) / (w * old);
  mxZoom = Math.max(1, Math.min(32, z));
  $("mxPlot").style.width = mxZoom * 100 + "%";
  box.scrollLeft = frac * w * mxZoom - anchor * w;
  mxDrawTime();
}
async function mxScopeChanged() {
  const run = ++mxRun;
  mxScanning = true;
  $("mxApply").disabled = true;
  mxData = null;
  mxSel = null;
  mxRender();
  mxStatus("Scanning timestamps …");
  const scope = $("mxScope").value;
  mxBase = scope === "view" ? $("filter").value.trim() : "";
  mxFile = scope === "view" ? $("fileFilter").value : scope === "all" ? "" : scope;
  mxSource =
    scope === "view"
      ? view
      : scope === "all"
        ? packets
        : packets.filter((p) => String(p.file) === scope);
  let min = Infinity,
    max = -Infinity;
  for (let i = 0; i < mxSource.length; i++) {
    const t = mxSource[i].ts;
    if (Number.isFinite(t)) {
      min = Math.min(min, t);
      max = Math.max(max, t);
    }
    if (i && !(i % 32768)) {
      await tick();
      if (run !== mxRun) {
        return;
      }
    }
  }
  mxBounds = Number.isFinite(min) ? { min, max } : null;
  mxBins = Array(128).fill(0);
  if (mxBounds) {
    for (let i = 0; i < mxSource.length; i++) {
      const t = mxSource[i].ts;
      if (Number.isFinite(t)) {
        mxBins[Math.min(127, Math.floor(((t - min) / (max - min || 1)) * 128))]++;
      }
      if (i && !(i % 32768)) {
        await tick();
        if (run !== mxRun) {
          return;
        }
      }
    }
  }
  mxZoomTo(1);
  mxSetRange(null, null);
  mxScanning = false;
  await mxBuild();
}
async function mxBuild() {
  if (mxScanning) {
    return;
  }
  const run = ++mxRun;
  mxSel = null;
  mxData = null;
  let opt;
  try {
    const { start, end } = mxRange(),
      compare = $("mxCompare").checked,
      ref = referenceFrame?.ts;
    if (compare && !Number.isFinite(ref)) {
      throw Error("Set a packet time reference before enabling comparison.");
    }
    const lo = start ?? mxBounds?.min,
      hi = end ?? mxBounds?.max,
      duration = Number.isFinite(lo) && Number.isFinite(hi) ? Math.max(0, hi - lo) : 0;
    opt = {
      start,
      end,
      compare,
      ref,
      group: $("mxGroup").value,
      expr: $("mxFacet").value.trim(),
      duration,
      beforeDuration: compare ? Math.max(0, Math.min(hi, ref) - lo) : 0,
      afterDuration: compare ? Math.max(0, hi - Math.max(lo, ref)) : 0,
    };
    if (compare && (!Number.isFinite(lo) || !Number.isFinite(hi) || ref < lo || ref > hi)) {
      throw Error("The selected time range must contain the reference.");
    }
    opt.predicate = registry.compileView(opt.expr);
  } catch (e) {
    mxData = null;
    mxRender();
    mxStatus(e.message);
    $("mxApply").disabled = false;
    return;
  }
  mxStatus("Aggregating communication …");
  $("mxApply").disabled = true;
  $("mxCsv").disabled = true;
  $("mxFilter").disabled = true;
  $("mxMatrix").replaceChildren();
  await tick();
  if (run !== mxRun) {
    return;
  }
  const m = matrixModel();
  try {
    for (let i = 0; i < mxSource.length; i++) {
      matrixAccumulate(m, mxSource[i], opt);
      if (i && !(i % 32768)) {
        await tick();
        if (run !== mxRun) {
          return;
        }
      }
    }
  } catch (e) {
    if (run === mxRun) {
      mxStatus("Matrix error: " + e.message);
    }
    return;
  } finally {
    if (run === mxRun) {
      $("mxApply").disabled = false;
    }
  }
  if (run !== mxRun) {
    return;
  }
  mxData = m;
  mxOpt = opt;
  mxRender();
  mxDrawTime();
}
function mxRows() {
  if (!mxData) {
    return [];
  }
  const terms = $("mxSearch").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return [...mxData.edges.values()].filter((e) => {
    const a = mxData.nodes.get(e.a),
      b = mxData.nodes.get(e.b);
    return terms.every((q) =>
      [a.addr, b.addr, mxName(a), mxName(b)].join(" ").toLowerCase().includes(q)
    );
  });
}
function mxRender() {
  const host = $("mxMatrix");
  host.replaceChildren();
  $("mxFilter").disabled = true;
  $("mxCsv").disabled = !mxData;
  $("mxDetail").replaceChildren(
    node("p", {
      text: "Select a matrix cell to inspect the directed link. Orange marks selection; blue is traffic volume.",
    })
  );
  if (!mxData) {
    return;
  }
  const metric = $("mxMetric").value,
    rows = mxRows(),
    limit = Number($("mxLimit").value),
    src = new Map(),
    dst = new Map();
  for (const e of rows) {
    src.set(e.a, (src.get(e.a) || 0) + e.all.packets);
    dst.set(e.b, (dst.get(e.b) || 0) + e.all.packets);
  }
  const rank = (m) =>
    [...m]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, limit)
      .map((a) => a[0]);
  const a = rank(src),
    b = rank(dst),
    setA = new Set(a),
    setB = new Set(b),
    shown = rows.filter((e) => setA.has(e.a) && setB.has(e.b)),
    peak = shown.reduce((v, e) => Math.max(v, Math.abs(matrixValue(e, mxOpt, metric) ?? 0)), 1);
  const tab = node("table", { class: "mxTable" }),
    head = node("thead"),
    hr = node("tr");
  hr.append(node("th", { text: "Source ↓ / Destination →" }));
  for (const k of b) {
    const n = mxData.nodes.get(k);
    hr.append(node("th", { text: mxName(n), title: n.addr }));
  }
  head.append(hr);
  tab.append(head);
  const body = node("tbody");
  for (const ak of a) {
    const tr = node("tr"),
      n = mxData.nodes.get(ak);
    tr.append(node("th", { text: mxName(n), title: n.addr }));
    for (const bk of b) {
      const e = mxData.edges.get(JSON.stringify([ak, bk])),
        td = node("td");
      if (e) {
        const value = matrixValue(e, mxOpt, metric),
          level = Math.abs(value ?? 0) / peak,
          button = node("button", {
            class: "mxCell",
            text: mxFmt(value),
            title:
              mxName(n) +
              " → " +
              mxName(mxData.nodes.get(bk)) +
              " · " +
              fmt(e.all.packets) +
              " packets",
          });
        button.dataset.key = e.key;
        button.style.backgroundColor =
          value == null || value === 0
            ? "#f1f5f9"
            : value < 0
              ? `rgba(194,65,12,${0.1 + 0.73 * level})`
              : `rgba(17,105,189,${0.08 + 0.82 * level})`;
        button.style.color = level > 0.68 ? "white" : "#172637";
        button.onclick = () => mxSelect(e, button);
        button.ondblclick = () => mxApplyFilter("all");
        td.append(button);
      } else {
        td.textContent = "—";
      }
      tr.append(td);
    }
    body.append(tr);
  }
  tab.append(body);
  host.append(tab);
  if (!rows.length) {
    host.append(node("p", { text: "No matching directed links." }));
  }
  $("mxLegend").textContent = mxOpt.compare
    ? "Delta = after − before. Blue: increase; orange: decrease. Selected cell has an orange outline."
    : "Blue intensity represents the selected metric. Orange outline: selected cell.";
  const n = shown.reduce((s, e) => s + e.all.packets, 0);
  mxStatus(
    `${fmt(mxData.total)} mapped packets · ${fmt(mxData.unmapped)} unmapped · ${fmt(mxData.excluded)} excluded · ${fmt(mxData.untimed)} untimed excluded. Showing ${shown.length}/${rows.length} matching links (${fmt(n)} packets). CSV includes all matching links.`
  );
  if (mxSel) {
    const el = [...host.querySelectorAll("button.mxCell")].find((x) => x.dataset.key === mxSel.key);
    if (el) {
      mxSelect(mxSel, el);
    } else {
      mxSel = null;
    }
  }
}
function mxSelect(e, button) {
  mxSel = e;
  for (const x of $("mxMatrix").querySelectorAll("button.mxCell")) {
    x.classList.toggle("selected", x === button);
  }
  const a = mxData.nodes.get(e.a),
    b = mxData.nodes.get(e.b),
    detail = $("mxDetail");
  detail.replaceChildren(node("strong", { text: mxName(a) + " → " + mxName(b) }));
  const fact = (k, v) =>
    detail.append(
      node("div", { class: "topoFact" }, node("span", { text: k }), node("span", { text: v }))
    );
  fact("Source / destination", a.addr + " → " + b.addr);
  for (const [k, l] of [
    ["packets", "Packets"],
    ["bytes", "Frame bytes"],
    ["bandwidth", "Average bit/s"],
    ["comids", "Distinct ComIDs"],
    ["errors", "Flagged packets"],
  ]) {
    const v = matrixMetric(e.all, k, mxOpt.duration);
    fact(l, mxFmt(v));
    if (mxOpt.compare) {
      fact(
        "Before / after",
        mxFmt(matrixMetric(e.before, k, mxOpt.beforeDuration)) +
          " / " +
          mxFmt(matrixMetric(e.after, k, mxOpt.afterDuration))
      );
    }
  }
  if (mxOpt.compare) {
    const row = node("div", { class: "mxDetailActions" });
    for (const [k, t] of [
      ["before", "Filter before"],
      ["after", "Filter after"],
    ]) {
      const x = node("button", { text: t });
      x.onclick = () => mxApplyFilter(k);
      row.append(x);
    }
    detail.append(row);
  }
  $("mxFilter").disabled = false;
}
function mxNumber(t) {
  return Math.abs(t) >= 1e-6 ? String(t) : t.toFixed(12);
}
async function mxApplyFilter(part) {
  if (!mxSel || !mxOpt) {
    return;
  }
  const a = mxData.nodes.get(mxSel.a),
    b = mxData.nodes.get(mxSel.b),
    o = mxOpt,
    clauses = [matrixEndpointExpr(a, "src", o.group), matrixEndpointExpr(b, "dst", o.group)];
  if (mxBase) {
    clauses.push(mxBase);
  }
  if (mxFile !== "") {
    clauses.push("frame.capture_id == " + Number(mxFile));
  }
  if (o.expr) {
    clauses.push(o.expr);
  }
  if (o.start !== null) {
    clauses.push("frame.time_epoch >= " + mxNumber(o.start));
  }
  if (o.end !== null) {
    clauses.push("frame.time_epoch <= " + mxNumber(o.end));
  }
  if (part === "before" || part === "after") {
    clauses.push("frame.time_epoch " + (part === "before" ? "<" : ">=") + " " + mxNumber(o.ref));
  }
  if (o.compare) {
    clauses.push("frame.time_epoch");
  }
  $("mxDialog").close();
  $("fileFilter").value = mxFile;
  await analysisFilter(clauses.map((x) => "(" + x + ")").join(" && "));
}
$("mxOpen").onclick = () => {
  if (busy) {
    return;
  }
  $("mxScope").replaceChildren(
    new Option("Displayed packets", "view"),
    new Option("All loaded packets", "all"),
    ...captures.map((c) => new Option(c.name, String(c.id)))
  );
  $("mxCompare").checked = false;
  $("mxCompare").disabled = !referenceFrame;
  $("mxRef").textContent = referenceFrame
    ? "Reference: " + scopeDate(referenceFrame.ts)
    : "No time reference set";
  $("mxFacet").value = "";
  $("mxPreset").value = "";
  $("mxSearch").value = "";
  $("mxDialog").showModal();
  mxScopeChanged();
};
$("mxClose").onclick = () => $("mxDialog").close();
$("mxDialog").onclose = () => {
  mxRun++;
  mxScanning = false;
  mxSource = [];
  mxData = null;
  mxSel = null;
  $("mxApply").disabled = false;
};
$("mxScope").onchange = mxScopeChanged;
$("mxApply").onclick = mxBuild;
$("mxGroup").onchange = mxBuild;
$("mxCompare").onchange = mxBuild;
$("mxMetric").onchange = mxRender;
$("mxLimit").onchange = mxRender;
$("mxSearch").oninput = mxRender;
$("mxFilter").onclick = () => mxApplyFilter("all");
$("mxFull").onclick = () => {
  mxSetRange(null, null);
  mxBuild();
};
$("mxZoomIn").onclick = () => mxZoomTo(mxZoom * 2);
$("mxZoomOut").onclick = () => mxZoomTo(mxZoom / 2);
$("mxZoomReset").onclick = () => mxZoomTo(1);
$("mxFacet").onkeydown = (e) => {
  if (e.key === "Enter") {
    mxBuild();
  }
};
$("mxPreset").onchange = () => {
  const v = $("mxPreset").value;
  if (v) {
    $("mxFacet").value = v;
  } else {
    $("mxFacet").value = "";
  }
  mxBuild();
};
for (const id of ["mxFrom", "mxTo"]) {
  scopeWirePicker(id, () => {
    mxDrawTime();
    mxBuild();
  });
  $(id).onchange = () => {
    mxDrawTime();
    mxBuild();
  };
}
const mxPlot = $("mxPlot");
mxPlot.onwheel = (e) => {
  if (e.shiftKey) {
    e.preventDefault();
    $("mxPlotScroll").scrollLeft += e.deltaY;
    return;
  }
  e.preventDefault();
  const r = $("mxPlotScroll").getBoundingClientRect();
  mxZoomTo(
    mxZoom * (e.deltaY < 0 ? 2 : 0.5),
    Math.max(0, Math.min(1, (e.clientX - r.left) / r.width))
  );
};
function mxAt(e) {
  const r = mxPlot.getBoundingClientRect();
  return (
    mxBounds.min +
    Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * (mxBounds.max - mxBounds.min)
  );
}
mxPlot.onpointerdown = (e) => {
  if (e.button !== 0 || !mxBounds) {
    return;
  }
  mxDrag = mxAt(e);
  mxPlot.setPointerCapture(e.pointerId);
};
mxPlot.onpointermove = (e) => {
  if (mxDrag !== null) {
    const t = mxAt(e);
    mxSetRange(Math.min(t, mxDrag), Math.max(t, mxDrag));
  }
};
mxPlot.onpointerup = (e) => {
  if (mxDrag !== null) {
    const t = mxAt(e);
    mxSetRange(Math.min(t, mxDrag), Math.max(t, mxDrag));
    mxDrag = null;
    mxBuild();
  }
};
mxPlot.onpointercancel = () => {
  mxDrag = null;
};
$("mxCsv").onclick = () => {
  if (!mxData) {
    return;
  }
  const metric = $("mxMetric").value,
    esc = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"',
    safe = (v) => (/^[=+@\-\t\r]/.test(v) ? "'" + v : v),
    lines = [
      [
        "source",
        "destination",
        "packets",
        "frame_bytes",
        "avg_bit_s",
        "distinct_comids",
        "flagged_packets",
        "metric",
        "value",
        "before",
        "after",
      ].join(","),
    ];
  for (const e of mxRows()) {
    const a = mxData.nodes.get(e.a),
      b = mxData.nodes.get(e.b);
    lines.push(
      [
        safe(a.addr),
        safe(b.addr),
        e.all.packets,
        e.all.bytes,
        matrixMetric(e.all, "bandwidth", mxOpt.duration),
        e.all.comids.size,
        e.all.errors,
        metric,
        matrixValue(e, mxOpt, metric),
        mxOpt.compare ? matrixMetric(e.before, metric, mxOpt.beforeDuration) : "",
        mxOpt.compare ? matrixMetric(e.after, metric, mxOpt.afterDuration) : "",
      ]
        .map(esc)
        .join(",")
    );
  }
  download("communication-matrix.csv", "\ufeff" + lines.join("\r\n"), "text/csv;charset=utf-8");
};
