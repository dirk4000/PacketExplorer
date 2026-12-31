// RC69 Industrial Timing snapshot controller.
let timingModel = null,
  timingGrid = null,
  timingSampleGrid = null,
  timingSelected = null,
  timingSample = null,
  timingZoom = null,
  timingBin = null,
  timingAxes = null,
  timingDrag = null,
  timingGeneration = 0,
  timingResize = null,
  timingRunning = false;
const timingKeys = new Set(),
  timingOverrides = new Map();
const timingN = (x) => (Number.isFinite(x) ? Number(x.toFixed(6)) : "—");
const timingFlags = (s) =>
  [
    ["Late", s.late],
    ["Early", s.early],
    ["Gap candidate", s.gap],
    ["Gap recovered", s.recovered],
    ["Repeated counter", s.duplicate],
    ["Backward counter", s.backward],
    ["Counter discontinuity", s.discontinuity],
    ["Timestamp regression", s.regression],
    ["Missing timestamp", s.untimed],
  ]
    .filter((x) => x[1])
    .map((x) => x[0])
    .join(" · ");
function timingClearColumns() {
  for (const k of timingKeys) {
    packetStores.fields.columns.get(k)?.reset();
  }
  timingKeys.clear();
}
function resetIndustrialTiming() {
  timingGeneration++;
  timingClearColumns();
  timingOverrides.clear();
  timingModel = null;
  timingSelected = null;
  timingSample = null;
  timingZoom = null;
  timingBin = null;
  if ($("timingDialog").open) {
    $("timingSummary").textContent = "Capture or decode state changed. Analyze again.";
    timingRender();
  }
}
function timingOptions() {
  const n = Number($("timingNominal").value),
    t = Number($("timingTolerance").value);
  if (!Number.isFinite(n) || n < 0 || n > 86400000 || !Number.isFinite(t) || t < 0 || t > 1000) {
    throw Error("Cycle must be 0–86,400,000 ms and tolerance 0–1,000%.");
  }
  return { nominal: n, tolerance: t, overrides: timingOverrides };
}
async function timingRun() {
  if (busy || timingRunning) {
    return;
  }
  if (
    (typeof liveSocket !== "undefined" && liveSocket) ||
    (typeof liveLoading !== "undefined" && liveLoading) ||
    (typeof livePending === "function" && livePending())
  ) {
    $("timingSummary").textContent = "Stop live reception before taking a timing snapshot.";
    return;
  }
  const gen = ++timingGeneration,
    old = timingSelected?.key;
  let opts;
  try {
    opts = timingOptions();
  } catch (e) {
    $("timingSummary").textContent = e.message;
    return;
  }
  timingRunning = true;
  setBusy(true);
  $("timingRecalc").disabled = true;
  $("timingSummary").textContent = "Scanning loaded captures …";
  try {
    const result = await industrialTimingAnalyze(
      packets,
      xmlProject.telegrams,
      opts,
      async (n, total) => {
        if (gen !== timingGeneration) {
          return false;
        }
        $("timingSummary").textContent = "Scanned " + fmt(n) + " / " + fmt(total) + " packets …";
        await tick();
        return gen === timingGeneration;
      },
      unifiedRows
    );
    if (!result || gen !== timingGeneration) {
      return;
    }
    timingClearColumns();
    for (const r of result.rows) {
      for (const s of r.samples) {
        for (const [k, v] of Object.entries(timingSampleFields(r, s))) {
          const col = packetStores.fields.ensure(k, v);
          timingKeys.add(k);
          col.set(s.frame - 1, v);
          if (k === "timing.stream") {
            for (const id of s.frames || []) {
              if (id !== s.frame) {
                col.set(id - 1, v);
              }
            }
          }
        }
      }
    }
    timingModel = result;
    timingSelected = result.rows.find((r) => r.key === old) || null;
    timingSample = null;
    timingZoom = null;
    timingBin = null;
    virtualDirty = true;
    invalidatePostings();
    refreshRegistry();
    await applyFilter(false, false);
    if (gen === timingGeneration && $("timingDialog").open) {
      timingRender();
    }
  } catch (e) {
    $("timingSummary").textContent = "Timing analysis: " + e.message;
  } finally {
    timingRunning = false;
    setBusy(false);
    $("timingRecalc").disabled = false;
  }
}
function timingVisibleRows() {
  if (!timingModel) {
    return [];
  }
  const protocol = $("timingProtocol").value,
    q = $("timingSearch").value.toLowerCase(),
    scope =
      $("timingScope").value === "view"
        ? new Set(view.flatMap((p) => p.f["timing.stream"] ?? []))
        : null,
    issues = $("timingOnlyIssues").checked;
  return timingModel.rows.filter(
    (r) =>
      (protocol === "all" || r.protocol === protocol) &&
      (!scope || scope.has(r.id)) &&
      (!issues || r.issues) &&
      [r.protocol, r.src, r.dst, r.extra, r.iface, captures[r.file]?.name]
        .join(" ")
        .toLowerCase()
        .includes(q)
  );
}
function timingRender() {
  if (!$("timingDialog").open) {
    return;
  }
  const rows = timingVisibleRows();
  if (!rows.includes(timingSelected)) {
    timingSelected = null;
  }
  timingGrid?.destroy();
  timingGrid = makeTable(
    "ps_timing",
    "timingGrid",
    [
      ["protocol", "Protocol", 100],
      ["selector", "Stream / pattern", 185],
      ["src", "Source", 150],
      ["dst", "Destination", 150],
      ["scope", "Capture / interface", 180],
      ["count", "Observed", 85],
      ["n", "Intervals", 80],
      ["nom", "Nominal ms", 90],
      ["min", "Min ms", 85],
      ["mean", "Arrival mean ms", 105],
      ["cycleMean", "Consecutive mean ms", 120],
      ["max", "Max ms", 85],
      ["sd", "σ ms", 85],
      ["p95", "P95 ms", 85],
      ["p99", "P99 ms", 85],
      ["late", "Late", 65],
      ["unobs", "Unobs. cand.", 100],
      ["issues", "Hints", 70],
    ],
    (e) => timingSelect(eventId(e)),
    (e) => timingSelect(eventId(e))
  );
  tableRows(
    timingGrid,
    rows.map((r) => ({
      recid: r.id,
      protocol: r.protocol,
      selector: escapeHtml(r.extra),
      src: escapeHtml(r.src ?? "—"),
      dst: escapeHtml(r.dst ?? "—"),
      scope: escapeHtml(
        (captures[r.file]?.name ?? r.file) +
          " / " +
          (r.iface ?? "—") +
          (r.vlan != null ? " / VLAN " + r.vlan : "")
      ),
      count: r.samples.length,
      n: r.stats.n,
      nom: timingN(r.nominal),
      min: timingN(r.stats.min),
      mean: timingN(r.stats.mean),
      cycleMean: timingN(r.cycleStats.mean),
      max: timingN(r.stats.max),
      sd: timingN(r.stats.sd),
      p95: timingN(r.stats.p95),
      p99: timingN(r.stats.p99),
      late: r.late,
      unobs: r.counterUnit === null ? "—" : r.unobserved,
      issues: r.issues,
    }))
  );
  if (timingModel) {
    $("timingSummary").textContent =
      fmt(rows.length) +
      " / " +
      fmt(timingModel.rows.length) +
      " streams · " +
      fmt(timingModel.observations) +
      " observations" +
      (timingModel.limited
        ? " · ANALYSIS LIMITED: " +
          fmt(timingModel.omitted) +
          " additional observations not analyzed"
        : "") +
      " · Capture timestamps (original clock)";
  }
  $("timingSummaryCSV").disabled = !rows.length;
  if (timingSelected) {
    timingGrid.select(timingSelected.id);
  }
  timingShowSelection();
}
function timingSelect(id) {
  const r = timingModel?.rows.find((x) => x.id === id);
  if (!r) {
    return;
  }
  timingSelected = r;
  timingSample = null;
  timingZoom = null;
  timingBin = null;
  timingShowSelection();
}
function timingShowSelection() {
  const r = timingSelected;
  for (const k of [
    "timingStreamNominal",
    "timingStreamTol",
    "timingOverride",
    "timingClearOverride",
    "timingFilter",
    "timingFilterIssues",
    "timingCSV",
  ]) {
    $(k).disabled = !r;
  }
  $("timingUseMedian").disabled = !(r?.stats.p50 > 0);
  $("timingStreamNominal").value = r?.nominal ?? 0;
  $("timingStreamTol").value = r?.tolerance ?? 10;
  const stats = $("timingStats");
  stats.replaceChildren();
  if (r) {
    const a = r.stats,
      j = r.jitterStats;
    for (const [label, value] of [
      ["Intervals", a.n],
      ["Min (ms)", timingN(a.min)],
      ["Mean (ms)", timingN(a.mean)],
      ["Max (ms)", timingN(a.max)],
      ["Std dev (ms)", timingN(a.sd)],
      ["P50 (ms)", timingN(a.p50)],
      ["P95 (ms)", timingN(a.p95)],
      ["P99 (ms)", timingN(a.p99)],
      ["Jitter σ (ms)", timingN(j.sd)],
      ["Consecutive mean (ms)", timingN(r.cycleStats.mean)],
      ["Consecutive P99 (ms)", timingN(r.cycleStats.p99)],
      ["Late / early", r.late + " / " + r.early],
      ["Unobserved candidates", r.counterUnit === null ? "—" : r.unobserved],
    ]) {
      stats.append(
        node(
          "div",
          { class: "timingStat" },
          node("small", { text: label }),
          node("strong", { text: String(value) })
        )
      );
    }
    $("timingDetail").textContent =
      r.protocol +
      " · " +
      r.extra +
      " · Nominal: " +
      (r.nominal === null
        ? "not configured"
        : timingN(r.nominal) + " ms (" + r.nominalSource + ") ± " + r.tolerance + "%") +
      " · " +
      r.gaps +
      " counter gap candidates / " +
      r.recovered +
      " later observed · " +
      r.duplicates +
      " repeated / " +
      r.backward +
      " backward / " +
      r.discontinuities +
      " discontinuities · " +
      r.slots +
      " arrival-based empty-slot estimates" +
      (r.trackingLimited ? " · gap recovery tracking limited" : "") +
      (r.protocol === "EtherCAT"
        ? " · WKC shown for each observation; no direction or missing-counter inference."
        : "");
  } else {
    $("timingDetail").textContent = "Select a stream.";
  }
  timingSampleRender();
  timingDraw();
}
function timingSamplesVisible() {
  const r = timingSelected;
  if (!r) {
    return [];
  }
  let a = r.samples;
  if ($("timingSampleIssues").checked) {
    a = a.filter((s) => s.issue);
  }
  if (timingBin) {
    a = a.filter(
      (s) =>
        Number.isFinite(s[timingBin.key]) &&
        Math.min(
          timingBin.bins - 1,
          Math.max(
            0,
            Math.floor(
              (s[timingBin.key] - timingBin.min) /
                ((timingBin.max - timingBin.min) / timingBin.bins)
            )
          )
        ) === timingBin.index
    );
  }
  return a;
}
function timingSampleRender() {
  const a = timingSamplesVisible(),
    max = 10000;
  timingSampleGrid?.destroy();
  timingSampleGrid = makeTable(
    "ps_timing_samples",
    "timingSampleGrid",
    [
      ["recid", "Frame", 75],
      ["time", "Time (s)", 105],
      ["interval", "Interval ms", 100],
      ["jitter", "Jitter ms", 100],
      ["cycle", "Consecutive ms", 105],
      ["counter", "Counter", 95],
      ["step", "Step", 85],
      ["counterMs", "Counter ms", 100],
      ["gap", "Gap cand.", 85],
      ["unobs", "Unobs.", 80],
      ["wkc", "WKC (observed)", 120],
      ["flags", "Hints", 0],
    ],
    (e) => timingSampleSelect(eventId(e)),
    (e) => {
      timingSampleSelect(eventId(e));
      void timingJump();
    }
  );
  tableRows(
    timingSampleGrid,
    a.slice(0, max).map((s) => ({
      recid: s.frame,
      time: timingN(s.x),
      interval: timingN(s.interval),
      jitter: timingN(s.jitter),
      cycle: timingN(s.cycle),
      counter: timingN(s.counter),
      step: timingN(s.step),
      counterMs: timingN(s.counterMs),
      gap: s.gap ?? "—",
      unobs: s.unobserved ?? "—",
      wkc: escapeHtml(s.wkc ?? "—"),
      flags: escapeHtml(timingFlags(s) || "—"),
    }))
  );
  if (timingSample && a.slice(0, max).some((s) => s.frame === timingSample.frame)) {
    timingSampleGrid.select(timingSample.frame);
  }
  $("timingSampleInfo").textContent =
    fmt(a.length) +
    " samples" +
    (a.length > max ? " · first " + fmt(max) + " in table; plot and CSV use all" : "") +
    (timingBin ? " · bin " + timingN(timingBin.lo) + " to " + timingN(timingBin.hi) + " ms" : "") +
    (timingSample
      ? " · selected frame " + timingSample.frame + " (" + timingN(timingSample.interval) + " ms)"
      : "");
  $("timingJump").disabled = !timingSample;
}
function timingSampleSelect(id) {
  const s = timingSelected?.samples.find((x) => x.frame === id);
  if (!s) {
    return;
  }
  timingSample = s;
  $("timingJump").disabled = false;
  const info = $("timingSampleInfo");
  info.textContent =
    "Frame " +
    s.frame +
    " · interval " +
    timingN(s.interval) +
    " ms · " +
    (timingFlags(s) || "no timing hints");
  timingDraw();
}
async function timingJump() {
  if (busy) {
    return;
  }
  const id = timingSample?.frame;
  if (!id) {
    return;
  }
  $("timingDialog").close();
  if (!view.some((p) => p.id === id)) {
    const standard = config.profiles.find((p) => !p.base);
    if (standard && profile().base) {
      await switchProfile(standard.id);
    }
    await analysisFilter("frame.number == " + id);
  }
  if (view.some((p) => p.id === id)) {
    jumpTimeline(id);
  } else {
    selectPacket(id);
  }
}
function timingDraw() {
  const c = $("timingPlot"),
    d = c.getContext("2d");
  if (!d) {
    return;
  }
  const w = (c.width = Math.max(280, c.clientWidth || 850)),
    h = (c.height = 245),
    r = timingSelected,
    mode = $("timingMode").value,
    hist = mode.startsWith("hist"),
    key = hist ? (mode === "histJitter" ? "jitter" : "interval") : mode;
  d.fillStyle = "#fff";
  d.fillRect(0, 0, w, h);
  d.font = "11px system-ui";
  d.fillStyle = "#506579";
  timingAxes = null;
  if (hist || !r) {
    syncTimePan("timingPan", null, null, null);
  }
  if (!r) {
    d.fillText("Select a stream to view timing.", 12, 22);
    return;
  }
  const a = r.samples.filter((s) => Number.isFinite(s[key]) && (hist || Number.isFinite(s.x)));
  if (!a.length) {
    syncTimePan("timingPan", null, null, null);
    d.fillText(
      key === "jitter" || key === "cycleJitter"
        ? "Configure a nominal cycle to calculate jitter."
        : "No measurements for this metric.",
      12,
      22
    );
    return;
  }
  const left = 62,
    right = w - 15,
    top = 20,
    bottom = h - 38;
  if (hist) {
    const z = timingHistogram(a, key),
      max = Math.max(...z.bins.map((b) => b.count)),
      bw = (right - left) / z.bins.length;
    for (const [i, b] of z.bins.entries()) {
      const bh = (b.count / max) * (bottom - top);
      d.fillStyle = timingBin?.index === i ? "#bd531b" : "#2878b1";
      d.fillRect(left + i * bw, bottom - bh, Math.max(1, bw - 1), bh);
    }
    d.fillStyle = "#506579";
    d.fillText("Count", 5, 12);
    d.fillText(String(max), 5, top + 7);
    d.fillText(timingN(z.min) + " ms", left, bottom + 17);
    d.textAlign = "right";
    d.fillText(timingN(z.max) + " ms", right, bottom + 17);
    d.textAlign = "left";
    d.fillText(z.n + " samples · click bin to inspect", left, h - 4);
    timingAxes = { hist: true, key, bins: z.bins, left, right, top, bottom };
    return;
  }
  let flo = Infinity,
    fhi = -Infinity;
  for (const s of a) {
    flo = Math.min(flo, s.x);
    fhi = Math.max(fhi, s.x);
  }
  if (flo === fhi) {
    fhi = flo + 0.000001;
  }
  let [lo, hi] = timingZoom || [flo, fhi];
  lo = Math.max(flo, lo);
  hi = Math.min(fhi, hi);
  if (hi <= lo) {
    lo = flo;
    hi = fhi;
  }
  const full = [flo, fhi];
  syncTimePan("timingPan", full, [lo, hi], (l, h) => {
    timingZoom = [l, h];
    timingDraw();
  });
  let mn = Infinity,
    mx = -Infinity;
  for (const s of a) {
    if (s.x >= lo && s.x <= hi) {
      mn = Math.min(mn, s[key]);
      mx = Math.max(mx, s[key]);
    }
  }
  const ref = (key === "jitter" || key === "cycleJitter") && r.nominal !== null ? 0 : r.nominal,
    slack = r.nominal === null ? null : (r.nominal * r.tolerance) / 100;
  if (Number.isFinite(ref)) {
    mn = Math.min(mn, ref - slack);
    mx = Math.max(mx, ref + slack);
  }
  if (!Number.isFinite(mn)) {
    mn = 0;
    mx = 1;
  }
  if (mn === mx) {
    mn -= Math.max(0.000001, Math.abs(mn) * 0.01);
    mx += Math.max(0.000001, Math.abs(mx) * 0.01);
  }
  const X = (x) => left + ((x - lo) / (hi - lo)) * (right - left),
    Y = (y) => bottom - ((y - mn) / (mx - mn)) * (bottom - top);
  if (Number.isFinite(ref)) {
    d.fillStyle = "#e2f1e7";
    const y = Y(ref + slack);
    d.fillRect(left, y, right - left, Math.max(1, Y(ref - slack) - y));
  }
  for (let i = 0; i <= 4; i++) {
    const y = top + ((bottom - top) * i) / 4;
    d.strokeStyle = "#e1e6eb";
    d.beginPath();
    d.moveTo(left, y);
    d.lineTo(right, y);
    d.stroke();
    d.fillStyle = "#506579";
    d.fillText((mx - ((mx - mn) * i) / 4).toPrecision(5), 4, y + 4);
    d.textAlign = i === 4 ? "right" : i === 0 ? "left" : "center";
    d.fillText((lo + ((hi - lo) * i) / 4).toFixed(5), left + ((right - left) * i) / 4, bottom + 17);
    d.textAlign = "left";
  }
  if (Number.isFinite(ref)) {
    d.strokeStyle = "#16836d";
    d.setLineDash([5, 4]);
    d.beginPath();
    d.moveTo(left, Y(ref));
    d.lineTo(right, Y(ref));
    d.stroke();
    d.setLineDash([]);
  }
  const width = Math.max(1, Math.ceil(right - left)),
    mins = new Float64Array(width).fill(Infinity),
    maxs = new Float64Array(width).fill(-Infinity),
    bad = new Uint8Array(width);
  for (const s of a) {
    if (s.x >= lo && s.x <= hi) {
      const i = Math.min(width - 1, Math.max(0, Math.floor(X(s.x) - left)));
      mins[i] = Math.min(mins[i], s[key]);
      maxs[i] = Math.max(maxs[i], s[key]);
      if (s.issue) {
        bad[i] = 1;
      }
    }
  }
  for (let i = 0; i < width; i++) {
    if (Number.isFinite(mins[i])) {
      d.fillStyle = bad[i] ? "#b84c21" : "#2878b1";
      const y = Y(maxs[i]);
      d.fillRect(left + i, y, 2, Math.max(3, Y(mins[i]) - y));
    }
  }
  if (
    timingSample &&
    Number.isFinite(timingSample.x) &&
    timingSample.x >= lo &&
    timingSample.x <= hi
  ) {
    d.strokeStyle = "#a23b25";
    d.beginPath();
    d.moveTo(X(timingSample.x), top);
    d.lineTo(X(timingSample.x), bottom);
    d.stroke();
  }
  d.fillStyle = "#506579";
  d.fillText(
    "Time relative to first timestamp (s) · " + (key === "counterMs" ? "counter ticks → ms" : "ms"),
    left,
    h - 4
  );
  timingAxes = {
    hist: false,
    key,
    left,
    right,
    top,
    bottom,
    lo,
    hi,
    full,
    mn,
    mx,
  };
}
function timingPoint(e) {
  const c = $("timingPlot"),
    r = c.getBoundingClientRect();
  return {
    x: ((e.clientX - r.left) * c.width) / Math.max(1, r.width),
    y: ((e.clientY - r.top) * c.height) / Math.max(1, r.height),
  };
}
const timingCanvas = $("timingPlot");
timingCanvas.onpointerdown = (e) => {
  if (!timingAxes) {
    return;
  }
  timingDrag = { ...timingPoint(e), client: e.clientX };
  timingCanvas.setPointerCapture?.(e.pointerId);
};
timingCanvas.onpointercancel = () => {
  timingDrag = null;
};
timingCanvas.onpointerup = (e) => {
  const ax = timingAxes,
    start = timingDrag;
  timingDrag = null;
  if (!ax || !start || !timingSelected) {
    return;
  }
  const pos = timingPoint(e);
  if (ax.hist) {
    if (pos.x < ax.left || pos.x > ax.right) {
      return;
    }
    const i = Math.min(
        ax.bins.length - 1,
        Math.floor(((pos.x - ax.left) / (ax.right - ax.left)) * ax.bins.length)
      ),
      b = ax.bins[i];
    timingBin = {
      ...b,
      index: i,
      key: ax.key,
      min: ax.bins[0].lo,
      max: ax.bins.at(-1).hi,
      bins: ax.bins.length,
    };
    timingSample = timingSelected.samples.find((s) => s.frame === b.first) || null;
    timingSampleRender();
    timingDraw();
    return;
  }
  const tx = (x) =>
      ax.lo + Math.max(0, Math.min(1, (x - ax.left) / (ax.right - ax.left))) * (ax.hi - ax.lo),
    at = tx(pos.x);
  if (Math.abs(e.clientX - start.client) > 6) {
    const a = tx(start.x);
    if (at !== a) {
      timingZoom = [Math.min(at, a), Math.max(at, a)];
      timingDraw();
    }
    return;
  }
  let best = null,
    dist = Infinity;
  for (const s of timingSelected.samples) {
    if (Number.isFinite(s[ax.key]) && Number.isFinite(s.x) && s.x >= ax.lo && s.x <= ax.hi) {
      const dx = ((s.x - at) / (ax.hi - ax.lo)) * (ax.right - ax.left),
        dy = ax.bottom - ((s[ax.key] - ax.mn) / (ax.mx - ax.mn)) * (ax.bottom - ax.top) - pos.y,
        z = dx * dx + dy * dy;
      if (z < dist) {
        dist = z;
        best = s;
      }
    }
  }
  if (best) {
    timingSampleSelect(best.frame);
    timingSampleGrid?.select(best.frame);
  }
};
timingCanvas.addEventListener(
  "wheel",
  (e) => {
    const ax = timingAxes;
    if (!ax || ax.hist) {
      return;
    }
    e.preventDefault();
    const p = timingPoint(e),
      ratio = Math.max(0, Math.min(1, (p.x - ax.left) / (ax.right - ax.left))),
      span = Math.min(
        ax.full[1] - ax.full[0],
        Math.max(
          Math.min(0.000001, ax.full[1] - ax.full[0]),
          (ax.hi - ax.lo) * (e.deltaY < 0 ? 0.65 : 1.55)
        )
      ),
      anchor = ax.lo + ratio * (ax.hi - ax.lo),
      lo = Math.max(ax.full[0], Math.min(ax.full[1] - span, anchor - ratio * span));
    timingZoom = [lo, lo + span];
    timingDraw();
  },
  { passive: false }
);
$("timingOpen").onclick = () => {
  if (busy) {
    return;
  }
  $("timingDialog").showModal();
  timingResize?.disconnect();
  if (typeof ResizeObserver === "function") {
    timingResize = new ResizeObserver(() => {
      if ($("timingDialog").open) {
        timingDraw();
      }
    });
    timingResize.observe(timingCanvas);
  }
  if (timingModel) {
    timingRender();
  } else {
    timingRender();
    void timingRun();
  }
};
$("timingClose").onclick = () => $("timingDialog").close();
$("timingDialog").onclose = () => {
  timingGeneration++;
  timingResize?.disconnect();
  timingGrid?.destroy();
  timingSampleGrid?.destroy();
  timingGrid = null;
  timingSampleGrid = null;
  timingAxes = null;
};
$("timingRecalc").onclick = timingRun;
$("timingSearch").oninput = timingRender;
for (const k of ["timingProtocol", "timingScope", "timingOnlyIssues"]) {
  $(k).onchange = timingRender;
}
$("timingOverride").onclick = () => {
  if (!timingSelected || busy) {
    return;
  }
  const nominal = Number($("timingStreamNominal").value),
    tolerance = Number($("timingStreamTol").value);
  if (
    !Number.isFinite(nominal) ||
    nominal < 0 ||
    nominal > 86400000 ||
    !Number.isFinite(tolerance) ||
    tolerance < 0 ||
    tolerance > 1000
  ) {
    $("timingSummary").textContent = "Invalid nominal cycle or tolerance.";
    return;
  }
  timingOverrides.set(timingSelected.key, { nominal, tolerance });
  void timingRun();
};
$("timingUseMedian").onclick = () => {
  if (busy || !timingSelected || !(timingSelected.stats.p50 > 0)) {
    return;
  }
  $("timingStreamNominal").value = timingSelected.stats.p50;
  $("timingOverride").click();
};
$("timingClearOverride").onclick = () => {
  if (!busy && timingSelected) {
    timingOverrides.delete(timingSelected.key);
    void timingRun();
  }
};
$("timingMode").onchange = () => {
  timingZoom = null;
  timingBin = null;
  timingSampleRender();
  timingDraw();
};
$("timingResetZoom").onclick = () => {
  timingZoom = null;
  timingBin = null;
  timingSampleRender();
  timingDraw();
};
$("timingSampleIssues").onchange = timingSampleRender;
$("timingJump").onclick = timingJump;
$("timingFilter").onclick = () => {
  if (!busy && timingSelected) {
    const expr = "timing.stream == " + timingSelected.id;
    $("timingDialog").close();
    analysisFilter(expr);
  }
};
$("timingFilterIssues").onclick = () => {
  if (!busy && timingSelected) {
    const expr = "timing.stream == " + timingSelected.id + " && timing.issues";
    $("timingDialog").close();
    analysisFilter(expr);
  }
};
const timingCSVCell = (v) => {
  let s = String(v ?? "");
  if (typeof v === "string" && /^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return '"' + s.replaceAll('"', '""') + '"';
};
$("timingCSV").onclick = () => {
  const r = timingSelected;
  if (!r) {
    return;
  }
  const keys = [
    "frame",
    "x",
    "interval",
    "jitter",
    "cycle",
    "cycleJitter",
    "counter",
    "step",
    "counterMs",
    "gap",
    "unobserved",
    "recovered",
    "duplicate",
    "backward",
    "discontinuity",
    "slots",
    "wkc",
    "late",
    "early",
    "regression",
    "untimed",
  ];
  download(
    "industrial-timing-stream-" + r.id + ".csv",
    [
      keys.join(",") + ",hints",
      ...r.samples.map((s) =>
        [...keys.map((k) => s[k]), timingFlags(s)].map(timingCSVCell).join(",")
      ),
    ].join("\n"),
    "text/csv"
  );
};
$("timingSummaryCSV").onclick = () => {
  const rows = timingVisibleRows();
  download(
    "industrial-timing-summary.csv",
    [
      "protocol,capture,interface,vlan,source,destination,pattern,observations,intervals,nominal_ms,nominal_source,tolerance_pct,min_ms,mean_ms,max_ms,p50_ms,p95_ms,p99_ms,stddev_ms,jitter_stddev_ms,consecutive_mean_ms,consecutive_p99_ms,consecutive_jitter_stddev_ms,late,early,gap_candidates,recovered,unobserved_candidates,empty_slot_estimates,hints",
      ...rows.map((r) =>
        [
          r.protocol,
          captures[r.file]?.name,
          r.iface,
          r.vlan,
          r.src,
          r.dst,
          r.extra,
          r.samples.length,
          r.stats.n,
          r.nominal,
          r.nominalSource,
          r.tolerance,
          r.stats.min,
          r.stats.mean,
          r.stats.max,
          r.stats.p50,
          r.stats.p95,
          r.stats.p99,
          r.stats.sd,
          r.jitterStats.sd,
          r.cycleStats.mean,
          r.cycleStats.p99,
          r.cycleJitterStats.sd,
          r.late,
          r.early,
          r.counterUnit === null ? null : r.gaps,
          r.recovered,
          r.counterUnit === null ? null : r.unobserved,
          r.slots,
          r.issues,
        ]
          .map(timingCSVCell)
          .join(",")
      ),
    ].join("\n"),
    "text/csv"
  );
};

const trdpCanvas = $("trdpAnalysisPlot");
trdpCanvas.addEventListener(
  "wheel",
  (e) => {
    if (!trdpAnalysisAxes) {
      return;
    }
    e.preventDefault();
    const x = trdpAnalysisX(e),
      { lo, hi } = trdpAnalysisAxes,
      max = Math.max(0.000001, trdpAnalysisSelected.last - trdpAnalysisSelected.first),
      span = Math.min(max, Math.max(Math.min(max, 1e-6), (hi - lo) * (e.deltaY < 0 ? 0.65 : 1.55))),
      l = Math.max(0, Math.min(max - span, x - ((x - lo) / (hi - lo)) * span));
    trdpAnalysisZoom = [l, l + span];
    trdpAnalysisDraw();
  },
  { passive: false }
);
trdpCanvas.onpointerdown = (e) => {
  if (trdpAnalysisAxes) {
    trdpAnalysisDrag = { x: trdpAnalysisX(e), client: e.clientX };
    trdpCanvas.setPointerCapture(e.pointerId);
  }
};
trdpCanvas.onpointerup = (e) => {
  if (!trdpAnalysisDrag) {
    return;
  }
  const x = trdpAnalysisX(e),
    a = trdpAnalysisDrag;
  trdpAnalysisDrag = null;
  if (x === null) {
    return;
  }
  if (Math.abs(e.clientX - a.client) > 6 && x !== a.x) {
    trdpAnalysisZoom = [Math.min(x, a.x), Math.max(x, a.x)];
    trdpAnalysisDraw();
    return;
  }
  trdpAnalysisCursor = x;
  let near = null,
    dist = Infinity;
  for (const p of trdpAnalysisData) {
    const z = Math.abs(p.x - x);
    if (z < dist) {
      dist = z;
      near = p;
    }
  }
  $("trdpAnalysisCursor").textContent =
    "Cursor " + trdpN(x) + " s" + (near ? " · Frame " + near.id + " · " + trdpN(near.y) : "");
  trdpAnalysisDraw();
};
trdpCanvas.onpointercancel = () => {
  trdpAnalysisDrag = null;
};
