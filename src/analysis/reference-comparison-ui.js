// Reference comparison / event correlation. Source filters are independent of the current view.
function compareOpen() {
  if (busy) {
    return;
  }
  const fs = captures.map((c) => [c.id, c.name]);
  pick("cmpA", fs);
  pick("cmpB", fs);
  if (fs.length > 1) {
    $("cmpB").selectedIndex = 1;
  }
  const dk = displayedKeys(config, luaFields),
    list = [...fields()]
      .filter(([k]) => !k.startsWith("filter.id.") && !dk.has(k))
      .map(([k]) => [k, k]);
  pick("cmpFieldA", list);
  pick("cmpFieldB", list);
  for (const id of ["cmpFieldA", "cmpFieldB"]) {
    $(id).value = "trdp.sequence";
  }
  $("cmpDialog").showModal();
  comparisonGrid = makeTable(
    "ps_compare",
    "cmpGrid",
    [
      ["ta", "A Time", 200],
      ["va", "A Value", 125],
      ["tb", "B Time", 200],
      ["vb", "B Value", 125],
      ["dt", "Δ Time (ms)", 115],
      ["diff", "B − A", 115],
      ["pa", "Packet A", 85],
      ["pb", "Packet B", 85],
      ["state", "Status", 0],
    ],
    (e) => {
      comparisonSelected = comparisonRows[eventId(e) - 1];
      $("cmpJumpA").disabled = !comparisonSelected;
      $("cmpJumpB").disabled = !comparisonSelected?.b;
    },
    (e) => {
      comparisonSelected = comparisonRows[eventId(e) - 1];
      compareJump("a");
    }
  );
  $("cmpInfo").textContent =
    "Select A and B. Time base: first timestamp per capture or absolute time. Filters are independent of the view.";
  comparisonRows = [];
  $("cmpJumpA").disabled = $("cmpJumpB").disabled = true;
}
function compareSamples(file, field, expr, event, absolute, scope, corrected = false) {
  const fn = registry.compileView(expr),
    inScope = registry.compileView(scope),
    out = [];
  let base = null,
    last = false;
  for (const p of packets) {
    if (p.file !== file || !Number.isFinite(p.ts)) {
      continue;
    }
    if (base === null) {
      base = p.ts;
    }
    if (!inScope(p.f)) {
      continue;
    }
    const match = fn(p.f),
      v = p.f[field],
      t = corrected ? syncTime(p) : absolute ? p.ts : p.ts - base;
    if (event) {
      if (match && !last) {
        out.push({ t, v: v ?? 1, id: p.id });
      }
      last = match;
    } else if (
      match &&
      v != null &&
      !Array.isArray(v) &&
      (typeof v !== "number" || Number.isFinite(v))
    ) {
      out.push({ t, v, id: p.id });
    }
  }
  return out.sort((a, b) => a.t - b.t || a.id - b.id);
}
function compareRun() {
  try {
    if (!captures.length) {
      throw Error("No captures loaded");
    }
    const mode = $("cmpMode").value,
      event = mode === "next",
      tol = Number($("cmpTolerance").value) / 1000,
      offset = Number($("cmpOffset").value) / 1000,
      limit = Number($("cmpValueTolerance").value),
      clock = $("cmpClock").value,
      absolute = clock !== "relative",
      corrected = clock === "corrected",
      ca = +$("cmpA").value,
      cb = +$("cmpB").value;
    if (corrected && ca !== cb && !ptSharedClock(ca, cb)) {
      throw Error("Apply a shared clock model before comparing corrected timestamps.");
    }
    if (
      !Number.isFinite(tol) ||
      tol < 0 ||
      !Number.isFinite(offset) ||
      !Number.isFinite(limit) ||
      limit < 0
    ) {
      throw Error("Invalid tolerance / offset");
    }
    if (event && (!$("cmpFilterA").value.trim() || !$("cmpFilterB").value.trim())) {
      throw Error("Enter two conditions for event correlation");
    }
    const a = compareSamples(
        +$("cmpA").value,
        $("cmpFieldA").value,
        $("cmpFilterA").value,
        event,
        absolute,
        $("cmpScopeA").value,
        corrected
      ),
      b = compareSamples(
        +$("cmpB").value,
        $("cmpFieldB").value,
        $("cmpFilterB").value,
        event,
        absolute,
        $("cmpScopeB").value,
        corrected
      );
    comparisonRows = compareSeries(a, b, mode, tol, offset);
    let missing = 0,
      violations = 0,
      sum = 0,
      n = 0,
      min = Infinity,
      max = -Infinity;
    const rows = comparisonRows.map((r, i) => {
      const bad = r.b && (r.diff !== null ? Math.abs(r.diff) > limit : r.a.v !== r.b.v);
      if (!r.b) {
        missing++;
      } else {
        n++;
        sum += r.dt;
        min = Math.min(min, r.dt);
        max = Math.max(max, r.dt);
        if (bad) {
          violations++;
        }
      }
      return {
        recid: i + 1,
        ta: absolute ? correctedIso(r.a.t) : r.a.t.toFixed(6),
        va: escapeHtml(r.a.v),
        tb: r.b ? (absolute ? correctedIso(r.b.t) : r.b.t.toFixed(6)) : "—",
        vb: escapeHtml(r.b?.v ?? "—"),
        dt: r.dt?.toFixed(3) ?? "—",
        diff: r.diff === null ? "—" : Number(r.diff.toPrecision(10)),
        pa: r.a.id,
        pb: r.b?.id ?? "—",
        state: !r.b ? "No match" : bad && !event ? "Mismatch" : "OK",
        ...(!r.b || (bad && !event)
          ? { w2ui: { style: "background-color:#ffe1e1;color:#611" } }
          : {}),
      };
    });
    tableRows(comparisonGrid, rows);
    comparisonSelected = null;
    $("cmpJumpA").disabled = $("cmpJumpB").disabled = true;
    $("cmpInfo").textContent =
      fmt(a.length) +
      " A · " +
      fmt(b.length) +
      " B · " +
      fmt(n) +
      " pairs · " +
      fmt(missing) +
      " without match" +
      (event ? "" : " · " + fmt(violations) + " Value mismatches") +
      (n
        ? " · Δt min/Ø/max " + [min, sum / n, max].map((x) => x.toFixed(3)).join(" / ") + " ms"
        : "");
  } catch (e) {
    $("cmpInfo").textContent = "Error: " + e.message;
  }
}
async function compareJump(which) {
  const x = comparisonSelected?.[which];
  if (!x) {
    return;
  }
  $("cmpDialog").close();
  if (!view.some((p) => p.id === x.id)) {
    const standard = config.profiles.find((p) => !p.base);
    if (standard && profile().base) {
      await switchProfile(standard.id);
    }
    await analysisFilter("frame.number == " + x.id);
  }
  if (view.some((p) => p.id === x.id)) {
    jumpTimeline(x.id);
  } else {
    selectPacket(x.id);
    status("Packet " + x.id + " opened in details; hidden by profile filter.");
  }
}
$("compare").onclick = compareOpen;
$("cmpRun").onclick = compareRun;
$("cmpClose").onclick = () => $("cmpDialog").close();
$("cmpJumpA").onclick = () => compareJump("a");
$("cmpJumpB").onclick = () => compareJump("b");
$("cmpDialog").onclose = () => {
  comparisonGrid?.destroy();
  comparisonGrid = null;
};
$("cmpCsv").onclick = () => {
  const q = (v) =>
    '"' +
    String(typeof v === "string" && /^[=+@\-\t\r]/.test(v) ? "'" + v : (v ?? "")).replace(
      /"/g,
      '""'
    ) +
    '"';
  download(
    "comparison.csv",
    [
      "timeA,valueA,timeB,valueB,delta_ms,difference,packetA,packetB",
      ...comparisonRows.map((r) =>
        [r.a.t, r.a.v, r.b?.t, r.b?.v, r.dt, r.diff, r.a.id, r.b?.id].map(q).join(",")
      ),
    ].join("\r\n"),
    "text/csv"
  );
};
// A small reproducible TCP capture: out-of-order data, retransmission, gap, second direction and a new connection.
