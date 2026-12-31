// Linked time navigation: absolute UTC coordinates, local plot origin.
let navState = null;
const wsAnnotationOverrides = new WeakMap();
const navValidRange = (d) =>
  Array.isArray(d) && d.length === 2 && d.every(Number.isFinite) && d[1] > d[0];
function navRememberCT(domain) {
  navState = {
    corrected: $("ctClock").value === "corrected",
    domain: domain.slice(),
    cursors: ctCursors.slice(),
    ct: {
      scope: $("ctScope").value,
      group: $("ctGroup").value,
      traffic: $("ctTraffic").value,
      gap: Number($("ctGap").value),
      anomalies: $("ctAnomalies").checked,
      range: ctRange?.slice() || [null, null],
    },
  };
}
function navRememberPlot(ctx, domain, cursors) {
  if (!navValidRange(domain)) {
    return;
  }
  navState = {
    corrected: ctx.corrected,
    domain: domain.map((t) => t + ctx.origin),
    cursors: (cursors || ctx.cursors || [null, null]).map((t) =>
      t == null ? null : t + ctx.origin
    ),
    ct: ctx.ct || null,
  };
}
function navContext(state) {
  const c = state.ct,
    scope = c?.scope || "view",
    pred = registry.compileView(c?.traffic || ""),
    origin = referenceFrame
      ? state.corrected
        ? syncTime(referenceFrame)
        : referenceFrame.ts
      : state.domain[0];
  return {
    corrected: state.corrected,
    origin,
    domain: state.domain.map((t) => t - origin),
    cursors: state.cursors.map((t) => (t == null ? null : t - origin)),
    rows: (scope === "view" ? view : packets).filter(
      (p) => (scope === "all" || scope === "view" || String(p.file) === scope) && pred(p.f)
    ),
    ct: c,
  };
}
const navOriginalOpenCT = $("ctOpen").onclick;
async function navOpenCT(state = navState) {
  if (busy) {
    return;
  }
  if (!state) {
    await navOriginalOpenCT();
    return;
  }
  const saved = structuredClone(state);
  $("ctClock").value = saved.corrected ? "corrected" : "original";
  await navOriginalOpenCT();
  if (!$("ctDialog").open) {
    return;
  }
  if (saved.ct) {
    const c = saved.ct;
    $("ctScope").value = c.scope;
    if (!$("ctScope").value) {
      $("ctScope").value = "all";
    }
    $("ctGroup").value = c.group;
    $("ctTraffic").value = c.traffic;
    $("ctGap").value = c.gap;
    $("ctAnomalies").checked = c.anomalies;
    $("ctFrom").value = c.range[0] == null ? "" : scopeDate(c.range[0]);
    $("ctTo").value = c.range[1] == null ? "" : scopeDate(c.range[1]);
    await ctBuild();
  }
  if (ctModel && ctDomain()) {
    ctCursors = saved.cursors.slice();
    ctZoomRange(...saved.domain);
    const [a, b] = ctCursors;
    $("ctCursor").textContent =
      "A: " +
      (a == null ? "—" : ctTime(a)) +
      " · B: " +
      (b == null ? "—" : ctTime(b)) +
      " · Δ: " +
      (a == null || b == null ? "—" : ((b - a) * 1000).toFixed(3) + " ms");
    ctDraw();
  }
}
function navDefault() {
  let lo = Infinity,
    hi = -Infinity;
  for (const p of view) {
    if (Number.isFinite(p.ts)) {
      lo = Math.min(lo, p.ts);
      hi = Math.max(hi, p.ts);
    }
  }
  if (!Number.isFinite(lo)) {
    return null;
  }
  if (hi === lo) {
    lo -= 0.0005;
    hi += 0.0005;
  }
  return {
    corrected: false,
    domain: [lo, hi],
    cursors: [null, null],
    ct: {
      scope: "view",
      group: "comid",
      traffic: "",
      gap: 30,
      anomalies: true,
      range: [null, null],
    },
  };
}
function navSwitch(kind) {
  if (busy) {
    return;
  }
  const state = navState ? structuredClone(navState) : navDefault();
  let ctx = null;
  if (state && kind !== "ct") {
    try {
      ctx = navContext(state);
    } catch (e) {
      alert("Linked range: " + e.message);
      return;
    }
  }
  for (const id of ["ctDialog", "timelineDialog", "dashboardDialog"]) {
    if ($(id).open) {
      $(id).close();
    }
  }
  if (kind === "ct") {
    return navOpenCT(state);
  }
  if (kind === "signals") {
    tlOpen(null, ctx);
  } else {
    openDashboard(null, ctx);
  }
}
$("ctOpen").onclick = (e) => (e?.isTrusted ? navOpenCT() : navOriginalOpenCT());
$("ctSignals").onclick = () => navSwitch("signals");
$("ctDashboard").onclick = () => navSwitch("dashboard");
$("timeline").onclick = () => navSwitch("signals");
$("dashboard").onclick = () => navSwitch("dashboard");
for (const [id, kind] of [
  ["timelineDialog", "signals"],
  ["dashboardDialog", "dashboard"],
]) {
  const head = $(id).querySelector(".dashHead");
  for (const [target, label] of [
    ["ct", "Communication"],
    ["signals", "Signals"],
    ["dashboard", "Dashboard"],
  ]) {
    if (target !== kind) {
      const b = node("button", { text: label, title: "Open linked time view" });
      b.onclick = () => navSwitch(target);
      head.insertBefore(b, head.lastElementChild);
    }
  }
}
$("clearLinkedRange").onclick = () => {
  navState = null;
  status("Linked time range cleared.");
};
