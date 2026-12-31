// Communication timeline: original frames, one observation per automatic lane.
let ctOverviewData = null,
  ctDrag = null,
  ctPlotDrag = null,
  ctSuppressClick = false;
let ctRun = 0,
  ctModel = null,
  ctSelection = null,
  ctCursors = [null, null],
  ctZoom = 1,
  ctStart = 0,
  ctScrollExpected = 0,
  ctRules = [],
  ctBase = "",
  ctFile = "",
  ctRange = null,
  ctGapIndex = -1;
const ctPad = 12,
  ctRowH = 38,
  ctHeadH = 36,
  ctLimit = 64,
  ctKey = "packetscope.communicationTimeline.rules.v1";
try {
  const a = JSON.parse(localStorage.getItem(ctKey) || "[]");
  if (Array.isArray(a)) {
    ctRules = a
      .filter((r) => typeof r.name === "string" && typeof r.expr === "string")
      .slice(0, 32);
  }
} catch {}
function ctSave() {
  try {
    localStorage.setItem(ctKey, JSON.stringify(ctRules));
  } catch (e) {
    $("ctStatus").textContent = "Could not save filter tracks: " + e.message;
  }
}
function ctStamp(p) {
  return $("ctClock").value === "corrected" ? (p.f["frame.time_corrected_epoch"] ?? p.ts) : p.ts;
}
function ctField() {
  return $("ctClock").value === "corrected" ? "frame.time_corrected_epoch" : "frame.time_epoch";
}
function ctUtc(p) {
  return $("ctClock").value === "corrected" ? correctedIso(ctStamp(p)) : packetUtc(p);
}
function ctLower(a, t) {
  let l = 0,
    h = a.length;
  while (l < h) {
    const m = (l + h) >>> 1;
    if (ctStamp(a[m]) < t) {
      l = m + 1;
    } else {
      h = m;
    }
  }
  return l;
}
function ctUpper(a, t) {
  let l = 0,
    h = a.length;
  while (l < h) {
    const m = (l + h) >>> 1;
    if (ctStamp(a[m]) <= t) {
      l = m + 1;
    } else {
      h = m;
    }
  }
  return l;
}
function ctAuto(p, mode) {
  const f = p.f,
    file = String(p.file),
    prefix = "frame.capture_id == " + p.file;
  let value, key, label, expr;
  if (mode === "comid") {
    const k = f["trdp.comid"] !== undefined ? "trdp.comid" : "reassembled.trdp.comid";
    value = f[k];
    if (value === undefined || Array.isArray(value)) {
      return null;
    }
    const a = matrixEndpoint(f, "src", "network"),
      b = matrixEndpoint(f, "dst", "network");
    key = JSON.stringify([file, k, value, a?.key, b?.key]);
    label = "ComID " + value + " · " + (a ? topoName(a) : "?") + " → " + (b ? topoName(b) : "?");
    expr = [
      prefix,
      k + " == " + JSON.stringify(value),
      a && matrixEndpointExpr(a, "src", "network"),
      b && matrixEndpointExpr(b, "dst", "network"),
    ]
      .filter(Boolean)
      .join(" && ");
  } else if (mode === "tcp" || mode === "udp") {
    const k =
      f["reassembly." + mode + ".stream"] !== undefined
        ? "reassembly." + mode + ".stream"
        : mode + ".stream";
    value = f[k];
    if (value === undefined || Array.isArray(value)) {
      return null;
    }
    key = JSON.stringify([file, k, value]);
    label = mode.toUpperCase() + " stream " + value;
    expr = prefix + " && " + k + " == " + JSON.stringify(value);
  } else if (mode === "link") {
    const a = matrixEndpoint(f, "src", "network"),
      b = matrixEndpoint(f, "dst", "network");
    if (!a || !b) {
      return null;
    }
    key = JSON.stringify([file, a.key, b.key]);
    label = topoName(a) + " → " + topoName(b);
    expr =
      prefix +
      " && " +
      matrixEndpointExpr(a, "src", "network") +
      " && " +
      matrixEndpointExpr(b, "dst", "network");
  } else {
    return null;
  }
  return { key, label, expr, sub: captures[p.file]?.name || "Capture " + file };
}
function ctRangeRead() {
  const a = scopeParse($("ctFrom").value),
    b = scopeParse($("ctTo").value);
  if (
    (a !== null && !Number.isFinite(a)) ||
    (b !== null && !Number.isFinite(b)) ||
    (a !== null && b !== null && a > b)
  ) {
    throw Error("Enter a valid ISO 8601 UTC range.");
  }
  return [a, b];
}
function ctRulesRender() {
  $("ctRuleCount").textContent = "(" + ctRules.length + ")";
  const host = $("ctRules");
  host.replaceChildren();
  for (const [i, r] of ctRules.entries()) {
    const item = node(
      "div",
      { class: "ctRule" },
      node("span", { text: r.name, title: r.expr }),
      node("button", {
        text: "×",
        title: "Remove " + r.name,
        "aria-label": "Remove " + r.name,
      })
    );
    item.lastChild.onclick = () => {
      ctRules.splice(i, 1);
      ctSave();
      ctRulesRender();
      ctBuild();
    };
    host.append(item);
  }
}
function ctAddRule() {
  const expr = $("ctExpr").value.trim(),
    name = $("ctRuleName").value.trim() || expr;
  if (!expr) {
    return;
  }
  try {
    registry.compileView(expr);
    if (ctRules.length >= 32) {
      throw Error("Up to 32 filter tracks are supported.");
    }
    ctRules.push({ name, expr });
    ctSave();
    $("ctExpr").value = "";
    $("ctRuleName").value = "";
    ctRulesRender();
    ctBuild();
  } catch (e) {
    $("ctStatus").textContent = e.message;
  }
}
function ctResetDetails() {
  ctSelection = null;
  $("ctDetail").textContent = "Select a track or packet to inspect it.";
  $("ctFilter").disabled =
    $("ctJump").disabled =
    $("ctPrevGap").disabled =
    $("ctNextGap").disabled =
      true;
  ctGapIndex = -1;
}
async function ctBuild() {
  const run = ++ctRun;
  ctModel = null;
  $("ctRef").textContent =
    ($("ctClock").value === "corrected" ? "Corrected clock · " : "Original clock · ") +
    (referenceFrame ? "Reference: " + ctUtc(referenceFrame) : "No reference set");
  ctResetDetails();
  ctCursors = [null, null];
  $("ctCursor").textContent = "Drag to zoom · Click: cursor A · Shift+click: cursor B";
  $("ctExport").disabled = true;
  $("ctApply").disabled = true;
  $("ctStatus").textContent = "Building timeline …";
  $("ctLabels").replaceChildren();
  ctDraw();
  await tick();
  if (run !== ctRun) {
    return;
  }
  try {
    const [start, end] = ctRangeRead(),
      scope = $("ctScope").value,
      mode = $("ctGroup").value,
      threshold = Number($("ctGap").value) / 1000;
    if (!Number.isFinite(threshold) || threshold < 0) {
      throw Error("Gap threshold must be non-negative.");
    }
    ctBase = scope === "view" ? $("filter").value.trim() : "";
    ctFile = scope === "view" ? $("fileFilter").value : scope === "all" ? "" : scope;
    const source = scope === "view" ? view : packets,
      extra = $("ctTraffic").value.trim(),
      pred = registry.compileView(extra),
      rules = ctRules.map((r, i) => ({
        ...r,
        key: "rule:" + i,
        label: r.name,
        sub: r.expr,
        fn: registry.compileView(r.expr),
        rows: [],
        count: 0,
      }));
    const groups = new Map(),
      notes = {
        key: "annotations",
        label: "Packet comments / bookmarks",
        sub: "Annotations",
        expr: "comment || frame.bookmarked",
        rows: [],
        count: 0,
      },
      anLane = {
        key: "anomalies",
        label: "Anomaly findings",
        sub: "Statistical and protocol diagnostics",
        expr: "anomaly",
        rows: [],
        count: 0,
      };
    let min = Infinity,
      max = -Infinity,
      matched = 0,
      untimed = 0,
      cacheAuto = true;
    const hist = new ScopeHistogram();
    const accept = (p) => (ctFile === "" || String(p.file) === ctFile) && pred(p.f);
    for (let i = 0; i < source.length; i++) {
      const p = source[i];
      if (accept(p)) {
        const stamp = ctStamp(p);
        if (!Number.isFinite(stamp)) {
          untimed++;
        } else {
          hist.add(stamp);
          if ((start === null || stamp >= start) && (end === null || stamp <= end)) {
            matched++;
            min = Math.min(min, stamp);
            max = Math.max(max, stamp);
            const g = ctAuto(p, mode);
            if (g) {
              let a = groups.get(g.key);
              if (!a) {
                a = { ...g, count: 0, rows: [] };
                groups.set(g.key, a);
                if (cacheAuto && groups.size > ctLimit) {
                  cacheAuto = false;
                  for (const lane of groups.values()) {
                    lane.rows = [];
                  }
                }
              }
              a.count++;
              if (cacheAuto) {
                a.rows.push(p);
              }
            }
            for (const r of rules) {
              if (r.fn(p.f)) {
                r.rows.push(p);
              }
            }
            if (p.f.comment || p.f["frame.bookmarked"]) {
              notes.rows.push(p);
            }
            if ($("ctAnomalies").checked && p.f.anomaly) {
              anLane.rows.push(p);
            }
          }
        }
      }
      if (i && !(i % 8192)) {
        await tick();
        if (run !== ctRun) {
          return;
        }
      }
    }
    const cap = Math.max(0, ctLimit - rules.length - 1 - Number(anLane.rows.length > 0)),
      auto = [...groups.values()]
        .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
        .slice(0, cap),
      map = new Map(auto.map((a) => [a.key, a]));
    if (auto.length && !cacheAuto) {
      for (let i = 0; i < source.length; i++) {
        const p = source[i];
        if (
          Number.isFinite(ctStamp(p)) &&
          (start === null || ctStamp(p) >= start) &&
          (end === null || ctStamp(p) <= end) &&
          accept(p)
        ) {
          const g = ctAuto(p, mode);
          if (g && map.has(g.key)) {
            map.get(g.key).rows.push(p);
          }
        }
        if (i && !(i % 8192)) {
          await tick();
          if (run !== ctRun) {
            return;
          }
        }
      }
    }
    const lanes = [notes, ...(anLane.rows.length ? [anLane] : []), ...rules, ...auto];
    for (const l of lanes) {
      l.rows.sort((a, b) => ctStamp(a) - ctStamp(b) || a.id - b.id);
      l.count = l.rows.length;
      l.gaps = [];
      l.maxGap = 0;
      if (l.key !== "annotations" && l.key !== "anomalies") {
        for (let i = 1; i < l.rows.length; i++) {
          const a = l.rows[i - 1],
            b = l.rows[i],
            d =
              $("ctClock").value === "corrected" ? ctStamp(b) - ctStamp(a) : referenceSeconds(b, a);
          if (a.file !== b.file) {
            continue;
          }
          if (d > l.maxGap) {
            l.maxGap = d;
          }
          if (threshold > 0 && d > threshold) {
            l.gaps.push({ a, b, d });
          }
        }
      }
    }
    if (run !== ctRun) {
      return;
    }
    const lo = start ?? min,
      hi = end ?? max;
    ctRange = [start, end];
    ctOverviewData = Number.isFinite(hist.min)
      ? {
          min: hist.min,
          max: hist.max,
          bins: scopeActivity([{ min: hist.min, max: hist.max, hist }], hist.min, hist.max),
        }
      : null;
    ctDrawOverview();
    ctModel = {
      lanes,
      matched,
      untimed,
      hidden: groups.size - auto.length,
      min: Number.isFinite(lo) ? lo : null,
      max: Number.isFinite(hi) ? hi : null,
      extra,
      threshold,
    };
    ctZoom = 1;
    ctStart = 0;
    ctResize();
    ctLabels();
    ctDraw();
    $("ctExport").disabled = false;
    $("ctStatus").textContent =
      fmt(matched) +
      " timed packets · " +
      lanes.length +
      " tracks" +
      (ctModel.hidden ? " · " + ctModel.hidden + " automatic tracks omitted" : "") +
      (untimed ? " · " + untimed + " untimed packets excluded" : "") +
      ($("ctClock").value === "corrected"
        ? " · Corrected clock; unaligned captures retain original time."
        : "") +
      " · Gaps are observed intervals, not proven losses.";
  } catch (e) {
    if (run === ctRun) {
      $("ctStatus").textContent = "Timeline: " + e.message;
    }
  } finally {
    if (run === ctRun) {
      $("ctApply").disabled = false;
    }
  }
}
function ctLabels() {
  const h = $("ctLabels");
  h.replaceChildren(node("div", { class: "ctAxisLabel", text: "Track / observed packets" }));
  for (const l of ctModel?.lanes || []) {
    const b = node(
      "button",
      { class: "ctLaneLabel", title: l.label + "\n" + l.sub + "\n" + l.expr },
      node("span", { text: l.label }),
      node("small", {
        text:
          fmt(l.count) + " packets" + (l.gaps.length ? " · " + fmt(l.gaps.length) + " gaps" : ""),
      })
    );
    b.onclick = () => ctSelect(l, null);
    h.append(b);
  }
}
function ctCanvasWidth() {
  return Math.max(1, $("ctPlot").clientWidth - 10);
}
function ctDomain() {
  if (!ctModel || ctModel.min === null || ctModel.max === null) {
    return null;
  }
  const a = ctModel.min,
    b = ctModel.max,
    full = b > a ? b - a : 0.001,
    frac = ctStart;
  return [a + full * frac, a + full * (frac + 1 / ctZoom)];
}
function ctResize() {
  const w = ctCanvasWidth();
  $("ctPanRow").style.paddingRight =
    Math.max(0, $("ctWork").offsetWidth - $("ctWork").clientWidth) + "px";
  $("ctPanInner").style.width = Math.round($("ctPan").clientWidth * ctZoom) + "px";
  $("ctCanvas").style.height = ctHeadH + (ctModel?.lanes.length || 0) * ctRowH + "px";
  const p = $("ctPan"),
    f = 1 - 1 / ctZoom,
    max = Math.max(0, p.scrollWidth - p.clientWidth);
  p.scrollLeft = f > 0 ? (ctStart / f) * max : 0;
  ctScrollExpected = p.scrollLeft;
  peTouchPan($("ctPanRow"), f > 0, f > 0 ? ctStart / f : 0, (x) =>
    ctPositionZoom(ctZoom, x * (1 - 1 / ctZoom))
  );
  ctDraw();
}
function ctPositionZoom(z, startFraction) {
  ctZoom = Math.max(1, Math.min(4096, z));
  ctStart = Math.max(0, Math.min(1 - 1 / ctZoom, startFraction));
  ctResize();
}
function ctSetZoom(z, anchor = 0.5) {
  const dom = ctDomain();
  if (!dom) {
    return;
  }
  const full = ctModel.max - ctModel.min || 0.001,
    at = (dom[0] - ctModel.min) / full + anchor / ctZoom;
  z = Math.max(1, Math.min(4096, z));
  ctPositionZoom(z, at - anchor / z);
}
function ctZoomRange(a, b) {
  if (!ctModel || !(b > a)) {
    return;
  }
  const full = ctModel.max - ctModel.min || 0.001;
  ctPositionZoom(full / (b - a), (a - ctModel.min) / full);
}
function ctTime(t) {
  return referenceFrame
    ? (t - ctStamp(referenceFrame) >= 0 ? "+" : "") +
        (t - ctStamp(referenceFrame)).toFixed(6) +
        " s"
    : scopeDate(t);
}
function ctDraw() {
  const canvas = $("ctCanvas"),
    w = ctCanvasWidth(),
    h = ctHeadH + (ctModel?.lanes.length || 0) * ctRowH,
    dpr = Math.min(2, window.devicePixelRatio || 1);
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  canvas.style.width = w + "px";
  canvas.style.height = h + "px";
  const g = canvas.getContext("2d");
  g.scale(dpr, dpr);
  g.fillStyle = "#fff";
  g.fillRect(0, 0, w, h);
  const domain = ctDomain();
  if (!domain || w < 5) {
    return;
  }
  if ($("ctDialog").open) {
    navRememberCT(domain);
  }
  const [a, b] = domain,
    s = b - a || 0.001,
    pw = Math.max(1, w - 2 * ctPad),
    x = (t) => ctPad + ((t - a) / s) * pw;
  g.font = "11px system-ui";
  g.textBaseline = "middle";
  g.fillStyle = "#f1f5f9";
  g.fillRect(0, 0, w, ctHeadH);
  const ticks = ctTicks(a, b, pw, referenceFrame ? ctStamp(referenceFrame) : undefined);
  for (const t of ticks.values) {
    const px = x(t);
    g.strokeStyle = "#e2e8f0";
    g.beginPath();
    g.moveTo(px, ctHeadH);
    g.lineTo(px, h);
    g.stroke();
    g.fillStyle = "#43556a";
    g.textAlign = "center";
    const label = ctAxisText(t, ticks.step, referenceFrame ? ctStamp(referenceFrame) : undefined),
      half = g.measureText(label).width / 2;
    g.fillText(label, Math.max(ctPad + half, Math.min(w - ctPad - half, px)), 17);
  }
  for (const [i, l] of ctModel.lanes.entries()) {
    const y = ctHeadH + i * ctRowH;
    g.fillStyle = ctSelection?.lane === l ? "#fff5e8" : i % 2 ? "#f8fafc" : "rgba(255,255,255,0)";
    g.fillRect(0, y, w, ctRowH);
    g.strokeStyle = "#e2e8f0";
    for (const t of ticks.values) {
      const px = x(t);
      g.beginPath();
      g.moveTo(px, y);
      g.lineTo(px, y + ctRowH);
      g.stroke();
    }
    g.strokeStyle = "#e4e9ef";
    g.beginPath();
    g.moveTo(0, y + ctRowH - 0.5);
    g.lineTo(w, y + ctRowH - 0.5);
    g.stroke();
    const rows = l.rows,
      lo = ctLower(rows, a),
      hi = ctUpper(rows, b);
    // Gap shading is a separate overlay and is not inferred at capture boundaries.
    if (l.gaps.length) {
      let gl = 0,
        gh = l.gaps.length;
      while (gl < gh) {
        const m = (gl + gh) >>> 1;
        if (ctStamp(l.gaps[m].b) < a) {
          gl = m + 1;
        } else {
          gh = m;
        }
      }
      g.fillStyle = "#fbd7ad";
      for (let j = gl; j < l.gaps.length && ctStamp(l.gaps[j].a) <= b; j++) {
        const v = l.gaps[j],
          left = Math.max(ctPad, x(ctStamp(v.a))),
          right = Math.min(w - ctPad, x(ctStamp(v.b)));
        g.fillRect(left, y + 4, Math.max(1, right - left), ctRowH - 8);
      }
    }
    const dense = l.key !== "annotations" && hi - lo > pw / 2;
    g.fillStyle = l.key === "annotations" || l.key === "anomalies" ? "#d97706" : "#2879b8";
    if (dense) {
      const npx = Math.max(1, Math.floor(pw)),
        counts = new Uint32Array(npx);
      let peak = 1;
      if (hi - lo > npx * 24) {
        let prev = lo;
        for (let k = 0; k < npx; k++) {
          const next = k === npx - 1 ? hi : ctLower(rows, a + (s * (k + 1)) / npx);
          counts[k] = next - prev;
          peak = Math.max(peak, counts[k]);
          prev = next;
        }
      } else {
        for (let j = lo; j < hi; j++) {
          const k = Math.max(0, Math.min(npx - 1, Math.floor(((ctStamp(rows[j]) - a) / s) * npx)));
          peak = Math.max(peak, ++counts[k]);
        }
      }
      for (let k = 0; k < npx; k++) {
        const n = counts[k];
        if (n) {
          const bh = 4 + (20 * Math.log1p(n)) / Math.log1p(peak);
          g.fillRect(ctPad + k, y + 30 - bh, 1, bh);
        }
      }
    } else {
      for (let j = lo; j < hi; j++) {
        const px = x(ctStamp(rows[j]));
        g.fillRect(
          Math.min(w - ctPad - 1, Math.max(ctPad, px - 0.5)),
          y + 8,
          l.key === "annotations" || l.key === "anomalies" ? 4 : 1,
          22
        );
      }
    }
    // Gap markers remain visible above dense activity.
    if (l.gaps.length) {
      g.fillStyle = "#d97706";
      let gl = 0,
        gh = l.gaps.length;
      while (gl < gh) {
        const m = (gl + gh) >>> 1;
        if (ctStamp(l.gaps[m].b) < a) {
          gl = m + 1;
        } else {
          gh = m;
        }
      }
      for (let j = gl; j < l.gaps.length && ctStamp(l.gaps[j].a) <= b; j++) {
        const v = l.gaps[j];
        const left = Math.max(ctPad, x(ctStamp(v.a))),
          right = Math.min(w - ctPad, x(ctStamp(v.b)));
        g.fillRect(left, y + 2, Math.max(2, right - left), 3);
      }
    }
  }
  if (ctPlotDrag?.moved) {
    const l = Math.min(ctPlotDrag.start, ctPlotDrag.end),
      r = Math.max(ctPlotDrag.start, ctPlotDrag.end);
    g.fillStyle = "rgba(229,139,36,.19)";
    g.fillRect(l, 0, r - l, h);
    g.strokeStyle = "#b45309";
    g.strokeRect(l + 0.5, 0.5, Math.max(0, r - l - 1), h - 1);
  }
  const marker = (t, color, label) => {
    if (t == null || t < a || t > b) {
      return;
    }
    const px = x(t);
    g.strokeStyle = color;
    g.lineWidth = 1.5;
    g.beginPath();
    g.moveTo(px, 0);
    g.lineTo(px, h);
    g.stroke();
    g.lineWidth = 1;
    g.fillStyle = color;
    g.textAlign = px > w - 40 ? "right" : "left";
    g.fillText(label, px + (px > w - 40 ? -3 : 3), 29);
  };
  if (referenceFrame) {
    marker(ctStamp(referenceFrame), "#b45309", "REF");
  }
  marker(ctCursors[0], "#1d4ed8", "A");
  marker(ctCursors[1], "#7e22ce", "B");
  $("ctVisible").textContent =
    scopeDate(a) + " — " + scopeDate(b) + " · " + Number(ctZoom.toFixed(2)) + "×";
}
function ctSelect(l, p) {
  if (ctSelection?.lane !== l) {
    ctGapIndex = -1;
  }
  ctSelection = { lane: l, packet: p };
  $("ctPrevGap").disabled = $("ctNextGap").disabled = !l.gaps.length;
  $("ctFilter").disabled = false;
  $("ctJump").disabled = !p;
  const host = $("ctDetail");
  host.replaceChildren(
    node("strong", { text: l.label }),
    node("div", {
      text:
        fmt(l.count) +
        " packets · " +
        fmt(l.gaps.length) +
        " gap candidates · max interval " +
        (l.maxGap * 1000).toFixed(3) +
        " ms",
    })
  );
  if (p) {
    host.append(
      node("div", { text: "Frame #" + p.id + " · " + ctUtc(p) }),
      node("div", {
        text: [
          p.f.comment || p.info || "",
          p.f.anomaly ? Array.from(p.f["anomaly.reason"] || []).join(" · ") : "",
        ]
          .filter(Boolean)
          .join(" · "),
      })
    );
  }
  ctDraw();
}
function ctClick(e) {
  const rect = $("ctCanvas").getBoundingClientRect(),
    dom = ctDomain();
  if (!dom) {
    return;
  }
  const t =
    dom[0] +
    Math.max(
      0,
      Math.min(1, (e.clientX - rect.left - ctPad) / Math.max(1, rect.width - 2 * ctPad))
    ) *
      (dom[1] - dom[0]);
  ctCursors[e.shiftKey ? 1 : 0] = t;
  const [a, b] = ctCursors;
  $("ctCursor").textContent =
    "A: " +
    (a === null ? "—" : ctTime(a)) +
    " · B: " +
    (b === null ? "—" : ctTime(b)) +
    (a !== null && b !== null ? " · Δ " + ((b - a) * 1000).toFixed(3) + " ms" : "");
  const i = Math.floor((e.clientY - rect.top - ctHeadH) / ctRowH),
    l = ctModel.lanes[i];
  if (l) {
    const j = ctLower(l.rows, t),
      a = l.rows[j - 1],
      b = l.rows[j],
      p = !a ? b : !b ? a : Math.abs(ctStamp(a) - t) <= Math.abs(ctStamp(b) - t) ? a : b;
    ctSelect(
      l,
      p &&
        Math.abs(ctStamp(p) - t) <= ((dom[1] - dom[0]) * 10) / Math.max(1, rect.width - 2 * ctPad)
        ? p
        : null
    );
  } else {
    ctDraw();
  }
}
function ctGoGap(step) {
  const l = ctSelection?.lane;
  if (!l?.gaps.length) {
    return;
  }
  ctGapIndex =
    ctGapIndex < 0
      ? step > 0
        ? 0
        : l.gaps.length - 1
      : (ctGapIndex + step + l.gaps.length) % l.gaps.length;
  const q = l.gaps[ctGapIndex];
  const full = ctModel.max - ctModel.min || 0.001,
    z = Math.max(1, Math.min(4096, full / Math.max(q.d * 2, 0.000001)));
  ctPositionZoom(z, ((ctStamp(q.a) + ctStamp(q.b)) / 2 - ctModel.min) / full - 0.5 / z);
  ctCursors = [ctStamp(q.a), ctStamp(q.b)];
  $("ctCursor").textContent =
    "Gap " +
    (ctGapIndex + 1) +
    " / " +
    l.gaps.length +
    " · " +
    (q.d * 1000).toFixed(3) +
    " ms · #" +
    q.a.id +
    " → #" +
    q.b.id;
  ctSelect(l, q.b);
  $("ctDetail").append(node("div", { text: "Observed gap: " + ctUtc(q.a) + " → " + ctUtc(q.b) }));
  $("ctLabels").children[ctModel.lanes.indexOf(l) + 1]?.scrollIntoView({
    block: "nearest",
  });
  ctDraw();
}
$("ctPrevGap").onclick = () => ctGoGap(-1);
$("ctNextGap").onclick = () => ctGoGap(1);
function ctFilterExpr() {
  const l = ctSelection?.lane;
  if (!l) {
    return "";
  }
  const clauses = [l.expr, ctBase, ctModel.extra];
  if (ctFile !== "") {
    clauses.push("frame.capture_id == " + Number(ctFile));
  }
  if (ctRange[0] !== null) {
    clauses.push(ctField() + " >= " + mxNumber(ctRange[0]));
  }
  if (ctRange[1] !== null) {
    clauses.push(ctField() + " <= " + mxNumber(ctRange[1]));
  }
  clauses.push(ctField());
  return clauses
    .filter(Boolean)
    .map((x) => "(" + x + ")")
    .join(" && ");
}
async function ctJump() {
  const p = ctSelection?.packet;
  if (!p) {
    return;
  }
  $("ctDialog").close();
  if (!view.some((x) => x.id === p.id)) {
    const standard = config.profiles.find((p) => !p.base);
    if (standard && profile().base) {
      await switchProfile(standard.id);
    }
    $("fileFilter").value = "";
    await analysisFilter("frame.number == " + p.id);
  }
  if (view.some((x) => x.id === p.id)) {
    jumpTimeline(p.id);
  } else {
    selectPacket(p.id);
  }
}
$("ctOpen").onclick = () => {
  if (busy) {
    return;
  }
  $("ctScope").replaceChildren(
    new Option("Displayed packets", "view"),
    new Option("All loaded packets", "all"),
    ...captures.map((c) => new Option(c.name, String(c.id)))
  );
  $("ctNamed").replaceChildren(
    new Option("Add named filter …", ""),
    ...config.filters.map((f) => new Option(f.id, "filter.id." + f.id))
  );
  $("ctFrom").value = $("ctTo").value = "";
  ctOverviewData = null;
  $("ctTimeMode").value = "range";
  ctTimeMode();
  $("ctEvent").value = "";
  $("ctRef").textContent = referenceFrame
    ? "Reference: " + ctUtc(referenceFrame)
    : "UTC time axis · no reference set";
  ctRulesRender();
  $("ctDialog").showModal();
  return ctBuild();
};
$("ctClose").onclick = () => $("ctDialog").close();
function ctOpenSharedPlot(kind) {
  const d = ctDomain();
  if (!d || !ctModel) {
    return;
  }
  const corrected = $("ctClock").value === "corrected",
    origin = referenceFrame ? ctStamp(referenceFrame) : d[0],
    scope = $("ctScope").value,
    pred = registry.compileView(ctModel.extra),
    rows = (scope === "view" ? view : packets).filter(
      (p) => (ctFile === "" || String(p.file) === ctFile) && pred(p.f)
    );
  const ctx = {
    corrected,
    origin,
    domain: d.map((t) => t - origin),
    cursors: ctCursors.map((t) => (t == null ? null : t - origin)),
    rows,
  };
  $("ctDialog").close();
  if (kind === "signals") {
    tlOpen(null, ctx);
  } else {
    openDashboard(null, ctx);
  }
}
$("ctSignals").onclick = () => ctOpenSharedPlot("signals");
$("ctDashboard").onclick = () => ctOpenSharedPlot("dashboard");
$("ctDialog").onclose = () => {
  ctRun++;
  ctModel = null;
  ctSelection = null;
  ctPlotDrag = null;
  ctDrag = null;
};
$("ctApply").onclick = () => {
  try {
    if ($("ctTimeMode").value === "event") {
      ctEventRange();
    }
    ctBuild();
  } catch (e) {
    $("ctRangeInfo").textContent = e.message;
  }
};
$("ctScope").onchange = ctBuild;
$("ctGroup").onchange = ctBuild;
$("ctAnomalies").onchange = ctBuild;
$("ctFull").onclick = () => {
  $("ctFrom").value = $("ctTo").value = "";
  $("ctTimeMode").value = "range";
  ctTimeMode();
  ctBuild();
};
$("ctAdd").onclick = ctAddRule;
$("ctNamed").onchange = () => {
  const v = $("ctNamed").value;
  if (v) {
    $("ctExpr").value = v;
    $("ctRuleName").value = v.slice(10);
    ctAddRule();
    $("ctNamed").value = "";
  }
};
for (const id of ["ctFrom", "ctTo"]) {
  scopeWirePicker(id, ctDrawOverview);
  $(id).oninput = ctDrawOverview;
}
$("ctZoomIn").onclick = () => ctSetZoom(ctZoom * 2);
$("ctZoomOut").onclick = () => ctSetZoom(ctZoom / 2);
$("ctZoomReset").onclick = () => ctSetZoom(1);
$("ctPan").onscroll = () => {
  const p = $("ctPan"),
    max = Math.max(0, p.scrollWidth - p.clientWidth);
  if (p.scrollLeft !== ctScrollExpected) {
    ctStart = max ? Math.max(0, Math.min(1, p.scrollLeft / max)) * (1 - 1 / ctZoom) : 0;
    ctScrollExpected = p.scrollLeft;
  }
  ctDraw();
};
$("ctCanvas").onwheel = (e) => {
  if (!e.shiftKey && e.ctrlKey === false && Math.abs(e.deltaX) > Math.abs(e.deltaY)) {
    $("ctPan").scrollLeft += e.deltaX;
    e.preventDefault();
    return;
  }
  if (e.shiftKey) {
    $("ctPan").scrollLeft += e.deltaY;
    e.preventDefault();
    return;
  }
  e.preventDefault();
  const r = $("ctCanvas").getBoundingClientRect();
  ctSetZoom(
    ctZoom * (e.deltaY < 0 ? 2 : 0.5),
    Math.max(0, Math.min(1, (e.clientX - r.left - ctPad) / Math.max(1, r.width - 2 * ctPad)))
  );
};
$("ctCanvas").onclick = (e) => {
  if (ctSuppressClick) {
    ctSuppressClick = false;
    return;
  }
  ctClick(e);
};
$("ctCanvas").ondblclick = ctJump;
$("ctJump").onclick = ctJump;
$("ctFilter").onclick = async () => {
  const expr = ctFilterExpr();
  if (!expr) {
    return;
  }
  const all = $("ctScope").value !== "view";
  $("ctDialog").close();
  if (all && profile().base) {
    const standard = config.profiles.find((p) => !p.base);
    if (standard) {
      await switchProfile(standard.id);
    }
  }
  $("fileFilter").value = ctFile;
  await analysisFilter(expr);
};
$("ctClearCursor").onclick = () => {
  ctCursors = [null, null];
  $("ctCursor").textContent = "Drag to zoom · Click: cursor A · Shift+click: cursor B";
  ctDraw();
};
new ResizeObserver(() => {
  if ($("ctDialog").open) {
    ctResize();
  }
}).observe($("ctPlot"));
$("ctExport").onclick = () => {
  if (!ctModel) {
    return;
  }
  const esc = (x) => '"' + String(x ?? "").replace(/"/g, '""') + '"',
    safe = (x) => (/^[=+@\-\t\r]/.test(String(x)) ? "'" + x : x),
    rows = [
      [
        "track",
        "capture_or_filter",
        "packets",
        "gap_candidates",
        "max_interval_ms",
        "first_utc",
        "last_utc",
      ],
    ];
  for (const l of ctModel.lanes) {
    rows.push([
      safe(l.label),
      safe(l.sub),
      l.count,
      l.gaps.length,
      l.maxGap * 1000,
      l.rows.length ? ctUtc(l.rows[0]) : "",
      l.rows.length ? ctUtc(l.rows.at(-1)) : "",
    ]);
  }
  download(
    "communication-timeline.csv",
    "\ufeff" + rows.map((r) => r.map(esc).join(",")).join("\r\n"),
    "text/csv;charset=utf-8"
  );
};

const ctCanvasEl = $("ctCanvas");
function ctPlotX(e) {
  const r = ctCanvasEl.getBoundingClientRect();
  return Math.max(ctPad, Math.min(r.width - ctPad, e.clientX - r.left));
}
ctCanvasEl.onpointerdown = (e) => {
  if (e.button !== 0 || !ctDomain()) {
    return;
  }
  ctSuppressClick = false;
  const x = ctPlotX(e);
  ctPlotDrag = {
    start: x,
    end: x,
    moved: false,
    domain: ctDomain(),
    width: ctCanvasEl.getBoundingClientRect().width,
    touch: e.pointerType === "touch",
    y: e.clientY,
  };
  ctCanvasEl.setPointerCapture(e.pointerId);
};
ctCanvasEl.onpointermove = (e) => {
  if (!ctPlotDrag || ctPlotDrag.touch) {
    return;
  }
  ctPlotDrag.end = ctPlotX(e);
  ctPlotDrag.moved ||= Math.abs(ctPlotDrag.end - ctPlotDrag.start) > 5;
  if (ctPlotDrag.moved) {
    ctDraw();
  }
};
ctCanvasEl.onpointerup = (e) => {
  if (!ctPlotDrag) {
    return;
  }
  const d = ctPlotDrag;
  d.end = ctPlotX(e);
  ctPlotDrag = null;
  if (
    d.touch &&
    Math.abs(e.clientY - d.y) > Math.abs(d.end - d.start) &&
    Math.abs(e.clientY - d.y) > 5
  ) {
    ctSuppressClick = true;
    return;
  }
  if (d.touch && Math.abs(d.end - d.start) > 5) {
    ctSuppressClick = true;
    ctPositionZoom(ctZoom, ctStart + (d.start - d.end) / Math.max(1, d.width - 2 * ctPad) / ctZoom);
    return;
  }
  if (d.moved && Math.abs(d.end - d.start) > 5) {
    ctSuppressClick = true;
    const [a, b] = d.domain,
      t = (x) => a + ((x - ctPad) / Math.max(1, d.width - 2 * ctPad)) * (b - a);
    ctZoomRange(t(Math.min(d.start, d.end)), t(Math.max(d.start, d.end)));
  } else {
    ctDraw();
  }
};
ctCanvasEl.onpointercancel = () => {
  ctPlotDrag = null;
  ctDraw();
};

function ctTicks(a, b, width, ref) {
  const span = b - a || 0.001,
    raw = span / Math.max(2, Math.floor(width / 110)),
    power = 10 ** Math.floor(Math.log10(raw));
  let step = [1, 2, 5, 10].map((v) => v * power).find((v) => v >= raw) || 10 * power;
  step = Math.max(step, 0.000001);
  const origin = Number.isFinite(ref) ? ref : Math.floor(a / 86400) * 86400,
    first = Math.ceil((a - origin) / step - 1e-8),
    last = Math.floor((b - origin) / step + 1e-8),
    values = [];
  for (let i = first; i <= last && values.length < 30; i++) {
    values.push(origin + i * step);
  }
  return { step, values };
}
function ctAxisText(t, step, ref) {
  const digits = Math.max(0, Math.min(6, Math.ceil(-Math.log10(step) - 1e-8)));
  if (Number.isFinite(ref)) {
    const d = t - ref;
    return (d > 0 ? "+" : "") + (Math.abs(d) < step / 100 ? 0 : d).toFixed(digits) + " s";
  }
  const sec = Math.floor(t),
    scale = 10 ** digits,
    frac = Math.round((t - sec) * scale),
    base = sec + (frac === scale ? 1 : 0),
    str = new Date(base * 1000).toISOString();
  return step >= 86400
    ? str.slice(0, 10)
    : str.slice(11, 19) +
        (digits ? "." + String(frac === scale ? 0 : frac).padStart(digits, "0") : "");
}
function ctTimeMode() {
  const event = $("ctTimeMode").value === "event";
  $("ctRangeFields").hidden = event;
  $("ctEventFields").hidden = !event;
}
function ctEventRange() {
  const t = scopeParse($("ctEvent").value),
    n = Number($("ctSpan").value) * Number($("ctUnit").value),
    d = $("ctDirection").value;
  if (!Number.isFinite(t) || !$("ctSpan").value.trim() || !Number.isFinite(n) || n < 0) {
    throw Error("Enter a valid event time and non-negative timespan.");
  }
  const a = t - (d === "after" ? 0 : n),
    b = t + (d === "before" ? 0 : n);
  if (Math.abs(a) > 8640000000000 || Math.abs(b) > 8640000000000) {
    throw Error("Timespan outside supported date range.");
  }
  $("ctFrom").value = scopeDate(a);
  $("ctTo").value = scopeDate(b);
  ctDrawOverview();
}
function ctDrawOverview() {
  const el = $("ctOverview"),
    o = ctOverviewData;
  el.replaceChildren();
  if (!o) {
    $("ctOverviewStart").textContent = $("ctOverviewEnd").textContent = "—";
    return;
  }
  const span = o.max - o.min || 0.001,
    X = (t) => Math.max(0, Math.min(1000, ((t - o.min) / span) * 1000));
  let a, b;
  try {
    [a, b] = ctRangeRead();
  } catch {
    $("ctRangeInfo").textContent = "Invalid time range";
    return;
  }
  const l = X(a ?? o.min),
    r = X(b ?? o.max),
    selected = a !== null || b !== null,
    peak = Math.max(1, ...o.bins);
  if (selected) {
    el.append(
      topoSvg("rect", {
        x: l,
        y: 0,
        width: Math.max(1, r - l),
        height: 54,
        fill: "#fff0db",
      })
    );
  }
  for (let i = 0; i < o.bins.length; i++) {
    const x = (i * 1000) / o.bins.length,
      w = 1000 / o.bins.length,
      h = (50 * o.bins[i]) / peak;
    if (h) {
      el.append(
        topoSvg("rect", {
          x,
          y: 54 - h,
          width: Math.max(1, w - 0.7),
          height: h,
          fill: "#438dc9",
        })
      );
    }
    if (h && selected && x + w > l && x < r) {
      el.append(
        topoSvg("rect", {
          x: Math.max(x, l),
          y: 54 - h,
          width: Math.max(0, Math.min(x + w - 0.7, r) - Math.max(x, l)),
          height: h,
          fill: "#e58b24",
        })
      );
    }
  }
  if (selected) {
    el.append(
      topoSvg("rect", {
        x: l,
        y: 1,
        width: Math.max(1, r - l),
        height: 52,
        fill: "none",
        stroke: "#b45309",
        "stroke-width": 1.5,
        "vector-effect": "non-scaling-stroke",
      })
    );
  }
  if (referenceFrame && ctStamp(referenceFrame) >= o.min && ctStamp(referenceFrame) <= o.max) {
    el.append(
      topoSvg("line", {
        x1: X(ctStamp(referenceFrame)),
        x2: X(ctStamp(referenceFrame)),
        y1: 0,
        y2: 54,
        stroke: "#9a3412",
        "stroke-width": 2,
        "vector-effect": "non-scaling-stroke",
      })
    );
  }
  $("ctOverviewStart").textContent = scopeDate(o.min);
  $("ctOverviewEnd").textContent = scopeDate(o.max);
  const label = scopeDuration(Math.max(0, (b ?? o.max) - (a ?? o.min)));
  $("ctRangeInfo").textContent = "Selected duration: " + label;
  $("ctRangeSummary").textContent = " · " + label;
}
$("ctTimeMode").onchange = ctTimeMode;
function ctEventPreview() {
  try {
    ctEventRange();
  } catch (e) {
    $("ctRangeInfo").textContent = e.message;
  }
}
for (const id of ["ctEvent", "ctDirection", "ctSpan", "ctUnit"]) {
  $(id).oninput = ctEventPreview;
}
scopeWirePicker("ctEvent", ctEventPreview);
$("ctUseRef").onclick = () => {
  if (referenceFrame) {
    $("ctEvent").value = ctUtc(referenceFrame);
    ctEventPreview();
  } else {
    $("ctRangeInfo").textContent = "No time reference set.";
  }
};
document.querySelectorAll("[data-ctspan]").forEach(
  (e) =>
    (e.onclick = () => {
      $("ctUnit").value = "1";
      $("ctSpan").value = e.dataset.ctspan;
      ctEventPreview();
    })
);
$("ctTimeApply").onclick = () => {
  try {
    if ($("ctTimeMode").value === "event") {
      ctEventRange();
    }
    ctBuild();
  } catch (e) {
    $("ctRangeInfo").textContent = e.message;
  }
};
const ctOverview = $("ctOverview");
function ctOverviewTime(e) {
  const r = ctOverview.getBoundingClientRect(),
    o = ctOverviewData;
  return o.min + Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * (o.max - o.min);
}
function ctOverviewMove(e) {
  if (ctDrag === null || !ctOverviewData) {
    return;
  }
  const t = ctOverviewTime(e);
  $("ctFrom").value = scopeDate(Math.min(ctDrag, t));
  $("ctTo").value = scopeDate(Math.max(ctDrag, t));
  ctDrawOverview();
}
ctOverview.onpointerdown = (e) => {
  if (!ctOverviewData || e.button !== 0) {
    return;
  }
  ctDrag = ctOverviewTime(e);
  $("ctTimeMode").value = "range";
  ctTimeMode();
  ctOverview.setPointerCapture(e.pointerId);
  ctOverviewMove(e);
};
ctOverview.onpointermove = ctOverviewMove;
ctOverview.onpointerup = (e) => {
  ctOverviewMove(e);
  ctDrag = null;
};
ctOverview.onpointercancel = () => {
  ctDrag = null;
};

let fpBaseline = null,
  fpCurrent = null,
  fpFilters = new Map(),
  fpRows = [],
  fpShown = [],
  fpGrid = null,
  fpSelected = null,
  fpRun = 0,
  fpCurrentId = null;
const fpNum = (x) =>
  x == null ? "—" : Number.isInteger(x) ? fmt(x) : Number(x.toPrecision(7)).toString();
function fpMeta(c) {
  return {
    name: c.name,
    created: new Date().toISOString(),
    app: "0.14.0",
    scanned: c.scanned ?? c.count,
    excluded: c.excluded ?? 0,
    scope: c.scope
      ? {
          start: c.scope.start ?? null,
          end: c.scope.end ?? null,
          expr: c.scope.expr || "",
        }
      : null,
    trdp: { ...trdpAnalysisSettings, xmlTelegrams: xmlProject.telegrams.size },
    transactions: {
      timeout: txSettings.timeout,
      uaPlain: txSettings.uaPlain,
      customRules: txSettings.rules.length,
    },
    transactionError: txError || null,
  };
}
async function fpBuild(id, run) {
  const c = captures.find((c) => String(c.id) === String(id));
  if (!c) {
    throw Error("Select a loaded capture.");
  }
  const s = fpState();
  let n = 0;
  for (let i = 0; i < packets.length; i++) {
    const p = packets[i];
    if (p.file === c.id) {
      fpAdd(s, p);
      n++;
    }
    if (i && !(i % 8192)) {
      if (run !== fpRun) {
        throw Error("Cancelled");
      }
      $("fpStatus").textContent = "Scanning " + c.name + " · " + fmt(n) + " packets";
      await tick();
    }
  }
  return fpFinish(
    s,
    fpMeta(c),
    trdpAnalysisRows.filter((r) => r.file === c.id),
    txRows.filter((r) => (r.request || r.response)?.file === c.id)
  );
}
function fpBusy(v) {
  for (const id of [
    "fpMake",
    "fpCompare",
    "fpImport",
    "fpExport",
    "fpCsv",
    "fpBaselineCapture",
    "fpCurrentCapture",
  ]) {
    $(id).disabled = v;
  }
  if (!v) {
    $("fpExport").disabled = !fpBaseline;
    $("fpCsv").disabled = !fpCurrent;
    $("fpCompare").disabled = !fpBaseline || !captures.length;
    $("fpMake").disabled = !captures.length;
  }
}
function fpInfo() {
  const desc = (f) =>
    f
      ? `${f.meta.name} · ${fmt(f.meta.packets)} packets · ${fpNum(f.meta.duration)} s · ${scopeDate(f.meta.first)} → ${scopeDate(f.meta.last)}`
      : "Not set";
  $("fpBaselineInfo").textContent = desc(fpBaseline);
  $("fpCurrentInfo").textContent = desc(fpCurrent);
  const warnings = [];
  if (fpBaseline && fpCurrent) {
    const a = fpBaseline.meta,
      b = fpCurrent.meta;
    if (a.scope || b.scope) {
      warnings.push("Scoped imports: absent traffic may have been excluded before analysis.");
    }
    if (a.duration !== b.duration) {
      warnings.push(
        "Different observation spans: rates are normalized; raw counts are context only."
      );
    }
    if (
      JSON.stringify(a.trdp) !== JSON.stringify(b.trdp) ||
      JSON.stringify(a.transactions) !== JSON.stringify(b.transactions)
    ) {
      warnings.push("Analysis settings differ. Timing/error metrics may not be comparable.");
    }
    if (a.transactionError || b.transactionError) {
      warnings.push("Transaction analysis reported an error.");
    }
    if (a.untimed || b.untimed) {
      warnings.push("Untimed packets are included in counts but not observation bounds.");
    }
  }
  $("fpWarning").textContent = warnings.join(" ");
}
function fpResetComparison() {
  fpCurrent = null;
  fpCurrentId = null;
  fpFilters = new Map();
  fpRows = [];
  fpSelected = null;
  fpInfo();
  fpRender();
}
async function fpAction(kind) {
  const run = ++fpRun;
  fpBusy(true);
  $("fpStatus").textContent = "Building fingerprint …";
  try {
    await tick();
    const z = await fpBuild(
      $(kind === "baseline" ? "fpBaselineCapture" : "fpCurrentCapture").value,
      run
    );
    if (run !== fpRun) {
      return;
    }
    if (kind === "baseline") {
      fpBaseline = z.fingerprint;
      fpResetComparison();
      $("fpStatus").textContent = "Reference ready. Select a current capture and Compare.";
    } else {
      fpCurrent = z.fingerprint;
      fpFilters = z.filters;
      fpCurrentId = Number($("fpCurrentCapture").value);
      fpInfo();
      fpRender();
    }
  } catch (e) {
    if (run === fpRun) {
      $("fpStatus").textContent = e.message;
    }
  } finally {
    if (run === fpRun) {
      fpBusy(false);
    }
  }
}
function fpRender() {
  fpSelected = null;
  $("fpFilter").disabled = true;
  $("fpDetail").textContent = "Select a metric to inspect the reference and current values.";
  if (!fpGrid) {
    return;
  }
  if (!fpBaseline || !fpCurrent) {
    tableRows(fpGrid, []);
    $("fpSummary").textContent = "Build or import a reference, then compare a loaded capture.";
    return;
  }
  const tol = Math.max(0, Math.min(10000, Number($("fpTolerance").value) || 0)),
    cat = $("fpCategory").value,
    st = $("fpStatusFilter").value,
    q = $("fpSearch").value.toLowerCase();
  fpRows = fpCompare(fpBaseline, fpCurrent, tol);
  fpShown = fpRows.filter(
    (r) =>
      (cat === "all" || r.category === cat) &&
      (st === "all" || r.status === st) &&
      (r.label + " " + r.metricLabel + " " + r.category).toLowerCase().includes(q)
  );
  const counts = {};
  for (const r of fpRows) {
    counts[r.status] = (counts[r.status] || 0) + 1;
  }
  $("fpSummary").textContent =
    `${counts.New || 0} new entities · ${counts.Missing || 0} missing entities · ${counts.Changed || 0} changed metrics · ${counts["Within tolerance"] || 0} within tolerance · ${counts.Unavailable || 0} unavailable`;
  const limited = fpShown.slice(0, 20000);
  tableRows(
    fpGrid,
    limited.map((r, i) => ({
      recid: i + 1,
      category: r.category,
      entity: escapeHtml(r.label),
      metric: escapeHtml(r.metricLabel + " (" + r.unit + ")"),
      reference: r.reference,
      current: r.current,
      delta: r.delta,
      percent: r.percent,
      status: r.status,
      w2ui: {
        style:
          r.status === "New"
            ? "color:#17659d"
            : r.status === "Missing" || r.status === "Changed"
              ? "color:#a24a00"
              : "",
      },
    }))
  );
  $("fpStatus").textContent =
    `${fmt(limited.length)} / ${fmt(fpShown.length)} metric rows shown · CSV includes all matching rows`;
}
function fpSelect(id) {
  const r = fpShown[id - 1];
  if (!r) {
    return;
  }
  fpSelected = r;
  const a = fpBaseline.rows.find((x) => JSON.stringify([x.category, x.key]) === r.key),
    b = fpCurrent.rows.find((x) => JSON.stringify([x.category, x.key]) === r.key),
    host = $("fpDetail");
  host.replaceChildren(node("strong", { text: r.label + " · " + r.status }));
  for (const [m, label, unit] of FP_METRICS[r.category]) {
    host.append(
      node(
        "div",
        { class: "topoFact" },
        node("span", { text: label + " (" + unit + ")" }),
        node("span", {
          text: fpNum(a?.metrics[m]) + " → " + fpNum(b?.metrics[m]),
        })
      )
    );
  }
  $("fpFilter").disabled = !fpFilters.has(r.key) || !captures.some((c) => c.id === fpCurrentId);
}
async function fpDrill() {
  const expr = fpFilters.get(fpSelected?.key);
  if (!expr) {
    return;
  }
  $("fpDialog").close();
  $("fileFilter").value = String(fpCurrentId);
  await analysisFilter("(" + expr + ") && frame.capture_id == " + fpCurrentId);
}
$("fpOpen").onclick = () => {
  if (busy) {
    return;
  }
  const opts = () => captures.map((c) => new Option(c.name, String(c.id)));
  $("fpBaselineCapture").replaceChildren(...opts());
  $("fpCurrentCapture").replaceChildren(...opts());
  if (captures.length > 1) {
    $("fpCurrentCapture").selectedIndex = 1;
  }
  fpResetComparison();
  $("fpDialog").showModal();
  fpGrid = makeTable(
    "ps_fp",
    "fpGrid",
    [
      ["category", "Category", 105],
      ["entity", "Entity", 0],
      ["metric", "Metric", 190],
      ["reference", "Reference", 100],
      ["current", "Current", 100],
      ["delta", "Δ value", 90],
      ["percent", "Δ %", 80],
      ["status", "Status", 120],
    ],
    (e) => fpSelect(eventId(e)),
    (e) => {
      fpSelect(eventId(e));
      fpDrill();
    }
  );
  fpInfo();
  fpRender();
  fpBusy(false);
};
$("fpClose").onclick = () => $("fpDialog").close();
$("fpDialog").onclose = () => {
  fpRun++;
  fpGrid?.destroy();
  fpGrid = null;
  fpCurrent = null;
  fpFilters.clear();
  fpRows = [];
  fpShown = [];
};
$("fpMake").onclick = () => fpAction("baseline");
$("fpCompare").onclick = () => fpAction("current");
$("fpImport").onclick = () => $("fpFile").click();
$("fpFile").onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (!f) {
    return;
  }
  const run = ++fpRun;
  fpBusy(true);
  try {
    if (f.size > 64 * 1024 * 1024) {
      throw Error("Fingerprint exceeds 64 MiB limit.");
    }
    const x = fpValidate(JSON.parse(await f.text()));
    if (run !== fpRun) {
      return;
    }
    fpBaseline = x;
    fpResetComparison();
    $("fpStatus").textContent = "Reference imported.";
  } catch (err) {
    if (run === fpRun) {
      $("fpStatus").textContent = err.message;
    }
  } finally {
    if (run === fpRun) {
      fpBusy(false);
    }
  }
};
$("fpExport").onclick = () => {
  if (fpBaseline) {
    download("fingerprint.json", JSON.stringify(fpBaseline, null, 2), "application/json");
  }
};
$("fpCsv").onclick = () => {
  if (!fpCurrent) {
    return;
  }
  const esc = (v) =>
    '"' +
    String(v ?? "")
      .replace(/^[=+@\-\t\r]/, (m) => (typeof v === "number" ? m : "'" + m))
      .replace(/"/g, '""') +
    '"';
  download(
    "fingerprint-comparison.csv",
    [
      "category,entity,metric,unit,reference,current,delta,percent,status",
      ...fpShown.map((r) =>
        [
          r.category,
          r.label,
          r.metricLabel,
          r.unit,
          r.reference,
          r.current,
          r.delta,
          r.percent,
          r.status,
        ]
          .map(esc)
          .join(",")
      ),
    ].join("\r\n"),
    "text/csv;charset=utf-8"
  );
};
$("fpFilter").onclick = fpDrill;
for (const id of ["fpCategory", "fpStatusFilter", "fpTolerance"]) {
  $(id).onchange = fpRender;
}
$("fpSearch").oninput = fpRender;

let anSettings = { ...AN_DEFAULT },
  anRows = [],
  anShown = [],
  anGrid = null,
  anSelected = null,
  anCounts = null,
  anDirty = true,
  anRun = 0,
  anTotal = 0,
  anFlagged = 0;
try {
  const x = JSON.parse(localStorage.getItem("packetscope.anomaly.v1") || "null");
  if (
    x &&
    Object.keys(AN_DEFAULT).every((k) => Number.isFinite(x[k]) && x[k] > 0) &&
    Number.isInteger(x.minSamples) &&
    x.minSamples <= 2048
  ) {
    anSettings = { ...AN_DEFAULT, ...x };
  }
} catch {}
function resetAnomalies() {
  resetCorrelation();
  for (const k of Object.keys(AN_FIELDS)) {
    packetStores.fields.columns.get(k)?.reset();
  }
  anRows = [];
  anShown = [];
  anSelected = null;
  anCounts = null;
  anTotal = anFlagged = 0;
  anDirty = true;
}
async function indexAnomalies() {
  resetAnomalies();
  if (!analysisOn("anomaly")) {
    return;
  }
  const byFrame = new Map();
  status("Anomaly detection · learning timing baselines …");
  await tick();
  const start = performance.now();
  try {
    anCounts = await anAnalyze(
      packets,
      trdpAnalysisRows,
      txRows,
      anSettings,
      (e) => {
        let a = byFrame.get(e.frame);
        if (!a) {
          a = {
            score: 0,
            count: 0,
            reason: new Set(),
            category: new Set(),
            stat: false,
            diag: false,
          };
          byFrame.set(e.frame, a);
        }
        a.score = Math.max(a.score, e.score);
        a.count++;
        a.reason.add(e.reason);
        a.category.add(e.category);
        a.stat ||= e.kind === "Statistical";
        a.diag ||= e.kind === "Diagnostic";
        anTotal++;
        if (anRows.length < 200000) {
          anRows.push(e);
        }
      },
      (phase, n) => {
        status("Anomaly detection · " + phase);
        if ($("anDialog").open) {
          $("anStatus").textContent = phase + " …";
        }
      },
      tick,
      anInputPlan(packetStores.fields)
    );
    let n = 0;
    for (const [id, a] of byFrame) {
      const p = packets[id - 1];
      if (!p) {
        continue;
      }
      for (const [k, v] of Object.entries({
        anomaly: true,
        "anomaly.score": a.score,
        "anomaly.count": a.count,
        "anomaly.reason": [...a.reason],
        "anomaly.category": [...a.category],
        ...(a.stat ? { "anomaly.statistical": true } : {}),
        ...(a.diag ? { "anomaly.diagnostic": true } : {}),
      })) {
        fieldSet(p.f, k, v);
      }
      if ((++n & 8191) === 0) {
        await tick();
      }
    }
    anFlagged = byFrame.size;
    anRows.sort(
      (a, b) =>
        (packets[a.frame - 1]?.ts ?? Infinity) - (packets[b.frame - 1]?.ts ?? Infinity) ||
        a.frame - b.frame ||
        b.score - a.score
    );
    await indexCorrelation();
    anDirty = false;
    perfStats.anomaly = {
      ...anCounts,
      flagged: anFlagged,
      ms: performance.now() - start,
    };
  } catch (e) {
    resetAnomalies();
    throw e;
  } finally {
    virtualDirty = true;
    packetSortCache = null;
    invalidatePostings();
    refreshRegistry();
  }
}
const anNum = (x) => (Number.isFinite(x) ? Number(x.toPrecision(8)) : null);
function anRender() {
  if (!anGrid) {
    return;
  }
  const q = $("anSearch").value.toLowerCase().trim(),
    cat = $("anCategory").value,
    kind = $("anKind").value,
    min = Number($("anMinScore").value) || 0,
    scope = $("anScope").value,
    ids = scope === "view" ? new Set(view.map((p) => p.id)) : null;
  anShown = anRows.filter((e) => {
    const p = packets[e.frame - 1];
    return (
      p &&
      (!ids || ids.has(e.frame)) &&
      (scope === "all" || scope === "view" || String(p.file) === scope) &&
      (cat === "all" || e.category === cat) &&
      (kind === "all" || e.kind === kind) &&
      e.score >= min &&
      (!q ||
        [e.reason, e.category, e.detail, p.src, p.dst, p.f["trdp.comid"], p.f.comment, e.frame]
          .join(" ")
          .toLowerCase()
          .includes(q))
    );
  });
  anSelected = null;
  $("anJump").disabled = $("anTimeline").disabled = true;
  $("anDetail").textContent = "Select a finding to inspect its evidence.";
  const rows = anShown.slice(0, 20000);
  tableRows(
    anGrid,
    rows.map((e, i) => {
      const p = packets[e.frame - 1];
      return {
        recid: i + 1,
        frame: e.frame,
        time: packetUtc(p) || "—",
        ref: referenceFrame ? anNum(referenceSeconds(p, referenceFrame)) : null,
        score: e.score,
        category: e.category,
        reason: escapeHtml(e.reason),
        value: anNum(e.value),
        baseline: anNum(e.baseline),
        kind: e.kind,
        w2ui: { style: e.score >= 80 ? "color:#9a3412" : "" },
      };
    })
  );
  $("anSummary").textContent =
    fmt(anFlagged) +
    " flagged packets · " +
    fmt(anTotal) +
    " findings · " +
    fmt(anCounts?.baselines || 0) +
    " / " +
    fmt(anCounts?.groups || 0) +
    " timing baselines" +
    (anCounts?.sampledGroups ? " · " + fmt(anCounts.sampledGroups) + " sampled groups" : "");
  $("anStatus").textContent =
    fmt(rows.length) +
    " / " +
    fmt(anShown.length) +
    " matching findings shown" +
    (anRows.length < anTotal
      ? " · first 200,000 findings retained; packet filters include all findings"
      : " · CSV includes all matching retained findings");
  $("anCsv").disabled = !anShown.length;
  $("anFilter").disabled = !anShown.length;
  $("anAllTimeline").disabled = !anFlagged;
}
function anSelect(id) {
  const e = anShown[id - 1];
  if (!e) {
    return;
  }
  anSelected = e;
  const p = packets[e.frame - 1],
    h = $("anDetail");
  h.replaceChildren(
    node("strong", { text: e.reason }),
    node("div", {
      text: "Frame #" + e.frame + " · " + (packetUtc(p) || "Untimed packet"),
    }),
    node("div", { text: "Capture: " + (captures[p.file]?.name || "—") }),
    node("div", { text: (p.src || "—") + " → " + (p.dst || "—") }),
    node("div", {
      text: "Evidence: " + e.kind + " · Priority " + e.score + "/100 (not probability)",
    })
  );
  for (const [label, v] of [
    ["Observed value", e.value],
    ["Baseline median", e.baseline],
    ["Threshold / tolerance", e.limit],
  ]) {
    if (Number.isFinite(v)) {
      h.append(
        node(
          "div",
          { class: "topoFact" },
          node("span", { text: label }),
          node("span", { text: anNum(v) + " " + e.unit })
        )
      );
    }
  }
  if (referenceFrame && Number.isFinite(p.ts)) {
    h.append(
      node("div", {
        text: "Reference offset: " + anNum(referenceSeconds(p, referenceFrame)) + " s",
      })
    );
  }
  if (e.samples) {
    h.append(node("div", { text: "Baseline observations: " + fmt(e.samples) }));
  }
  if (e.detail) {
    h.append(node("p", { text: e.detail }));
  }
  if (p.f.comment) {
    h.append(node("p", { text: "Comment: " + p.f.comment }));
  }
  $("anJump").disabled = false;
  $("anTimeline").disabled = !Number.isFinite(p.ts);
}
async function anJump() {
  const e = anSelected;
  if (!e) {
    return;
  }
  $("anDialog").close();
  if (!view.some((p) => p.id === e.frame)) {
    const standard = config.profiles.find((p) => !p.base);
    if (standard && profile().base) {
      await switchProfile(standard.id);
    }
    $("fileFilter").value = "";
    await analysisFilter("frame.number == " + e.frame);
  }
  if (view.some((p) => p.id === e.frame)) {
    jumpTimeline(e.frame);
  } else {
    selectPacket(e.frame);
  }
}
async function anTimeline(focus) {
  const p = focus && anSelected ? packets[anSelected.frame - 1] : null;
  $("anDialog").close();
  $("ctClock").value = "original";
  $("ctOpen").click();
  $("ctAnomalies").checked = true;
  $("ctScope").value = p ? String(p.file) : "all";
  await ctBuild();
  if (!p || !ctModel) {
    return;
  }
  const lane = ctModel.lanes.find((l) => l.key === "anomalies");
  if (lane) {
    const full = ctModel.max - ctModel.min || 0.001;
    ctPositionZoom(
      Math.max(1, Math.min(4096, full / 0.1)),
      (p.ts - ctModel.min) / full - 0.5 / Math.max(1, Math.min(4096, full / 0.1))
    );
    ctCursors = [p.ts, null];
    ctSelect(lane, p);
    $("ctLabels").children[ctModel.lanes.indexOf(lane) + 1]?.scrollIntoView({
      block: "nearest",
    });
    ctDraw();
  }
}
function anReadSettings() {
  const s = {
    sigma: Number($("anSigma").value),
    minSamples: Number($("anSamples").value),
    relative: Number($("anRelative").value),
    floorMs: Number($("anFloor").value),
    gapFactor: Number($("anGap").value),
  };
  if (
    !Object.values(s).every((v) => Number.isFinite(v) && v > 0) ||
    !Number.isInteger(s.minSamples) ||
    s.minSamples < 3 ||
    s.minSamples > 2048 ||
    s.sigma > 100 ||
    s.relative > 1000 ||
    s.gapFactor <= 1
  ) {
    throw Error(
      "Use positive settings; samples 3–2048, sigma ≤100, relative ≤1000%, gap factor >1."
    );
  }
  return s;
}
$("anOpen").onclick = async () => {
  if (busy) {
    return;
  }
  if (!analysisOn("anomaly")) {
    status("Analysis disabled in Settings → Performance & Storage");
    return;
  }
  $("anScope").replaceChildren(
    new Option("All loaded packets", "all"),
    new Option("Displayed packets", "view"),
    ...captures.map((c) => new Option(c.name, String(c.id)))
  );
  for (const [k, id] of Object.entries({
    sigma: "anSigma",
    minSamples: "anSamples",
    relative: "anRelative",
    floorMs: "anFloor",
    gapFactor: "anGap",
  })) {
    $(id).value = anSettings[k];
  }
  $("anDialog").showModal();
  anGrid = makeTable(
    "ps_anomaly",
    "anGrid",
    [
      ["time", "UTC time", 215],
      ["frame", "Frame", 65],
      ...(referenceFrame ? [["ref", "Ref. s", 80]] : []),
      ["score", "Priority", 70],
      ["category", "Category", 100],
      ["reason", "Finding", 0],
      ["value", "Value", 85],
      ["baseline", "Median", 80],
    ],
    (e) => anSelect(eventId(e)),
    (e) => {
      anSelect(eventId(e));
      anJump();
    }
  );
  if (anDirty && packets.length) {
    setBusy(true);
    try {
      await indexAnomalies();
      await applyFilter(false, false);
    } catch (e) {
      $("anStatus").textContent = e.message;
    } finally {
      setBusy(false);
    }
  }
  anRender();
};
$("anClose").onclick = () => $("anDialog").close();
$("anDialog").onclose = () => {
  anGrid?.destroy();
  anGrid = null;
  anSelected = null;
};
for (const id of ["anScope", "anCategory", "anKind", "anMinScore"]) {
  $(id).onchange = anRender;
}
$("anSearch").oninput = anRender;
$("anRebuild").onclick = async () => {
  if (busy) {
    return;
  }
  try {
    anSettings = anReadSettings();
    try {
      localStorage.setItem("packetscope.anomaly.v1", JSON.stringify(anSettings));
    } catch {}
    setBusy(true);
    $("anRebuild").disabled = true;
    await indexAnomalies();
    await applyFilter(false, false);
    anRender();
  } catch (e) {
    $("anStatus").textContent = e.message;
  } finally {
    setBusy(false);
    $("anRebuild").disabled = false;
  }
};
$("anJump").onclick = anJump;
$("anTimeline").onclick = () => anTimeline(true);
$("anAllTimeline").onclick = () => anTimeline(false);
$("anFilter").onclick = async () => {
  const scope = $("anScope").value,
    expr = scope === "view" ? $("filter").value.trim() : "";
  const clauses = ["anomaly"];
  if (anShown.length === anRows.length && anRows.length === anTotal) {
  } else {
    // Exact finding-level selection, including search/category/score combinations.
    const ids = [...new Set(anShown.map((e) => e.frame))].sort((a, b) => a - b);
    if (ids.length > 1000) {
      $("anStatus").textContent =
        "More than 1,000 selected frames. Use anomaly fields in the display filter or narrow the findings.";
      return;
    }
    const ranges = [];
    for (const id of ids) {
      const r = ranges.at(-1);
      if (r && r[1] + 1 === id) {
        r[1] = id;
      } else {
        ranges.push([id, id]);
      }
    }
    clauses.push(
      "(" +
        ranges
          .map(([a, b]) =>
            a === b
              ? "frame.number == " + a
              : "(frame.number >= " + a + " && frame.number <= " + b + ")"
          )
          .join(" || ") +
        ")"
    );
  }
  if (expr) {
    clauses.push("(" + expr + ")");
  }
  $("anDialog").close();
  if (scope !== "view") {
    const standard = config.profiles.find((p) => !p.base);
    if (standard && profile().base) {
      await switchProfile(standard.id);
    }
    $("fileFilter").value = scope === "all" ? "" : scope;
  }
  await analysisFilter(clauses.join(" && "));
};
$("anCsv").onclick = () => {
  const esc = (v) =>
    '"' +
    String(v ?? "")
      .replace(/^[=+@\-\t\r]/, (m) => (typeof v === "number" ? m : "'" + m))
      .replace(/"/g, '""') +
    '"';
  download(
    "anomalies.csv",
    [
      "frame,utc,capture,priority,category,reason,evidence,value,unit,median,threshold,samples,detail",
      ...anShown.map((e) =>
        [
          e.frame,
          packetUtc(packets[e.frame - 1]),
          captures[packets[e.frame - 1].file]?.name,
          e.score,
          e.category,
          e.reason,
          e.kind,
          e.value,
          e.unit,
          e.baseline,
          e.limit,
          e.samples,
          e.detail,
        ]
          .map(esc)
          .join(",")
      ),
    ].join("\r\n"),
    "text/csv;charset=utf-8"
  );
};

let coSettings = { ...CO_DEFAULT },
  coGroups = [],
  coUntimed = 0,
  coFrames = 0,
  coShown = [],
  coGrid = null,
  coSelected = null,
  coEventFrame = null,
  coNotes = [],
  coRun = 0;
try {
  const x = JSON.parse(localStorage.getItem("packetscope.correlation.v1") || "null");
  if (coSettingsValid(x)) {
    coSettings = x;
  }
} catch {}
function resetCorrelation() {
  for (const k of Object.keys(CO_FIELDS)) {
    packetStores.fields.columns.get(k)?.reset();
  }
  coGroups = [];
  coUntimed = coFrames = 0;
  coShown = [];
  coSelected = null;
  coEventFrame = null;
  coNotes = [];
  coRun++;
}
async function indexCorrelation() {
  resetCorrelation();
  if (!analysisOn("correlation")) {
    return;
  }
  const run = coRun;
  status("Correlating anomaly evidence …");
  await tick();
  const z = await coGroup(
    packets,
    anRows,
    coSettings,
    tick,
    coSettings.cross
      ? {
          stamp: (p) => (syncModels.has(p.file) ? syncTime(p) : p.ts),
          aligned: (p) => syncRoot !== null && syncModels.has(p.file),
          correction: (p) => syncCorrection(p, syncModels.get(p.file)),
        }
      : null
  );
  if (run !== coRun) {
    return;
  }
  coGroups = z.groups;
  coUntimed = z.untimed;
  coFrames = z.frames;
  let n = 0;
  for (const g of coGroups) {
    const cats = [...g.categories];
    for (const id of g.frames) {
      const p = packets[id - 1];
      if (!p) {
        continue;
      }
      for (const [k, v] of Object.entries({
        correlation: true,
        "correlation.id": g.id,
        "correlation.first": g.first.id === id ? true : undefined,
        "correlation.count": g.frames.length,
        "correlation.findings": g.events.length,
        "correlation.span_ms": g.span,
        "correlation.category": cats,
        "correlation.score": g.score,
      })) {
        if (v !== undefined) {
          fieldSet(p.f, k, v);
        }
      }
      if ((++n & 8191) === 0) {
        await tick();
      }
    }
  }
  virtualDirty = true;
  packetSortCache = null;
  invalidatePostings();
  refreshRegistry();
}
function coRead() {
  const x = {
    gapMs: Number($("coGap").value),
    spanMs: Number($("coSpan").value),
    mode: $("coMode").value,
    cross: $("coCross").checked,
  };
  if (!coSettingsValid(x)) {
    throw Error("Maximum gap must be positive; maximum span must be at least the gap.");
  }
  return x;
}
function coRefreshNotes() {
  coNotes = packets.filter(
    (p) => Number.isFinite(p.ts) && (p.f.comment || p.f["frame.bookmarked"])
  );
}
function coRender() {
  if (!coGrid) {
    return;
  }
  const q = $("coSearch").value.trim().toLowerCase(),
    scope = $("coScope").value,
    minimum = Number($("coMin").value) || 1,
    priority = Number($("coPriority").value) || 0,
    visible = scope === "view" ? new Set(view.map((p) => p.id)) : null;
  coShown = coGroups.filter(
    (g) =>
      (scope === "all" || scope === "view" || [...g.files].some((id) => String(id) === scope)) &&
      (!visible || g.frames.some((id) => visible.has(id))) &&
      g.frames.length >= minimum &&
      g.score >= priority &&
      (!q ||
        [
          g.id,
          ...[...g.files].map((id) => captures[id]?.name),
          ...g.frames,
          ...g.categories,
          ...g.reasons,
          ...g.endpoints,
        ]
          .join(" ")
          .toLowerCase()
          .includes(q))
  );
  coSelected = null;
  coEventFrame = null;
  const rows = coShown.slice(0, 20000);
  tableRows(
    coGrid,
    rows.map((g) => ({
      recid: g.id,
      id: g.id,
      firstFrame: g.first.id,
      lastFrame: g.last.id,
      time: coUtc(g.first, g),
      ref: coReferenceSeconds(g.first),
      capture: escapeHtml(coCaptureNames(g)),
      span: anNum(g.span),
      frames: g.frames.length,
      findings: g.events.length,
      score: g.score,
      categories: escapeHtml([...g.categories].join(", ")),
      first: escapeHtml(g.events[0].reason),
    }))
  );
  $("coSummary").textContent =
    fmt(coGroups.length) +
    " groups · " +
    fmt(coFrames) +
    " distinct evidence frames · " +
    fmt(anTotal) +
    " anomaly findings overall" +
    (coUntimed ? " · " + fmt(coUntimed) + " untimed findings excluded" : "");
  $("coStatus").textContent =
    fmt(rows.length) +
    " / " +
    fmt(coShown.length) +
    " groups shown" +
    (anRows.length < anTotal
      ? " · Correlation limited to retained findings (200,000 maximum)."
      : "");
  $("coDetail").replaceChildren(
    node("p", {
      text: "Select a group to review evidence. Click an evidence frame (or double-click a group) to jump directly to the packet overview.",
    })
  );
  for (const id of ["coFilter", "coTimeline", "coJump", "coReference"]) {
    $(id).disabled = true;
  }
  $("coCsv").disabled = !coShown.length;
}
function coCaptureNames(g) {
  return [...g.files].map((id) => captures[id]?.name || String(id)).join(", ");
}
function coReferenceSeconds(p) {
  return referenceFrame ? referenceSeconds(p, referenceFrame) : null;
}
function coReferenceLabel(p) {
  const t = coReferenceSeconds(p);
  return t === null ? "" : (t >= 0 ? "+" : "") + t.toFixed(9) + " s from ref #" + referenceFrame.id;
}
function coStamp(p, g) {
  return g.clock && syncModels.has(p.file) ? syncTime(p) : p.ts;
}
function coUtc(p, g) {
  return g.clock ? correctedIso(coStamp(p, g)) : packetUtc(p);
}
function coDelta(p, a, g) {
  return (
    referenceSeconds(p, a) * 1000 +
    (g.clock && syncModels.has(p.file) && syncModels.has(a.file)
      ? syncCorrection(p, syncModels.get(p.file)) - syncCorrection(a, syncModels.get(a.file))
      : 0)
  );
}
function coSelect(id) {
  const g = coGroups[id - 1];
  if (!g || !coShown.includes(g)) {
    return;
  }
  coSelected = g;
  coEventFrame = g.first;
  const h = $("coDetail");
  h.replaceChildren(
    node("strong", {
      text: "Event group #" + g.id + " · Frames #" + g.first.id + " – #" + g.last.id,
    }),
    node("div", {
      text:
        coUtc(g.first, g) +
        " — " +
        coUtc(g.last, g) +
        " · " +
        (g.clock ? "Aligned UTC" : "Original UTC") +
        " · " +
        coCaptureNames(g),
    }),
    node("div", {
      text:
        anNum(g.span) +
        " ms · " +
        g.frames.length +
        " evidence frames · " +
        g.events.length +
        " findings",
    }),
    node("div", {
      text: "Observed endpoints: " + ([...g.endpoints].join(", ") || "Unknown"),
    }),
    node("p", {
      text: "Earliest observed evidence is not a proven trigger. Timeout and silence findings may be anchored before the failure became observable.",
    })
  );
  if (referenceFrame) {
    h.append(node("div", { text: "First evidence: " + coReferenceLabel(g.first) }));
  }
  const margin = coSettings.gapMs / 1000;
  const notes = coNotes.filter(
    (p) =>
      g.files.has(p.file) &&
      coStamp(p, g) >= coStamp(g.first, g) - margin &&
      coStamp(p, g) <= coStamp(g.last, g) + margin
  );
  const rows = g.events.map((e) => ({ p: packets[e.frame - 1], e }));
  for (const p of notes) {
    rows.push({ p, e: null });
  }
  rows.sort(
    (a, b) => coStamp(a.p, g) - coStamp(b.p, g) || a.p.id - b.p.id || Number(!a.e) - Number(!b.e)
  );
  const svg = topoSvg("svg", {
      viewBox: "0 0 320 66",
      width: "100%",
      role: "img",
      "aria-label": "Evidence timing relative to first finding",
    }),
    span = Math.max(g.span, 0.001),
    X = (t) => 12 + 296 * Math.max(0, Math.min(1, t / span));
  svg.append(topoSvg("line", { x1: 12, y1: 39, x2: 308, y2: 39, stroke: "#94a3b8" }));
  const usedPixels = new Set();
  for (const id of g.frames) {
    const p = packets[id - 1],
      x = Math.round(X(coDelta(p, g.first, g)));
    if (usedPixels.has(x)) {
      continue;
    }
    usedPixels.add(x);
    svg.append(
      topoSvg("line", {
        x1: x,
        y1: 16,
        x2: x,
        y2: 39,
        stroke: "#2879b8",
        "stroke-width": 2,
      })
    );
  }
  const notePixels = new Set();
  for (const p of notes) {
    const t = coDelta(p, g.first, g);
    if (t >= 0 && t <= g.span) {
      const x = Math.round(X(t));
      if (notePixels.has(x)) {
        continue;
      }
      notePixels.add(x);
      svg.append(topoSvg("circle", { cx: x, cy: 12, r: 3, fill: "#d97706" }));
    }
  }
  for (const [x, t, anchor] of [
    [12, "0 ms", "start"],
    [308, anNum(g.span) + " ms", "end"],
  ]) {
    const e = topoSvg("text", {
      x,
      y: 56,
      "text-anchor": anchor,
      fill: "#52677b",
      "font-size": 11,
    });
    e.textContent = t;
    svg.append(e);
  }
  h.append(svg);
  const timeline = node("div", { class: "coEvidence" });
  for (const { p, e } of rows.slice(0, 500)) {
    const b = node(
      "button",
      { class: "coEvent" + (p.id === g.first.id ? " coEarliest" : "") },
      node("span", {
        class: "coEventTime",
        text:
          "Frame #" +
          p.id +
          " · " +
          coDelta(p, g.first, g).toFixed(3) +
          " ms from group start" +
          (referenceFrame ? " · " + coReferenceLabel(p) : ""),
      }),
      node("strong", {
        text: e ? e.reason : "Annotation · " + (p.f.comment || "Bookmark"),
      }),
      node("small", {
        text: e
          ? e.category + " · Priority " + e.score + (e.detail ? " · " + e.detail : "")
          : packetUtc(p) || "",
      })
    );
    b.title = "Go to frame #" + p.id + " in packet overview";
    b.onclick = () => {
      coEventFrame = p;
      coJump();
    };
    timeline.append(b);
  }
  h.append(
    node("h3", { text: "Chronological evidence & annotations" }),
    node("div", {
      id: "coSelectedFrame",
      text: "Selected frame #" + g.first.id + " · " + packetUtc(g.first),
    }),
    timeline
  );
  if (rows.length > 500) {
    h.append(
      node("p", {
        text: "First 500 entries shown. Export CSV for all evidence.",
      })
    );
  }
  for (const id of ["coFilter", "coTimeline", "coJump", "coReference"]) {
    $(id).disabled = false;
  }
}
async function coUseFilter(expr) {
  $("coDialog").close();
  const standard = config.profiles.find((p) => !p.base);
  if (standard && profile().base) {
    await switchProfile(standard.id);
  }
  $("fileFilter").value = "";
  await analysisFilter(expr);
}
async function coJump() {
  const p = coEventFrame;
  if (!p || busy) {
    return;
  }
  $("coDialog").close();
  jumpTimeline(p.id);
}
async function coTimeline() {
  const g = coSelected;
  if (!g) {
    return;
  }
  $("coDialog").close();
  $("ctClock").value = "original";
  $("ctOpen").click();
  $("ctScope").value = g.files.size > 1 ? "all" : String(g.file);
  $("ctClock").value = g.clock ? "corrected" : "original";
  $("ctFrom").value = $("ctTo").value = $("ctEvent").value = "";
  ctOverviewData = null;
  $("ctTraffic").value = "";
  $("ctAnomalies").checked = true;
  await ctBuild();
  if (!ctModel || ctModel.min === null) {
    return;
  }
  const margin = Math.max(coSettings.gapMs / 1000, (g.span / 1000) * 0.2, 0.001),
    a = Math.max(ctModel.min, coStamp(g.first, g) - margin),
    b = Math.min(ctModel.max, coStamp(g.last, g) + margin);
  if (b > a) {
    ctZoomRange(a, b);
  }
  ctCursors = [coStamp(g.first, g), coStamp(g.last, g)];
  const lane = ctModel.lanes.find((l) => l.key === "anomalies");
  if (lane) {
    ctSelect(lane, g.first);
  }
  ctDraw();
}
$("coOpen").onclick = () => {
  if (busy) {
    return;
  }
  if (!analysisOn("correlation")) {
    status("Analysis disabled in Settings → Performance & Storage");
    return;
  }
  $("coScope").replaceChildren(
    new Option("All loaded packets", "all"),
    new Option("Displayed packets (matching groups)", "view"),
    ...captures.map((c) => new Option(c.name, String(c.id)))
  );
  $("coGap").value = coSettings.gapMs;
  $("coSpan").value = coSettings.spanMs;
  $("coMode").value = coSettings.mode;
  $("coCross").checked = !!coSettings.cross;
  coRefreshNotes();
  $("coDialog").showModal();
  coGrid = makeTable(
    "ps_correlation",
    "coGrid",
    [
      ["id", "Group", 66],
      ["firstFrame", "First frame", 95],
      ["lastFrame", "Last frame", 95],
      ["ref", "Ref Δ (s, original)", 150],
      ["time", "First evidence (UTC)", 220],
      ["capture", "Captures", 145],
      ["span", "Span (ms)", 90],
      ["frames", "Frames", 70],
      ["findings", "Findings", 76],
      ["score", "Priority", 72],
      ["categories", "Categories", 115],
      ["first", "First finding", 0],
    ],
    (e) => coSelect(eventId(e)),
    (e) => {
      coSelect(eventId(e));
      coJump();
    }
  );
  coRender();
};
$("coClose").onclick = () => $("coDialog").close();
$("coDialog").onclose = () => {
  coGrid?.destroy();
  coGrid = null;
  coSelected = null;
  coEventFrame = null;
  coNotes = [];
};
for (const id of ["coScope", "coMin", "coPriority"]) {
  $(id).onchange = coRender;
}
$("coSearch").oninput = coRender;
$("coRebuild").onclick = async () => {
  if (busy) {
    return;
  }
  try {
    coSettings = coRead();
    try {
      localStorage.setItem("packetscope.correlation.v1", JSON.stringify(coSettings));
    } catch {}
    setBusy(true);
    $("coRebuild").disabled = true;
    $("coStatus").textContent = "Correlating evidence …";
    await indexCorrelation();
    await applyFilter(false, false);
    coRender();
  } catch (e) {
    $("coStatus").textContent = e.message;
  } finally {
    setBusy(false);
    $("coRebuild").disabled = false;
  }
};
$("coFilter").onclick = () => {
  if (coSelected) {
    coUseFilter("correlation.id == " + coSelected.id);
  }
};
$("coJump").onclick = coJump;
$("coTimeline").onclick = coTimeline;
$("coReference").onclick = async () => {
  const p = coEventFrame;
  if (!p) {
    return;
  }
  $("coDialog").close();
  await setReference(p);
};
$("coCsv").onclick = () => {
  const esc = (v) =>
    '"' +
    String(v ?? "")
      .replace(/^[=+@\-\t\r]/, (m) => (typeof v === "number" ? m : "'" + m))
      .replace(/"/g, '""') +
    '"';
  const rows = [
    "group,capture,first_evidence_utc,span_ms,first_frame,last_frame,frame,utc,offset_ms,reference_frame,reference_seconds,category,reason,priority,evidence,detail",
  ];
  for (const g of coShown) {
    for (const e of g.events) {
      const p = packets[e.frame - 1];
      rows.push(
        [
          g.id,
          captures[p.file]?.name,
          coUtc(g.first, g),
          g.span,
          g.first.id,
          g.last.id,
          p.id,
          coUtc(p, g),
          coDelta(p, g.first, g),
          referenceFrame?.id,
          coReferenceSeconds(p),
          e.category,
          e.reason,
          e.score,
          e.kind,
          e.detail,
        ]
          .map(esc)
          .join(",")
      );
    }
  }
  download("event-correlation.csv", rows.join("\r\n"), "text/csv;charset=utf-8");
};

let syncModels = new Map(),
  syncRoot = null,
  syncPairs = [],
  syncProposal = null,
  syncRun = 0,
  syncPending = false;
const syncNum = (x) => (Number.isFinite(x) ? Number(x.toFixed(6)).toString() : "—");
function syncTime(p) {
  return Number.isFinite(p.ts) ? p.ts + syncCorrection(p, syncModels.get(p.file)) / 1000 : p.ts;
}
function syncFields(p) {
  if (!Number.isFinite(p.ts)) {
    return;
  }
  const m = syncModels.get(p.file);
  fieldSet(p.f, "frame.time_corrected_epoch", syncTime(p));
  if (m) {
    fieldSet(p.f, "frame.time_aligned", true);
    fieldSet(p.f, "frame.time_offset_ms", syncCorrection(p, m));
    fieldSet(p.f, "frame.time_drift_ppm", m.ppm);
  }
}
function syncStatus(t) {
  $("syStatus").textContent = t;
}
function syncCaptures() {
  $("syClockRows").replaceChildren();
  const a = $("syRef"),
    b = $("syTarget"),
    r = a.value,
    t = b.value;
  a.replaceChildren(...captures.map((c) => new Option(c.name, String(c.id))));
  b.replaceChildren(...captures.map((c) => new Option(c.name, String(c.id))));
  a.value =
    syncRoot !== null
      ? String(syncRoot)
      : captures.some((c) => String(c.id) === r)
        ? r
        : String(captures[0]?.id ?? "");
  b.value = captures.some((c) => String(c.id) === t && String(c.id) !== a.value)
    ? t
    : String(captures.find((c) => String(c.id) !== a.value)?.id ?? "");
  syncRenderModels();
}
function syncRenderModels() {
  const host = $("syModels");
  host.replaceChildren();
  for (const c of captures) {
    const m = syncModels.get(c.id);
    host.append(
      node(
        "tr",
        {},
        node("td", { text: c.name }),
        node("td", {
          text: c.id === syncRoot ? "Reference" : m ? "Aligned" : "Original only",
        }),
        node("td", { text: m ? syncNum(m.offset) : "—" }),
        node("td", { text: m ? syncNum(m.ppm) : "—" }),
        node("td", { text: m ? scopeDate(m.origin) : "—" })
      )
    );
  }
  $("syTimeline").disabled = !syncModels.size;
  $("syReset").disabled = !syncModels.size;
}
function syncInputs() {
  const a = Number($("syRef").value),
    b = Number($("syTarget").value);
  if (!$("syRef").value || !$("syTarget").value || a === b || !captures[a] || !captures[b]) {
    throw Error("Select two different captures.");
  }
  if (syncRoot !== null && syncRoot !== a) {
    throw Error("Reset alignment before changing the reference capture.");
  }
  return { a, b };
}
function syncInvalidate() {
  $("syCandidates").replaceChildren();
  syncProposal = null;
  syncPairs = [];
  $("syApply").disabled = true;
  $("syMatches").replaceChildren();
  $("syFit").textContent = "No proposal yet.";
}
function syncBusy(v) {
  syncPending = v;
  for (const id of [
    "syMatch",
    "syDiscover",
    "syMonitor",
    "syManual",
    "syAnchor",
    "syRef",
    "syTarget",
    "syMode",
    "syFilter",
    "syDrift",
    "syOffset",
    "syPpm",
    "syFrameA",
    "syFrameB",
    "syReset",
    "syTimeline",
  ]) {
    $(id).disabled = v;
  }
  $("syCancel").disabled = !v;
  $("syApply").disabled = v || !syncProposal;
  if (!v) {
    syncRenderModels();
  }
}
function syncShowProposal(a, b, m, pairs = []) {
  syncProposal = { a, b, ...m };
  syncPairs = pairs;
  $("syFit").textContent =
    `Proposed correction: ${syncNum(m.offset)} ms at ${scopeDate(m.origin)} · drift ${syncNum(m.ppm)} ppm` +
    (pairs.length
      ? ` · ${pairs.length} unique matches · span ${syncNum(m.span)} s · median / P95 absolute residual ${syncNum(m.medianResidual)} / ${syncNum(m.p95)} ms`
      : "");
  const h = $("syMatches");
  h.replaceChildren();
  for (const { a: x, b: y } of pairs.slice(0, 500)) {
    const raw = referenceSeconds(x, y) * 1000,
      res = raw - syncCorrection(y, m);
    h.append(
      node(
        "tr",
        {},
        node("td", { text: "#" + x.id }),
        node("td", { text: "#" + y.id }),
        node("td", { text: packetUtc(x) }),
        node("td", { text: packetUtc(y) }),
        node("td", { text: syncNum(raw) }),
        node("td", { text: syncNum(res) })
      )
    );
  }
  $("syApply").disabled = false;
}
async function syncMatch() {
  if (syncPending) {
    return;
  }
  syncInvalidate();
  let run = ++syncRun;
  syncBusy(true);
  try {
    const { a, b } = syncInputs(),
      mode = $("syMode").value,
      pred = registry.compileView($("syFilter").value.trim()),
      maps = [new Map(), new Map()];
    let eligible = 0,
      ambiguous = 0,
      unequal = 0;
    for (let i = 0; i < packets.length; i++) {
      if (run !== syncRun) {
        throw Error("Cancelled");
      }
      const p = packets[i],
        which = p.file === a ? 0 : p.file === b ? 1 : -1;
      if (which >= 0 && pred(p.f)) {
        const k = syncKey(p, mode);
        if (k !== null) {
          eligible++;
          const map = maps[which];
          if (map.has(k)) {
            map.set(k, null);
          } else {
            map.set(k, p);
          }
          if (map.size > 100000) {
            throw Error(
              "More than 100,000 distinct candidates per capture. Narrow the packet filter."
            );
          }
        }
      }
      if (i % 4096 === 0) {
        syncStatus("Scanning headers · " + fmt(i) + " / " + fmt(packets.length));
        await tick();
      }
    }
    let pairs = [],
      done = 0;
    for (const [k, x] of maps[0]) {
      if (run !== syncRun) {
        throw Error("Cancelled");
      }
      if (!maps[1].has(k)) {
        continue;
      }
      const y = maps[1].get(k);
      if (!x || !y) {
        ambiguous++;
        continue;
      }
      const len = (p) => p.payloadEnd - p.payload;
      let n = len(x);
      if (!Number.isSafeInteger(n) || n < 0 || n !== len(y)) {
        unequal++;
        continue;
      }
      if (n) {
        const [u, v] = await Promise.all([
          rawBytes(captures[a], x.off + x.payload, n),
          rawBytes(captures[b], y.off + y.payload, n),
        ]);
        if (u.length !== v.length || !u.every((z, i) => z === v[i])) {
          unequal++;
          continue;
        }
      }
      pairs.push({ a: x, b: y });
      if (++done % 128 === 0) {
        syncStatus("Verifying matching payloads · " + fmt(done));
        await tick();
      }
    }
    if (run !== syncRun) {
      throw Error("Cancelled");
    }
    const m = syncFit(pairs, $("syDrift").checked);
    syncShowProposal(a, b, m, pairs);
    syncStatus(
      `${fmt(eligible)} eligible packets · ${fmt(ambiguous)} ambiguous keys excluded · ${fmt(unequal)} payload mismatches excluded. Review proposal before applying. Table shows first 500 matches.`
    );
  } catch (e) {
    syncStatus(e.message);
  } finally {
    syncBusy(false);
  }
}

function syncSource(p) {
  const f = p.f,
    src = f["ip.src"] ?? f["ipv6.src"],
    dst = f["ip.dst"] ?? f["ipv6.dst"];
  if (f.ptp) {
    return [
      "ptp",
      f["ptp.domain"],
      f["ptp.source_clock"],
      f["ptp.source_port"],
      f["ptp.message_type"],
    ];
  }
  if (f.ntp) {
    return ["ntp", src, dst, f["ntp.mode"]];
  }
  if (f.trdp && !f["trdp.md"]) {
    return ["trdp", src, dst, f["trdp.comid"]];
  }
  if (f.tcp) {
    const mode = f["tcp.flags.syn"] && !f["tcp.flags.ack"] ? "syn" : "tcp";
    return [mode, src, dst, f["tcp.srcport"], f["tcp.dstport"]];
  }
  return null;
}
async function discoverSyncSources({
  source,
  a,
  b,
  pred,
  drift,
  read,
  check = () => {},
  progress = () => {},
  yieldFn = async () => {},
}) {
  const groups = new Map();
  let total = 0,
    skipped = 0,
    i = 0;
  for (const p of source) {
    check();
    if ((p.file === a || p.file === b) && pred(p.f)) {
      const descriptor = syncSource(p);
      if (descriptor) {
        const k = syncKey(p, descriptor[0]),
          id = JSON.stringify(descriptor);
        if (k !== null) {
          let g = groups.get(id);
          if (!g && groups.size < 256) {
            g = { descriptor, maps: [new Map(), new Map()], overflow: false };
            groups.set(id, g);
          }
          if (g && !g.overflow) {
            const m = g.maps[p.file === a ? 0 : 1];
            if (m.has(k)) {
              m.set(k, null);
            } else if (total >= 150000 || m.size >= 20000) {
              total -= g.maps[0].size + g.maps[1].size;
              g.maps = [new Map(), new Map()];
              g.overflow = true;
              skipped++;
            } else {
              m.set(k, p);
              total++;
            }
          } else if (!g) {
            skipped++;
          }
        }
      }
    }
    if ((++i & 4095) === 0) {
      progress("Scanning sources", i);
      await yieldFn();
    }
  }
  const results = [];
  let verified = 0;
  for (const g of groups.values()) {
    if (g.overflow) {
      continue;
    }
    const pairs = [];
    let ambiguous = 0,
      mismatch = 0;
    for (const [k, x] of g.maps[0]) {
      check();
      if (!g.maps[1].has(k)) {
        continue;
      }
      const y = g.maps[1].get(k);
      if (!x || !y) {
        ambiguous++;
        continue;
      }
      const n = x.payloadEnd - x.payload;
      if (!Number.isSafeInteger(n) || n < 0 || n !== y.payloadEnd - y.payload) {
        mismatch++;
        continue;
      }
      if (n) {
        const [u, v] = await Promise.all([read(x), read(y)]);
        if (u.length !== n || v.length !== n || !u.every((z, j) => z === v[j])) {
          mismatch++;
          continue;
        }
      }
      pairs.push({ a: x, b: y });
      if ((++verified & 127) === 0) {
        progress("Verifying payloads", verified);
        await yieldFn();
      }
    }
    if (!pairs.length) {
      continue;
    }
    let fit,
      driftUsed = drift;
    try {
      fit = syncFit(pairs, drift);
    } catch {
      fit = syncFit(pairs, false);
      driftUsed = false;
    }
    const times = pairs.map((p) => p.a.ts).sort((a, b) => a - b),
      interval = syncMedian(times.slice(1).map((t, j) => t - times[j]));
    const unique = pairs.length / (pairs.length + ambiguous + mismatch);
    const rank = Math.round(
      100 *
        (0.32 * Math.min(1, Math.log2(pairs.length + 1) / 7) +
          0.3 * Math.min(1, Math.log10(1 + fit.span) / 3) +
          0.2 * unique +
          0.18 / (1 + fit.p95))
    );
    results.push({
      ...g,
      fit,
      pairs,
      interval,
      rank,
      driftUsed,
      ambiguous,
      mismatch,
    });
  }
  results.sort((a, b) => b.rank - a.rank || b.pairs.length - a.pairs.length);
  return { results, skipped };
}
async function syncDiscover() {
  if (syncPending) {
    return;
  }
  syncInvalidate();
  const run = ++syncRun;
  syncBusy(true);
  $("syDiscovery").open = true;
  try {
    const { a, b } = syncInputs(),
      pred = registry.compileView($("syFilter").value.trim()),
      z = await discoverSyncSources({
        source: packets,
        a,
        b,
        pred,
        drift: $("syDrift").checked,
        read: (p) => rawBytes(captures[p.file], p.off + p.payload, p.payloadEnd - p.payload),
        check: () => {
          if (run !== syncRun) {
            throw Error("Cancelled");
          }
        },
        progress: (s, n) => syncStatus(s + " · " + fmt(n)),
        yieldFn: tick,
      });
    const host = $("syCandidates");
    for (const r of z.results) {
      const label = r.descriptor.map((v) => String(v ?? "")).join(" · "),
        btn = node("button", { text: label, title: "Preview alignment" });
      btn.onclick = () => {
        if (syncPending) {
          return;
        }
        syncShowProposal(a, b, r.fit, r.pairs);
        syncStatus(
          "Selected " +
            label +
            " · " +
            r.ambiguous +
            " ambiguous · " +
            r.mismatch +
            " unequal payloads" +
            (r.driftUsed ? " · drift fitted" : " · constant offset")
        );
      };
      host.append(
        node(
          "tr",
          {},
          node("td", {}, btn),
          ...[
            r.pairs.length,
            syncNum(r.fit.span),
            syncNum(r.interval),
            syncNum(r.fit.p95),
            syncNum(r.fit.offset),
            r.rank,
          ].map((v) => node("td", { text: String(v) }))
        )
      );
    }
    syncStatus(
      z.results.length +
        " usable sources · " +
        z.skipped +
        " skipped sources / observations due to limits. Select a source to preview."
    );
  } catch (e) {
    syncStatus(e.message);
  } finally {
    syncBusy(false);
  }
}
$("syDiscover").onclick = syncDiscover;
async function syncMonitor() {
  if (syncPending) {
    return;
  }
  syncBusy(true);
  const run = ++syncRun,
    groups = new Map();
  try {
    let i = 0,
      omitted = 0;
    for (const p of packets) {
      if (run !== syncRun) {
        throw Error("Cancelled");
      }
      if (Number.isFinite(p.ts) && (p.f.ntp || p.f.ptp)) {
        const desc = syncSource(p),
          key = JSON.stringify([p.file, desc]);
        let g = groups.get(key);
        if (!g && groups.size < 512) {
          g = {
            desc,
            file: p.file,
            ts: [],
            count: 0,
            unsync: 0,
            last: null,
            max: 0,
          };
          groups.set(key, g);
        }
        if (g) {
          g.count++;
          if (g.last !== null && p.ts >= g.last) {
            const d = p.ts - g.last;
            g.max = Math.max(g.max, d);
            if (g.ts.length < 16384) {
              g.ts.push(d);
            }
          }
          g.last = p.ts;
          if (p.f["ntp.server_unsynchronized"]) {
            g.unsync++;
          }
        } else {
          omitted++;
        }
      }
      if ((++i & 8191) === 0) {
        syncStatus("Scanning clock traffic · " + fmt(i));
        await tick();
      }
    }
    $("syClockRows").replaceChildren();
    for (const g of groups.values()) {
      $("syClockRows").append(
        node(
          "tr",
          {},
          ...[
            captures[g.file]?.name,
            g.desc.join(" · "),
            g.count,
            syncNum(syncMedian(g.ts)),
            g.count > 1 ? syncNum(g.max) : "—",
            g.desc[0] === "ntp" ? g.unsync : "—",
          ].map((v) => node("td", { text: String(v) }))
        )
      );
    }
    syncStatus(
      groups.size +
        " clock traffic groups · " +
        omitted +
        " packets omitted by group limit. Median uses first 16,384 non-negative intervals."
    );
  } catch (e) {
    syncStatus(e.message);
  } finally {
    syncBusy(false);
  }
}
$("syMonitor").onclick = syncMonitor;

function syncManual(anchor) {
  try {
    syncInvalidate();
    const { a, b } = syncInputs();
    let origin,
      offset,
      ppm = Number($("syPpm").value);
    if (!Number.isFinite(ppm) || Math.abs(ppm) > 10000) {
      throw Error("Drift must be within ±10,000 ppm.");
    }
    if (anchor) {
      const x = packets[Number($("syFrameA").value) - 1],
        y = packets[Number($("syFrameB").value) - 1];
      if (
        !x ||
        !y ||
        x.file !== a ||
        y.file !== b ||
        !Number.isFinite(x.ts) ||
        !Number.isFinite(y.ts)
      ) {
        throw Error("Enter timed global frame numbers from the selected reference and target.");
      }
      origin = y.ts;
      offset = referenceSeconds(x, y) * 1000;
      syncShowProposal(a, b, { origin, offset, ppm, span: 0, medianResidual: 0, p95: 0 }, [
        { a: x, b: y },
      ]);
    } else {
      origin = packets.find((p) => p.file === b && Number.isFinite(p.ts))?.ts;
      offset = Number($("syOffset").value);
      if (!Number.isFinite(origin) || !Number.isFinite(offset) || Math.abs(offset) > 315576000000) {
        throw Error("Enter a finite offset within ±10 years and select a timed capture.");
      }
      syncShowProposal(a, b, { origin, offset, ppm });
    }
    syncStatus("Manual proposal; verify that the anchors describe the intended event.");
  } catch (e) {
    syncStatus(e.message);
  }
}
async function syncApply(reset = false) {
  if (syncPending) {
    return;
  }
  navState = null;
  syncBusy(true);
  try {
    if (reset) {
      syncModels.clear();
      syncRoot = null;
      syncInvalidate();
    } else {
      const m = syncProposal;
      if (!m) {
        return;
      }
      syncRoot = m.a;
      syncModels.set(m.a, { origin: 0, offset: 0, ppm: 0 });
      syncModels.set(m.b, { origin: m.origin, offset: m.offset, ppm: m.ppm });
    }
    for (const k of Object.keys(SYNC_FIELDS)) {
      packetStores.fields.columns.get(k)?.reset();
    }
    for (let i = 0; i < packets.length; i++) {
      syncFields(packets[i]);
      if (i % 8192 === 0) {
        syncStatus("Updating aligned timestamps · " + fmt(i) + " / " + fmt(packets.length));
        await tick();
      }
    }
    invalidatePostings();
    packetSortCache = null;
    virtualDirty = true;
    if (coSettings.cross) {
      await indexCorrelation();
    }
    await applyFilter(false, false);
    syncStatus(
      reset
        ? "Alignment cleared. Original timestamps retained."
        : "Alignment applied. Original timestamps and capture exports remain unchanged."
    );
    syncRenderModels();
  } catch (e) {
    syncStatus(e.message);
  } finally {
    syncBusy(false);
  }
}
$("syOpen").onclick = () => {
  if (busy) {
    return;
  }
  syncCaptures();
  syncInvalidate();
  syncStatus(
    "Choose a reference and target capture. Matching uses the loaded model, not the current display filter."
  );
  $("syDialog").showModal();
};
$("syClose").onclick = () => {
  if (!syncPending) {
    $("syDialog").close();
  }
};
$("syDialog").oncancel = (e) => {
  if (syncPending) {
    e.preventDefault();
  }
};
$("syMatch").onclick = syncMatch;
$("syCancel").onclick = () => {
  syncRun++;
  syncStatus("Cancelling match …");
};
$("syManual").onclick = () => syncManual(false);
$("syAnchor").onclick = () => syncManual(true);
$("syApply").onclick = () => syncApply();
$("syReset").onclick = () => syncApply(true);
for (const id of [
  "syRef",
  "syTarget",
  "syMode",
  "syFilter",
  "syDrift",
  "syOffset",
  "syPpm",
  "syFrameA",
  "syFrameB",
]) {
  $(id).addEventListener("change", syncInvalidate);
}
$("syTimeline").onclick = () => {
  $("syDialog").close();
  $("ctClock").value = "corrected";
  $("ctOpen").click();
};
$("ctClock").onchange = () => {
  $("ctFrom").value = $("ctTo").value = "";
  $("ctEvent").value = "";
  ctOverviewData = null;
  ctBuild();
};
