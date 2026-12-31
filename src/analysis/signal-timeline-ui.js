// Signal Timeline: profile definitions, sorted samples per capture, shared time domain.
const tlColors = ["#1169bd", "#16836d", "#b34816", "#8055ad", "#aa3748", "#487080"];
function tlDef(field, mode = "line", label = field, unit = "", color = tlColors[0]) {
  return { field, mode, label, unit, color };
}
function tlDemoDefs(known) {
  return [
    tlDef("trdp.data.c1001.doorOpen", "digital", "Door open", "", tlColors[0]),
    tlDef("trdp.data.c1001.driveEnable", "digital", "Drive enable", "", tlColors[1]),
    tlDef("trdp.data.c1001.errorActive", "digital", "Error active", "", tlColors[2]),
    tlDef("trdp.data.c1001.speed", "line", "Speed", "km/h", tlColors[3]),
    tlDef("virtual.deltaDisplayedMs", "points", "Cycle time", "ms", tlColors[4]),
  ].filter((d) => known.has(d.field));
}
function renderTimelineEditor(body, p) {
  p.timeline ??= [];
  body.append(
    note(
      "Signals per profile. Data: filtered view, separate track per capture. Digital signals use 0/1; analog signals use lines, steps or points."
    ),
    node(
      "div",
      { class: "settingTop" },
      button("＋ Signal", () => {
        if (p.timeline.length < 32) {
          p.timeline.push(
            tlDef(
              "virtual.deltaDisplayedMs",
              "line",
              "Delta Displayed",
              "ms",
              tlColors[p.timeline.length % tlColors.length]
            )
          );
          renderSettings();
        }
      }),
      button("Use example signals", () => {
        p.timeline = tlDemoDefs(knownFields(draft, luaFields));
        renderSettings();
      })
    )
  );
  for (const [i, d] of p.timeline.entries()) {
    const field = node(
      "select",
      { "aria-label": "Signal field" },
      ...[...knownFields(draft, luaFields)].map(([k]) => new Option(k, k))
    );
    field.value = d.field;
    field.onchange = () => {
      if (d.label === d.field) {
        d.label = field.value;
      }
      d.field = field.value;
      renderSettings();
    };
    const mode = node(
      "select",
      { "aria-label": "Display style" },
      new Option("Digital", "digital"),
      new Option("Linie", "line"),
      new Option("Steps", "step"),
      new Option("Punkte", "points")
    );
    mode.value = d.mode;
    mode.onchange = () => (d.mode = mode.value);
    const color = node("input", {
      type: "color",
      value: d.color,
      "aria-label": "Signal color",
    });
    color.oninput = () => (d.color = color.value);
    body.append(
      node(
        "div",
        { class: "settingRow tlSetting" },
        field,
        editInput(d.label, (v) => (d.label = v), "Titel"),
        editInput(d.unit, (v) => (d.unit = v), "Unit"),
        mode,
        color,
        rowActions(p.timeline, i)
      )
    );
  }
}
let tlClockContext = null,
  tlSeries = [],
  tlFull = null,
  tlDomain = null,
  tlCursors = [null, null],
  tlActive = 0,
  tlObserver = null,
  tlPaintPending = false;
const tlNumber = (v) =>
  typeof v === "boolean" ? Number(v) : typeof v === "number" && Number.isFinite(v) ? v : null;
function tlLower(a, x) {
  let l = 0,
    r = a.length;
  while (l < r) {
    const m = (l + r) >>> 1;
    if (a[m].x < x) {
      l = m + 1;
    } else {
      r = m;
    }
  }
  return l;
}
function tlUpper(a, x) {
  let l = 0,
    r = a.length;
  while (l < r) {
    const m = (l + r) >>> 1;
    if (a[m].x <= x) {
      l = m + 1;
    } else {
      r = m;
    }
  }
  return l;
}
function tlAt(a, x) {
  if (x === null || !a.length || x < a[0].x || x > a[a.length - 1].x) {
    return null;
  }
  return a[tlUpper(a, x) - 1] || null;
}
function tlNearest(a, x) {
  if (!a.length) {
    return null;
  }
  const i = tlLower(a, x);
  if (!i) {
    return a[0];
  }
  if (i === a.length) {
    return a[i - 1];
  }
  return x - a[i - 1].x <= a[i].x - x ? a[i - 1] : a[i];
}
function tlBuild(defs, rows, context = null) {
  const tracks = [];
  let lo = Infinity,
    hi = -Infinity;
  for (const d of defs) {
    const groups = new Map();
    for (const p of rows) {
      const x = sharedPlotTime(p, context);
      let y = tlNumber(p.f[d.field]);
      if (!Number.isFinite(x) || y === null) {
        continue;
      }
      if (d.mode === "digital") {
        y = y ? 1 : 0;
      }
      if (!groups.has(p.file)) {
        groups.set(p.file, []);
      }
      groups.get(p.file).push({ x, y, id: p.id });
      lo = Math.min(lo, x);
      hi = Math.max(hi, x);
    }
    if (!groups.size) {
      tracks.push({ d, file: null, points: [] });
    } else {
      for (const [file, points] of groups) {
        points.sort((a, b) => a.x - b.x || a.id - b.id);
        tracks.push({ d, file, points });
      }
    }
  }
  if (lo === hi) {
    lo -= 0.0005;
    hi += 0.0005;
  }
  return { tracks, domain: Number.isFinite(lo) ? [lo, hi] : null };
}
function tlOpen(event = null, context = null) {
  if (busy) {
    return;
  }
  tlClockContext = context;
  tlEvent = event;
  const p = profile();
  let defs = p.timeline || [];
  if (!defs.length && p.id === "demo_trdp_loss") {
    defs = tlDemoDefs(fields());
  }
  if (event) {
    defs = [...defs];
    const field = event.mode === "timeout" ? "virtual.deltaDisplayedMs" : event.field;
    if (fields().has(field) && !defs.some((d) => d.field === field)) {
      defs.push(tlDef(field));
    }
    if (!defs.length) {
      defs.push(tlDef("frame.len"));
    }
  }
  const data = tlBuild(
    defs,
    context?.rows ?? (event ? view.filter((p) => p.file === event.file) : view),
    context
  );
  tlSeries = data.tracks;
  tlFull = data.domain;
  tlDomain = tlFull?.slice() || null;
  tlCursors = [null, null];
  tlActive = 0;
  if (context && !tlFull) {
    tlFull = context.domain.slice();
  }
  if (context && tlFull) {
    tlFull = [Math.min(tlFull[0], context.domain[0]), Math.max(tlFull[1], context.domain[1])];
    tlDomain = context.domain.slice();
    tlCursors = context.cursors.slice();
  }
  $("tlTitle").textContent = "Signal Timeline · " + p.name + sharedPlotLabel(context);
  $("timelineDialog").showModal();
  tlMount();
  if (event && tlFull) {
    tlFull = [Math.min(tlFull[0], event.time), Math.max(tlFull[1], event.time)];
    tlCursors[0] = event.time;
    tlDraw();
    tlSet(
      Math.max(tlFull[0], event.time - event.pre / 1000),
      Math.min(tlFull[1], event.time + event.post / 1000)
    );
  } else {
    tlDraw();
  }
}
function tlMount() {
  const host = $("tlRows");
  host.replaceChildren();
  if (tlObserver) {
    tlObserver.disconnect();
  }
  tlObserver = new ResizeObserver(() => tlSchedule());
  if (!tlSeries.length) {
    host.append(note("No signals yet. Use ⚙ Signals or right-click a protocol field to add one."));
    return;
  }
  const axis = node("canvas", { "aria-label": "Shared time axis" });
  host.append(
    node(
      "div",
      { class: "tlRow tlAxis" },
      node("div", { class: "tlLabel" }, node("strong", { text: "Time (s)" })),
      axis
    )
  );
  tlObserver.observe(axis);
  for (const t of tlSeries) {
    t.canvas = node("canvas", { "aria-label": t.d.label || t.d.field });
    t.values = node("span", { class: "tlValues" });
    const label = node(
      "div",
      { class: "tlLabel" },
      node("strong", { text: t.d.label || t.d.field }),
      node("small", { text: t.d.field + (t.d.unit ? " · " + t.d.unit : "") }),
      node("small", {
        text: t.file === null ? "No values" : captures[t.file]?.name || "Capture " + t.file,
      }),
      t.values
    );
    host.append(node("div", { class: "tlRow" }, label, t.canvas));
    tlObserver.observe(t.canvas);
    tlEvents(t);
  }
}
function tlSchedule() {
  if (tlPaintPending) {
    return;
  }
  tlPaintPending = true;
  requestAnimationFrame(() => {
    tlPaintPending = false;
    if ($("timelineDialog").open) {
      tlDraw();
    }
  });
}
function tlSet(a, b) {
  if (!tlFull || !Number.isFinite(a) || !Number.isFinite(b) || b <= a) {
    return;
  }
  const span = Math.min(Math.max(b - a, 1e-8), tlFull[1] - tlFull[0]);
  a = Math.max(tlFull[0], Math.min(a, tlFull[1] - span));
  tlDomain = [a, a + span];
  tlDraw();
}
function tlZoom(f, center) {
  if (!tlDomain) {
    return;
  }
  const [a, b] = tlDomain,
    c = center ?? (a + b) / 2;
  tlSet(c + (a - c) * f, c + (b - c) * f);
}
function tlPan(f) {
  if (tlDomain) {
    const [a, b] = tlDomain,
      d = (b - a) * f;
    tlSet(a + d, b + d);
  }
}
function tlFmt(n) {
  return n === null || n === undefined ? "—" : Number(n.toPrecision(8)).toString();
}
function tlCanvas(c) {
  const w = Math.max(1, c.clientWidth),
    h = Math.max(1, c.clientHeight),
    r = Math.min(2, window.devicePixelRatio || 1);
  if (c.width !== Math.round(w * r) || c.height !== Math.round(h * r)) {
    c.width = Math.round(w * r);
    c.height = Math.round(h * r);
  }
  const g = c.getContext("2d");
  g.setTransform(r, 0, 0, r, 0, 0);
  g.clearRect(0, 0, w, h);
  return { g, w, h, L: 42, R: Math.max(43, w - 12) };
}
function tlTicks(a, b) {
  const raw = (b - a) / 6,
    pow = 10 ** Math.floor(Math.log10(raw)),
    k = raw / pow,
    step = (k <= 1 ? 1 : k <= 2 ? 2 : k <= 5 ? 5 : 10) * pow;
  const out = [];
  for (
    let i = Math.ceil(a / step - 1e-9), end = Math.floor(b / step + 1e-9);
    i <= end && out.length < 20;
    i++
  ) {
    out.push(i * step);
  }
  return out;
}
function tlDraw() {
  if (tlClockContext && tlDomain && $("timelineDialog").open) {
    navRememberPlot(tlClockContext, tlDomain, tlCursors);
  }
  syncTimePan("tlPanBar", tlFull, tlDomain, tlSet);
  const a = tlCursors[0],
    b = tlCursors[1];
  $("tlA").setAttribute("aria-pressed", String(tlActive === 0));
  $("tlB").setAttribute("aria-pressed", String(tlActive === 1));
  $("tlReadA").textContent = "A: " + (a === null ? "—" : a.toFixed(6) + " s");
  $("tlReadB").textContent = "B: " + (b === null ? "—" : b.toFixed(6) + " s");
  $("tlDelta").textContent =
    "Δt: " + (a === null || b === null ? "—" : tlFmt((b - a) * 1000) + " ms");
  $("tlHint").textContent =
    tlSeries.length +
    " tracks · " +
    (tlEvent
      ? "Trigger: " + tlEvent.name + " @ " + tlFmt(tlEvent.time) + " s"
      : fmt(view.length) + " packets");
  $("tlFrom").value = tlDomain ? Number(tlDomain[0].toFixed(9)) : "";
  $("tlTo").value = tlDomain ? Number(tlDomain[1].toFixed(9)) : "";
  if (!tlDomain) {
    return;
  }
  const [x0, x1] = tlDomain,
    ticks = tlTicks(x0, x1);
  const axis = $("tlRows").querySelector(".tlAxis canvas");
  if (!axis) {
    return;
  }
  function guides(c, isAxis = false) {
    const { g, w, h, L, R } = tlCanvas(c),
      X = (x) => L + ((x - x0) / (x1 - x0)) * (R - L);
    g.font = "10px system-ui";
    g.textAlign = "center";
    g.fillStyle = "#60748a";
    for (const v of ticks) {
      const x = X(v);
      g.strokeStyle = "#e2e8ef";
      g.beginPath();
      g.moveTo(x, 0);
      g.lineTo(x, h);
      g.stroke();
      if (isAxis) {
        g.fillText(tlFmt(v), x, 20);
      }
    }
    return { g, w, h, L, R, X };
  }
  function cursors(g, h, X) {
    if (tlEvent && tlEvent.time >= x0 && tlEvent.time <= x1) {
      const x = X(tlEvent.time);
      g.save();
      g.strokeStyle = "#b42318";
      g.setLineDash([4, 3]);
      g.beginPath();
      g.moveTo(x, 0);
      g.lineTo(x, h);
      g.stroke();
      g.restore();
    }
    for (let i = 0; i < 2; i++) {
      const t = tlCursors[i];
      if (t === null || t < x0 || t > x1) {
        continue;
      }
      const x = X(t);
      g.strokeStyle = i ? "#b34816" : "#0a6fb6";
      g.lineWidth = 1.5;
      g.beginPath();
      g.moveTo(x, 0);
      g.lineTo(x, h);
      g.stroke();
      g.fillStyle = g.strokeStyle;
      g.textAlign = "left";
      g.fillText(i ? "B" : "A", x + 3, 10);
    }
  }
  let z = guides(axis, true);
  cursors(z.g, z.h, z.X);
  for (const t of tlSeries) {
    const { g, h, L, R, X } = guides(t.canvas),
      p = t.points,
      va = tlAt(p, a),
      vb = tlAt(p, b);
    t.values.textContent =
      "A: " +
      tlFmt(va?.y) +
      "  B: " +
      tlFmt(vb?.y) +
      (va && vb ? "\nΔv: " + tlFmt(vb.y - va.y) : "");
    if (!p.length) {
      g.fillText("No values", (L + R) / 2, h / 2);
      cursors(g, h, X);
      continue;
    }
    let start = tlLower(p, x0),
      end = tlUpper(p, x1);
    const step = t.d.mode === "digital" || t.d.mode === "step",
      points = t.d.mode === "points";
    if (!points) {
      start = Math.max(0, start - 1);
      if (!step) {
        end = Math.min(p.length, end + 1);
      }
    }
    let lo = Infinity,
      hi = -Infinity;
    for (let i = start; i < end; i++) {
      lo = Math.min(lo, p[i].y);
      hi = Math.max(hi, p[i].y);
    }
    if (t.d.mode === "digital") {
      lo = 0;
      hi = 1;
    } else if (lo === hi) {
      const pad = Math.max(Math.abs(lo) * 0.01, 0.01);
      lo -= pad;
      hi += pad;
    }
    if (!Number.isFinite(lo)) {
      cursors(g, h, X);
      continue;
    }
    const Y = (y) => h - 13 - ((y - lo) / (hi - lo)) * (h - 26);
    g.fillStyle = "#60748a";
    g.textAlign = "right";
    g.fillText(tlFmt(hi), L - 4, 12);
    g.fillText(tlFmt(lo), L - 4, h - 5);
    g.save();
    g.beginPath();
    g.rect(L, 0, R - L, h);
    g.clip();
    g.strokeStyle = t.d.color;
    g.fillStyle = t.d.color;
    g.lineWidth = 1.4;
    // Preserve min/max and transitions per pixel when many samples overlap.
    const indices = [];
    for (let i = start; i < end; ) {
      let j = i + 1,
        mn = i,
        mx = i;
      const pixel = Math.floor(X(p[i].x));
      while (j < end && Math.floor(X(p[j].x)) === pixel) {
        if (p[j].y < p[mn].y) {
          mn = j;
        }
        if (p[j].y > p[mx].y) {
          mx = j;
        }
        j++;
      }
      indices.push(...[...new Set([i, mn, mx, j - 1])].sort((a, b) => a - b));
      i = j;
    }
    if (points) {
      for (const i of indices) {
        g.beginPath();
        g.arc(X(p[i].x), Y(p[i].y), 2, 0, Math.PI * 2);
        g.fill();
      }
    } else {
      g.beginPath();
      let prev = null;
      for (const i of indices) {
        const v = p[i];
        if (!prev) {
          g.moveTo(X(v.x), Y(v.y));
        } else {
          if (step) {
            g.lineTo(X(v.x), Y(prev.y));
          }
          g.lineTo(X(v.x), Y(v.y));
        }
        prev = v;
      }
      if (step && prev) {
        g.lineTo(X(Math.min(x1, p[p.length - 1].x)), Y(prev.y));
      }
      g.stroke();
      if (indices.length === 1) {
        const v = p[indices[0]];
        g.fillRect(X(v.x) - 2, Y(v.y) - 2, 4, 4);
      }
    }
    g.restore();
    cursors(g, h, X);
    if (t.drag) {
      g.fillStyle = "#1169bd25";
      const x = Math.min(t.drag.start, t.drag.end),
        width = Math.abs(t.drag.start - t.drag.end);
      g.fillRect(x, 0, width, h);
    }
  }
}
function tlEvents(t) {
  const c = t.canvas;
  const px = (e) =>
    Math.max(42, Math.min(c.clientWidth - 12, e.clientX - c.getBoundingClientRect().left));
  const time = (x) =>
    tlDomain[0] + ((x - 42) / Math.max(1, c.clientWidth - 54)) * (tlDomain[1] - tlDomain[0]);
  c.addEventListener(
    "wheel",
    (e) => {
      if (!tlDomain) {
        return;
      }
      e.preventDefault();
      if (e.shiftKey) {
        tlPan(Math.sign(e.deltaY) * 0.15);
      } else {
        tlZoom(e.deltaY > 0 ? 1.35 : 1 / 1.35, time(px(e)));
      }
    },
    { passive: false }
  );
  c.onpointerdown = (e) => {
    if (!tlDomain || e.button !== 0) {
      return;
    }
    c.setPointerCapture(e.pointerId);
    t.drag = {
      start: px(e),
      end: px(e),
      touch: e.pointerType === "touch",
      y: e.clientY,
    };
  };
  c.onpointermove = (e) => {
    if (t.drag && !t.drag.touch) {
      t.drag.end = px(e);
      tlSchedule();
    }
  };
  c.onpointercancel = () => {
    t.drag = null;
    tlDraw();
  };
  c.onpointerup = (e) => {
    if (!t.drag) {
      return;
    }
    const drag = t.drag,
      x = drag.start,
      y = px(e);
    t.drag = null;
    if (
      drag.touch &&
      Math.abs(e.clientY - drag.y) > Math.abs(x - y) &&
      Math.abs(e.clientY - drag.y) > 6
    ) {
      return;
    }
    if (drag.touch && Math.abs(x - y) > 6) {
      tlPan((x - y) / Math.max(1, c.clientWidth - 54));
      return;
    }
    if (Math.abs(x - y) > 6) {
      tlSet(time(Math.min(x, y)), time(Math.max(x, y)));
    } else {
      tlCursors[tlActive] = time(y);
      tlDraw();
    }
  };
  c.ondblclick = (e) => {
    if (!tlDomain) {
      return;
    }
    const v = tlNearest(t.points, time(px(e)));
    if (!v) {
      return;
    }
    $("timelineDialog").close();
    jumpTimeline(v.id);
  };
}
