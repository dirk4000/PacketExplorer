// Import scope: deliberately independent of display filtering and protocol analysis.
const importScopes = new WeakMap();
const modelKeys = new Set([
  "frame",
  "frame.len",
  "frame.cap_len",
  "ip",
  "ipv6",
  "ip.src",
  "ip.dst",
  "ip.addr",
  "ipv6.src",
  "ipv6.dst",
  "ipv6.addr",
  "ip.proto",
  "ipv6.nxt",
  "udp",
  "tcp",
  "vlan",
  "vlan.id",
]);
function modelFields(d, m) {
  const f = Object.create(null);
  f.frame = true;
  f["frame.len"] = m.len;
  f["frame.cap_len"] = m.cap;
  const n = d.byteLength,
    a = new Uint8Array(d.buffer, d.byteOffset, n),
    u = (i) => d.getUint16(i);
  let p = 0,
    t = 0,
    pr = -1;
  const ipv4 = (i) => `${a[i]}.${a[i + 1]}.${a[i + 2]}.${a[i + 3]}`,
    ipv6 = (i) =>
      Array.from({ length: 8 }, (_, j) => u(i + 2 * j).toString(16))
        .join(":")
        .replace(/(^|:)(0:){1,}0(?=:|$)/, () => "::")
        .replace(/:::/g, "::");
  if (m.link === 1 && n >= 14) {
    p = 14;
    t = u(12);
    let tags = [];
    while ([0x8100, 0x88a8, 0x9100].includes(t) && p + 4 <= n) {
      tags.push(u(p) & 4095);
      t = u(p + 2);
      p += 4;
    }
    if (tags.length) {
      f.vlan = true;
      f["vlan.id"] = tags.length === 1 ? tags[0] : tags;
    }
  } else if (m.link === 113 && n >= 16) {
    p = 16;
    t = u(14);
  } else if (m.link === 276 && n >= 20) {
    p = 20;
    t = u(0);
  } else if ([101, 12, 228, 229].includes(m.link)) {
    t =
      m.link === 228
        ? 0x800
        : m.link === 229
          ? 0x86dd
          : a[0] >> 4 === 4
            ? 0x800
            : a[0] >> 4 === 6
              ? 0x86dd
              : 0;
  } else if ([0, 108].includes(m.link) && n >= 5) {
    p = 4;
    t = a[p] >> 4 === 4 ? 0x800 : a[p] >> 4 === 6 ? 0x86dd : 0;
  }
  if (t === 0x800 && p + 20 <= n && a[p] >> 4 === 4) {
    const h = (a[p] & 15) * 4;
    if (h >= 20 && p + h <= n && u(p + 2) >= h) {
      f.ip = true;
      f["ip.src"] = ipv4(p + 12);
      f["ip.dst"] = ipv4(p + 16);
      f["ip.addr"] = [f["ip.src"], f["ip.dst"]];
      pr = f["ip.proto"] = a[p + 9];
    }
  } else if (t === 0x86dd && p + 40 <= n && a[p] >> 4 === 6) {
    f.ipv6 = true;
    f["ipv6.src"] = ipv6(p + 8);
    f["ipv6.dst"] = ipv6(p + 24);
    f["ipv6.addr"] = [f["ipv6.src"], f["ipv6.dst"]];
    pr = f["ipv6.nxt"] = a[p + 6];
    p += 40;
    for (let j = 0; j < 12 && [0, 43, 60, 51, 44].includes(pr); j++) {
      if (p + 2 > n) {
        pr = -1;
        break;
      }
      const next = a[p],
        l = pr === 44 ? 8 : pr === 51 ? (a[p + 1] + 2) * 4 : (a[p + 1] + 1) * 8;
      if (p + l > n) {
        pr = -1;
        break;
      }
      if (pr === 44 && u(p + 2) & 0xfff9) {
        pr = next;
        break;
      }
      pr = next;
      p += l;
    }
  }
  if (pr === 17) {
    f.udp = true;
  }
  if (pr === 6) {
    f.tcp = true;
  }
  return f;
}
// Bounded adaptive histogram, built in the same metadata pass. No packet timestamp array.
class ScopeHistogram {
  constructor() {
    this.step = 0.001;
    this.bins = new Map();
    this.min = Infinity;
    this.max = -Infinity;
  }
  add(t) {
    this.min = Math.min(this.min, t);
    this.max = Math.max(this.max, t);
    while (Math.floor(this.max / this.step) - Math.floor(this.min / this.step) >= 256) {
      this.step *= 2;
      const next = new Map();
      for (const [k, n] of this.bins) {
        const j = Math.floor(k / 2);
        next.set(j, (next.get(j) || 0) + n);
      }
      this.bins = next;
    }
    const k = Math.floor(t / this.step);
    this.bins.set(k, (this.bins.get(k) || 0) + 1);
  }
}
async function scanCaptureScope(file, progress = () => {}, cancel = () => false) {
  const reader = new CaptureReader(file, IO_BLOCK, 1),
    hist = new ScopeHistogram();
  let count = 0,
    min = Infinity,
    max = -Infinity,
    first = null,
    last = null,
    untimed = 0;
  for await (const batch of fileMetadata(reader)) {
    if (cancel()) {
      throw Error("Scan cancelled");
    }
    for (const m of batch) {
      if (!count) {
        first = m.ts;
      }
      last = m.ts;
      count++;
      if (Number.isFinite(m.ts)) {
        min = Math.min(min, m.ts);
        max = Math.max(max, m.ts);
        hist.add(m.ts);
      } else {
        untimed++;
      }
    }
    progress(count);
    await tick();
  }
  return {
    file,
    count,
    min: Number.isFinite(min) ? min : null,
    max: Number.isFinite(max) ? max : null,
    first,
    last,
    untimed,
    hist,
  };
}
async function* scopedMetadata(c, iter, scope) {
  let original = 0;
  for await (const batch of iter) {
    if (!scope) {
      yield batch;
      continue;
    }
    const kept = [];
    for (const m of batch) {
      original++;
      c.scanned = original;
      if (
        m.ts == null
          ? !scope.untimed
          : (scope.start != null && m.ts < scope.start) || (scope.end != null && m.ts > scope.end)
      ) {
        c.excluded++;
        continue;
      }
      if (scope.fn) {
        const n = Math.min(m.cap, 512),
          d = c.reader.cached(m.off, n) || (await c.reader.data(m.off, n));
        if (!scope.fn(modelFields(d, m))) {
          c.excluded++;
          continue;
        }
      }
      m.sourceFrame = original;
      kept.push(m);
    }
    if (kept.length) {
      yield kept;
    }
  }
}
let importScanToken = 0;
// Keep the full floating point timestamp precision available in the text editor.
function scopeDate(t) {
  if (!Number.isFinite(t)) {
    return "—";
  }
  try {
    const sec = Math.floor(t);
    for (let digits = 3; digits <= 9; digits++) {
      const scale = 10 ** digits,
        n = Math.round((t - sec) * scale),
        base = sec + (n === scale ? 1 : 0),
        frac = n === scale ? 0 : n;
      const iso = new Date(base * 1000)
        .toISOString()
        .replace(/\.000Z$/, "." + String(frac).padStart(digits, "0") + "Z");
      if (scopeParse(iso) === t || digits === 9) {
        return iso;
      }
    }
    return "Invalid timestamp";
  } catch {
    return "Invalid timestamp";
  }
}
function scopeParse(s) {
  s = s.trim();
  if (!s) {
    return null;
  }
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/i.exec(s);
  if (!m) {
    return NaN;
  }
  const base = Date.parse(m[1] + "Z");
  if (!Number.isFinite(base) || new Date(base).toISOString().slice(0, 19) !== m[1]) {
    return NaN;
  }
  let offset = 0;
  if (m[3].toUpperCase() !== "Z") {
    const h = Number(m[3].slice(1, 3)),
      min = Number(m[3].slice(4));
    if (h > 23 || min > 59) {
      return NaN;
    }
    offset = (h * 3600 + min * 60) * (m[3][0] === "-" ? -1 : 1);
  }
  const sec = base / 1000 - offset,
    frac = m[2] || "0";
  return sec < 0 && Number(frac) > 0
    ? Number(
        "-" +
          String(-sec - 1) +
          "." +
          String(10 ** frac.length - Number(frac)).padStart(frac.length, "0")
      )
    : sec + Number("0." + frac);
}
function scopeInputDate(t) {
  return Number.isFinite(t) ? scopeDate(t) : "";
}
function scopeRange() {
  const start = scopeParse($("scopeFrom").value),
    end = scopeParse($("scopeTo").value);
  if (
    (start != null && !Number.isFinite(start)) ||
    (end != null && !Number.isFinite(end)) ||
    (start != null && end != null && start > end)
  ) {
    throw Error("Enter a valid ISO 8601 time range with Z or an explicit offset");
  }
  return { start, end };
}
function scopeDuration(t) {
  if (t < 1) {
    return (t * 1000).toFixed(3).replace(/\.?0+$/, "") + " ms";
  }
  if (t < 60) {
    return t.toFixed(3).replace(/\.?0+$/, "") + " s";
  }
  return `${Math.floor(t / 3600)}h ${Math.floor((t % 3600) / 60)}m ${(t % 60).toFixed(3).replace(/\.?0+$/, "")}s`;
}
function scopeEventRange() {
  const t = scopeParse($("scopeCenter").value),
    n = Number($("scopeSpan").value) * Number($("scopeUnit").value),
    d = $("scopeDirection").value;
  if (!Number.isFinite(t) || !$("scopeSpan").value.trim() || !Number.isFinite(n) || n < 0) {
    throw Error("Enter a valid event timestamp and non-negative timespan");
  }
  const start = t - (d === "after" ? 0 : n),
    end = t + (d === "before" ? 0 : n);
  if (
    !Number.isFinite(start) ||
    !Number.isFinite(end) ||
    Math.abs(start) > 8640000000000 ||
    Math.abs(end) > 8640000000000
  ) {
    throw Error("Timespan is outside the supported date range");
  }
  return { start, end };
}
function scopeWriteRange(a, b) {
  $("scopeFrom").value = scopeInputDate(a);
  $("scopeTo").value = scopeInputDate(b);
}
function scopeActivity(scans, min, max) {
  const bins = new Float64Array(120);
  if (min == null) {
    return bins;
  }
  const span = max - min;
  for (const s of scans) {
    if (s.min == null) {
      continue;
    }
    for (const [k, n] of s.hist.bins) {
      const t = Math.max(s.min, Math.min(s.max, (k + 0.5) * s.hist.step)),
        i = span
          ? Math.max(0, Math.min(bins.length - 1, Math.floor(((t - min) / span) * bins.length)))
          : 0;
      bins[i] += n;
    }
  }
  return bins;
}
// Native horizontal scrollbar with a proportional viewport thumb. No packet data is copied.
function peTouchPan(el, enabled, fraction, apply) {
  let slider = el._peTouchPan;
  if (!slider) {
    slider = document.createElement("input");
    slider.type = "range";
    slider.className = "peTouchPan";
    slider.min = "0";
    slider.max = "10000";
    slider.step = "1";
    slider.setAttribute("aria-label", "Pan visible time range");
    el.insertAdjacentElement("afterend", slider);
    el._peTouchPan = slider;
    slider.oninput = () => slider._apply?.(Number(slider.value) / 10000);
  }
  slider.hidden = !enabled;
  slider.value = String(Math.round(Math.max(0, Math.min(1, fraction)) * 10000));
  slider._apply = apply;
}
function syncTimePan(id, full, domain, apply) {
  const el = $(id);
  if (!el) {
    return;
  }
  const valid =
      full &&
      domain &&
      full.every(Number.isFinite) &&
      domain.every(Number.isFinite) &&
      full[1] > full[0] &&
      domain[1] > domain[0],
    total = valid ? full[1] - full[0] : 0,
    span = valid ? Math.min(total, domain[1] - domain[0]) : 0,
    travel = total - span,
    enabled = valid && travel > Math.max(1e-12, total * 1e-10);
  const child = el.firstElementChild,
    w = Math.max(1, el.clientWidth);
  el.setAttribute("aria-disabled", String(!enabled));
  el.tabIndex = enabled ? 0 : -1;
  child.style.width = enabled
    ? Math.min(8000000, Math.max(w + 1, Math.round((w * total) / span))) + "px"
    : "100%";
  const pixels = Math.max(0, el.scrollWidth - el.clientWidth),
    fraction = enabled ? Math.max(0, Math.min(1, (domain[0] - full[0]) / travel)) : 0,
    target = Math.round(pixels * fraction);
  el._timePan = { enabled, full, domain, span, travel, apply, target };
  if (Math.abs(el.scrollLeft - target) > 0.5) {
    el.scrollLeft = target;
  }
  el._timePan.target = el.scrollLeft;
  peTouchPan(el, enabled, fraction, (f) =>
    apply(full[0] + travel * f, full[0] + travel * f + span)
  );
  if (!el._timePanWired) {
    el._timePanWired = true;
    el.addEventListener("scroll", () => {
      const q = el._timePan,
        px = el.scrollWidth - el.clientWidth;
      if (!q?.enabled || px <= 0 || Math.abs(el.scrollLeft - q.target) < 0.5) {
        return;
      }
      const a = q.full[0] + q.travel * Math.max(0, Math.min(1, el.scrollLeft / px));
      q.target = el.scrollLeft;
      q.apply(a, a + q.span);
    });
    el.addEventListener("keydown", (e) => {
      const q = el._timePan;
      if (
        !q?.enabled ||
        !["ArrowLeft", "ArrowRight", "PageUp", "PageDown", "Home", "End"].includes(e.key)
      ) {
        return;
      }
      e.preventDefault();
      const step = q.span * (e.key.startsWith("Page") ? 0.9 : 0.1),
        a =
          e.key === "Home"
            ? q.full[0]
            : e.key === "End"
              ? q.full[0] + q.travel
              : Math.max(
                  q.full[0],
                  Math.min(
                    q.full[0] + q.travel,
                    q.domain[0] + (["ArrowLeft", "PageUp"].includes(e.key) ? -step : step)
                  )
                );
      q.apply(a, a + q.span);
    });
    if (typeof ResizeObserver === "function") {
      const observer = new ResizeObserver(() => {
        const q = el._timePan;
        if (q) {
          syncTimePan(id, q.full, q.domain, q.apply);
        }
      });
      observer.observe(el);
    }
  }
}
function scopeDrawGraph(bins, min, max, start, end, viewMin = min, viewMax = max) {
  const el = $("scopeGraph");
  if (min == null) {
    el.innerHTML =
      '<text x="500" y="60" text-anchor="middle" fill="currentColor" font-size="15">No timed packets</text>';
    return;
  }
  const span = max - min,
    vspan = viewMax - viewMin,
    X = (t) => (vspan ? ((t - viewMin) / vspan) * 1000 : 0),
    clamp = (x) => Math.max(0, Math.min(1000, x));
  let out = '<path d="M0 106 H1000" stroke="currentColor" opacity=".4"/>',
    bars = [];
  const binSpan = span / bins.length;
  for (let i = 0; i < bins.length; i++) {
    if (!bins[i]) {
      continue;
    }
    const a = min + i * binSpan,
      b = i === bins.length - 1 ? max : a + binSpan;
    if (b < viewMin || a > viewMax) {
      continue;
    }
    const x = span ? clamp(X(a)) : 0,
      y = span ? clamp(X(b)) : 1000;
    if (y <= x && span) {
      continue;
    }
    bars.push({ x, y, n: bins[i] });
  }
  const peak = Math.max(1, ...bars.map((b) => b.n));
  let sel = null;
  if (
    (start == null || Number.isFinite(start)) &&
    (end == null || Number.isFinite(end)) &&
    (start ?? min) <= (end ?? max) &&
    (start ?? min) <= viewMax &&
    (end ?? max) >= viewMin
  ) {
    const x = vspan ? clamp(X(start ?? min)) : 0,
      y = vspan ? clamp(X(end ?? max)) : 1000;
    sel = [x, y];
    out += `<rect x="${x}" y="1" width="${Math.max(1, y - x)}" height="105" fill="#f59e0b" fill-opacity=".18"/>`;
  }
  for (const b of bars) {
    const h = (100 * b.n) / peak,
      w = Math.max(1, b.y - b.x - 1);
    out += `<rect x="${b.x}" y="${106 - h}" width="${w}" height="${h}" fill="#438dc9" opacity=".85"/>`;
    if (sel) {
      const x = Math.max(b.x, sel[0]),
        y = Math.min(b.x + w, sel[1]);
      if (y > x) {
        out += `<rect x="${x}" y="${106 - h}" width="${y - x}" height="${h}" fill="#e58b24"/>`;
      }
    }
  }
  if (sel) {
    const [x, y] = sel;
    out += `<rect x="${x}" y="1" width="${Math.max(1, y - x)}" height="105" fill="none" stroke="#b65b00" stroke-width="2" vector-effect="non-scaling-stroke"/>`;
  }
  el.innerHTML = out;
}

function scopeWirePicker(id, update) {
  const input = $(id),
    picker = $(id + "Picker"),
    button = document.querySelector('[data-pick="' + id + '"]');
  picker.hidden = true;
  button.disabled = input.readOnly;
  button.onclick = () => {
    picker.hidden = !picker.hidden;
    if (!picker.hidden) {
      const t = scopeParse(input.value);
      picker.value = Number.isFinite(t) ? new Date(t * 1000).toISOString().slice(0, -1) : "";
      try {
        picker.showPicker();
      } catch {
        picker.focus();
      }
    }
  };
  picker.onchange = () => {
    if (picker.value) {
      let v = picker.value;
      if (v.length === 16) {
        v += ":00";
      }
      input.value = scopeInputDate(scopeParse(v + "Z"));
      update();
    }
    picker.hidden = true;
  };
}
async function prepareCaptureImport(files, { replace = false } = {}) {
  if (!files.length || busy) {
    return;
  }
  if (replace && (liveSocket || liveLoading || livePending())) {
    status("Stop live reception before replacing captures.");
    return;
  }
  const dialog = $("scopeDialog"),
    token = ++importScanToken,
    rows = $("scopeRows"),
    graph = $("scopeGraph");
  $("scopeError").textContent = "";
  $("scopeProgress").textContent = "Scanning capture metadata…";
  $("scopeFrom").value = $("scopeTo").value = $("scopeCenter").value = $("scopeFilter").value = "";
  $("scopeMode").value = "range";
  $("scopeEventPanel").hidden = true;
  $("scopeUntimed").checked = true;
  $("scopeLoad").disabled = true;
  $("scopeGraphMin").textContent = $("scopeGraphMax").textContent = "—";
  $("scopeActivityInfo").textContent = "Scanning…";
  $("scopeUTC").textContent = "";
  graph.innerHTML = "";
  graph.onpointerdown =
    graph.onpointermove =
    graph.onpointerup =
    graph.onpointercancel =
    graph.onwheel =
      null;
  syncTimePan("scopePan", null, null, null);
  for (const id of ["scopeZoomIn", "scopeZoomOut", "scopeZoomReset"]) {
    $(id).disabled = true;
  }
  for (const id of ["scopeFrom", "scopeTo", "scopeCenter"]) {
    $(id).readOnly = false;
    $(id).oninput = null;
    $(id + "Picker").hidden = true;
  }
  rows.replaceChildren();
  dialog.querySelector(".scope-body").inert = true;
  let scans = [];
  setBusy(true);
  dialog.onclose = () => {
    importScanToken++;
    setBusy(false);
  };
  dialog.showModal();
  try {
    for (const file of files) {
      try {
        const scan = await scanCaptureScope(
          file,
          (n) => {
            $("scopeProgress").textContent = `Scanning ${file.name} · ${fmt(n)} packets`;
          },
          () => token !== importScanToken
        );
        if (token !== importScanToken) {
          return;
        }
        scans.push(scan);
        const tr = document.createElement("tr");
        for (const v of [
          file.name,
          fmt(scan.count),
          scopeDate(scan.first),
          scopeDate(scan.last),
          scopeDate(scan.min),
          scopeDate(scan.max),
          fmt(scan.untimed),
        ]) {
          const td = document.createElement("td");
          td.textContent = v;
          tr.append(td);
        }
        rows.append(tr);
      } catch (e) {
        if (token !== importScanToken) {
          return;
        }
        $("scopeError").textContent += file.name + ": " + e.message + "\n";
      }
    }
    if (token !== importScanToken) {
      return;
    }
    const timed = scans.filter((s) => s.min != null),
      min = timed.length ? Math.min(...timed.map((s) => s.min)) : null,
      max = timed.length ? Math.max(...timed.map((s) => s.max)) : null,
      bins = scopeActivity(scans, min, max),
      total = scans.reduce((a, b) => a + b.count, 0),
      untimed = scans.reduce((a, b) => a + b.untimed, 0);
    scopeWriteRange(min, max);
    $("scopeCenter").value = scopeInputDate(min == null ? null : min + (max - min) / 2);
    $("scopeProgress").textContent = `${scans.length} file(s) · ${fmt(total)} packets`;
    $("scopeGraphMin").textContent = scopeDate(min);
    $("scopeGraphMax").textContent = scopeDate(max);
    $("scopeActivityInfo").textContent =
      `${fmt(total - untimed)} timed packets · ${fmt(untimed)} untimed · ${min == null ? "No time axis" : "Full duration " + scopeDuration(max - min)}`;
    let viewMin = min,
      viewMax = max;
    const redraw = (start, end) => {
      scopeDrawGraph(bins, min, max, start, end, viewMin, viewMax);
      $("scopeGraphMin").textContent = scopeDate(viewMin);
      $("scopeGraphMax").textContent = scopeDate(viewMax);
      syncTimePan("scopePan", [min, max], [viewMin, viewMax], setView);
      const zoomable = min != null && max > min,
        zoomed = zoomable && (viewMin > min || viewMax < max);
      $("scopeZoomIn").disabled =
        !zoomable || viewMax - viewMin <= Math.max(1e-6, (max - min) / 100000);
      $("scopeZoomOut").disabled = $("scopeZoomReset").disabled = !zoomed;
    };
    function setView(a, b) {
      if (min == null || max <= min) {
        return;
      }
      const span = Math.min(
        max - min,
        Math.max(Math.min(max - min, Math.max(1e-6, (max - min) / 100000)), b - a)
      );
      viewMin = Math.max(min, Math.min(max - span, a));
      viewMax = Math.min(max, viewMin + span);
      if (span >= max - min) {
        viewMin = min;
        viewMax = max;
      }
      update();
    }
    function zoomView(f, t = (viewMin + viewMax) / 2) {
      if (min == null || max <= min) {
        return;
      }
      const old = viewMax - viewMin,
        span = Math.min(
          max - min,
          Math.max(Math.min(max - min, Math.max(1e-6, (max - min) / 100000)), old * f)
        ),
        a = t - ((t - viewMin) / old) * span;
      setView(a, a + span);
    }
    const update = () => {
      let start, end;
      try {
        if ($("scopeMode").value === "event") {
          ({ start, end } = scopeEventRange());
          scopeWriteRange(start, end);
        }
        ({ start, end } = scopeRange());
        $("scopeUTC").textContent =
          (start == null ? "Unbounded" : scopeDate(start)) +
          " — " +
          (end == null ? "Unbounded" : scopeDate(end)) +
          (start != null && end != null ? " · Duration: " + scopeDuration(end - start) : "");
        $("scopeLoad").disabled = !scans.length;
        redraw(start, end);
      } catch (e) {
        $("scopeUTC").textContent = e.message;
        $("scopeLoad").disabled = true;
        redraw(NaN, NaN);
      }
    };
    const mode = () => {
      const event = $("scopeMode").value === "event";
      $("scopeEventPanel").hidden = !event;
      for (const id of ["scopeFrom", "scopeTo"]) {
        $(id).readOnly = event;
        $(id + "Picker").hidden = true;
        document.querySelector('[data-pick="' + id + '"]').disabled = event;
      }
      update();
    };
    for (const id of ["scopeFrom", "scopeTo", "scopeCenter"]) {
      $(id).oninput = update;
      $(id).onchange = () => {
        const t = scopeParse($(id).value);
        if (Number.isFinite(t)) {
          $(id).value = scopeInputDate(t);
        }
        update();
      };
      scopeWirePicker(id, update);
    }
    $("scopeMode").onchange = mode;
    for (const id of ["scopeSpan", "scopeUnit", "scopeDirection"]) {
      $(id).oninput = update;
    }
    for (const b of dialog.querySelectorAll("[data-span]")) {
      b.onclick = () => {
        $("scopeUnit").value = "1";
        $("scopeSpan").value = b.dataset.span;
        update();
      };
    }
    const full = () => {
      viewMin = min;
      viewMax = max;
      $("scopeMode").value = "range";
      scopeWriteRange(min, max);
      mode();
    };
    $("scopeZoomIn").onclick = () => zoomView(0.5);
    $("scopeZoomOut").onclick = () => zoomView(2);
    $("scopeZoomReset").onclick = () => {
      viewMin = min;
      viewMax = max;
      update();
    };
    $("scopeFull").onclick = full;
    $("scopeReset").onclick = () => {
      full();
      $("scopeFilter").value = "";
      $("scopeUntimed").checked = true;
    };
    let anchor = null,
      pid = null;
    const timeAt = (e) => {
      const r = graph.getBoundingClientRect();
      return (
        viewMin +
        (viewMax - viewMin) *
          Math.max(0, Math.min(1, (e.clientX - r.left - ctPad) / Math.max(1, r.width - 2 * ctPad)))
      );
    };
    const select = (t) => {
      $("scopeMode").value = "range";
      scopeWriteRange(Math.min(anchor, t), Math.max(anchor, t));
      mode();
    };
    graph.onpointerdown = (e) => {
      if (min == null || max === min || e.button !== 0) {
        return;
      }
      anchor = timeAt(e);
      pid = e.pointerId;
      graph.setPointerCapture(pid);
      select(anchor);
    };
    graph.onpointermove = (e) => {
      if (anchor != null && e.pointerId === pid) {
        select(timeAt(e));
      }
    };
    graph.onpointerup = (e) => {
      if (anchor != null && e.pointerId === pid) {
        select(timeAt(e));
        anchor = null;
        pid = null;
      }
    };
    graph.onpointercancel = () => {
      anchor = null;
      pid = null;
    };
    graph.onwheel = (e) => {
      if (min == null || max <= min || anchor != null) {
        return;
      }
      e.preventDefault();
      if (e.shiftKey) {
        const delta = (viewMax - viewMin) * 0.15 * Math.sign(e.deltaY || e.deltaX);
        setView(viewMin + delta, viewMax + delta);
      } else {
        zoomView(e.deltaY < 0 ? 0.65 : 1.55, timeAt(e));
      }
    };
    dialog.querySelector(".scope-body").inert = false;
    update();
    $("scopeLoad").onclick = async () => {
      try {
        if ($("scopeMode").value === "event") {
          scopeEventRange();
        }
        const { start, end } = scopeRange(),
          expr = $("scopeFilter").value.trim(),
          fn = expr ? compileFilter(expr, modelKeys) : null;
        const restricted =
          !!expr ||
          !$("scopeUntimed").checked ||
          (start != null && (min == null || start > min)) ||
          (end != null && (max == null || end < max));
        for (const s of scans) {
          if (restricted) {
            importScopes.set(s.file, {
              start,
              end,
              expr,
              fn,
              untimed: $("scopeUntimed").checked,
            });
          } else {
            importScopes.delete(s.file);
          }
        }
        if (replace) {
          replaceCaptureState();
        }
        dialog.onclose = null;
        dialog.close();
        setBusy(false);
        await addCaptures(scans.map((s) => s.file));
      } catch (e) {
        $("scopeError").textContent = e.message;
      }
    };
  } finally {
    if (token === importScanToken) {
      setBusy(false);
    }
  }
}
$("scopeCancel").onclick = () => {
  $("scopeDialog").close();
};
$("scopeDialog").onclose = () => {
  importScanToken++;
  setBusy(false);
};
