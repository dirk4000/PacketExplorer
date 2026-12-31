// Dialog geometry is UI-only. Keep each dialog's own CSS sizing until a user
// resizes it, then remember just the normal size. Never persist screen positions.
function peWindowControls(d) {
  const title = d.querySelector(".settingsHead,.dashHead,.helpHead,.plotHead,h2,h3");
  if (!title || d.classList.contains("peWindow")) {
    return;
  }
  const key = "PacketExplorer.dialog.v1." + d.id;
  let size = null,
    origin = null,
    gesture = null,
    maximized = false;
  try {
    const a = JSON.parse(localStorage.getItem(key));
    if (a && [a.w, a.h].every((v) => Number.isFinite(v) && v > 0 && v <= 32768)) {
      size = a;
    }
  } catch {}
  const large = d.matches(
    '#settingsDialog,#luaDebuggerDialog,#customDialog,#scopeDialog,.analysisDialog,[id$="Dialog"]:has(.dashHead)'
  );
  const bounds = () => ({
    w: Math.max(1, document.documentElement.clientWidth - 12),
    h: Math.max(1, document.documentElement.clientHeight - 12),
  });
  const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));
  const normal = (w, h) => {
    const a = bounds();
    return {
      w: clamp(Math.round(w), large ? 620 : 360, a.w),
      h: clamp(Math.round(h), large ? 410 : 240, a.h),
    };
  };
  const set = (name, v) => d.style.setProperty("--pe-" + name, Math.round(v) + "px");
  const max = node("button", { type: "button", class: "peMax" });
  const grip = node("button", {
    type: "button",
    class: "peGrip",
    title: "Drag to resize · Double-click to reset",
    "aria-label": "Resize dialog with arrow keys. Enter resets size.",
  });
  const layout = () => {
    const a = bounds(),
      box = maximized ? a : size ? normal(size.w, size.h) : null;
    d.classList.toggle("peSized", !!box);
    d.classList.toggle("peFull", maximized);
    if (box) {
      set("width", box.w);
      set("height", box.h);
    }
    d.classList.toggle("pePlaced", !!origin && !maximized);
    if (origin && !maximized) {
      const w = box?.w ?? d.offsetWidth,
        h = box?.h ?? d.offsetHeight;
      set("left", clamp(origin.x, 6, a.w + 6 - w));
      set("top", clamp(origin.y, 6, a.h + 6 - h));
    }
    if (
      d.id === "luaDebuggerDialog" ||
      d.id === "settingsDialog" ||
      d.id === "tcpPerfDialog" ||
      d.classList.contains("peAnalysisSurface")
    ) {
      const width = box?.w ?? d.getBoundingClientRect().width;
      d.classList.toggle("peNarrow", width > 0 && width < 850);
    }
  };
  function save() {
    try {
      if (size) {
        localStorage.setItem(key, JSON.stringify(size));
      } else {
        localStorage.removeItem(key);
      }
    } catch {}
  }
  function toggle(on) {
    maximized = on;
    grip.hidden = on;
    max.title = on ? "Restore window" : "Maximize window";
    max.setAttribute("aria-label", max.title);
    max.setAttribute("aria-pressed", String(on));
    layout();
  }
  function reset() {
    origin = null;
    size = null;
    toggle(false);
    save();
  }
  function start(e, resizing) {
    if (
      e.button !== 0 ||
      !e.isPrimary ||
      maximized ||
      gesture ||
      (!resizing && e.target.closest("button,input,select,a,textarea,label,summary"))
    ) {
      return;
    }
    const r = d.getBoundingClientRect();
    gesture = {
      id: e.pointerId,
      x: e.clientX,
      y: e.clientY,
      r,
      resizing,
      originalSize: size,
      originalOrigin: origin,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
    e.preventDefault();
  }
  function move(e) {
    if (!gesture || gesture.id !== e.pointerId) {
      return;
    }
    const { x, y, r, resizing } = gesture,
      dx = e.clientX - x,
      dy = e.clientY - y;
    if (!gesture.moved && Math.abs(dx) + Math.abs(dy) < 3) {
      return;
    }
    gesture.moved = true;
    if (resizing) {
      const a = bounds();
      size = normal(Math.min(a.w + 6 - r.x, r.width + dx), Math.min(a.h + 6 - r.y, r.height + dy));
      origin = { x: r.x, y: r.y };
    } else {
      origin = { x: r.x + dx, y: r.y + dy };
    }
    layout();
  }
  function finish(e) {
    if (!gesture || gesture.id !== e.pointerId) {
      return;
    }
    if (e.type === "pointercancel") {
      size = gesture.originalSize;
      origin = gesture.originalOrigin;
      layout();
    } else if (gesture.moved && gesture.resizing) {
      save();
    }
    gesture = null;
  }
  d.classList.add("peWindow");
  title.classList.add("peTitle");
  const heading = title.matches("h2,h3") ? title : title.querySelector("h2,h3");
  if (heading && !d.hasAttribute("aria-label") && !d.hasAttribute("aria-labelledby")) {
    if (!heading.id) {
      heading.id = d.id + "-title";
    }
    d.setAttribute("aria-labelledby", heading.id);
  }
  const last = title.lastElementChild;
  title.insertBefore(max, last?.tagName === "BUTTON" ? last : null);
  d.append(grip);
  for (const el of [title, grip]) {
    el.addEventListener("pointerdown", (e) => start(e, el === grip));
    el.addEventListener("pointermove", move);
    for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) {
      el.addEventListener(name, finish);
    }
  }
  title.addEventListener("dblclick", (e) => {
    if (!e.target.closest("button,input,select,a,textarea,label,summary")) {
      toggle(!maximized);
    }
  });
  max.onclick = () => toggle(!maximized);
  grip.ondblclick = reset;
  grip.onkeydown = (e) => {
    if (e.key === "Home" || e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      reset();
      return;
    }
    const dx = Number(e.key === "ArrowRight") - Number(e.key === "ArrowLeft"),
      dy = Number(e.key === "ArrowDown") - Number(e.key === "ArrowUp");
    if (!dx && !dy) {
      return;
    }
    e.preventDefault();
    const step = e.shiftKey ? 48 : 12;
    size = normal(d.offsetWidth + dx * step, d.offsetHeight + dy * step);
    layout();
    save();
  };
  function pin() {
    grip.style.transform = "translate(" + d.scrollLeft + "px," + d.scrollTop + "px)";
  }
  d.addEventListener("scroll", pin, { passive: true });
  const observe = new MutationObserver(() => {
    if (d.open) {
      layout();
      pin();
      window.addEventListener("resize", layout);
    } else {
      window.removeEventListener("resize", layout);
      gesture = null;
      origin = null;
      toggle(false);
    }
  });
  observe.observe(d, { attributes: true, attributeFilter: ["open"] });
  toggle(false);
}
for (const dlg of document.querySelectorAll("dialog[id]")) {
  peWindowControls(dlg);
}
function peBindDetailCopy(btn) {
  const guard = $(btn.dataset.peGuard),
    target = $(btn.dataset.peCopy);
  if (!guard || !target) {
    return;
  }
  const sync = () => {
    btn.disabled = guard.disabled || guard.hidden;
  };
  sync();
  new MutationObserver(sync).observe(guard, {
    attributes: true,
    attributeFilter: ["disabled", "hidden"],
  });
  btn.onclick = () => {
    if (guard.disabled || guard.hidden) {
      return;
    }
    const text = target.innerText.trim();
    if (text) {
      copyField(text);
    }
  };
}
for (const btn of document.querySelectorAll(".peCopyDetail")) {
  peBindDetailCopy(btn);
}

// Keep menus anchored to their summary and inside the available viewport.
function peFitMenu(menu) {
  const panel = menu.querySelector(".menuPanel"),
    anchor = menu.getBoundingClientRect();
  const width = document.documentElement.clientWidth;
  const shift = Math.min(0, width - 8 - anchor.left - panel.offsetWidth);
  panel.style.setProperty("--menu-shift", Math.max(8 - anchor.left, shift) + "px");
  panel.style.setProperty(
    "--menu-space",
    Math.max(86, window.innerHeight - anchor.bottom - 12) + "px"
  );
}
for (const menu of document.querySelectorAll(".topMenu")) {
  menu.addEventListener("toggle", () => {
    if (menu.open) {
      peFitMenu(menu);
    }
  });
}
window.addEventListener("resize", () => {
  for (const menu of document.querySelectorAll(".topMenu[open]")) {
    peFitMenu(menu);
  }
});
// W2UI 2.0 focuses a hidden textarea after row selection. It is not a user
// editor. Suppress mobile IME for read-only grids without blurring the sink or
// cancelling key events. Real editable fields and Settings grids are untouched.
function peGridKeyboardMode(sink, mobile, original) {
  if (!sink || sink.tagName !== "TEXTAREA" || !sink.classList.contains("w2ui-grid-focus-input")) {
    return;
  }
  if (mobile) {
    if (!original.has(sink)) {
      original.set(sink, {
        readOnly: sink.readOnly,
        inputMode: sink.getAttribute("inputmode"),
      });
    }
    if (!sink.readOnly) {
      sink.readOnly = true;
    }
    if (sink.getAttribute("inputmode") !== "none") {
      sink.setAttribute("inputmode", "none");
    }
  } else if (original.has(sink)) {
    const prior = original.get(sink);
    sink.readOnly = prior.readOnly;
    if (prior.inputMode === null) {
      sink.removeAttribute("inputmode");
    } else {
      sink.setAttribute("inputmode", prior.inputMode);
    }
    original.delete(sink);
  }
}
function peProtectReadOnlyGrid(g, host) {
  if (!host?.querySelector || typeof matchMedia !== "function") {
    return;
  }
  const media = matchMedia("(pointer:coarse), (max-width:700px)"),
    original = new WeakMap(),
    sync = () =>
      peGridKeyboardMode(
        host.querySelector("textarea.w2ui-grid-focus-input"),
        media.matches,
        original
      );
  sync();
  // W2UI can recreate the focus textarea during render. Apply immediately to
  // each replacement before its deferred selection-focus callback fires.
  const observer = typeof MutationObserver === "function" ? new MutationObserver(sync) : null;
  observer?.observe(host, { childList: true, subtree: true });
  media.addEventListener?.("change", sync);
  if (!media.addEventListener) {
    media.addListener?.(sync);
  }
  if (typeof g.destroy === "function") {
    const destroy = g.destroy.bind(g);
    g.destroy = (...args) => {
      observer?.disconnect();
      if (media.removeEventListener) {
        media.removeEventListener("change", sync);
      } else {
        media.removeListener?.(sync);
      }
      return destroy(...args);
    };
  }
}
function peTouchColumnWidth(startWidth, startX, x) {
  return Math.max(40, Math.min(2000, Math.round(startWidth + x - startX)));
}
function peBindTouchColumns(g, host, onCommit) {
  if (!host?.addEventListener) {
    return;
  }
  let drag = null;
  host.addEventListener(
    "pointerdown",
    (e) => {
      if (e.pointerType !== "touch" || !peMobileActive()) {
        return;
      }
      const cell = e.target.closest?.(".w2ui-grid-columns td[col]");
      if (!cell) {
        return;
      }
      const i = Number(cell.getAttribute("col")),
        col = g.columns[i],
        r = cell.getBoundingClientRect();
      if (
        !Number.isInteger(i) ||
        !col?.resizable ||
        r.width <= 0 ||
        (!e.target.closest?.(".w2ui-resizer") && Math.abs(r.right - e.clientX) > 12)
      ) {
        return;
      }
      e.preventDefault();
      e.stopImmediatePropagation();
      drag = { id: e.pointerId, i, x: e.clientX, w: r.width, value: null };
      try {
        host.setPointerCapture(e.pointerId);
      } catch {}
    },
    { capture: true, passive: false }
  );
  host.addEventListener(
    "pointermove",
    (e) => {
      if (!drag || drag.id !== e.pointerId) {
        return;
      }
      if (drag.value === null && Math.abs(e.clientX - drag.x) < 4) {
        return;
      }
      e.preventDefault();
      e.stopImmediatePropagation();
      const w = peTouchColumnWidth(drag.w, drag.x, e.clientX);
      if (w === drag.value) {
        return;
      }
      drag.value = w;
      const col = g.columns[drag.i];
      if (col) {
        col.size = w + "px";
        g.resize?.();
      }
    },
    { capture: true, passive: false }
  );
  const end = (e) => {
    if (!drag || drag.id !== e.pointerId) {
      return;
    }
    const d = drag;
    drag = null;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (d.value !== null) {
      onCommit?.(d.i, d.value);
    }
    try {
      host.releasePointerCapture(e.pointerId);
    } catch {}
  };
  host.addEventListener("pointerup", end, { capture: true, passive: false });
  host.addEventListener("pointercancel", end, {
    capture: true,
    passive: false,
  });
}
function peMobileActive() {
  return matchMedia("(max-width:700px), (pointer:coarse) and (max-height:530px)").matches;
}
function peMobileRefresh() {
  const body = document.body,
    menu = !body.classList.contains("pe-mobile-menu-closed"),
    files = body.classList.contains("pe-mobile-files-open"),
    details = body.classList.contains("pe-mobile-details-open");
  $("peMobileMenu").setAttribute("aria-expanded", String(menu));
  $("peMobileFiles").setAttribute("aria-expanded", String(files));
  $("peMobileDetails").setAttribute("aria-expanded", String(details));
  const count = $("peMobileFileCount"),
    fileButton = $("peMobileFiles"),
    label = captures.length ? "Loaded files (" + captures.length + ")" : "Loaded files";
  count.textContent = captures.length > 99 ? "99+" : String(captures.length);
  count.hidden = !captures.length;
  fileButton.setAttribute("aria-label", label);
  fileButton.title = label;
  if (peMobileActive()) {
    requestAnimationFrame(() => {
      grid.resize?.();
      detailGrid.resize?.();
    });
  }
}
function peFocusChrome(open) {
  document.body.classList.toggle("pe-mobile-chrome-open", !!open);
  $("peFocusReveal").setAttribute("aria-expanded", String(!!open));
  peMobileRefresh();
}
let peOwnFullscreen = false;
async function peToggleFocus() {
  const body = document.body,
    active = body.classList.contains("pe-mobile-focus");
  if (active) {
    body.classList.remove("pe-mobile-focus", "pe-mobile-chrome-open");
    $("peMobileFocus").setAttribute("aria-pressed", "false");
    $("peFocusReveal").setAttribute("aria-expanded", "false");
    if (peOwnFullscreen && document.fullscreenElement) {
      try {
        await document.exitFullscreen?.();
      } catch {}
    }
    peOwnFullscreen = false;
    peMobileRefresh();
    return;
  }
  if (!peMobileActive()) {
    return;
  }
  body.classList.add("pe-mobile-focus");
  $("peMobileFocus").setAttribute("aria-pressed", "true");
  peFocusChrome(false);
  if (!document.fullscreenElement && document.documentElement.requestFullscreen) {
    try {
      await document.documentElement.requestFullscreen();
      peOwnFullscreen = !!document.fullscreenElement;
    } catch {
      /* Focus mode still works without native fullscreen. */
    }
  }
  peMobileRefresh();
}
function peFocusTopGesture(startY, endY, atTop, focused) {
  return focused && atTop && endY - startY >= 38;
}
$("peMobileFocus").onclick = peToggleFocus;
$("peFocusReveal").onclick = () =>
  peFocusChrome(!document.body.classList.contains("pe-mobile-chrome-open"));
document.addEventListener("fullscreenchange", () => {
  if (peOwnFullscreen && !document.fullscreenElement) {
    peOwnFullscreen = false;
    peFocusChrome(true);
  }
  peMobileRefresh();
});
// Reveal on a downward pull when the packet list is already scrolled to its top.
let peTopGesture = null;
document.addEventListener(
  "touchstart",
  (e) => {
    if (e.touches.length !== 1) {
      peTopGesture = null;
      return;
    }
    const scroll = e.target.closest?.("#grid_packets_records,#grid_packets_frecords");
    const focused = document.body.classList.contains("pe-mobile-focus");
    if (!focused) {
      peTopGesture = null;
      return;
    }
    const t = e.touches[0];
    peTopGesture = {
      x: t.clientX,
      y: t.clientY,
      atTop: (!!scroll && scroll.scrollTop <= 1) || t.clientY <= 18,
    };
  },
  { passive: true }
);
document.addEventListener(
  "touchend",
  (e) => {
    const start = peTopGesture,
      t = e.changedTouches[0];
    peTopGesture = null;
    if (!start || !t) {
      return;
    }
    if (Math.abs(t.clientX - start.x) > Math.abs(t.clientY - start.y)) {
      return;
    }
    if (
      peFocusTopGesture(
        start.y,
        t.clientY,
        start.atTop,
        document.body.classList.contains("pe-mobile-focus")
      )
    ) {
      peFocusChrome(true);
    } else if (
      t.clientY - start.y <= -55 &&
      document.body.classList.contains("pe-mobile-chrome-open") &&
      !document.querySelector("dialog[open]") &&
      start.atTop
    ) {
      peFocusChrome(false);
    }
  },
  { passive: true }
);
document.addEventListener(
  "touchcancel",
  () => {
    peTopGesture = null;
  },
  { passive: true }
);
function peMobileCaptureChanged() {
  const body = document.body,
    loaded = captures.length > 0,
    had = body.classList.contains("pe-mobile-has-capture");
  body.classList.toggle("pe-mobile-has-capture", loaded);
  if (loaded && !had && peMobileActive()) {
    body.classList.add("pe-mobile-menu-closed");
    body.classList.remove("pe-mobile-files-open", "pe-mobile-details-open");
    for (const m of document.querySelectorAll(".topMenu[open]")) {
      m.open = false;
    }
  }
  if (!loaded) {
    body.classList.remove(
      "pe-mobile-menu-closed",
      "pe-mobile-files-open",
      "pe-mobile-details-open"
    );
    if (body.classList.contains("pe-mobile-focus")) {
      peFocusChrome(true);
    }
  }
  peMobileRefresh();
}
function peMobileShowDetails() {
  if (!peMobileActive() || document.body.classList.contains("pe-mobile-details-open")) {
    return;
  }
  document.body.classList.add("pe-mobile-details-open");
  peMobileRefresh();
}
$("peMobileMenu").onclick = () => {
  document.body.classList.toggle("pe-mobile-menu-closed");
  peMobileRefresh();
};
$("peMobileFiles").onclick = () => {
  document.body.classList.toggle("pe-mobile-files-open");
  peMobileRefresh();
};
$("peMobileDetails").onclick = () => {
  document.body.classList.toggle("pe-mobile-details-open");
  peMobileRefresh();
};
function peSelectDetail(target) {
  $("lower").dataset.pane = target;
  $("showFieldPane").setAttribute("aria-pressed", String(target === "fields"));
  $("showBytePane").setAttribute("aria-pressed", String(target === "bytes"));
  if (target === "bytes") {
    $("hex").querySelector(".marked")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  } else {
    detailGrid.resize();
  }
}
$("showFieldPane").onclick = () => peSelectDetail("fields");
$("showBytePane").onclick = () => peSelectDetail("bytes");
const peUpdateDetailLabel = () => {
  $("compactCount").textContent = $("detailCount").textContent.split(" fields")[0];
  $("showBytePane").textContent = $("hexTitle").textContent.split(" · ")[0];
};
const peDetailLabels = new MutationObserver(peUpdateDetailLabel);
for (const id of ["detailCount", "hexTitle"]) {
  peDetailLabels.observe($(id), { childList: true });
}
peUpdateDetailLabel();
if (typeof ResizeObserver === "function") {
  const resizeHex = new ResizeObserver((entries) => {
    for (const { target: h } of entries) {
      if (!h.clientWidth || !h.psColumns) {
        continue;
      }
      if (h.id === "luaDebuggerMemoryHex") {
        if (luaDebuggerState && h.psColumns !== (h.clientWidth < 640 ? 8 : 16)) {
          const prior = h.psColumns,
            top = h.scrollTop;
          luaDebuggerMemoryRender();
          h.scrollTop = (top * prior) / h.psColumns;
        }
      } else if (h.psBytes && h.psColumns !== (h.clientWidth < 545 ? 8 : 16)) {
        const prior = h.psColumns,
          top = h.parentNode.scrollTop,
          selected = h.querySelectorAll(".marked");
        const ranges = h.psMarkedRanges ?? [];
        showHex(null, h.psBytes, h.psStart);
        h.parentNode.scrollTop = (top * prior) / h.psColumns;
        if (ranges.length) {
          mark(ranges);
        }
      }
    }
  });
  resizeHex.observe($("hex"));
  resizeHex.observe($("luaDebuggerMemoryHex"));
}
// Startup auto-activation must run after every analysis/UI state declaration.
// reloadPlugins -> indexUnified -> resetAnomalies -> resetCorrelation accesses coGroups.
if (plugins.some((p) => p.enabled)) {
  try {
    await reloadPlugins();
  } catch (e) {
    const message = psPluginErrorText(e, "Plugin startup");
    status("Plugin startup error: " + message);
    $("luaStatus").textContent = message;
    setBusy(false);
  }
}
if (pluginWarning) {
  const message = "Saved plugins not loaded: " + pluginWarning;
  $("luaStatus").textContent = message;
  showLuaDiagnostics(message);
  status(message);
}
if (new URLSearchParams(location.search).get("demo") === "topology") {
  try {
    const response = await fetch(new URL("./examples/topology-demo.pcap", location.href));
    if (!response.ok) {
      throw Error("HTTP " + response.status);
    }
    const file = new File([await response.arrayBuffer()], "topology-demo.pcap", {
      type: "application/vnd.tcpdump.pcap",
    });
    await loadFiles([file], { direct: true });
    status("Loaded the synthetic topology demo.");
  } catch (error) {
    status("Could not load the synthetic topology demo: " + String(error?.message || error));
  }
}
