// Debug only the exact stage and bytes selected by the user. Reject physical
// fragments and framed routes rather than silently debugging an individual segment.
async function psLuaDebuggerPayload(p, r, engine = "ir") {
  if (r) {
    if (
      r.kind === "IP Datagram" &&
      r.app?.decoders?.some((d) => d.engine === (engine === "js" ? "js" : "lua"))
    ) {
      const t = r.transport;
      return {
        id: r.frame,
        proto: "udp",
        sp: t.sp,
        dp: t.dp,
        src: t.src,
        dst: t.dst,
        ts: packets[r.frame - 1]?.ts,
        stage: "datagram",
        bytes: psMessageBytes(r, await unifiedBinary(r)),
      };
    }
    if (
      engine === "wasm" ||
      (engine === "js" ? !r.framing?.jsId : !r.framing?.luaId || r.framing.jsId)
    ) {
      throw Error(
        engine === "ir"
          ? "This application message does not use a compiled Lua decoder."
          : "This application message does not use the selected decoder engine."
      );
    }
    const t = r.stream?.packets.find((x) => streamDirection(r.stream, x) === r.dir);
    if (!t) {
      throw Error("Message transport is unavailable.");
    }
    return {
      id: r.frame,
      proto: r.kind === "UDP Message" ? "udp" : "tcp",
      sp: t.sp,
      dp: t.dp,
      src: t.src,
      dst: t.dst,
      ts: packets[r.frame - 1]?.ts,
      stage: r.kind === "UDP Message" ? "message" : "pdu",
      bytes: psMessageBytes(r, await unifiedBinary(r)),
    };
  }
  if (!p) {
    throw Error("Select a packet or reconstructed message first.");
  }
  const proto = p.f.tcp ? "tcp" : p.f.udp ? "udp" : null;
  if (!proto || ipFragmentMeta(p)) {
    throw Error("Select a complete UDP/TCP packet or its reconstructed message row.");
  }
  if (
    engine === "js"
      ? psJsRoute(jsProject, proto, p.sp, p.dp)?.framing
      : engine === "ir" &&
        ((proto === "tcp" && luaIR?.framing(p.sp, p.dp)) ||
          (proto === "udp" && luaIR?.udpFragment(p.sp, p.dp)))
  ) {
    throw Error("Select the reconstructed application message row, not an individual segment.");
  }
  if (
    !Number.isSafeInteger(p.payload) ||
    !Number.isSafeInteger(p.payloadEnd) ||
    p.payloadEnd < p.payload
  ) {
    throw Error("Payload is unavailable.");
  }
  return {
    id: p.id,
    proto,
    sp: p.sp,
    dp: p.dp,
    src: p.src,
    dst: p.dst,
    dlSrc: p.f?.["eth.src"],
    dlDst: p.f?.["eth.dst"],
    ts: p.ts,
    stage: "packet",
    bytes: await rawBytes(captures[p.file], p.off + p.payload, p.payloadEnd - p.payload),
    ...(engine === "js"
      ? {}
      : {
          nativeFields: luaIR
            ? luaIR.extractors?.length
              ? psLuaFieldInputs(luaIR.extractors, p)
              : undefined
            : wasmoonExtractors.length
              ? psLuaFieldInputs(wasmoonExtractors, p)
              : undefined,
        }),
  };
}
let luaDebuggerState = null,
  luaDebuggerGeneration = 0;
function luaDebuggerFrame() {
  const s = luaDebuggerState,
    p = s?.trace.points[s.at];
  return p?.stack[s.frame] ?? p;
}
function luaDebuggerStackRender() {
  const s = luaDebuggerState,
    frames = s.trace.points[s.at]?.stack || [],
    host = $("luaDebuggerStack");
  host.replaceChildren();
  $("luaDebuggerFrameCount").textContent = frames.length ? String(frames.length) : "";
  frames.forEach((f, i) => {
    const b = node("button", {
      type: "button",
      title: f.name + " · " + f.file + ":" + f.line,
    });
    b.setAttribute("aria-pressed", String(i === s.frame));
    b.append(
      node("span", { text: "#" + i }),
      node("strong", { text: f.name }),
      node("span", { text: f.file + ":" + f.line })
    );
    b.onclick = () => {
      s.frame = i;
      luaDebuggerRender();
      $("luaDebuggerStack").children[i]?.focus?.({ preventScroll: true });
    };
    host.append(b);
  });
}
function luaDebuggerWatch() {
  const s = luaDebuggerState;
  if (!s) {
    return;
  }
  const frame = luaDebuggerFrame(),
    all = frame?.vars || [],
    host = $("luaDebuggerVariables");
  const words = $("luaDebuggerFilter").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const visible = words.length
    ? all.filter((v) => {
        const hay = [v.name, v.type, v.value, v.scope].join(" ").toLowerCase();
        return words.every((w) => hay.includes(w));
      })
    : all;
  $("luaDebuggerCount").textContent =
    visible.length + " / " + all.length + (frame?.truncated ? " (limit)" : "");
  const empty = $("luaDebuggerEmpty");
  empty.hidden = !!visible.length;
  empty.textContent = all.length
    ? "No matching variables"
    : frame
      ? "No variables in scope"
      : "End of trace";
  if (typeof W2Grid !== "function") {
    decoderTable(
      host,
      ["Variable", "Type", "Scope", "Value"],
      visible.map((v) => [v.name, v.type, v.scope, v.value]),
      (i, j) => {
        const v = visible[i];
        if (j !== 0 || !v.memory) {
          return null;
        }
        const b = node("button", {
          type: "button",
          class: "memoryWatchLink",
          text: v.name,
          title: "Watch memory: " + v.name,
        });
        b.onclick = () => luaDebuggerMemorySelect("v:" + v.name);
        return b;
      }
    );
    return;
  }
  if (!s.grid) {
    const cell = (key, text, size, min) => ({
      field: key,
      text,
      size,
      min,
      resizable: true,
      sortable: true,
      render: (r) => {
        const value = escapeHtml(r[key]);
        if (key === "name" && r.memory) {
          return (
            '<button type="button" class="memoryWatchLink" data-watch="' +
            value +
            '" title="Watch memory: ' +
            value +
            '">' +
            value +
            "</button>"
          );
        }
        return '<span class="watch-' + key + '" title="' + value + '">' + value + "</span>";
      },
    });
    s.grid = new W2Grid({
      name: "psLuaWatch",
      recordHeight: 25,
      multiSelect: false,
      multiSort: false,
      show: { toolbar: false, footer: false, columnHeaders: true },
      columns: [
        cell("name", "Variable", "22%", 84),
        cell("type", "Type", "17%", 75),
        cell("value", "Value", "41%", 105),
        cell("scope", "Scope", "20%", 85),
      ],
      records: [],
    });
    s.grid.render(host);
    if (typeof ResizeObserver === "function") {
      s.observer = new ResizeObserver(() => s.grid?.resize());
      s.observer.observe(host);
    }
  }
  const g = s.grid;
  g.selectNone();
  g.records = visible.map((v) => ({ ...v, recid: all.indexOf(v) + 1 }));
  g.total = visible.length;
  g.last.idCache = {};
  if (g.last.vscroll) {
    g.last.vscroll.scrollTop = 0;
  }
  if (g.sortData.length) {
    g.localSort();
  }
  g.refresh();
}
function luaDebuggerDispose() {
  const s = luaDebuggerState;
  s?.observer?.disconnect();
  if (s?.grid) {
    s.grid.destroy();
    s.grid = null;
  }
  luaDebuggerState = null;
  $("luaDebuggerFilter").value = "";
  $("luaDebuggerStack").replaceChildren();
  $("luaDebuggerFrameCount").textContent = "";
  $("luaDebuggerCount").textContent = "";
  $("luaDebuggerEmpty").hidden = true;
}
$("luaDebuggerVariables").addEventListener(
  "mousedown",
  (e) => {
    if (e.target.closest?.(".watch-value,.watch-name,.watch-type,.watch-scope")) {
      e.stopPropagation();
    }
  },
  true
);
$("luaDebuggerFilter").oninput = luaDebuggerWatch;
$("luaDebuggerFilter").onkeydown = (e) => {
  if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    $("luaDebuggerFilter").value = "";
    luaDebuggerWatch();
  }
};
$("luaDebuggerVariables").addEventListener(
  "click",
  (e) => {
    const b = e.target.closest?.("[data-watch]");
    if (b) {
      luaDebuggerMemorySelect("v:" + b.dataset.watch);
    }
  },
  true
);

const luaDebuggerBreaks = new Map();
function luaDebuggerToggle(file, line) {
  if (
    !file ||
    !Number.isInteger(line) ||
    line < 1 ||
    line > (luaDebuggerState?.sources.get(file)?.length ?? 0)
  ) {
    return;
  }
  let set = luaDebuggerBreaks.get(file);
  if (!set) {
    luaDebuggerBreaks.set(file, (set = new Set()));
  }
  if (set.has(line)) {
    set.delete(line);
  } else {
    set.add(line);
  }
}
function luaDebuggerMemoryReset() {
  for (const id of [
    "luaDebuggerMemorySelect",
    "luaDebuggerMemoryOffset",
    "luaDebuggerMemoryGo",
    "luaDebuggerMemoryPrev",
    "luaDebuggerMemoryNext",
  ]) {
    $(id).disabled = true;
  }
  $("luaDebuggerMemorySelect").replaceChildren();
  $("luaDebuggerMemoryOffset").value = "";
  $("luaDebuggerMemoryLabel").textContent = "";
  $("luaDebuggerMemoryStatus").textContent = "";
  $("luaDebuggerMemoryHex").textContent = "";
}
function luaDebuggerMemorySelect(key) {
  const s = luaDebuggerState;
  if (!s) {
    return;
  }
  s.memory = { key, offset: 0, cursor: null, binding: null };
  const panel = $("luaDebuggerMemoryPanel"),
    wasClosed = !panel.open;
  panel.open = true;
  luaDebuggerMemoryRender(true);
  if (wasClosed || $("luaDebuggerDialog").classList?.contains("peNarrow")) {
    panel.scrollIntoView({ block: "nearest" });
  }
}
function luaDebuggerMemoryRender(syncOptions = false) {
  const s = luaDebuggerState;
  if (!s) {
    return;
  }
  const m = s.memory,
    p = luaDebuggerFrame(),
    watch = psLuaMemoryWatch(s.trace, p, m.key),
    select = $("luaDebuggerMemorySelect"),
    hex = $("luaDebuggerMemoryHex");
  if (syncOptions) {
    const options = [
      new Option("Payload (initial buffer)", "payload"),
      ...(p?.vars || [])
        .filter((v) => v.memory)
        .map((v) => new Option(v.name + " (" + v.type + ")", "v:" + v.name)),
    ];
    if (!options.some((o) => o.value === m.key)) {
      options.push(new Option(m.key.slice(2) + " (unavailable)", m.key));
    }
    select.replaceChildren(...options);
    select.value = m.key;
  }
  select.disabled = false;
  const available = !!watch.bytes,
    enabled = available && watch.bytes.length > 0;
  for (const id of ["luaDebuggerMemoryOffset", "luaDebuggerMemoryGo"]) {
    $(id).disabled = !enabled;
  }
  $("luaDebuggerMemoryPrev").disabled = $("luaDebuggerMemoryNext").disabled = true;
  if (!available) {
    m.binding = null;
    $("luaDebuggerMemoryLabel").textContent = watch.label;
    $("luaDebuggerMemoryOffset").value = "";
    $("luaDebuggerMemoryStatus").textContent = watch.error;
    hex.textContent = "";
    return;
  }
  const { bytes, buffer, off, len } = watch,
    binding = [m.key, buffer, off, len].join(":");
  const newBinding = m.binding !== binding,
    scrollTop = hex.scrollTop || 0;
  if (newBinding) {
    m.offset = off;
    m.cursor = null;
    m.binding = binding;
  }
  const per = hex.clientWidth > 0 && hex.clientWidth < 640 ? 8 : 16;
  hex.psColumns = per;
  const range = m.key === "payload" ? null : { off, len },
    page = psLuaMemoryWindow(bytes, m.offset, range, m.cursor, per),
    addr = (n) => "0x" + n.toString(16).toUpperCase();
  const samePage = !newBinding && m.start === page.start;
  m.start = page.start;
  m.end = page.end;
  $("luaDebuggerMemoryPrev").disabled = page.start === 0;
  $("luaDebuggerMemoryNext").disabled = page.end === bytes.length;
  $("luaDebuggerMemoryOffset").value = addr(m.cursor ?? m.offset);
  $("luaDebuggerMemoryLabel").textContent =
    (buffer === 0 ? "Payload" : "Auxiliary buffer") + " · " + bytes.length + " bytes";
  const region = range ? watch.label + " @ " + addr(off) + " · " + len + " bytes · " : "";
  const cursor =
    m.cursor != null && m.cursor < bytes.length
      ? " · " +
        addr(m.cursor) +
        " = " +
        "0x" +
        bytes[m.cursor].toString(16).toUpperCase().padStart(2, "0") +
        " (" +
        bytes[m.cursor] +
        ")"
      : "";
  $("luaDebuggerMemoryStatus").textContent =
    region +
    (bytes.length ? "Showing " + addr(page.start) + "–" + addr(page.end - 1) : "Empty buffer") +
    cursor;
  const span = (c, ascii) =>
    '<span class="memoryByte' +
    (c.marked ? " range" : "") +
    (c.cursor ? " cursor" : "") +
    '" data-memory-offset="' +
    c.off +
    '">' +
    (ascii ? escapeHtml(c.ascii) : c.hex) +
    "</span>";
  hex.innerHTML = page.rows
    .map(
      (row) =>
        row.off.toString(16).padStart(8, "0") +
        "  " +
        row.cells.map((c) => span(c, false)).join(" ") +
        " ".repeat((per - row.cells.length) * 3) +
        "  " +
        row.cells.map((c) => span(c, true)).join("")
    )
    .join("\n");
  hex.scrollTop = samePage ? scrollTop : 0;
}
function luaDebuggerMemoryJump() {
  const s = luaDebuggerState;
  if (!s) {
    return;
  }
  const w = psLuaMemoryWatch(s.trace, luaDebuggerFrame(), s.memory.key);
  if (!w.bytes) {
    return;
  }
  try {
    const pos = psLuaMemoryOffset($("luaDebuggerMemoryOffset").value, w.bytes.length);
    s.memory.offset = pos;
    s.memory.cursor = pos;
    $("luaDebuggerMemoryHex").scrollTop = 0;
    luaDebuggerMemoryRender();
  } catch (e) {
    $("luaDebuggerMemoryStatus").textContent = e.message;
  }
}
function luaDebuggerMemoryPage(direction) {
  const s = luaDebuggerState;
  if (!s) {
    return;
  }
  const m = s.memory;
  if (
    !Number.isSafeInteger(m.start) ||
    $(direction < 0 ? "luaDebuggerMemoryPrev" : "luaDebuggerMemoryNext").disabled
  ) {
    return;
  }
  m.offset = direction < 0 ? Math.max(0, m.start - PS_LUA_MEMORY_PAGE) : m.end;
  m.cursor = null;
  luaDebuggerMemoryRender();
}
function luaDebuggerRender(follow = true, scroll = true) {
  const s = luaDebuggerState;
  if (!s) {
    return;
  }
  const { points, result, truncated } = s.trace,
    p = luaDebuggerFrame(),
    done = s.at >= points.length;
  const suffix = truncated ? " · trace limit reached; later statements unavailable" : "";
  $("luaDebuggerStatus").textContent =
    s.label +
    " · " +
    (p
      ? "Step " +
        (s.at + 1) +
        " / " +
        points.length +
        " · " +
        p.file +
        ":" +
        p.line +
        " · " +
        p.name +
        (s.frame ? " · caller #" + s.frame : "")
      : result.error
        ? "Decode error: " + result.error
        : "End of recorded execution") +
    suffix;
  for (const id of [
    "luaDebuggerInto",
    "luaDebuggerOver",
    "luaDebuggerOut",
    "luaDebuggerContinue",
  ]) {
    $(id).disabled = done;
  }
  $("luaDebuggerBack").disabled = s.at <= 0 || !points.length;
  $("luaDebuggerRestart").disabled = !points.length;
  if (follow && p) {
    $("luaDebuggerFile").value = p.file;
    $("luaDebuggerLine").value = String(p.line);
  }
  const file = $("luaDebuggerFile").value,
    lines = s.sources.get(file) || [],
    center = Math.max(
      1,
      Math.min(lines.length || 1, Math.trunc(Number($("luaDebuggerLine").value) || 1))
    ),
    start = Math.max(1, center - 80),
    end = Math.min(lines.length, center + 80),
    source = $("luaDebuggerSource");
  $("luaDebuggerLine").max = String(lines.length || 1);
  $("luaDebuggerLine").value = String(center);
  source.replaceChildren();
  let current = null,
    centerEl = null;
  for (let i = start; i <= end; i++) {
    const hit = luaDebuggerBreaks.get(file)?.has(i),
      active = p?.file === file && p.line === i,
      row = node("div", {
        class: "luaDebuggerLine" + (active ? " current" : ""),
      });
    const b = node("button", {
      type: "button",
      text: (hit ? "● " : "  ") + i,
      class: hit ? "breakpoint" : "",
      title: "Toggle breakpoint at line " + i,
    });
    b.setAttribute("aria-pressed", String(!!hit));
    b.onclick = () => {
      luaDebuggerToggle(file, i);
      luaDebuggerRender(false, false);
    };
    row.append(
      b,
      node("code", {
        text: (lines[i - 1] || " ").slice(0, 2000) + (lines[i - 1]?.length > 2000 ? " …" : ""),
      })
    );
    source.append(row);
    if (active) {
      current = row;
    }
    if (i === center) {
      centerEl = row;
    }
  }
  if (scroll) {
    const target = follow ? current || centerEl : centerEl;
    if (target) {
      source.scrollTop = Math.max(
        0,
        target.offsetTop - (source.clientHeight - target.offsetHeight) / 2
      );
    }
  }
  const total = [...luaDebuggerBreaks.values()].reduce((n, b) => n + b.size, 0),
    hits = new Set(
      points
        .filter((x) => luaDebuggerBreaks.get(x.file)?.has(x.line))
        .map((x) => JSON.stringify([x.file, x.line]))
    ).size;
  $("luaDebuggerBreakpoints").textContent = total + " breakpoints · " + hits + " reached in trace";
  luaDebuggerStackRender();
  luaDebuggerWatch();
  $("luaDebuggerResult").textContent = result.error
    ? "Error: " + result.error
    : JSON.stringify(result.values ?? {}, null, 2).slice(0, 8192);
  luaDebuggerMemoryRender(true);
}
async function pluginDebugReplay(engine, entries, m) {
  if (m.bytes.length > 2 * 1024 * 1024) {
    throw Error("Debug payload limit: 2 MiB");
  }
  const urls = [];
  let w,
    timer,
    seq = 0;
  const url = (src) => {
    const u = URL.createObjectURL(new Blob([src], { type: "text/javascript" }));
    urls.push(u);
    return u;
  };
  try {
    const assets = engine === "wasm" ? wasmoonAssets(urls) : null;
    const script =
      engine === "wasm"
        ? $("luaWorker").textContent
        : $("core").textContent +
          "\n" +
          $("jsDissectorCore").textContent +
          `\nself.onmessage=e=>{try{self.postMessage({id:e.data.id,trace:psJsDebugRun(e.data.entries,e.data.m)})}catch(err){self.postMessage({id:e.data.id,error:String(err.message||err)})}}`;
    w = new Worker(url(script));
    const call = (args) =>
      new Promise((resolve, reject) => {
        const id = ++seq;
        const fail = (e) => {
          clearTimeout(timer);
          reject(Error(e));
        };
        timer = setTimeout(() => fail("Debug worker timed out (10 s)"), 10000);
        w.onerror = (e) => fail(e.message || "Debug worker failed");
        w.onmessageerror = () => fail("Debug worker transfer failed");
        w.onmessage = (e) => {
          if (e.data.id !== id) {
            return;
          }
          clearTimeout(timer);
          e.data.error ? reject(Error(e.data.error)) : resolve(e.data);
        };
        try {
          w.postMessage({ id, ...args });
        } catch (e) {
          fail(e.message);
        }
      });
    if (engine === "js") {
      return (await call({ entries, m })).trace;
    }
    const init = await call({ kind: "init", debugEntries: entries, assets });
    if (!init.ports?.[m.proto]?.some((port) => port === m.sp || port === m.dp)) {
      throw Error("No Wasmoon route for this selection.");
    }
    const packet = {
      ...m,
      bytes: undefined,
      hex: Array.from(m.bytes, (b) => hex2[b]).join(""),
      detail: true,
    };
    const r = await call({ kind: "batch", packets: [packet], trace: true }),
      item = r.result[0],
      points = r.tracePoints || [];
    if (!points.length && !item.error) {
      throw Error("No Lua source lines reached.");
    }
    return {
      points,
      truncated: r.traceCut,
      result: { values: item.values, error: item.error },
      route: { file: points[0]?.file || entries[0].name, protocol: "Wasmoon" },
      buffers: [new Uint8Array(m.bytes)],
    };
  } finally {
    clearTimeout(timer);
    w?.terminate();
    for (const u of urls) {
      URL.revokeObjectURL(u);
    }
  }
}
async function luaDebuggerOpen(engine = $("luaEngine").value === "wasm" ? "wasm" : "ir") {
  if (busy) {
    return;
  }
  const dialog = $("luaDebuggerDialog");
  if (dialog.open) {
    return;
  }
  const generation = ++luaDebuggerGeneration,
    active = luaIR,
    activeWorker = worker,
    activeJs = jsProject,
    p = selected ? packets[selected - 1] : null,
    r = selectedMessage;
  luaDebuggerDispose();
  luaDebuggerMemoryReset();
  for (const id of [
    "luaDebuggerInto",
    "luaDebuggerOver",
    "luaDebuggerOut",
    "luaDebuggerContinue",
    "luaDebuggerBack",
    "luaDebuggerRestart",
    "luaDebuggerGo",
    "luaDebuggerToggle",
    "luaDebuggerClear",
    "luaDebuggerFile",
    "luaDebuggerLine",
  ]) {
    $(id).disabled = true;
  }
  $("luaDebuggerSource").replaceChildren();
  $("luaDebuggerVariables").replaceChildren();
  $("luaDebuggerResult").textContent = "";
  $("luaDebuggerFile").replaceChildren();
  $("luaDebuggerBreakpoints").textContent = "";
  $("luaDebuggerStatus").textContent = "Preparing selected payload …";
  dialog.showModal();
  $("pluginDebuggerTitle").textContent =
    engine === "js"
      ? "JavaScript Checkpoint Debugger"
      : engine === "wasm"
        ? "Wasmoon Lua Debugger"
        : "Compiled IR Lua Debugger";
  $("pluginDebuggerNote").textContent =
    engine === "js"
      ? "Recorded checkpoints · Fresh worker state; only explicit psDebug calls expose variables. Breakpoints apply to reached checkpoints."
      : engine === "wasm"
        ? "Recorded Lua line hooks · Fresh plugin state; locals/upvalues before each line. Memory Watch links capture-backed buffers; auxiliary buffers have previews."
        : "Recorded statements · Variables before each statement. Click a line number to toggle a breakpoint.";
  try {
    if ((engine === "ir" && !active) || (engine === "wasm" && !activeWorker)) {
      throw Error(
        engine === "ir"
          ? "An active Compiled IR Lua plugin is required."
          : "An active Wasmoon Lua plugin is required. Enable a plugin first."
      );
    }
    const entries =
      engine === "ir"
        ? active.ir.map((x) => {
            const q = plugins.find((y) => y.kind === "lua" && y.enabled && y.name === x.name);
            if (!q) {
              throw Error("Active Lua source changed. Recompile first.");
            }
            return { name: q.name, code: q.code, module: x.module };
          })
        : plugins
            .filter(
              (x) =>
                x.enabled &&
                x.kind === (engine === "js" ? "js" : "lua") &&
                (engine !== "js" || !activeJs.issues.has(x.name))
            )
            .map((x) => ({
              name: x.name,
              code: x.code,
              ...(engine === "wasm" ? { module: !!x.module } : {}),
            }));
    const m = await psLuaDebuggerPayload(p, r, engine);
    if (generation !== luaDebuggerGeneration || !dialog.open) {
      return;
    }
    if (
      active !== luaIR ||
      activeWorker !== worker ||
      activeJs !== jsProject ||
      (p && packets[p.id - 1] !== p) ||
      (r && unifiedRows[r.id - 1] !== r)
    ) {
      throw Error("Capture or plugin changed. Reopen the debugger.");
    }
    const trace =
      engine === "ir"
        ? psLuaDebugRun(entries, m, { packetBudget: active.packetBudget })
        : await pluginDebugReplay(engine, entries, m);
    if (generation !== luaDebuggerGeneration || !dialog.open) {
      return;
    }
    const sources = new Map(entries.map((x) => [x.name, x.code.split(/\r?\n/)]));
    luaDebuggerState = {
      trace,
      sources,
      at: 0,
      frame: 0,
      memory: { key: "payload", offset: 0, cursor: null, binding: null },
      label:
        (r ? "Message M" + r.id : "Frame " + m.id) +
        " · " +
        m.stage +
        " · " +
        trace.route.protocol +
        " · " +
        m.bytes.length +
        " bytes",
    };
    $("luaDebuggerFile").replaceChildren(...entries.map((x) => new Option(x.name, x.name)));
    $("luaDebuggerFile").value = trace.route.file;
    $("luaDebuggerLine").value = "1";
    for (const id of [
      "luaDebuggerGo",
      "luaDebuggerToggle",
      "luaDebuggerClear",
      "luaDebuggerFile",
      "luaDebuggerLine",
    ]) {
      $(id).disabled = false;
    }
    luaDebuggerRender();
  } catch (e) {
    if (generation === luaDebuggerGeneration && dialog.open) {
      $("luaDebuggerStatus").textContent = e.message;
    }
  }
}
$("luaDebuggerOpen").onclick = () => luaDebuggerOpen();
$("jsDebuggerOpen").onclick = () => luaDebuggerOpen("js");
$("luaDebuggerClose").onclick = () => $("luaDebuggerDialog").close();
$("luaDebuggerDialog").addEventListener("close", () => {
  luaDebuggerGeneration++;
  luaDebuggerDispose();
  luaDebuggerMemoryReset();
  $("luaDebuggerSource").replaceChildren();
  $("luaDebuggerVariables").replaceChildren();
  $("luaDebuggerResult").textContent = "";
});
for (const [id, action] of Object.entries({
  luaDebuggerInto: "into",
  luaDebuggerOver: "over",
  luaDebuggerOut: "out",
  luaDebuggerContinue: "continue",
  luaDebuggerBack: "back",
})) {
  $(id).onclick = () => {
    const s = luaDebuggerState;
    if (!s) {
      return;
    }
    s.frame = 0;
    s.at = psLuaDebugNext(s.trace.points, s.at, action, luaDebuggerBreaks);
    luaDebuggerRender();
  };
}
$("luaDebuggerRestart").onclick = () => {
  if (luaDebuggerState) {
    luaDebuggerState.at = 0;
    luaDebuggerState.frame = 0;
    luaDebuggerRender();
  }
};
$("luaDebuggerFile").onchange = () => {
  $("luaDebuggerLine").value = "1";
  luaDebuggerRender(false);
};
$("luaDebuggerGo").onclick = () => luaDebuggerRender(false);
$("luaDebuggerToggle").onclick = () => {
  if (!luaDebuggerState) {
    return;
  }
  luaDebuggerToggle($("luaDebuggerFile").value, Number($("luaDebuggerLine").value));
  luaDebuggerRender(false);
};
$("luaDebuggerClear").onclick = () => {
  luaDebuggerBreaks.clear();
  luaDebuggerRender(false);
};
$("luaDebuggerMemorySelect").onchange = () =>
  luaDebuggerMemorySelect($("luaDebuggerMemorySelect").value);
$("luaDebuggerMemoryGo").onclick = luaDebuggerMemoryJump;
$("luaDebuggerMemoryOffset").onkeydown = (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    luaDebuggerMemoryJump();
  }
};
$("luaDebuggerMemoryPrev").onclick = () => luaDebuggerMemoryPage(-1);
$("luaDebuggerMemoryNext").onclick = () => luaDebuggerMemoryPage(1);
$("luaDebuggerMemoryHex").onclick = (e) => {
  const s = luaDebuggerState,
    t = e.target.closest?.("[data-memory-offset]");
  if (!s || !t) {
    return;
  }
  const pos = Number(t.dataset.memoryOffset);
  if (!Number.isSafeInteger(pos) || pos < s.memory.start || pos >= s.memory.end) {
    return;
  }
  s.memory.cursor = pos;
  luaDebuggerMemoryRender();
};
