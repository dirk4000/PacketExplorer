// Completion operates at the cursor, replacing the whole current identifier.
let filterEditRevision = 0,
  suggestions = [],
  suggestAt = 0,
  suggestRange = [0, 0];
function hideSuggest() {
  $("suggestions").hidden = true;
  $("filter").setAttribute("aria-expanded", "false");
  suggestions = [];
}
function suggest(force = false) {
  const el = $("filter"),
    pos = el.selectionStart,
    left = el.value.slice(0, pos),
    right = el.value.slice(pos);
  const m = left.match(/[A-Za-z_][\w.\[\]]*$/);
  if (!m && !force) {
    hideSuggest();
    return;
  }
  const word = m?.[0] || "",
    start = pos - word.length;
  if (
    /(?:==|!=|>=|<=|>|<|contains|matches)\s*$/.test(left.slice(0, start)) ||
    (left.match(/(?<!\\)"/g) || []).length % 2
  ) {
    hideSuggest();
    return;
  }
  const options = rc22Suggestions(fields(), word);
  if (!options.length) {
    hideSuggest();
    return;
  }
  suggestions = options;
  suggestAt = 0;
  suggestRange = [start, pos + (right.match(/^[\w.\[\]]*/)?.[0].length || 0)];
  const box = $("suggestions");
  box.replaceChildren();
  options.forEach(([k, d], i) => {
    const div = document.createElement("div");
    div.className = "suggest" + (i === 0 ? " active" : "");
    div.setAttribute("role", "option");
    const code = document.createElement("code");
    code.textContent = k;
    const sm = document.createElement("small");
    sm.textContent = d;
    div.append(code, sm);
    div.onmousedown = (e) => {
      e.preventDefault();
      choose(i);
    };
    box.append(div);
  });
  box.hidden = false;
  el.setAttribute("aria-expanded", "true");
}
function choose(i) {
  const item = suggestions[i];
  if (!item) {
    return;
  }
  const el = $("filter");
  el.setRangeText(item[0], ...suggestRange, "end");
  hideSuggest();
  el.focus();
  el.className = "";
}
$("filter").addEventListener("input", () => {
  filterEditRevision++;
  $("filter").className = "";
  suggest();
});
$("filter").addEventListener("keydown", (e) => {
  if (e.key === " " && e.ctrlKey) {
    e.preventDefault();
    suggest(true);
    return;
  }
  if (suggestions.length && ["ArrowDown", "ArrowUp", "Tab", "Enter", "Escape"].includes(e.key)) {
    e.preventDefault();
    if (e.key === "Escape") {
      hideSuggest();
    } else if (
      e.key === "Enter" &&
      suggestAt === 0 &&
      suggestions[0]?.[0] === $("filter").value.slice(...suggestRange)
    ) {
      hideSuggest();
      requestDisplayFilter();
    } else if (e.key === "Tab" || e.key === "Enter") {
      choose(suggestAt);
    } else {
      suggestAt =
        (suggestAt + (e.key === "ArrowDown" ? 1 : -1) + suggestions.length) % suggestions.length;
      [...$("suggestions").children].forEach((el, i) =>
        el.classList.toggle("active", i === suggestAt)
      );
      $("suggestions").children[suggestAt].scrollIntoView({ block: "nearest" });
    }
    return;
  }
  if (e.key === "Enter") {
    e.preventDefault();
    requestDisplayFilter();
  }
});
$("filter").addEventListener("blur", hideSuggest);
$("messageRowsToggle").onchange = () => {
  config.messageRows = $("messageRowsToggle").checked;
  packetSortCache = null;
  persist();
  if (applyFilter.typedRows) {
    requestDisplayFilter(activeFilter);
    return;
  }
  if (!config.messageRows && !config.sduRows && selectedMessage) {
    const frame = selectedMessage.frame;
    clearMessageSelection();
    if (packets[frame - 1]) {
      selectPacket(frame);
    }
  } else if (selected) {
    selectPacket(selected);
  }
  renderPage(true);
};
$("apply").onclick = () => {
  hideSuggest();
  requestDisplayFilter();
};
$("reset").onclick = () => {
  $("filter").value = "";
  hideSuggest();
  requestDisplayFilter();
};
$("prev").onclick = () => {
  page--;
  renderPage();
};
$("next").onclick = () => {
  page++;
  renderPage();
};
$("pageSize").onchange = () => {
  config.navigation.size = Number($("pageSize").value);
  persist();
  page = 0;
  renderPage();
};
$("fileFilter").onchange = () =>
  liveSocket || liveLoading ? requestDisplayFilter(profile().query) : applyFilter();
let appendSelection = false,
  directSelection = false;
function pickCaptureFiles(append = false, direct = false) {
  if (busy || bundleBusy) {
    return;
  }
  appendSelection = append;
  directSelection = direct;
  $("captureInput").click();
}
$("open").onclick = () => pickCaptureFiles(false);
$("append").onclick = () => pickCaptureFiles(true);
$("openDirect").onclick = () => pickCaptureFiles(false, true);
$("appendDirect").onclick = () => pickCaptureFiles(true, true);
function psResetCaptureViewReferences() {
  if (typeof applyFilter !== "undefined") {
    applyFilter.sduRaw = null;
    applyFilter.messageRaw = null;
    applyFilter.typedRows = null;
    applyFilter.appendSnapshot = null;
  }
  frameContext = null;
  packetSortCache = null;
  fragmentGroups = [];
  basicRows = [];
  basicHits = [];
  basicSelected = null;
  unifiedSelection = null;
  selectedSduIndex = null;
  txSelected = null;
  txVisible = [];
  streamRequest++;
  basicRequest++;
  if (typeof clearUnifiedTree === "function") {
    clearUnifiedTree();
  }
}
function replaceCaptureState() {
  if (typeof psClearSduCaches === "function") {
    psClearSduCaches();
  }
  frameContext = null;
  $("frameContextBadge").hidden = true;
  if (liveSocket || liveLoading || livePending()) {
    throw Error("Stop live reception before replacing captures.");
  }
  psResetCaptureViewReferences();
  queuedDisplayFilter = null;
  navState = null;
  syncModels.clear();
  syncRoot = null;
  syncInvalidate();
  $("ctClock").value = "original";
  referenceFrame = null;
  referenceBadge();
  filterGeneration++;
  resetUnified();
  ipGroups.length = 0;
  psIPReplayCache.clear();
  psTcpReplayCache.clear();
  psUaServiceReplayCache.clear();
  psTransactionReplay.clear();
  jsProject.replay?.clear();
  luaIR?.replay?.clear();
  if (typeof wasmoonReplay !== "undefined") {
    wasmoonReplay?.clear();
  }
  fragmentGroups = [];
  captures.length = packets.length = view.length = 0;
  transport.clear();
  packetStores = newPacketStores();
  packetSortCache = null;
  invalidatePostings();
  virtualDirty = true;
  selected = null;
  selectedMessage = null;
  detailRequest++;
  $("hexTitle").textContent = "Packet bytes · Hex / ASCII";
  baseTime = null;
  page = 0;
  $("fileFilter").value = "";
  showFiles();
  $("hex").psBytes = null;
  $("hex").textContent = "Select a packet";
  setDetailGroups([]);
  grid.records = [];
  grid.refresh();
}
let dragDepth = 0;
window.addEventListener("dragenter", (e) => {
  if (e.dataTransfer?.types.includes("Files")) {
    e.preventDefault();
    dragDepth++;
    $("drop").hidden = false;
  }
});
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("dragleave", (e) => {
  if (--dragDepth <= 0) {
    dragDepth = 0;
    $("drop").hidden = true;
  }
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  dragDepth = 0;
  $("drop").hidden = true;
  const files = [...e.dataTransfer.files];
  loadFiles(files);
});
function resizePacketPanes(height) {
  const mobile = typeof peMobileActive === "function" && peMobileActive(),
    workspace = document.querySelector(".workspace"),
    max = Math.max(
      85,
      workspace.clientHeight - (mobile ? ($("split").offsetHeight || 18) + 54 : 130)
    ),
    h = Math.max(85, Math.min(max, height));
  $("lower").style.height = h + "px";
  grid.resize();
  detailGrid.resize();
  return h;
}
$("split").onpointerdown = (e) => {
  const el = $("split"),
    start = e.clientY,
    h = $("lower").offsetHeight;
  el.setPointerCapture(e.pointerId);
  el.onpointermove = (ev) => resizePacketPanes(h + start - ev.clientY);
  el.onpointerup = el.onpointercancel = () => {
    el.onpointermove = null;
  };
};
$("split").onkeydown = (e) => {
  if (!["ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) {
    return;
  }
  e.preventDefault();
  const step = e.shiftKey ? 48 : 16;
  resizePacketPanes(
    e.key === "Home"
      ? Infinity
      : e.key === "End"
        ? 85
        : $("lower").offsetHeight + (e.key === "ArrowUp" ? step : -step)
  );
};
if (window.ResizeObserver) {
  new ResizeObserver(() => grid.resize()).observe($("grid"));
} else {
  window.onresize = () => grid.resize();
}
function resizeDetailPanes(width) {
  const total = $("lower").clientWidth - 8,
    min = Math.min(170, Math.max(0, total / 2)),
    w = Math.max(min, Math.min(total - min, width));
  if (total <= 0) {
    return 0;
  }
  $("lower").style.setProperty("--detail-width", (100 * w) / (total + 8) + "%");
  detailGrid.resize();
  return w;
}
$("detailSplit").onpointerdown = (e) => {
  const el = $("detailSplit"),
    start = e.clientX,
    w = $("fieldPane").offsetWidth;
  el.setPointerCapture(e.pointerId);
  el.onpointermove = (ev) => resizeDetailPanes(w + ev.clientX - start);
  el.onpointerup = el.onpointercancel = () => {
    el.onpointermove = null;
  };
};
$("detailSplit").onkeydown = (e) => {
  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) {
    return;
  }
  e.preventDefault();
  resizeDetailPanes(
    e.key === "Home"
      ? 0
      : e.key === "End"
        ? Infinity
        : $("fieldPane").offsetWidth + (e.key === "ArrowRight" ? 1 : -1) * (e.shiftKey ? 48 : 16)
  );
};
$("csv").onclick = () => {
  const q = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"',
    cols = profile().columns,
    lines = [cols.map((c) => q(c.label)).join(",")];
  for (const p of view) {
    lines.push(
      cols
        .map((c) =>
          columnValue(p, c.field, registry, captures[p.file].name, config.messageRows !== false)
        )
        .map((v) => q(typeof v === "string" && /^[=+@\-\t\r]/.test(v) ? "'" + v : v))
        .join(",")
    );
  }
  download("packets.csv", "\ufeff" + lines.join("\r\n"), "text/csv;charset=utf-8");
};
function download(name, data, type) {
  const u = URL.createObjectURL(new Blob([data], { type })),
    a = document.createElement("a");
  a.href = u;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(u), 1000);
}

$("loadLua").onclick = () => $("luaInput").click();
