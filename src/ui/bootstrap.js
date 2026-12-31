// Wires the UI to the shared capture, worker, plugin and storage services.
const PS_OFFLINE_BUILD = false;
const $ = (id) => document.getElementById(id),
  nf = new Intl.NumberFormat("en-US"),
  fmt = (n) => nf.format(n),
  tick = () => new Promise((r) => setTimeout(r, 0)),
  escapeHtml = (s) =>
    String(s ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c]
    );
let printRefreshPending = false;
const pluginPrintLog = psPluginPrintLog(() => {
  if (!printRefreshPending) {
    printRefreshPending = true;
    setTimeout(() => {
      printRefreshPending = false;
      renderPluginPrintLog();
    }, 100);
  }
});
function renderPluginPrintLog() {
  const out = $("pluginPrintText");
  if (out) {
    out.textContent =
      pluginPrintLog.text($("pluginLogSearch")?.value || "") ||
      "No matching log output. Enable capture and decode a packet or message.";
  }
}
let packetSortCache = null,
  frameContext = null;
const packetCollator = new Intl.Collator("en", {
  numeric: true,
  sensitivity: "base",
});
function packetSortCompare(a, b) {
  if (a == null || b == null) {
    return a == null ? (b == null ? 0 : 1) : -1;
  }
  if (Array.isArray(a)) {
    a = a.join(", ");
  }
  if (Array.isArray(b)) {
    b = b.join(", ");
  }
  if (typeof a === "number" && typeof b === "number") {
    return a - b;
  }
  if (typeof a === "boolean" && typeof b === "boolean") {
    return Number(a) - Number(b);
  }
  if (typeof a === "string" && typeof b === "string" && /^-?\d+$/.test(a) && /^-?\d+$/.test(b)) {
    const x = BigInt(a),
      y = BigInt(b);
    return x < y ? -1 : x > y ? 1 : 0;
  }
  if (
    (typeof a === "number" || typeof a === "string") &&
    (typeof b === "number" || typeof b === "string") &&
    String(a).trim() &&
    String(b).trim() &&
    Number.isFinite(Number(a)) &&
    Number.isFinite(Number(b))
  ) {
    return Number(a) - Number(b);
  }
  return packetCollator.compare(String(a), String(b));
}
function packetDisplayView() {
  if (frameContext) {
    return frameContext.rows;
  }
  const sort = grid.sortData?.[0];
  if (!sort) {
    return view;
  }
  const c = profile().columns[Number(sort.field.slice(1))];
  if (!c) {
    return view;
  }
  const tag = sort.field + ":" + sort.direction;
  if (packetSortCache?.source === view && packetSortCache.tag === tag) {
    return packetSortCache.rows;
  }
  const dir = sort.direction === "desc" ? -1 : 1,
    items = view.map((p) => ({
      p,
      v: columnValue(p, c.field, registry, captures[p.file].name, config.messageRows !== false),
    }));
  items.sort((a, b) => {
    if (a.v == null || b.v == null) {
      return packetSortCompare(a.v, b.v) || a.p.id - b.p.id;
    }
    return (
      dir *
        (c.field === "frame.time_utc" ? referenceSeconds(a.p, b.p) : packetSortCompare(a.v, b.v)) ||
      a.p.id - b.p.id
    );
  });
  const rows = items.map((x) => x.p);
  packetSortCache = { source: view, tag, rows };
  return rows;
}
function sortPacketGrid(e) {
  const d = e.detail ?? e,
    field = d.field;
  if (!/^c\d+$/.test(field || "")) {
    return;
  }
  e.preventDefault?.();
  const old = grid.sortData?.[0];
  const direction = ["asc", "desc"].includes(d.direction)
    ? d.direction
    : old?.field === field && old.direction === "asc"
      ? "desc"
      : "asc";
  grid.sortData = [{ field, direction }];
  packetSortCache = null;
  page = 0;
  renderPage();
}
let grid, W2Grid;
try {
  const { w2grid } = await import("https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js");
  W2Grid = w2grid;
  grid = new w2grid({
    name: "packets",
    multiSort: false,
    onSort: sortPacketGrid,
    show: { toolbar: false, footer: false, columnHeaders: true },
    multiSelect: false,
    recordHeight: 25,
    columns: [
      { field: "recid", text: "No.", size: "78px", sortable: false },
      { field: "time", text: "Time (s)", size: "110px" },
      { field: "src", text: "Source", size: "145px" },
      { field: "dst", text: "Destination", size: "145px" },
      { field: "proto", text: "Protocol", size: "95px" },
      { field: "len", text: "Length", size: "75px" },
      { field: "info", text: "Info", size: "100%" },
      { field: "file", text: "Capture", size: "145px" },
    ],
    records: [],
    onClick: onPacketGridClick,
  });
  grid.render("#grid");
  peProtectReadOnlyGrid(grid, $("grid"));
  peBindTouchColumns(grid, $("grid"), (i, w) => {
    const c = profile().columns[i];
    if (c) {
      c.width = w;
      persist();
    }
  });
} catch (e) {
  $("message").textContent = "W2UI could not be loaded: " + e.message + " · check internet/CDN";
  $("grid").innerHTML =
    '<div style="padding:20px">W2UI could not be loaded. Check your internet connection and reopen the HTML file.</div>';
  throw e;
}
let luaIR = null,
  wasmoonReplay = null,
  wasmoonTcpRoutes = new Map(),
  wasmoonExtractors = [],
  wasmoonActiveFiles = new Set(),
  wasmoonDependencies = [];
let packetStores = newPacketStores();
const captures = [],
  packets = [],
  luaFields = new Map();
let view = [],
  page = 0,
  baseTime = null,
  busy = false,
  worker = null,
  workerSeq = 0,
  pending = new Map(),
  luaPorts = {},
  luaSource = "",
  selected = null,
  selectedMessage = null,
  filterFn = () => true,
  activeFilter = "",
  filterGeneration = 0;

const perfStats = { load: null, filter: null },
  perfResults = [],
  columnResults = [],
  bitmapResults = [],
  postingCache = new Map();
let benchWorker = null,
  postingCount = -1;
