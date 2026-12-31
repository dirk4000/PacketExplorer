// Configuration and named-filter compiler are independent of the UI.
const DISPLAY_FIELDS = {
  "@number": "Packet number",
  "@time": "Relative time (s)",
  "@source": "Source",
  "@destination": "Destination",
  "@protocol": "Protocol",
  "@length": "Length",
  "@info": "Info",
  "@capture": "Capture",
};
// RC74: column editor catalog; discover indexed fields without persisting transient names as plugin fields.
function columnFieldCatalog(config, live, observed, columns = []) {
  const all = new Map([...Object.entries(DISPLAY_FIELDS), ...knownFields(config, live)]);
  for (const [k, v] of observed ?? []) {
    if (isUaIndexedPath(k) || isBasicIndexedPath(k)) {
      all.set(k, v);
    }
  }
  for (const c of columns) {
    if (!all.has(c.field) && (isUaIndexedPath(c.field) || isBasicIndexedPath(c.field))) {
      all.set(c.field, "Saved field · not discovered in this capture");
    }
  }
  const categories = {
    frame: "Frame",
    eth: "Ethernet",
    ip: "IPv4",
    ipv6: "IPv6",
    tcp: "TCP",
    udp: "UDP",
    opcua: "OPC UA",
    trdp: "TRDP",
    s7comm: "S7comm",
    mbtcp: "Modbus TCP",
    modbus: "Modbus",
    someip: "SOME/IP",
    virtual: "Virtual fields",
    filter: "Named filters",
    js: "JavaScript plugins",
    custom: "Protocol Designer",
    pdu: "TCP / application PDU",
    reassembled: "Reassembled fields",
    reassembly: "Reassembly",
    timing: "Industrial timing",
    tls: "TLS",
    quic: "QUIC",
    http2: "HTTP/2",
    http3: "HTTP/3",
    http: "HTTP",
    mqtt: "MQTT",
    dns: "DNS",
    syslog: "Syslog",
  };
  const list = [];
  for (const [key, value] of all) {
    if (
      typeof key !== "string" ||
      key.length > 200 ||
      key.includes("._columns.") ||
      key.startsWith("pdu.pdu.") ||
      key.startsWith("reassembled.reassembled.") ||
      key.startsWith("pdu.reassembled.") ||
      key.startsWith("reassembled.pdu.")
    ) {
      continue;
    }
    const root = key[0] === "@" ? "@" : key.split(/[.[]/, 1)[0],
      category =
        root === "@"
          ? "Packet overview"
          : Object.hasOwn(categories, root)
            ? categories[root]
            : root.toUpperCase();
    const description = String(value ?? key),
      standard = Object.hasOwn(DISPLAY_FIELDS, key);
    const title = standard
      ? description
      : isUaIndexedPath(key) ||
          isBasicIndexedPath(key) ||
          description === key ||
          /^(?:OPC UA structured member|Reconstructed: OPC UA structured member)$/.test(description)
        ? key
        : description;
    list.push({
      key,
      description,
      category,
      title: title.slice(0, 100),
      standard,
      search: (key + " " + description + " " + category).toLowerCase(),
    });
  }
  const standardOrder = Object.keys(DISPLAY_FIELDS);
  list.sort(
    (a, b) =>
      Number(b.standard) - Number(a.standard) ||
      (a.standard && b.standard
        ? standardOrder.indexOf(a.key) - standardOrder.indexOf(b.key)
        : a.key.localeCompare(b.key))
  );
  return list;
}
function searchColumnFields(catalog, query = "", category = "") {
  const terms = String(query).toLowerCase().trim().split(/\s+/).filter(Boolean);
  const result = catalog.filter(
    (x) => (!category || x.category === category) && terms.every((t) => x.search.includes(t))
  );
  const q = String(query).trim().toLowerCase();
  if (q) {
    const rank = (x) => (x.key.toLowerCase() === q ? 0 : x.key.toLowerCase().startsWith(q) ? 1 : 2);
    result.sort(
      (a, b) =>
        rank(a) - rank(b) || Number(b.standard) - Number(a.standard) || a.key.localeCompare(b.key)
    );
  }
  return result;
}
function columnDraftValues(field, title, width, catalog) {
  if (!catalog.some((x) => x.key === field)) {
    throw Error("Choose a field from Available fields.");
  }
  title = String(title).trim();
  if (!title || title.length > 100) {
    throw Error("Column title must contain 1–100 characters.");
  }
  const value = String(width).trim(),
    n = Number(value);
  if (!value || !Number.isInteger(n) || !(n === 0 || (n >= 40 && n <= 2000))) {
    throw Error("Width must be 0 (auto) or 40–2000 pixels.");
  }
  return { field, label: title, width: n };
}
const defaultColumns = () =>
  [
    ["@number", "No.", 78],
    ["@time", "Time (s)", 110],
    ["@source", "Source", 145],
    ["@destination", "Destination", 145],
    ["@protocol", "Protocol", 95],
    ["@length", "Length", 75],
    ["@info", "Info", 0],
    ["@capture", "Capture", 145],
    ["frame.time_utc", "UTC time", 250],
  ].map(([field, label, width]) => ({ field, label, width }));
const configKey = "PacketScope.settings.v2"; // retain existing profile storage key
const defaultDashboard = () => [
  {
    field: "virtual.deltaDisplayedMs",
    label: "Delta Displayed",
    unit: "ms",
    low: "",
    high: "",
    mode: "line",
  },
  {
    field: "frame.len",
    label: "Packet size",
    unit: "Bytes",
    low: "",
    high: "",
    mode: "scatter",
  },
];
const ANALYSIS_OPTIONS = Object.freeze({
  ip: "IP fragment reassembly",
  application: "TCP / application reassembly (HTTP, TLS, OPC UA, custom)",
  someip: "SOME/IP-TP reassembly",
  tcp: "TCP performance analysis",
  transactions: "Transaction / request-response analysis",
  trdp: "TRDP cycle, sequence and XML analysis",
  anomaly: "Anomaly detection",
  correlation: "Correlation analysis",
  syslog: "Syslog text decoding (UDP 514; optional, reads payloads)",
  checksums: "IPv4/TCP/UDP checksum validation (optional; beware offloading)",
});
const defaultAnalysis = () => ({
  enabled: true,
  ...Object.fromEntries(
    Object.keys(ANALYSIS_OPTIONS).map((k) => [k, k !== "syslog" && k !== "checksums"])
  ),
});
function analysisActive(a, k) {
  return a.enabled && a[k] && (k !== "correlation" || a.anomaly);
}
const defaultConfig = () =>
  migrateConfig({
    version: 3,
    navigation: { enabled: false, size: 50000 },
    virtuals: [],
    active: "default",
    knownLua: {},
    filters: [
      { id: "trdp", expr: "trdp && udp && !trdp.md", description: "TRDP PD" },
      {
        id: "largePacket",
        expr: "frame.len >= 1500",
        description: "Large packets",
      },
    ],
    profiles: [
      {
        id: "default",
        name: "Default",
        base: "",
        query: "",
        columns: defaultColumns(),
        rules: [],
      },
      {
        id: "udp",
        name: "UDP / TRDP",
        base: "udp",
        query: "",
        columns: [
          ...defaultColumns().slice(0, 4),
          { field: "udp.srcport", label: "Src port", width: 90 },
          { field: "udp.dstport", label: "Dst port", width: 90 },
          ...defaultColumns().slice(4, 7),
          { field: "frame.time_utc", label: "UTC time", width: 250 },
        ],
        rules: [
          {
            name: "TRDP PD",
            expr: "filter.id.trdp",
            color: "#dcf5e6",
            textColor: "#230a19",
            enabled: true,
          },
        ],
      },
    ],
  });
const copyConfig = (x) => JSON.parse(JSON.stringify(x));
const fieldName = /^[A-Za-z_][\w]*(?:\.[\w]+)*$/;
const filterId = /^[A-Za-z_][A-Za-z0-9_]*$/;
function complementary(c) {
  return "#" + (0xffffff ^ parseInt(c.slice(1), 16)).toString(16).padStart(6, "0");
}
function migrateConfig(c) {
  if (c && (c.version === 2 || c.version === 3)) {
    if (c.sduScope === undefined) {
      c.sduScope = true;
    }
    if (c.sduRows === undefined) {
      c.sduRows = false;
    }
    if (c.showOpcuaPasswords === undefined) {
      c.showOpcuaPasswords = false;
    }
    if (c.showReassemblyDetails === undefined) {
      c.showReassemblyDetails = true;
    }
  }
  if (c && (c.version === 2 || c.version === 3) && c.messageRows === undefined) {
    c.messageRows = true;
  }
  if (c && (c.version === 2 || c.version === 3) && c.decodeAs === undefined) {
    c.decodeAs = [];
  }
  if (c?.version === 2) {
    c.version = 3;
    c.virtuals = [];
    for (const p of c.profiles || []) {
      for (const r of p.rules || []) {
        r.textColor = complementary(r.color);
      }
    }
  }
  if (c?.version === 3 && c.navigation === undefined) {
    c.navigation = { enabled: false, size: 50000 };
  }
  if (c?.version === 3) {
    for (const p of c.profiles || []) {
      if (
        !c.timeColumnsV1 &&
        ["default", "udp"].includes(p.id) &&
        !p.columns.some((x) => x.field === "frame.time_utc")
      ) {
        p.columns.splice(Math.min(2, p.columns.length), 0, {
          field: "frame.time_utc",
          label: "UTC time",
          width: 250,
        });
      }
      if (p.dashboard === undefined) {
        p.dashboard = defaultDashboard();
      }
      if (p.timeline === undefined) {
        p.timeline = [];
      }
      if (p.triggers === undefined) {
        p.triggers =
          p.id === "demo_trdp_loss" ? triggerDemo(new Map(Object.entries(c.knownLua || {}))) : [];
      }
    }
  }
  if (c?.version === 3) {
    c.timeColumnsV1 = true;
    if (c.analysis === undefined) {
      c.analysis = defaultAnalysis();
    } else {
      if (c.analysis.syslog === undefined) {
        c.analysis.syslog = false;
      }
      if (c.analysis.checksums === undefined) {
        c.analysis.checksums = false;
      }
    }
  }
  return c;
}
const isColor = (v) => typeof v === "string" && /^#[0-9a-f]{6}$/i.test(v);
function reconstructedCatalog(config, live = new Map()) {
  return [...Object.entries(config.knownLua || {}), ...live].flatMap(([k, v]) => [
    ["reassembled." + k, "Reconstructed: " + v],
    ["pdu." + k, (k.startsWith("trdp.") ? "Application PDU: " : "TCP PDU: ") + v],
  ]);
}
function psLuaProtocolName(k) {
  if (typeof k !== "string" || !fieldName.test(k)) {
    return false;
  }
  const root = k.split(".")[0];
  return (
    !Object.hasOwn(Object.prototype, root) &&
    !Object.hasOwn(BASE_FIELDS, root) &&
    ![
      "protocol",
      "info",
      "js",
      "custom",
      "reassembled",
      "pdu",
      "reassembly",
      "filter",
      "virtual",
      "transaction",
      "anomaly",
      "correlation",
    ].includes(root)
  );
}
function psLuaProtocolCatalogEntry(k, description) {
  return description === "Protocol: " + k && psLuaProtocolName(k);
}
function knownFields(config, live = new Map()) {
  const plugin = new Map([...Object.entries(config.knownLua || {}), ...live]),
    known = new Map([
      ...Object.entries(BASE_FIELDS),
      ...plugin,
      ...reconstructedCatalog(config, live),
      ...(config.virtuals || []).map((v) => ["virtual." + v.id, v.description || v.expr]),
      ...config.filters.map((f) => ["filter.id." + f.id, f.description || f.expr]),
    ]);
  const roots = new Map(),
    add = (root, kind, field) => {
      let r = roots.get(root);
      if (!r) {
        roots.set(root, (r = { root, kind, fields: [] }));
      }
      if (field) {
        r.fields.push(field);
      }
      return r;
    };
  // Only top-level Lua protocol abbreviations and registered JS/Designer IDs.
  // Do not turn arbitrary field subgroups (e.g. tcp.analysis) into protocols.
  for (const [k, description] of plugin) {
    if (psLuaProtocolCatalogEntry(k, description)) {
      add(k, "lua").registered = live.get(k) === description;
      continue;
    }
    const m = /^(js|custom)\.([A-Za-z_][\w]*)\./.exec(k);
    if (m) {
      if (!m[2].startsWith("_")) {
        add(m[1] + "." + m[2], m[1]);
      }
      continue;
    }
    const root = k.split(".")[0];
    if (
      !/^[A-Za-z_][\w]*$/.test(root) ||
      Object.hasOwn(BASE_FIELDS, root) ||
      [
        "js",
        "custom",
        "pdu",
        "reassembled",
        "reassembly",
        "virtual",
        "filter",
        "transaction",
        "anomaly",
        "correlation",
      ].includes(root)
    ) {
      continue;
    }
    if (k !== root) {
      add(root, "lua", k);
    }
  }
  const protocols = new Map(),
    register = (alias, r) => {
      for (const scope of ["", "pdu.", "reassembled."]) {
        const key = scope + alias;
        let list = protocols.get(key);
        if (!list) {
          protocols.set(key, (list = []));
        }
        if (!list.includes(r)) {
          list.push(r);
        }
        if (!known.has(key)) {
          known.set(key, (scope ? "Reconstructed protocol: " : "Protocol: ") + alias);
        }
      }
    };
  for (const r of roots.values()) {
    register(r.root, r);
    if (r.kind !== "lua") {
      const short = r.root.split(".")[1];
      if (!Object.hasOwn(BASE_FIELDS, short)) {
        register(short, r);
      }
    }
  }
  known.protocols = protocols;
  return known;
}
function compileRegistry(config, live = new Map()) {
  const known = knownFields(config, live),
    defs = new Map(config.filters.map((f) => ["filter.id." + f.id, f.expr])),
    compiled = new Map(),
    stack = [];
  const resolve = (k) => {
    if (!defs.has(k)) {
      return null;
    }
    if (compiled.has(k)) {
      return compiled.get(k);
    }
    if (stack.includes(k)) {
      throw Error("Circular named filter: " + [...stack, k].join(" → "));
    }
    stack.push(k);
    try {
      const fn = compileFilter(defs.get(k), known, resolve);
      compiled.set(k, fn);
      return fn;
    } finally {
      stack.pop();
    }
  };
  for (const k of defs.keys()) {
    resolve(k);
  }
  const displayed = displayedKeys(config, live),
    preKnown = new Map([...known].filter(([k]) => !displayed.has(k))),
    preCache = new Map();
  preKnown.protocols = known.protocols;
  const resolvePre = (k) => {
    if (!defs.has(k)) {
      return null;
    }
    if (!preCache.has(k)) {
      preCache.set(k, compileFilter(defs.get(k), preKnown, resolvePre));
    }
    return preCache.get(k);
  };
  const compileView = (s) => {
    try {
      return compileFilter(s, preKnown, resolvePre);
    } catch (e) {
      if ([...displayed].some((k) => e.message === "Unknown field: " + k)) {
        throw Error(
          "Display-dependent field available only after packet filtering: " +
            e.message.split(": ")[1] +
            " (use for colors, columns and dashboard)."
        );
      }
      throw e;
    }
  };
  return {
    known,
    compiled,
    compile: (s) => compileFilter(s, known, resolve),
    compileView,
  };
}
function validateConfig(c, live = new Map()) {
  const text = (v, max = 10000) => typeof v === "string" && v.length <= max;
  if (
    !c ||
    c.version !== 3 ||
    !Array.isArray(c.virtuals) ||
    c.virtuals.length > 200 ||
    !Array.isArray(c.profiles) ||
    !c.profiles.length ||
    !Array.isArray(c.filters) ||
    c.profiles.length > 100 ||
    c.filters.length > 500
  ) {
    throw Error("Invalid configuration format (version 3 required).");
  }
  validateDecodeAs(c.decodeAs ?? []);
  if (
    (c.showOpcuaPasswords !== undefined && typeof c.showOpcuaPasswords !== "boolean") ||
    (c.showReassemblyDetails !== undefined && typeof c.showReassemblyDetails !== "boolean")
  ) {
    throw Error("Invalid packet detail settings");
  }
  if (
    !c.analysis ||
    Object.keys(defaultAnalysis()).some((k) => typeof c.analysis[k] !== "boolean")
  ) {
    throw Error("Invalid analysis settings");
  }
  if (
    (c.sduScope !== undefined && typeof c.sduScope !== "boolean") ||
    (c.sduRows !== undefined && typeof c.sduRows !== "boolean")
  ) {
    throw Error("Invalid SDU settings");
  }
  if (c.messageRows !== undefined && typeof c.messageRows !== "boolean") {
    throw Error("Invalid message rows setting");
  }
  if (
    !c.navigation ||
    typeof c.navigation.enabled !== "boolean" ||
    ![10000, 50000, 100000].includes(c.navigation.size)
  ) {
    throw Error("Invalid pagination");
  }
  if (!c.knownLua || typeof c.knownLua !== "object" || Array.isArray(c.knownLua)) {
    throw Error("Invalid Lua field catalog");
  }
  for (const [k, v] of Object.entries(c.knownLua)) {
    if (
      !fieldName.test(k) ||
      (!k.includes(".") && !psLuaProtocolCatalogEntry(k, v)) ||
      k.startsWith("filter.") ||
      k.startsWith("virtual.") ||
      (Object.hasOwn(BASE_FIELDS, k) && !TRDP_LUA_COMPAT.has(k)) ||
      !text(v)
    ) {
      throw Error("Invalid Lua field: " + k);
    }
  }
  const ids = new Set();
  for (const f of c.filters) {
    if (
      !f ||
      !filterId.test(f.id) ||
      typeof f.id !== "string" ||
      ids.has(f.id) ||
      !text(f.expr) ||
      !f.expr.trim() ||
      !text(f.description)
    ) {
      throw Error(
        "Named filter: unique ID (letters, digits, _) and expression required: " +
          (f?.id || "empty")
      );
    }
    ids.add(f.id);
  }
  compileVirtuals(c, live);
  const reg = compileRegistry(c, live),
    pids = new Set();
  for (const p of c.profiles) {
    if (
      !p ||
      !text(p.id, 100) ||
      !p.id ||
      pids.has(p.id) ||
      !text(p.name, 100) ||
      !p.name.trim() ||
      !text(p.base) ||
      !text(p.query) ||
      !Array.isArray(p.columns) ||
      !p.columns.length ||
      p.columns.length > 100 ||
      !Array.isArray(p.rules) ||
      p.rules.length > 200
    ) {
      throw Error("Invalid profile: " + (p?.name || "empty"));
    }
    pids.add(p.id);
    for (const col of p.columns) {
      if (
        !col ||
        !text(col.field, 200) ||
        !(
          Object.hasOwn(DISPLAY_FIELDS, col.field) ||
          reg.known.has(col.field) ||
          isUaIndexedPath(col.field) ||
          isBasicIndexedPath(col.field)
        ) ||
        !text(col.label, 100) ||
        !col.label.trim() ||
        !Number.isInteger(col.width) ||
        !(col.width === 0 || (col.width >= 40 && col.width <= 2000))
      ) {
        throw Error(
          p.name + ": invalid column " + (col?.field || "empty") + " (width 0 or 40–2000)"
        );
      }
    }
    if (!Array.isArray(p.dashboard) || p.dashboard.length > 24) {
      throw Error(p.name + ": invalid dashboard");
    }
    for (const d of p.dashboard) {
      if (
        !d ||
        (!reg.known.has(d.field) && !isUaIndexedPath(d.field)) ||
        !text(d.label, 100) ||
        !text(d.unit, 30) ||
        !["line", "scatter"].includes(d.mode) ||
        ![d.low, d.high].every(
          (x) => typeof x === "string" && (x === "" || Number.isFinite(Number(x)))
        ) ||
        (d.low !== "" && d.high !== "" && Number(d.low) > Number(d.high))
      ) {
        throw Error(p.name + ": invalid chart");
      }
    }
    if (p.timeline === undefined) {
      p.timeline = [];
    }
    if (!Array.isArray(p.timeline) || p.timeline.length > 32) {
      throw Error(p.name + ": invalid signal timeline");
    }
    for (const d of p.timeline) {
      if (
        !d ||
        (!reg.known.has(d.field) && !isUaIndexedPath(d.field)) ||
        !text(d.label, 100) ||
        !text(d.unit, 30) ||
        !["digital", "line", "step", "points"].includes(d.mode) ||
        !isColor(d.color)
      ) {
        throw Error(p.name + ": invalid timeline signal");
      }
    }
    validateTriggers(p, reg);
    try {
      reg.compileView(p.base);
      reg.compileView(p.query);
    } catch (e) {
      throw Error(p.name + ": " + e.message);
    }
    for (const r of p.rules) {
      if (
        !r ||
        !text(r.name, 100) ||
        !text(r.expr) ||
        !r.expr.trim() ||
        !isColor(r.color) ||
        !isColor(r.textColor) ||
        typeof r.enabled !== "boolean"
      ) {
        throw Error(p.name + ": invalid color rule");
      }
      try {
        reg.compile(r.expr);
      } catch (e) {
        throw Error(p.name + " / " + r.name + ": " + e.message);
      }
    }
  }
  if (!pids.has(c.active)) {
    throw Error("Missing active profile");
  }
  return reg;
}
