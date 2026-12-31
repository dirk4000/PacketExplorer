// PacketExplorer trusted JavaScript dissector API v1. No Lua VM.
// Optional cumulative decoder profiling; no timers on the disabled path.
function psDissectorProfile(enabled = false) {
  return { enabled, rows: new Map() };
}
function psProfileMerge(book, rows) {
  for (const x of rows) {
    const key = JSON.stringify([x.engine, x.file, x.protocol, x.stage]);
    let r = book.rows.get(key);
    if (!r) {
      r = {
        engine: x.engine,
        file: x.file,
        protocol: x.protocol,
        stage: x.stage,
        calls: 0,
        decoded: 0,
        noFields: 0,
        rejected: 0,
        errors: 0,
        budgetErrors: 0,
        totalMs: 0,
        maxMs: 0,
      };
      book.rows.set(key, r);
    }
    for (const k of [
      "calls",
      "decoded",
      "noFields",
      "rejected",
      "errors",
      "budgetErrors",
      "totalMs",
    ]) {
      r[k] += x[k] || 0;
    }
    r.maxMs = Math.max(r.maxMs, x.maxMs || 0);
  }
}
function psProfileRecord(book, engine, file, protocol, stage, ms, state, error = "") {
  const key = JSON.stringify([engine, file, protocol, stage]);
  let r = book.rows.get(key);
  if (!r) {
    r = {
      engine,
      file,
      protocol,
      stage,
      calls: 0,
      decoded: 0,
      noFields: 0,
      rejected: 0,
      errors: 0,
      budgetErrors: 0,
      totalMs: 0,
      maxMs: 0,
    };
    book.rows.set(key, r);
  }
  r.calls++;
  r.totalMs += ms;
  r.maxMs = Math.max(r.maxMs, ms);
  r[state]++;
  if (
    state === "errors" &&
    engine.startsWith("Lua /") &&
    /Lua IR instruction budget exceeded/.test(error)
  ) {
    r.budgetErrors++;
  }
}
function psProfileDrain(book) {
  const out = [...book.rows.values()];
  book.rows.clear();
  return out;
}
function psJsTree(view, fields, emit, onExpert = null) {
  const roots = [];
  let count = 0;
  function span(off, len) {
    if (off === -1 && len === 0) {
      return [-1, 0];
    }
    if (len === -1) {
      len = view.byteLength - off;
    }
    if (
      !Number.isSafeInteger(off) ||
      !Number.isSafeInteger(len) ||
      off < 0 ||
      len < 0 ||
      off + len > view.byteLength
    ) {
      throw new RangeError("TreeItem byte range");
    }
    return [off, len];
  }
  function text(v) {
    v = String(v);
    if (v.length > 4096) {
      throw Error("TreeItem text limit");
    }
    return v;
  }
  function child(parent, label, off = -1, len = 0, key = null, value = null) {
    if (++count > 1024) {
      throw Error("Tree detail item limit");
    }
    [off, len] = span(off, len);
    const node = { text: text(label), off, len, key, value, children: [] };
    (parent?.children ?? roots).push(node);
    return handle(node);
  }
  function handle(node) {
    const h = {
      addSubtree(label, off = -1, len = 0) {
        return child(node, label, off, len);
      },
      addSDU(label, off = -1, len = 0) {
        const item = child(node, label, off, len);
        item._node.sdu = true;
        return item;
      },
      addProtocol(label, off, len) {
        const item = child(node, label, off, len);
        item._node.protocolRoot = true;
        return item;
      },
      add(field, value, off = -1, len = 0) {
        return typeof field === "number"
          ? emit(field, value, off, len, h)
          : child(
              node,
              field,
              typeof value === "number" ? value : -1,
              typeof off === "number" && off >= 0 ? off : 0
            );
      },
      setText(v) {
        if (node) {
          node.text = text(v);
        }
        return h;
      },
      appendText(v) {
        if (node) {
          node.text = text(node.text + v);
        }
        return h;
      },
      prependText(v) {
        if (node) {
          node.text = text(v + node.text);
        }
        return h;
      },
      setGenerated(v = true) {
        if (node) {
          node.generated = v ?? true;
        }
        return h;
      },
      setHidden(v = true) {
        if (node) {
          node.hidden = v ?? true;
        }
        return h;
      },
      setLength(n) {
        if (node) {
          const r = span(node.off, n);
          node.len = r[1];
        }
        return h;
      },
      addExpertInfo(message, group = "", severity = "", field = null) {
        const item = child(
          node,
          message,
          -1,
          0,
          field === null ? null : (fields[field]?.key ?? null)
        );
        item._node.expert = { group: text(group), severity: text(severity) };
        onExpert?.(
          item._node.text,
          item._node.expert.group,
          item._node.expert.severity,
          item._node.key
        );
        return item;
      },
      _node: node,
    };
    return h;
  }
  const root = handle(null);
  return {
    root,
    field(id, value, off, len, parent) {
      const f = fields[id];
      return child(parent?._node ?? null, f.description, off, len, f.key, value);
    },
    flatten() {
      const out = [];
      function visit(nodes, depth) {
        for (const node of nodes) {
          if (node.hidden) {
            continue;
          }
          const { children, ...rest } = node;
          out.push({ ...rest, depth });
          visit(children, depth + 1);
        }
      }
      visit(roots, 0);
      return out;
    },
  };
}
// Error-only diagnostic formatting. Never inspect a stack on the successful decode path.
function psPluginErrorText(e, phase, file = "", source = "") {
  const message = String(e?.message ?? e),
    name = e?.name,
    stack = typeof e?.stack === "string" ? e.stack : "";
  let location = "";
  if (source) {
    const at = stack.indexOf(source + ":");
    if (at >= 0) {
      const m = /^(\d+):(\d+)/.exec(stack.slice(at + source.length + 1));
      if (m && Number(m[1]) >= 4) {
        location = (file || "Plugin") + ":" + (Number(m[1]) - 3) + ":" + m[2];
      }
    }
  }
  // Unexpected engine errors retain the first useful stack frame when no plugin source is available.
  if (!location && ["ReferenceError", "TypeError"].includes(name)) {
    const frame = stack.split("\n").find((l) => /^\s*at\s/.test(l) || /^[^@]*@.+:\d+:\d+/.test(l));
    if (frame) {
      location = frame.trim().slice(0, 240);
    }
  }
  const label = " [" + phase + (location ? " · " + location : file ? " · " + file : "") + "]";
  return (
    ((name === "ReferenceError" ? name + ": " : "") + message).slice(
      0,
      Math.max(0, 1024 - label.length)
    ) + label
  );
}
// Per-registration-project replay. Explicitly stateless reconstructed JS decoding only.
class PsJsReplayCache {
  constructor(
    limit = 8 * 1024 * 1024,
    maxEntries = 2048,
    maxInput = 64 * 1024,
    maxOutput = 256 * 1024
  ) {
    this.limit = limit;
    this.maxEntries = maxEntries;
    this.maxInput = maxInput;
    this.maxOutput = maxOutput;
    this.clear();
  }
  clear() {
    this.entries = new Map();
    this.bytes = 0;
    this.scanToken = null;
    this.scanSkipped = 0;
    this.scanRetired = 0;
    this.hits = 0;
    this.misses = 0;
    this.bypasses = 0;
    this.evictions = 0;
    this.decodes = 0;
  }
  stats() {
    return {
      entries: this.entries.size,
      estimatedBytes: this.bytes,
      limitBytes: this.limit,
      hits: this.hits,
      misses: this.misses,
      bypasses: this.bypasses,
      evictions: this.evictions,
      scanSkipped: this.scanSkipped,
      scanRetired: this.scanRetired,
      decodes: this.decodes,
    };
  }
  hash(a) {
    let h = 2166136261;
    for (let i = 0; i < a.length; i++) {
      h = Math.imul(h ^ a[i], 16777619);
    }
    return h >>> 0;
  }
  sameBytes(a, b) {
    if (a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }
  describe(id, view, p, stage) {
    if (view.byteLength > this.maxInput || view.byteLength > this.limit || !this.maxEntries) {
      this.bypasses++;
      return null;
    }
    const meta = [id, stage, p.id, p.sp, p.dp, p.src, p.dst, p.ts];
    if (
      meta.some(
        (v) => v != null && !["string", "number", "boolean", "undefined"].includes(typeof v)
      )
    ) {
      this.bypasses++;
      return null;
    }
    const a = new Uint8Array(view.buffer, view.byteOffset, view.byteLength),
      key = JSON.stringify([...meta, a.length, this.hash(a)]);
    if (key.length * 2 > 4096) {
      this.bypasses++;
      return null;
    }
    return { key, meta, a };
  }
  get(d) {
    const e = this.entries.get(d.key);
    if (!e || !e.meta.every((v, i) => Object.is(v, d.meta[i])) || !this.sameBytes(e.input, d.a)) {
      this.misses++;
      return null;
    }
    this.entries.delete(d.key);
    this.entries.set(d.key, e);
    psReplayScanTouch(this, d.key);
    this.hits++;
    return e.values;
  }
  set(d, input, values, weight) {
    const n = 256 + d.key.length * 2 + input.byteLength + weight;
    if (n > this.limit || !this.sameBytes(input, d.a)) {
      return;
    }
    const old = this.entries.get(d.key);
    if (old) {
      this.entries.delete(d.key);
      this.bytes -= old.weight;
    }
    if (!psReplayScanAdmit(this, n)) {
      return;
    }
    while (
      this.entries.size &&
      (this.bytes + n > this.limit || this.entries.size >= this.maxEntries)
    ) {
      const [k, e] = this.entries.entries().next().value;
      this.entries.delete(k);
      this.bytes -= e.weight;
      this.evictions++;
    }
    this.entries.set(d.key, { meta: d.meta, input, values, weight: n });
    this.bytes += n;
    psReplayScanTouch(this, d.key);
  }
  run(id, view, p, stage, put, decode) {
    const d = this.describe(id, view, p, stage);
    if (!d) {
      return decode(view, p, stage, put);
    }
    const hit = this.get(d);
    if (hit) {
      for (const [k, v] of hit) {
        put(k, Array.isArray(v) ? v.slice() : v);
      }
      return;
    }
    this.decodes++;
    const input = d.a.slice(),
      values = [];
    let weight = 0,
      admit = true,
      status = "";
    const primitive = (v) =>
      typeof v === "string" ||
      typeof v === "boolean" ||
      (typeof v === "number" && Number.isFinite(v));
    const result = decode(view, p, stage, (k, v) => {
      if (k === "js." + id + ".status") {
        status = v;
      }
      if (admit) {
        const a = Array.isArray(v) ? v : [v];
        if (!a.every(primitive)) {
          admit = false;
        } else {
          weight +=
            96 +
            k.length * 2 +
            a.reduce((n, x) => n + (typeof x === "string" ? 32 + x.length * 2 : 16), 0);
          if (weight > this.maxOutput) {
            admit = false;
          } else {
            values.push([k, Array.isArray(v) ? v.slice() : v]);
          }
        }
      }
      put(k, v);
    });
    if (admit && (status === "decoded" || status === "no_fields")) {
      this.set(d, input, values, weight);
    }
    return result;
  }
}
// User-controlled replay of successful final Lua decoder results; no source changes.
const PS_LUA_REPLAY_META = [
  "id",
  "proto",
  "sp",
  "dp",
  "src",
  "dst",
  "dlSrc",
  "dlDst",
  "ts",
  "stage",
  "reconstructed",
  "detail",
  "protocolPresence",
  "probe",
];
class PsLuaReplayCache extends PsJsReplayCache {
  constructor(routes, enabled, limit = 8 * 1048576) {
    super(limit);
    this.routes = { udp: new Map(), tcp: new Map() };
    this.eligible = 0;
    for (const r of routes) {
      const allowed = enabled === true && !r.framing?.desegment;
      this.routes[r.transport].set(r.port, { ...r, enabled: allowed });
      if (allowed) {
        this.eligible++;
      }
    }
  }
  clear() {
    super.clear();
    this.epoch = (this.epoch ?? 0) + 1;
  }
  route(m) {
    return this.routes[m.proto]?.get(m.dp) || this.routes[m.proto]?.get(m.sp);
  }
  prepare(m, live, instrumented) {
    const route = this.route(m);
    if (
      !live ||
      instrumented ||
      !route?.enabled ||
      m.reconstructed !== true ||
      m.probe ||
      !["pdu", "message", "datagram"].includes(m.stage) ||
      (route.framing && m.stage !== (route.fragment ? "message" : "pdu"))
    ) {
      return null;
    }
    const a = m.bytes,
      meta = [route.file, route.protocol, ...PS_LUA_REPLAY_META.map((k) => m[k])];
    if (
      !(a instanceof Uint8Array) ||
      a.byteLength > this.maxInput ||
      a.byteLength > this.limit ||
      !this.maxEntries ||
      Object.keys(m).some(
        (k) => k !== "bytes" && k !== "nativeFields" && !PS_LUA_REPLAY_META.includes(k)
      ) ||
      m.nativeFields !== undefined ||
      meta.some(
        (v) => v != null && !["string", "number", "boolean", "undefined"].includes(typeof v)
      )
    ) {
      this.bypasses++;
      return null;
    }
    const key = JSON.stringify([...meta, a.length, this.hash(a)]);
    if (key.length * 2 > 4096) {
      this.bypasses++;
      return null;
    }
    return { key, meta, a, epoch: this.epoch };
  }
  copiedHit(d) {
    const hit = this.get(d);
    if (hit) {
      const copy = psTcpNativeCopy(hit, this.maxOutput);
      if (copy) {
        return copy.result;
      }
    }
    return null;
  }
  save(d, input, result) {
    if (
      d.epoch === this.epoch &&
      !result?.error &&
      result?.values &&
      Object.keys(result.values).length
    ) {
      const copy = psTcpNativeCopy(result, this.maxOutput);
      if (copy) {
        this.set(d, input, copy.result, copy.weight);
      }
    }
    return result;
  }
  decode(project, m, live, instrumented = false) {
    const d = this.prepare(m, live, instrumented);
    if (!d) {
      return project.decode(m);
    }
    const hit = this.copiedHit(d);
    if (hit) {
      return hit;
    }
    this.decodes++;
    const input = d.a.slice();
    return this.save(d, input, project.decode(m));
  }
  async decodeAsync(run, m, live, instrumented = false) {
    const d = this.prepare(m, live, instrumented);
    if (!d) {
      return run();
    }
    const hit = this.copiedHit(d);
    if (hit) {
      return hit;
    }
    this.decodes++;
    const input = d.a.slice();
    return this.save(d, input, await run());
  }
}
function psLuaReplayConfigure(project, enabled) {
  project.replay?.clear();
  delete project.replay;
  if (enabled === true) {
    const replay = new PsLuaReplayCache(project.routeInfo, true);
    if (replay.eligible) {
      project.replay = replay;
    }
  }
  return project;
}
function psWasmoonReplayConfigure(ports, enabled) {
  if (!enabled || !ports.udp?.length) {
    return null;
  }
  return new PsLuaReplayCache(
    ports.udp.map((port) => ({
      transport: "udp",
      port,
      file: "Wasmoon aggregate",
      protocol: "UDP",
      framing: null,
    })),
    true
  );
}
function psJsProject(
  entries,
  profile = null,
  profileEngine = "JavaScript / Main",
  printLog = null,
  debugTrace = null
) {
  const routes = { udp: new Map(), tcp: new Map() },
    catalog = new Map(),
    issues = new Map(),
    active = new Map(),
    protocols = new Set(),
    replay = new PsJsReplayCache();
  let sourceNumber = 0;
  for (const entry of entries) {
    const source = "packetscope-plugin-" + ++sourceNumber + ".js";
    try {
      const pending = [],
        ids = new Set();
      let open = true,
        printContext = null;
      const psLog = (level, ...args) => {
        if (printLog?.accepts(level)) {
          printLog.append(
            {
              level,
              engine: profileEngine,
              file: entry.name,
              protocol: printContext?.protocol,
              frame: printContext?.frame,
              stage: printContext?.stage ?? (open ? "initialization" : "callback"),
            },
            args
          );
        }
      };
      for (const level of ["trace", "debug", "info", "warn", "error"]) {
        psLog[level] = (...args) => psLog(level, ...args);
      }
      psLog.enabled = (level) => !!printLog?.accepts(level);
      const psPrint = (...args) => psLog("info", ...args);
      const psDebug = debugTrace
        ? (label, vars = {}) => {
            if (printContext) {
              debugTrace({
                file: entry.name,
                source,
                label,
                vars,
                stack: new Error().stack,
                protocol: printContext.protocol,
              });
            }
          }
        : () => {};
      psDebug.enabled = !!debugTrace;
      const register = (def) => {
        if (!open) {
          throw Error("register is initialization-only");
        }
        if (
          !def ||
          typeof def !== "object" ||
          !/^([a-z][a-z0-9_]{0,47})$/.test(def.id) ||
          ids.has(def.id) ||
          protocols.has(def.id)
        ) {
          throw Error("Invalid or duplicate protocol id");
        }
        const routeDefs =
          def.transports === undefined
            ? [[def.transport, def.ports]]
            : Object.entries(def.transports || {});
        if (
          (def.transports !== undefined &&
            (def.transport !== undefined || def.ports !== undefined)) ||
          !routeDefs.length ||
          routeDefs.some(
            ([t, ps]) =>
              !["udp", "tcp"].includes(t) ||
              !Array.isArray(ps) ||
              !ps.length ||
              ps.length > 256 ||
              ps.some((p) => !Number.isInteger(p) || p < 0 || p > 65535)
          )
        ) {
          throw Error("Expected TCP/UDP ports");
        }
        if (
          typeof def.decode !== "function" ||
          !Array.isArray(def.fields) ||
          def.fields.length > 256
        ) {
          throw Error("Expected decode function and up to 256 fields");
        }
        const names = new Set(),
          fields = def.fields.map((f) => {
            if (typeof f === "string") {
              f = { name: f };
            }
            if (
              !f ||
              !/^([a-zA-Z_][\w]*)(\.[a-zA-Z_][\w]*)*$/.test(f.name) ||
              ["status", "error"].includes(f.name) ||
              names.has(f.name)
            ) {
              throw Error("Invalid or duplicate field");
            }
            names.add(f.name);
            return {
              key: "js." + def.id + "." + f.name,
              description: String(f.description || f.name),
            };
          });
        if (def.stateless !== undefined && typeof def.stateless !== "boolean") {
          throw Error("stateless must be boolean");
        }
        const nativeDesegment = def.desegment === true,
          statelessReplay = def.stateless === true && !nativeDesegment;
        if (def.desegment !== undefined && def.desegment !== true) {
          throw Error("desegment must be true when supplied");
        }
        if (
          nativeDesegment &&
          (routeDefs.length !== 1 ||
            routeDefs[0][0] !== "tcp" ||
            def.fragment !== undefined ||
            def.framing !== undefined ||
            def.workerSafe === true)
        ) {
          throw Error(
            "Native desegment registration requires TCP-only and no fragment/framing/workerSafe"
          );
        }
        const fragment = def.fragment === undefined ? null : def.fragment;
        if (
          fragment !== null &&
          (typeof fragment !== "function" ||
            routeDefs.length !== 1 ||
            routeDefs[0][0] !== "udp" ||
            typeof def.framing !== "function" ||
            def.workerSafe === true)
        ) {
          throw Error(
            "UDP fragment registration requires fragment(view,meta), custom framing and no workerSafe"
          );
        }
        let framing = null;
        if (def.framing !== undefined) {
          if (routeDefs.length !== 1 || (routeDefs[0][0] !== "tcp" && !fragment)) {
            throw Error("Framing requires TCP-only or UDP fragment registration");
          }
          const f = def.framing;
          if (typeof f === "function") {
            framing = { type: "js", sizeFn: f };
          } else if (
            f?.type === "fixed" &&
            Number.isInteger(f.size) &&
            f.size > 0 &&
            f.size <= 32 * 1024 * 1024
          ) {
            framing = { type: "fixed", size: f.size };
          } else if (
            f?.type === "length" &&
            [8, 16, 32].includes(f.bits) &&
            Number.isInteger(f.offset) &&
            f.offset >= 0 &&
            f.offset <= 65536 &&
            ["be", "le"].includes(f.endian ?? "be") &&
            Number.isSafeInteger(f.add ?? 0)
          ) {
            framing = {
              type: "length",
              bits: f.bits,
              offset: f.offset,
              endian: f.endian ?? "be",
              add: f.add ?? 0,
            };
          } else {
            throw Error("Invalid framing");
          }
          framing.jsId = def.id;
        }
        if (nativeDesegment) {
          framing = { type: "js", desegment: true, jsId: def.id };
        }
        const routeSpecs = routeDefs.map(([transport, ps]) => ({
          transport,
          ports: [...new Set(ps)],
        }));
        for (const { transport, ports } of routeSpecs) {
          for (const port of ports) {
            if (
              routes[transport].has(port) ||
              pending.some((x) =>
                x.routeSpecs.some((r) => r.transport === transport && r.ports.includes(port))
              )
            ) {
              throw Error("Duplicate JS route " + transport + ":" + port);
            }
          }
        }
        const prefix = "js." + def.id,
          keys = fields.map((f) => f.key),
          scratch = new Array(fields.length),
          touched = [],
          meta = {};
        let running = false,
          collectEvents = false,
          writes = 0,
          detailTree = null,
          infoText,
          protocolText;
        const packetComments = def.comments === true ? [] : null,
          expertItems = def.expert === true ? [] : null;
        const onExpert = (message, group, severity, key) =>
          psExpertAdd(expertItems, def.id, key, message, group, severity);
        if (expertItems) {
          meta.addExpertInfo = (message, group = "", severity = "", field = null) => {
            if (!running) {
              throw Error("Expert info outside decode");
            }
            if (!collectEvents) {
              return;
            }
            if (detailTree) {
              detailTree.root.addExpertInfo(message, group, severity, field);
            } else {
              onExpert(message, group, severity, field === null ? "" : fields[field]?.key);
            }
          };
        }
        if (packetComments) {
          meta.addPacketComment = (t) => {
            if (!running) {
              throw Error("Packet comment outside decode");
            }
            if (!collectEvents) {
              return;
            }
            if (typeof t !== "string") {
              throw Error("Packet comment must be a string");
            }
            if (t.length > 2048) {
              throw Error("Packet comment length limit");
            }
            if (t.trim() && !packetComments.includes(t)) {
              if (
                packetComments.length >= 8 ||
                packetComments.join("\n").length + t.length + 1 > 4096
              ) {
                throw Error("Packet comment limit");
              }
              packetComments.push(t);
            }
          };
        }
        if (def.columns === true) {
          const check = (k) => {
            if (!running || !["info", "protocol"].includes(k)) {
              throw Error("Invalid column access");
            }
          };
          meta.getColumn = (k) => {
            check(k);
            return (k === "info" ? infoText : protocolText) ?? "";
          };
          meta.setColumn = (k, value) => {
            check(k);
            const text = value == null ? "" : String(value);
            if (text.length > 8192) {
              throw Error("Column text limit");
            }
            if (k === "info") {
              infoText = text;
            } else {
              protocolText = text;
            }
          };
          meta.appendColumn = (k, value, separator) => {
            const old = meta.getColumn(k);
            meta.setColumn(
              k,
              old + (old && separator != null ? String(separator) : "") + String(value)
            );
          };
          meta.prependColumn = (k, value, separator) => {
            const old = meta.getColumn(k);
            meta.setColumn(
              k,
              String(value) + (old && separator != null ? String(separator) : "") + old
            );
          };
          meta.clearColumn = (k) => meta.setColumn(k, "");
        }

        const emit = (field, value, off = -1, len = 0, parent, visible = true) => {
          if (!running) {
            throw Error("emit is synchronous only");
          }
          if (!Number.isInteger(field) || field < 0 || field >= keys.length) {
            throw Error("Invalid numeric field id " + field);
          }
          if (++writes > 4096) {
            throw Error("Output limit: 4096 values");
          }
          if (typeof value === "bigint") {
            if (value < -(1n << 63n) || value > 0xffffffffffffffffn) {
              throw Error("64-bit field value out of range");
            }
            value = value.toString();
          }
          if (
            typeof value !== "boolean" &&
            !(typeof value === "number" && Number.isFinite(value)) &&
            !(typeof value === "string" && value.length <= 65536)
          ) {
            throw Error("Expected finite number, boolean or bounded string");
          }
          const v = scratch[field];
          if (v === undefined) {
            scratch[field] = value;
            touched.push(field);
          } else if (Array.isArray(v)) {
            v.push(value);
          } else {
            scratch[field] = [v, value];
          }
          if (detailTree && visible) {
            return detailTree.field(field, value, off, len, parent);
          }
        };
        const decode = def.decode;
        const runUncached = (view, p, stage, put, detail = false, probe = false) => {
          let result,
            state = "errors",
            error = "";
          const timed = !detail && !probe && profile?.enabled,
            t0 = timed ? performance.now() : 0;
          writes = 0;
          running = true;
          if (packetComments) {
            packetComments.length = 0;
          }
          if (expertItems) {
            expertItems.length = 0;
          }
          if (printLog?.enabled || debugTrace) {
            printContext = {
              protocol: def.id,
              frame: p.id,
              stage: probe ? "probe " + stage : detail ? "selected " + stage : stage,
              probe,
            };
          }
          if (def.columns === true) {
            infoText = protocolText = undefined;
          }
          collectEvents =
            !probe &&
            (stage === "packet" ||
              (p.reconstructed === true && ["pdu", "message", "datagram"].includes(stage)));
          meta.stage = stage;
          meta.frame = p.id;
          meta.srcPort = p.sp;
          meta.dstPort = p.dp;
          meta.src = p.src;
          meta.dst = p.dst;
          meta.timestamp = p.ts;
          if (nativeDesegment) {
            meta.canDesegment = 2;
            meta.savedCanDesegment = 2;
            meta.desegmentLen = 0;
            meta.desegmentOffset = 0;
          }
          try {
            if (detail || probe || def.sdus === true || (expertItems && collectEvents)) {
              detailTree = psJsTree(
                view,
                fields,
                emit,
                collectEvents && expertItems ? onExpert : null
              );
            }
            result = decode(view, emit, meta, detailTree?.root);
            if (nativeDesegment) {
              const consumed =
                result === false
                  ? 0
                  : result === true || result === undefined
                    ? view.byteLength
                    : result;
              if (probe) {
                return {
                  len: meta.desegmentLen,
                  offset: meta.desegmentOffset,
                  consumed,
                  roots: detailTree.flatten().filter((n) => n.depth === 0 && n.protocolRoot),
                };
              }
              if (meta.desegmentLen || consumed !== view.byteLength) {
                put(prefix + ".status", "rejected");
                state = "rejected";
                return;
              }
              result = undefined;
            }
            if (result !== undefined && typeof result !== "boolean") {
              throw Error("decode must return boolean or undefined synchronously");
            }
            if (result === false) {
              put(prefix + ".status", "rejected");
              state = "rejected";
              return;
            }
            const encoded =
              def.sdus === true && !detail && !probe && detailTree
                ? psEncodeSdus(detailTree.flatten())
                : undefined;
            for (const i of touched) {
              put(keys[i], scratch[i]);
            }
            if (encoded) {
              put(PS_SDU_JS, encoded);
            }
            if (packetComments?.length) {
              put("frame.plugin_comment.js", packetComments.join("\n"));
            }
            if (expertItems?.length) {
              put("expert.plugin.raw.js", JSON.stringify(expertItems));
            }
            if (infoText !== undefined) {
              put("js._columns.info", infoText);
            }
            if (protocolText !== undefined) {
              put("js._columns.protocol", protocolText);
            }
            put(prefix + ".status", touched.length ? "decoded" : "no_fields");
            state = touched.length ? "decoded" : "noFields";
            if (detailTree && (detail || probe)) {
              return detailTree.flatten();
            }
          } catch (e) {
            error = psPluginErrorText(
              e,
              detail
                ? "selected detail"
                : stage === "pdu"
                  ? "TCP PDU decode"
                  : stage === "message"
                    ? "UDP message decode"
                    : stage === "datagram"
                      ? "IP datagram decode"
                      : "packet decode",
              entry.name,
              source
            );
            psLog("error", error);
            if (probe) {
              return { error };
            }
            put(prefix + ".status", "error");
            put(prefix + ".error", error);
          } finally {
            running = false;
            printContext = null;
            detailTree = null;
            for (const i of touched) {
              scratch[i] = undefined;
            }
            touched.length = 0;
            if (timed) {
              psProfileRecord(
                profile,
                profileEngine,
                entry.name,
                def.id,
                stage,
                performance.now() - t0,
                state,
                error
              );
            }
          }
        };
        const run = (view, p, stage, put, detail = false, probe = false, allowReplay = false) => {
          if (
            statelessReplay &&
            allowReplay &&
            !detail &&
            !probe &&
            p.reconstructed === true &&
            ["pdu", "message", "datagram"].includes(stage) &&
            !profile?.enabled &&
            !printLog?.enabled &&
            !debugTrace
          ) {
            return replay.run(def.id, view, p, stage, put, runUncached);
          }
          return runUncached(view, p, stage, put, detail, probe);
        };
        if (nativeDesegment) {
          framing.probe = (view, p) => run(view, p, "pdu", () => {}, false, true);
        }
        pending.push({
          id: def.id,
          file: entry.name,
          ...routeSpecs[0],
          routeSpecs,
          fields,
          framing,
          fragment,
          prefix,
          run,
          statelessReplay,
          columns: def.columns === true,
          comments: def.comments === true,
          expert: def.expert === true,
          sdus: def.sdus === true,
          workerSafe: def.workerSafe === true && routeSpecs.some((r) => r.transport === "udp"),
        });
        ids.add(def.id);
      };
      try {
        new Function(
          "register",
          "psPrint",
          "psLog",
          "psDebug",
          '"use strict";\n' + entry.code + "\n//# sourceURL=" + source
        )(register, psPrint, psLog, psDebug);
      } finally {
        open = false;
      }
      if (!pending.length) {
        throw Error("No dissector registered");
      }
      for (const r of pending) {
        protocols.add(r.id);
        active.set(r.id, r);
        for (const spec of r.routeSpecs) {
          const route =
            r.routeSpecs.length === 1
              ? r
              : {
                  ...r,
                  ...spec,
                  workerSafe: r.workerSafe && spec.transport === "udp",
                };
          for (const p of spec.ports) {
            routes[spec.transport].set(p, route);
          }
        }
        for (const f of r.fields) {
          catalog.set(f.key, f.description);
        }
        catalog.set(r.prefix + ".status", "JavaScript decoder status");
        catalog.set(r.prefix + ".error", "JavaScript decoder error");
        if (r.comments) {
          catalog.set("frame.plugin_comment.js", "Generated JavaScript comments");
        }
        if (r.columns) {
          catalog.set("js._columns.info", "JavaScript Info column");
          catalog.set("js._columns.protocol", "JavaScript Protocol column");
        }
      }
    } catch (e) {
      issues.set(entry.name, psPluginErrorText(e, "JS registration", entry.name, source));
    }
  }
  return { routes, catalog, issues, active, printLog, replay };
}
// RC71: explicit JavaScript checkpoints; ordinary execution does not capture stacks.
function psJsDebugRun(entries, m) {
  const payload = new Uint8Array(m.bytes),
    points = [],
    sources = new Map(entries.map((e, i) => ["packetscope-plugin-" + (i + 1) + ".js", e.name]));
  let truncated = false;
  const describe = (name, v) => {
    let type = typeof v,
      value;
    let memory;
    if (v === null) {
      type = "null";
      value = "null";
    } else if (type === "string") {
      value = JSON.stringify(v.slice(0, 160));
    } else if (["number", "boolean", "bigint", "undefined"].includes(type)) {
      value = String(v);
    } else if (ArrayBuffer.isView(v)) {
      type = v instanceof DataView ? "DataView" : "TypedArray";
      value = "length=" + v.byteLength;
      if (v.buffer === payload.buffer) {
        memory = { buffer: 0, off: v.byteOffset, len: v.byteLength };
      }
    } else {
      value = "[" + type + "]";
    }
    return {
      name,
      scope: "Checkpoint",
      type,
      value,
      ...(memory ? { memory } : {}),
    };
  };
  const trace = ({ file, source, label, vars, stack }) => {
    if (points.length >= 1024) {
      truncated = true;
      return;
    }
    const frames = [];
    for (const l of String(stack || "").split("\n")) {
      const hit = /(packetscope-plugin-\d+\.js):(\d+):(\d+)/.exec(l);
      if (!hit || !sources.has(hit[1])) {
        continue;
      }
      const line = Number(hit[2]) - 3;
      if (line < 1) {
        continue;
      }
      frames.push({
        file: sources.get(hit[1]),
        line,
        name:
          l
            .trim()
            .replace(/^at\s+/, "")
            .split(/[(@]/)[0]
            .trim()
            .slice(0, 100) || "<callback>",
        vars: [],
      });
      if (frames.length >= 16) {
        break;
      }
    }
    if (!frames.length) {
      throw Error("JavaScript checkpoint source location unavailable in this engine");
    }
    const top = frames[0],
      items = [];
    if (vars && typeof vars === "object") {
      for (const name of Object.keys(vars).slice(0, 48)) {
        const d = Object.getOwnPropertyDescriptor(vars, name);
        if (d && "value" in d) {
          items.push(describe(name.slice(0, 120), d.value));
        }
      }
    }
    top.name = typeof label === "string" ? label.slice(0, 120) : top.name;
    top.vars = items;
    top.truncated = !!vars && typeof vars === "object" && Object.keys(vars).length > 48;
    points.push({ ...top, depth: frames.length, stack: frames });
  };
  const project = psJsProject(entries, null, "JavaScript / Debug", null, trace),
    route = psJsRoute(project, m.proto, m.sp, m.dp);
  if (!route) {
    throw Error(
      "No registered JavaScript route for this selection. " +
        [...project.issues.values()].join("; ").slice(0, 500)
    );
  }
  if (route.framing && m.stage !== (route.fragment ? "message" : "pdu")) {
    throw Error("Select the reconstructed application message for this JavaScript route.");
  }
  const values = {};
  route.run(new DataView(payload.buffer), m, m.stage, (k, v) => (values[k] = v), true);
  if (!points.length && !values[route.prefix + ".error"]) {
    throw Error(
      'No psDebug checkpoints reached. Add psDebug("label", {variables}) or use browser DevTools for native JS stepping.'
    );
  }
  return {
    points,
    truncated,
    result: { values, error: values[route.prefix + ".error"] },
    route: { file: route.file, protocol: route.id },
    buffers: [payload],
  };
}
function psJsRoute(project, transport, sp, dp) {
  const map = project.routes[transport];
  return map?.get(dp) || map?.get(sp) || null;
}
function psJsWorkerPlan(project, entries, profiling = false) {
  if (project.printLog?.enabled) {
    return { profiling, entries: [], ports: [] };
  }
  const ids = new Set([...project.active.values()].filter((r) => r.workerSafe).map((r) => r.file));
  return {
    profiling,
    entries: entries
      .filter((e) => ids.has(e.name) && !project.issues.has(e.name))
      .map(({ name, code }) => ({ name, code })),
    ports: [...project.routes.udp].map(([port, r]) => [port, r.workerSafe ? r.id : null]),
  };
}
function psJsWorkerDecoder(plan, buf) {
  if (!plan || !plan.entries.length) {
    return null;
  }
  const book = plan.profiling ? (plan.profileBook ??= psDissectorProfile(true)) : null;
  const project = (plan.project ??= psJsProject(plan.entries, book, "JavaScript / Worker")),
    ports = (plan.portMap ??= new Map(plan.ports)),
    meta = {};
  if (project.issues.size) {
    throw Error("JS worker registration: " + [...project.issues.values()].join("; "));
  }
  let count = 0,
    target,
    index;
  const put = (k, v) => target.ensure(k, v).set(index, v);
  const decode = (fields, i, m, sp, dp, src, dst, off, len) => {
    const id = ports.has(dp) ? ports.get(dp) : ports.get(sp);
    if (!id) {
      return;
    }
    const r = project.active.get(id);
    if (!r?.workerSafe) {
      throw Error("JS worker route unavailable: " + id);
    }
    target = fields;
    index = i;
    meta.id = m.frame;
    meta.sp = sp;
    meta.dp = dp;
    meta.src = src;
    meta.dst = dst;
    meta.ts = m.ts;
    r.run(new DataView(buf, off, len), meta, "packet", put);
    count++;
  };
  return {
    decode,
    get count() {
      return count;
    },
    takeProfile() {
      return book ? psProfileDrain(book) : [];
    },
  };
}
function psJsRequestedSize(f, view) {
  const n = f.sizeFn(view);
  return Number.isInteger(n) && n >= -1 && n <= 32 * 1024 * 1024 ? n : -1;
}
function psJsFramingSize(f, view) {
  const n = psJsRequestedSize(f, view);
  return n > view.byteLength ? 0 : n;
}
// App-datagram fragments are not IP fragments. Caller provides ordered fragment descriptors.
async function psAssembleUdpMessage(parts, read, framing, limit = 4 * 1024 * 1024) {
  let data = new Uint8Array(0),
    present = new Uint8Array(0),
    prefix = 0,
    highest = 0,
    need = 1,
    complete = 0,
    completed = null;
  const ids = [];
  if (parts.length > 4096) {
    return { status: "fragment_limit" };
  }
  for (const part of parts) {
    const a = await read(part),
      end = part.offset + a.length;
    if (!a.length || !Number.isSafeInteger(end) || end > limit) {
      return { status: "size_limit" };
    }
    if (end > data.length) {
      const size = Math.min(limit, Math.max(end, data.length * 2, 256)),
        d = new Uint8Array(size),
        q = new Uint8Array(size);
      d.set(data);
      q.set(present);
      data = d;
      present = q;
    }
    let added = false;
    for (let i = 0, j = part.offset; i < a.length; i++, j++) {
      if (present[j]) {
        if (data[j] !== a[i]) {
          return { status: "conflict" };
        }
      } else {
        data[j] = a[i];
        present[j] = 1;
        added = true;
      }
    }
    highest = Math.max(highest, end);
    if (added) {
      ids.push(part.p.id);
    }
    if (complete) {
      if (highest > complete) {
        return { status: "trailing_bytes" };
      }
      continue;
    }
    while (prefix < highest && present[prefix]) {
      prefix++;
    }
    if (prefix < need) {
      continue;
    }
    const n = psJsRequestedSize(framing, new DataView(data.buffer, 0, prefix));
    if (n < 0) {
      return { status: "invalid_header" };
    }
    if (n > limit) {
      return { status: "size_limit" };
    }
    if (n === 0) {
      need = prefix + 1;
      continue;
    }
    if (n > prefix) {
      need = n;
      continue;
    }
    if (n !== highest) {
      return { status: "trailing_bytes" };
    }
    complete = n;
    completed = part.p.id;
  }
  return complete
    ? { status: "complete", data: data.slice(0, complete), ids, completed }
    : { status: "incomplete", contiguous: prefix, need };
}
