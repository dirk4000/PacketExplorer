// Safe expression language; previous/delta state belongs to a single expression call and capture.
function compileVirtualExpression(source, known) {
  const tokens = [];
  let pos = 0;
  while (pos < source.length) {
    if (/\s/.test(source[pos])) {
      pos++;
      continue;
    }
    const m = source
      .slice(pos)
      .match(
        /^(?:0x[0-9a-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?|[A-Za-z_][\w]*(?:\.[\w]+)*|==|!=|>=|<=|&&|\|\||[!<>+\-*/%(),])/i
      );
    if (!m) {
      throw Error("Invalid character at " + source.slice(pos, pos + 12));
    }
    tokens.push(m[0]);
    pos += m[0].length;
    if (tokens.length > 1000) {
      throw Error("Expression too long");
    }
  }
  let at = 0;
  const peek = () => tokens[at],
    take = () => tokens[at++],
    need = (x) => {
      if (take() !== x) {
        throw Error(x + " erwartet");
      }
    };
  const numeric = (x) => typeof x === "number" && Number.isFinite(x),
    safe = (x) => (numeric(x) ? x : undefined);
  const binary = (a, b, op) => (f, c) => {
    const x = a(f, c),
      y = b(f, c);
    if (!numeric(x) || !numeric(y)) {
      return;
    }
    return safe(op(x, y));
  };
  function primary() {
    const t = take();
    if (t === "!") {
      const v = primary();
      return (f, c) => {
        const x = v(f, c);
        return x == null ? undefined : !x;
      };
    }
    if (t === "(") {
      const v = expression();
      need(")");
      return v;
    }
    if (t === "+" || t === "-") {
      const v = primary();
      return (f, c) => {
        const x = v(f, c);
        return numeric(x) ? (t === "-" ? -x : x) : undefined;
      };
    }
    if (t && /^(?:0x|\d|\.\d)/i.test(t)) {
      const n = Number(t);
      return () => n;
    }
    if (!t || !/^\w/.test(t)) {
      throw Error("Expected field, number or function");
    }
    if (t === "true" || t === "false") {
      return () => t === "true";
    }
    if (peek() !== "(") {
      if (!known.has(t)) {
        throw Error("Unknown field: " + t);
      }
      return (f) => f[t];
    }
    need("(");
    const args = [];
    if (peek() !== ")") {
      args.push(expression());
      while (peek() === ",") {
        take();
        args.push(expression());
      }
    }
    need(")");
    if (["delta", "previous", "delta_displayed", "previous_displayed"].includes(t)) {
      const isDelta = t.startsWith("delta");
      if (!args.length) {
        throw Error(t + " requires at least one field");
      }
      const state = new Map();
      return (f, c) => {
        const v = args[0](f, c);
        if (v == null || (isDelta && !numeric(v))) {
          return;
        }
        const keys = args.slice(1).map((a) => a(f, c));
        if (keys.some((x) => x == null)) {
          return;
        }
        const k = JSON.stringify([c, ...keys]),
          prev = state.get(k);
        state.set(k, v);
        return !isDelta ? prev : numeric(prev) ? safe(v - prev) : undefined;
      };
    }
    if (
      [
        "moving_avg",
        "moving_max",
        "stddev",
        "rate",
        "count_if",
        "changed",
        "latency",
        "elapsed_since",
      ].includes(t)
    ) {
      const required = {
        moving_avg: 2,
        moving_max: 2,
        stddev: 2,
        rate: 2,
        count_if: 1,
        changed: 1,
        latency: 3,
        elapsed_since: 1,
      }[t];
      if (args.length < required) {
        throw Error(t + " requires " + required + " arguments");
      }
      const state = new Map();
      return (f, c) => {
        const values = args.map((a) => a(f, c)),
          keys = values.slice(required);
        if (keys.some((x) => x == null)) {
          return;
        }
        if (t === "latency" && values[2] == null) {
          return;
        }
        const key = JSON.stringify([c, ...(t === "latency" ? [values[2], ...keys] : keys)]);
        let s = state.get(key);
        if (!s) {
          s = { q: [], head: 0, count: 0 };
          state.set(key, s);
        }
        const v = values[0],
          n = values[1],
          time = f["frame.time_relative"];
        const truth = (x) => x !== undefined && x !== null && !!x;
        if (t === "changed") {
          if (v == null) {
            return;
          }
          const old = s.old;
          s.old = JSON.stringify(v);
          return old === undefined ? undefined : Number(old !== s.old);
        }
        if (t === "count_if") {
          if (v == null) {
            return;
          }
          if (truth(v)) {
            s.count++;
          }
          return s.count;
        }
        if (t === "elapsed_since") {
          if (!numeric(time)) {
            return;
          }
          if (truth(v)) {
            s.time = time;
          }
          return s.time === undefined ? undefined : safe(time - s.time);
        }
        if (t === "latency") {
          if (!numeric(time) || values[2] == null) {
            return;
          }
          let result;
          if (truth(n) && s.time !== undefined) {
            result = safe(time - s.time);
            delete s.time;
          }
          if (truth(v)) {
            s.time = time;
          }
          return result;
        }
        if (!numeric(v) || !numeric(n) || n <= 0) {
          return;
        }
        if (t === "rate") {
          if (!numeric(time)) {
            return;
          }
          if (s.last !== undefined && time < s.last) {
            s.q = [];
            s.head = 0;
            s.sum = 0;
            s.first = time;
          }
          s.last = time;
          s.first ??= time;
          s.sum = (s.sum || 0) + v;
          s.q.push([time, v]);
          while (s.head < s.q.length && s.q[s.head][0] <= time - n) {
            s.sum -= s.q[s.head++][1];
          }
          if (s.head > 1024 && s.head * 2 > s.q.length) {
            s.q = s.q.slice(s.head);
            s.head = 0;
          }
          return time - s.first + 1e-9 >= n ? safe(s.sum / n) : undefined;
        }
        if (!Number.isInteger(n) || n > 100000) {
          return;
        }
        if (s.n !== n) {
          s.n = n;
          s.q = [];
          s.head = 0;
          s.sum = 0;
          s.sq = 0;
          s.max = [];
          s.mh = 0;
          s.seq = 0;
        }
        const i = s.seq++;
        s.q.push(v);
        s.sum += v;
        s.sq += v * v;
        while (s.q.length - s.head > n) {
          const old = s.q[s.head++];
          s.sum -= old;
          s.sq -= old * old;
        }
        if (s.head > 1024 && s.head * 2 > s.q.length) {
          s.q = s.q.slice(s.head);
          s.head = 0;
        }
        const count = s.q.length - s.head;
        if (t === "moving_avg") {
          return safe(s.sum / count);
        }
        if (t === "stddev") {
          return safe(Math.sqrt(Math.max(0, s.sq / count - (s.sum / count) ** 2)));
        }
        while (s.max.length > s.mh && s.max.at(-1)[1] <= v) {
          s.max.pop();
        }
        s.max.push([i, v]);
        while (s.max[s.mh][0] <= i - n) {
          s.mh++;
        }
        if (s.mh > 1024 && s.mh * 2 > s.max.length) {
          s.max = s.max.slice(s.mh);
          s.mh = 0;
        }
        return s.max[s.mh][1];
      };
    }
    if (["at", "sum", "avg", "array_min", "array_max", "array_count"].includes(t)) {
      if (args.length !== (t === "at" ? 2 : 1)) {
        throw Error("Wrong number of arguments: " + t);
      }
      return (f, c) => {
        const a = args[0](f, c);
        if (!Array.isArray(a)) {
          return;
        }
        if (t === "at") {
          const i = args[1](f, c);
          return Number.isInteger(i) && i >= 0 && i < a.length ? a[i] : undefined;
        }
        if (t === "array_count") {
          return a.length;
        }
        if (!a.every(numeric)) {
          return;
        }
        if (t === "sum") {
          return safe(a.reduce((s, v) => s + v, 0));
        }
        if (!a.length) {
          return;
        }
        if (t === "avg") {
          return safe(a.reduce((s, v) => s + v, 0) / a.length);
        }
        return a.reduce((r, v) => (t === "array_min" ? Math.min(r, v) : Math.max(r, v)));
      };
    }
    if (t === "coalesce") {
      if (!args.length) {
        throw Error("coalesce requires arguments");
      }
      return (f, c) => {
        let result;
        for (const a of args) {
          const v = a(f, c);
          if (result == null && v != null) {
            result = v;
          }
        }
        return result;
      };
    }
    const functions = {
      abs: [1, Math.abs],
      round: [1, Math.round],
      floor: [1, Math.floor],
      ceil: [1, Math.ceil],
      min: [-1, Math.min],
      max: [-1, Math.max],
    };
    if (!Object.hasOwn(functions, t)) {
      throw Error("Unbekannte Funktion: " + t);
    }
    const [n, fn] = functions[t];
    if (n === -1 ? !args.length : args.length !== n) {
      throw Error("Wrong number of arguments: " + t);
    }
    return (f, c) => {
      const v = args.map((a) => a(f, c));
      return v.every(numeric) ? safe(fn(...v)) : undefined;
    };
  }
  function term() {
    let a = primary();
    while (["*", "/", "%"].includes(peek())) {
      const t = take(),
        b = primary();
      a = binary(a, b, t === "*" ? (x, y) => x * y : t === "/" ? (x, y) => x / y : (x, y) => x % y);
    }
    return a;
  }
  function arithmetic() {
    let a = term();
    while (["+", "-"].includes(peek())) {
      const t = take(),
        b = term();
      a = binary(a, b, t === "+" ? (x, y) => x + y : (x, y) => x - y);
    }
    return a;
  }
  function compare() {
    let a = arithmetic();
    if (["==", "!=", ">", "<", ">=", "<="].includes(peek())) {
      const t = take(),
        l = a,
        r = arithmetic();
      a = (f, c) => {
        const x = l(f, c),
          y = r(f, c);
        if (x == null || y == null) {
          return;
        }
        return t === "=="
          ? x === y
          : t === "!="
            ? x !== y
            : t === ">"
              ? x > y
              : t === "<"
                ? x < y
                : t === ">="
                  ? x >= y
                  : x <= y;
      };
    }
    return a;
  }
  function and() {
    let a = compare();
    while (peek() === "&&") {
      take();
      const l = a,
        r = compare();
      a = (f, c) => {
        const x = l(f, c),
          y = r(f, c);
        return x == null || y == null ? undefined : !!x && !!y;
      };
    }
    return a;
  }
  function expression() {
    let a = and();
    while (peek() === "||") {
      take();
      const l = a,
        r = and();
      a = (f, c) => {
        const x = l(f, c),
          y = r(f, c);
        return x == null || y == null ? undefined : !!x || !!y;
      };
    }
    return a;
  }
  if (!tokens.length) {
    throw Error("Missing expression");
  }
  const fn = expression();
  if (at !== tokens.length) {
    throw Error("Unerwartet: " + peek());
  }
  return fn;
}
function compileVirtuals(c, live = new Map()) {
  const known = new Set([
      ...Object.keys(BASE_FIELDS),
      ...Object.keys(c.knownLua || {}),
      ...live.keys(),
      ...reconstructedCatalog(c, live).map((x) => x[0]),
    ]),
    defs = [],
    ids = new Set();
  for (const v of c.virtuals || []) {
    if (
      !v ||
      typeof v.id !== "string" ||
      !filterId.test(v.id) ||
      ids.has(v.id) ||
      typeof v.expr !== "string" ||
      v.expr.length > 10000 ||
      typeof v.description !== "string" ||
      v.description.length > 10000
    ) {
      throw Error("Invalid virtual field: " + (v?.id || "empty"));
    }
    ids.add(v.id);
    const key = "virtual." + v.id;
    if (Object.hasOwn(BASE_FIELDS, key)) {
      throw Error("Reserviertes Virtual Field: " + key);
    }
    try {
      defs.push([key, compileVirtualExpression(v.expr, known)]);
    } catch (e) {
      throw Error(key + ": " + e.message);
    }
    known.add(key);
  }
  return defs;
}
function displayedKeys(c, live = new Map()) {
  const keys = new Set(DISPLAYED_BUILTINS);
  for (const v of c.virtuals || []) {
    const tokens = v.expr.match(/[A-Za-z_][\w]*(?:\.[\w]+)*/g) || [];
    if (tokens.some((k) => keys.has(k) || k === "delta_displayed" || k === "previous_displayed")) {
      keys.add("virtual." + v.id);
    }
  }
  return keys;
}
function computeDeltas(list, displayed = false, clean = false, state = null, from = 0) {
  const prev = state?.prev ?? new Map(),
    first = state?.first ?? new Map();
  const key = displayed ? "frame.time_delta_displayed" : "frame.time_delta";
  for (let i = from; i < list.length; i++) {
    const p = list[i];
    if (!clean) {
      if (fieldHas(p.f, key)) {
        fieldDelete(p.f, key);
      }
      if (displayed) {
        fieldDelete(p.f, "virtual.deltaDisplayedMs");
        fieldDelete(p.f, "frame.time_displayed");
      }
    }
    const t = p.f["frame.time_epoch"];
    if (!Number.isFinite(t)) {
      continue;
    }
    if (displayed) {
      if (!first.has(p.file)) {
        first.set(p.file, p);
      }
      fieldSet(p.f, "frame.time_displayed", referenceSeconds(p, first.get(p.file)));
    }
    const old = prev.get(p.file);
    prev.set(p.file, p);
    if (old !== undefined) {
      const scale = p.tsScale && old.tsScale === p.tsScale ? p.tsScale : 0,
        ticks = scale ? (p.tsSec - old.tsSec) * scale + p.tsFrac - old.tsFrac : 0,
        exact = scale && Number.isSafeInteger(ticks),
        d = exact ? ticks / scale : t - old.f["frame.time_epoch"];
      fieldSet(p.f, key, d);
      if (displayed) {
        fieldSet(p.f, "virtual.deltaDisplayedMs", exact ? ticks / (scale / 1000) : d * 1000);
      }
    }
  }
  return { prev, first };
}
function computeVirtuals(list, c, live = new Map(), displayed = false, clean = false) {
  const keys = displayedKeys(c, live),
    defs = compileVirtuals(c, live).filter(([k]) => keys.has(k) === displayed);
  const deltaState = computeDeltas(list, displayed, clean);
  if (!defs.length) {
    return deltaState;
  }
  for (const p of list) {
    for (const [key, fn] of defs) {
      if (!clean) {
        fieldDelete(p.f, key);
      }
      const v = fn(p.f, p.file);
      if (v != null) {
        fieldSet(p.f, key, v);
      }
    }
  }
}

function columnValue(p, key, registry, captureName, physicalOnly = false) {
  switch (key) {
    case "frame.time_utc":
      return packetUtc(p);
    case "frame.time_corrected_utc":
      return p.f["frame.time_corrected_utc"];
    case "@number":
      return p.id;
    case "@time":
      return (p.f["frame.time_reference"] ?? p.f["frame.time_relative"])?.toFixed(
        p.f["frame.time_reference"] !== undefined ? 9 : 6
      );
    case "@source":
      return p.src;
    case "@destination":
      return p.dst;
    case "@protocol":
      return (
        p.lua?.protocol ??
        p.f["js._columns.protocol"] ??
        (physicalOnly
          ? undefined
          : Array.isArray(p.f["pdu.js._columns.protocol"])
            ? p.f["pdu.js._columns.protocol"].join(" / ")
            : p.f["pdu.js._columns.protocol"]) ??
        p.proto
      );
    case "@length":
      return p.len;
    case "@info": {
      const ua = p.proto === "OPC UA" || p.proto === "TCP" ? p.f["opcua.service_name"] : null;
      return (
        (p.f.comment || p.f["frame.comment"]
          ? "[Comment] " + (p.f.comment || p.f["frame.comment"]).replace(/\s+/g, " ") + " | "
          : "") +
        (p.lua?.info ??
          p.f["js._columns.info"] ??
          (physicalOnly
            ? undefined
            : Array.isArray(p.f["pdu.js._columns.info"])
              ? p.f["pdu.js._columns.info"].join(" / ")
              : p.f["pdu.js._columns.info"]) ??
          (ua ? (Array.isArray(ua) ? ua.join(" / ") : ua) + " · " + (p.info ?? "") : p.info) ??
          "")
      );
    }
    case "@capture":
      return captureName;
    default:
      return registry.compiled.has(key)
        ? registry.compiled.get(key)(p.f)
        : psRegistryField(p.f, key, registry.known);
  }
}
