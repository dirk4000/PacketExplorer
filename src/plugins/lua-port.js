function psPortFormat(...a) {
  const byteString = (x) => {
      if (typeof x !== "string") {
        throw Error("Expected string format");
      }
      return x;
    },
    str = (x) => (x === null ? "nil" : String(x)),
    int = (x) => {
      if (typeof x !== "bigint" && !Number.isSafeInteger(x)) {
        throw Error("Expected exact integer");
      }
      return x;
    },
    numeric = (x) => {
      if (typeof x !== "number" || !Number.isFinite(x)) {
        throw Error("Expected number");
      }
      return x;
    },
    stringLimit = (x) => {
      if (x.length > 8192) {
        throw Error("String limit");
      }
      return x;
    };
  if (!a.length) {
    throw Error("Invalid string.format arguments");
  }
  const fmt = byteString(a[0]);
  let out = "",
    arg = 1;
  for (let i = 0; i < fmt.length; i++) {
    if (fmt[i] !== "%") {
      out += fmt[i];
      continue;
    }
    if (fmt[i + 1] === "%") {
      i++;
      out += "%";
      continue;
    }
    const m = fmt.slice(i).match(/^%([-+ #0]*)(\d{0,3})(?:\.(\d{0,3}))?([cdiuoxXfFeEgGsq])/);
    if (!m) {
      throw Error("Unsupported string.format conversion");
    }
    i += m[0].length - 1;
    const flags = m[1],
      width = Number(m[2] || 0),
      prec = m[3] === undefined ? null : Number(m[3] || 0),
      k = m[4],
      v = a[arg++];
    if (v === undefined || width > 256 || (prec !== null && prec > 99)) {
      throw Error("Invalid string.format argument or width");
    }
    let text = "",
      sign = "",
      prefix = "";
    if (k === "s") {
      text = str(v);
      if (prec !== null) {
        text = text.slice(0, prec);
      }
    } else if (k === "q") {
      if (flags || width || prec !== null) {
        throw Error("Modifiers not allowed for %q");
      }
      if (typeof v === "string") {
        text = '"';
        for (const c of byteString(v)) {
          const n = c.charCodeAt(0);
          text +=
            c === '"' || c === "\\"
              ? "\\" + c
              : n < 32 || n >= 127
                ? "\\" + String(n).padStart(3, "0")
                : c;
        }
        text += '"';
      } else {
        text = str(v);
      }
    } else if (k === "c") {
      const n = int(v);
      if (n < 0 || n > 255) {
        throw Error("Invalid byte");
      }
      text = String.fromCharCode(Number(n));
    } else if ("diuoxX".includes(k)) {
      let n = BigInt(int(v));
      const signed = k === "d" || k === "i";
      if (signed && n < 0n) {
        sign = "-";
        n = -n;
      } else if (!signed) {
        n = BigInt.asUintN(64, n);
      }
      if (signed && !sign) {
        sign = flags.includes("+") ? "+" : flags.includes(" ") ? " " : "";
      }
      text = n.toString(k === "o" ? 8 : k === "x" || k === "X" ? 16 : 10);
      if (prec === 0 && n === 0n) {
        text = "";
      }
      if (prec !== null) {
        text = text.padStart(prec, "0");
      }
      if (flags.includes("#")) {
        if (k === "o" && !text.startsWith("0")) {
          prefix = "0";
        }
        if ((k === "x" || k === "X") && n !== 0n) {
          prefix = k === "X" ? "0X" : "0x";
        }
      }
      if (k === "X") {
        text = text.toUpperCase();
      }
    } else {
      let n = numeric(v);
      sign =
        n < 0 || Object.is(n, -0)
          ? "-"
          : flags.includes("+")
            ? "+"
            : flags.includes(" ")
              ? " "
              : "";
      n = Math.abs(n);
      const d = prec ?? 6,
        lo = k.toLowerCase();
      if (lo === "f") {
        if (n >= 1e21) {
          throw Error("Large fixed-point format unsupported");
        }
        text = n.toFixed(d);
      } else if (lo === "e") {
        text = n.toExponential(d);
      } else {
        const q = Math.max(1, d),
          e = Number(n.toExponential(q - 1).split("e")[1]);
        text = e < -4 || e >= q ? n.toExponential(q - 1) : n.toFixed(Math.max(0, q - 1 - e));
        if (!flags.includes("#")) {
          text = text.replace(/(\.\d*?[1-9])0+(?=e|$)|\.0+(?=e|$)/, "$1");
        }
      }
      if (flags.includes("#") && !text.includes(".")) {
        text = text.replace(/e|$/, "." + "$&");
      }
      text = text.replace(/e([+-])(\d+)$/, (m, s, n) => "e" + s + n.padStart(2, "0"));
      if (k === k.toUpperCase()) {
        text = text.toUpperCase();
      }
    }
    let z = sign + prefix + text;
    const padding = Math.max(0, width - z.length);
    if (flags.includes("-")) {
      z += " ".repeat(padding);
    } else if (
      flags.includes("0") &&
      "diuoxXfFeEgG".includes(k) &&
      (!"diuoxX".includes(k) || prec === null)
    ) {
      z = sign + prefix + "0".repeat(padding) + text;
    } else {
      z = " ".repeat(padding) + z;
    }
    out = stringLimit(out + z);
  }
  return stringLimit(out);
}
// Standalone generated fallback: only prepared patterns unless a dynamic pattern is required.
function psPortStrings(createMatcher, createParser) {
  let steps = 0;
  const step = () => {
    if (++steps > 262144) {
      throw new RangeError("Lua string pattern budget exceeded");
    }
  };
  const bytes = (s) => {
    if (typeof s !== "string" || s.length > 8192) {
      throw new RangeError("Expected bounded Lua byte string");
    }
    for (let i = 0; i < s.length; i++) {
      if (s.charCodeAt(i) > 255) {
        throw new RangeError("Expected Lua byte string");
      }
    }
    return s;
  };
  const int = (n) => {
    if (!Number.isSafeInteger(n)) {
      throw new RangeError("Expected Lua integer");
    }
    return n;
  };
  const relative = (i, n) => (i < 0 ? n + i + 1 : i);
  const startAt = (i, n) => Math.max(1, relative(int(i), n)) - 1;
  const patternSearch = createMatcher(step),
    parse = createParser?.(bytes);
  const prepared = (p, anchor = true) => (typeof p === "string" ? parse(p, anchor) : p);
  function sub(s, i, j = -1) {
    s = bytes(s);
    const n = s.length;
    i = Math.max(1, relative(int(i), n));
    j = Math.min(n, relative(int(j), n));
    return j < i ? "" : s.slice(i - 1, j);
  }
  function gsub(s, p, rep, limit = undefined) {
    s = bytes(s);
    const pat = prepared(p);
    if (typeof rep !== "string" && typeof rep !== "number") {
      throw new Error("Unsupported gsub replacement");
    }
    const text = bytes(String(rep));
    limit = int(limit ?? s.length + 1);
    let out = "",
      cursor = 0,
      search = 0,
      count = 0,
      last = -1;
    while (search <= s.length && count < limit) {
      const m = patternSearch(s, pat, search);
      if (!m) {
        break;
      }
      if (m.end === last) {
        if (pat.anchored) {
          break;
        }
        search = m.start + 1;
        continue;
      }
      const whole = s.slice(m.start, m.end),
        args = m.caps.length ? m.caps : [whole];
      let v = "";
      for (let j = 0; j < text.length; j++) {
        step();
        let c = text[j];
        if (c === "%") {
          c = text[++j];
          if (c === "%") {
            v += "%";
          } else if (c === "0") {
            v += whole;
          } else if (c && /[1-9]/.test(c) && Number(c) <= args.length) {
            v += String(args[Number(c) - 1]);
          } else {
            throw new Error("Invalid gsub replacement capture");
          }
        } else {
          v += c;
        }
        if (v.length > 8192) {
          throw new RangeError("String limit");
        }
      }
      out += s.slice(cursor, m.start) + v;
      if (out.length > 8192) {
        throw new RangeError("String limit");
      }
      cursor = m.end;
      last = m.end;
      count++;
      search = m.end;
      if (pat.anchored) {
        break;
      }
    }
    return [bytes(out + s.slice(cursor)), count];
  }
  function search(s, p, i = 1, plain = false, find = false) {
    s = bytes(s);
    const start = startAt(i, s.length);
    if (start > s.length) {
      return [null];
    }
    if (find && plain) {
      p = bytes(p);
      const k = s.indexOf(p, start);
      return k < 0 ? [null] : [k + 1, k + p.length];
    }
    const m = patternSearch(s, prepared(p), start);
    return !m
      ? [null]
      : find
        ? [m.start + 1, m.end, ...m.caps]
        : m.caps.length
          ? m.caps
          : [s.slice(m.start, m.end)];
  }
  function* gmatch(s, p, i = 1) {
    s = bytes(s);
    const pat = prepared(p, false);
    let search = startAt(i, s.length),
      last = -1;
    while (search <= s.length) {
      const m = patternSearch(s, pat, search);
      if (!m) {
        return;
      }
      if (m.end === last) {
        search = m.start + 1;
        continue;
      }
      last = m.end;
      search = m.end;
      yield m.caps.length ? m.caps : [s.slice(m.start, m.end)];
    }
  }
  return {
    sub,
    gsub,
    gmatch,
    match: (s, p, i) => search(s, p, i),
    find: (s, p, i, plain) => search(s, p, i, plain, true),
    len: (s) => bytes(s).length,
    upper: (s) => bytes(s).replace(/[a-z]/g, (c) => c.toUpperCase()),
    lower: (s) => bytes(s).replace(/[A-Z]/g, (c) => c.toLowerCase()),
  };
}
// These functions run during conversion, not in the generated decoder.
function psPortPatternRanges(test) {
  const ranges = [];
  for (let i = 0; i < 256; i++) {
    if (!test(i)) {
      continue;
    }
    const lo = i;
    while (i < 255 && test(i + 1)) {
      i++;
    }
    ranges.push([lo, i]);
  }
  return ranges;
}
function psPortPreparedPattern(p) {
  return (
    "{tokens:[" +
    p.tokens
      .map((t) => {
        const { test, ...data } = t;
        if (!test) {
          return JSON.stringify(data);
        }
        const checks = psPortPatternRanges(test).map(([a, b]) =>
          a === b ? "c===" + a : "(c>=" + a + "&&c<=" + b + ")"
        );
        return (
          JSON.stringify(data).slice(0, -1) + ",test:c=>" + (checks.join("||") || "false") + "}"
        );
      })
      .join(",") +
    "],anchored:" +
    p.anchored +
    ",ncap:" +
    p.ncap +
    "}"
  );
}
function psPortRegex(p, mode) {
  const ts = p.tokens,
    chars = ts.filter((t) => t.kind === "char");
  if (
    ts.some((t) => !["char", "start", "end", "endstr"].includes(t.kind)) ||
    !chars.length ||
    !chars.some((t) => !t.quant || t.quant === "+")
  ) {
    return null;
  }
  const ranges = chars.map((t) => psPortPatternRanges(t.test)),
    quant = chars.map((t, i) => (t.quant ? i : -1)).filter((i) => i >= 0);
  const hex = (c) => "\\x" + c.toString(16).padStart(2, "0"),
    esc = (c) =>
      c === 9
        ? "\\t"
        : c === 10
          ? "\\n"
          : c === 13
            ? "\\r"
            : c >= 32 && c <= 126 && !/[\\/\^$.*+?()[\]{}|\-]/.test(String.fromCharCode(c))
              ? String.fromCharCode(c)
              : hex(c);
  const atom = (r) => {
    if (r.length === 1 && r[0][0] === r[0][1]) {
      return esc(r[0][0]);
    }
    const body = (a) =>
        a
          .map(([lo, hi]) => esc(lo) + (lo === hi ? "" : hi === lo + 1 ? esc(hi) : "-" + esc(hi)))
          .join(""),
      inv = [];
    let n = 0;
    for (const [lo, hi] of r) {
      if (n < lo) {
        inv.push([n, lo - 1]);
      }
      n = hi + 1;
    }
    if (n < 256) {
      inv.push([n, 255]);
    }
    const pos = body(r),
      neg = body(inv);
    return inv.length && neg.length + 1 < pos.length ? "[^" + neg + "]" : "[" + pos + "]";
  };
  if (ranges.some((r) => !r.length)) {
    return null;
  }
  const overlap = (a, b) => a.some(([x, y]) => b.some(([u, v]) => x <= v && u <= y));
  let guard = "";
  if (quant.length) {
    // Only provably bounded cases: one/two disjoint greedy runs. Never send
    // arbitrary Lua backtracking patterns to the JS regexp engine.
    if (chars.some((t) => t.quant && t.quant !== "+" && t.quant !== "*")) {
      return null;
    }
    if (
      chars.length === 1 &&
      chars[0].quant === "+" &&
      (p.anchored || ts.at(-1).kind === "endstr" || mode === "gmatch")
    ) {
      if (!p.anchored && ts.at(-1).kind === "endstr") {
        guard = "(?<!" + atom(ranges[0]) + ")";
      }
    } else if (
      mode === "gmatch" &&
      !p.anchored &&
      chars.length === 3 &&
      quant.length === 2 &&
      quant[0] === 0 &&
      quant[1] === 2 &&
      chars[0].quant === "+" &&
      !overlap(ranges[0], ranges[1]) &&
      ranges[1].length === 1 &&
      ranges[1][0][0] === ranges[1][0][1] &&
      ranges[0].every(([a, b]) => ranges[2].some(([c, d]) => c <= a && b <= d))
    ) {
      // Greedy key + literal separator + greedy value. A failed key run
      // cannot become a match starting inside the same run.
      guard = "(?<!" + atom(ranges[0]) + ")";
    } else {
      return null;
    }
  }
  let i = 0,
    out = (p.anchored ? "^" : "") + guard;
  for (const t of ts) {
    if (t.kind === "char") {
      out += atom(ranges[i++]) + (t.quant || "");
    } else if (t.kind === "start") {
      out += "(";
    } else if (t.kind === "end") {
      out += ")";
    } else {
      out += "$(?![\\s\\S])";
    }
  }
  return out;
}
function psPortByteString(s) {
  if (typeof s !== "string" || s.length > 8192 || /[^\x00-\xff]/.test(s)) {
    throw new RangeError("Expected bounded Lua byte string");
  }
  return s;
}
function psPortStringLimit(s) {
  if (s.length > 8192) {
    throw new RangeError("String limit");
  }
  return s;
}
function psPortReplaceCount(s, p, replacement) {
  let count = 0;
  const out = s.replaceAll(p, () => {
    count++;
    return replacement;
  });
  return [psPortStringLimit(out), count];
}
// Lua-to-JS source migration. No Lua evaluation and no execution of generated JS.
function psLuaToJs(source, name = "plugin.lua", modules = []) {
  const issues = [],
    warnings = [],
    lines = String(source).split(/\r?\n/),
    q = JSON.stringify,
    fail = (m) => {
      throw Error(m);
    },
    comment = (s) =>
      String(s)
        .split(/\r\n|[\n\r\u2028\u2029]/)
        .map((x) => "// " + x)
        .join("\n");
  const issue = (s, m) => {
    const a = s?.line || 1;
    issues.push({ line: a, message: String(m) });
    return comment("TODO Lua line " + a + ": " + m + "\n" + (s?.source ?? lines[a - 1] ?? ""));
  };
  const warn = (s, m) => {
    const a = s?.line || 1;
    warnings.push({ line: a, message: String(m) });
    return comment("PORT NOTE Lua line " + a + ": " + m + "\n" + (s?.source ?? lines[a - 1] ?? ""));
  };
  const usedModules = new Map();
  const original = () =>
    "\n// Original Lua source (retained for review):\n" +
    comment(source) +
    "\n" +
    [...usedModules]
      .map(
        ([n, code]) =>
          "\n// Original Lua module: " + comment(n).slice(3) + "\n" + comment(code) + "\n"
      )
      .join("");
  const header =
    "// PacketExplorer JS API v1 — automatically generated migration, review before enabling.\n";
  const finish = (body) => ({
    code:
      header +
      (issues.length
        ? "// Remove this guard ONLY after resolving all TODOs and testing.\nthrow new Error(" +
          q("Incomplete Lua migration: " + issues.length + " unresolved issue(s)") +
          ");\n"
        : "") +
      body +
      original(),
    issues,
    warnings,
    complete: !issues.length,
  });
  let ast;
  try {
    ast = psLuaParse(source, name, true);
  } catch (e) {
    issue(null, e.message);
    return finish(comment("TODO: source could not be parsed; port manually."));
  }
  let vars = new Map(),
    locals = new Map(),
    globals = new Map();
  const lexicalGlobals = Symbol("lexical globals"),
    functionClosures = new WeakMap();
  const moduleFiles = new Map(),
    moduleCache = new Map(),
    moduleLoading = new Set(),
    moduleScope = Symbol("isolated module");
  for (const m of modules) {
    const key = String(m.name)
      .replace(/\/init\.lua$/i, "")
      .replace(/\.lua$/i, "")
      .replace(/\//g, ".");
    if (moduleFiles.has(key)) {
      issue(null, "Duplicate module " + key);
      continue;
    }
    moduleFiles.set(key, m);
  }
  const protos = [],
    top = [],
    support = new Map(),
    dictionaryNames = new WeakMap(),
    widths = {
      uint8: 1,
      int8: 1,
      uint16: 2,
      int16: 2,
      uint32: 4,
      int32: 4,
      uint64: 8,
      int64: 8,
      float: 4,
      double: 8,
    },
    getters = {
      uint8: "getUint8",
      int8: "getInt8",
      uint16: "getUint16",
      int16: "getInt16",
      uint32: "getUint32",
      int32: "getInt32",
      uint64: "getBigUint64",
      int64: "getBigInt64",
      float: "getFloat32",
      double: "getFloat64",
    },
    wide = (t) => t === "uint64" || t === "int64";
  const kind = (x, k) => x?.[0] === k,
    lit = (x) => {
      if (!kind(x, "lit") || typeof x[1] === "bigint") {
        fail("Expected scalar literal");
      }
      return x[1];
    },
    path = (x) =>
      kind(x, "var") ? x[1] : kind(x, "get") && kind(x[2], "lit") ? path(x[1]) + "." + x[2][1] : "",
    call = (x, n) => kind(x, "call") && path(x[1]) === n;
  const defineLocal = (n, value) => {
    const cell = { value };
    locals.set(n, cell);
    vars.set(n, value);
    return cell;
  };
  const defineGlobal = (n, value) => {
    globals.set(n, value);
    vars.set(n, value);
  };
  const setStatic = (n, value) => {
    if (locals.has(n)) {
      locals.get(n).value = value;
      vars.set(n, value);
    } else {
      defineGlobal(n, value);
    }
  };
  const savedBinding = (n) => [vars.has(n), vars.get(n), locals.get(n)];
  const restoreBinding = (n, [had, v, cell]) => {
    if (cell) {
      locals.set(n, cell);
    } else {
      locals.delete(n);
    }
    if (had) {
      vars.set(n, v);
    } else if (globals.has(n)) {
      vars.set(n, globals.get(n));
    } else {
      vars.delete(n);
    }
  };
  function captureStatic() {
    const scope = new Map(
      [...locals].map(([n, cell]) => [
        n,
        {
          type: "static",
          get static() {
            return cell.value;
          },
        },
      ])
    );
    scope.set(lexicalGlobals, globals);
    return scope;
  }
  function staticFunction(x) {
    const closure = captureStatic();
    functionClosures.set(x, closure);
    return { type: "function", fn: x, closure };
  }
  function capturedLookup(fn, x) {
    if (!kind(x, "var")) {
      return resolve(x);
    }
    const e = functionClosures.get(fn);
    return e?.has(x[1]) ? e.get(x[1]).static : (e?.get(lexicalGlobals) ?? globals).get(x[1]);
  }
  function runtimeGlobals(e) {
    return e.has(lexicalGlobals) ? e.get(lexicalGlobals) : e.has(moduleScope) ? new Map() : globals;
  }
  function staticHelper(d, args) {
    const oldVars = vars,
      oldLocals = locals,
      oldGlobals = globals;
    try {
      const e = d.closure;
      globals = e?.get(lexicalGlobals) ?? globals;
      locals = new Map();
      vars = new Map(globals);
      for (const [n, b] of e || []) {
        if (typeof n === "string" && b.static) {
          defineLocal(n, b.static);
        }
      }
      return scoped(d.fn[1], args, () => declaration(d.fn[2][0][1]));
    } finally {
      vars = oldVars;
      locals = oldLocals;
      globals = oldGlobals;
    }
  }
  const cn = (value) => ({ type: "const", value }),
    staticTruth = (d) => d?.type !== "const" || (d.value !== null && d.value !== false);
  const seq = (d) => {
    if (d?.type !== "table") {
      fail("Expected static table");
    }
    const a = [];
    for (let i = 1; d.entries.has(i); i++) {
      a.push(d.entries.get(i));
    }
    return a;
  };
  let initSteps = 0;
  function initStep() {
    if (++initSteps > 20000) {
      fail("Static initialization budget exceeded");
    }
  }
  function scalar(x) {
    const d = staticValue(x);
    if (d?.type !== "const") {
      fail("Expected static scalar");
    }
    return d.value;
  }
  function resolve(x) {
    if (kind(x, "var")) {
      return vars.get(x[1]);
    }
    if (kind(x, "get")) {
      const a = resolve(x[1]),
        k = scalar(x[2]);
      if (a?.type === "table") {
        return a.entries.get(k);
      }
      if (a?.type === "proto" && k === "name") {
        return cn(a.id.toUpperCase());
      }
      if (a?.type === "proto" && k === "description") {
        return cn(String(a.description));
      }
      if (a?.type === "proto" && k === "fields") {
        return a.fieldTable;
      }
      if (a?.type === "proto" && k === "prefs") {
        return a.prefs;
      }
      if (a?.type === "proto" && k === "dissector" && a.fn) {
        return { type: "function", fn: a.fn };
      }
    }
    return null;
  }
  function staticValue(x) {
    initStep();
    if (kind(x, "lit")) {
      return cn(lit(x));
    }
    if (kind(x, "fn")) {
      return staticFunction(x);
    }
    if (kind(x, "un")) {
      const a = staticValue(x[2]);
      if (x[1] === "#") {
        return cn(
          a.type === "table"
            ? seq(a).length
            : typeof a.value === "string"
              ? a.value.length
              : fail("Unsupported length")
        );
      }
      if (x[1] === "not") {
        return cn(!staticTruth(a));
      }
      if (x[1] === "-" && a.type === "const" && typeof a.value === "number") {
        return cn(-a.value);
      }
      fail("Unsupported static unary " + x[1]);
    }
    if (kind(x, "bin")) {
      const op = x[1],
        a = staticValue(x[2]);
      if (op === "and") {
        return staticTruth(a) ? staticValue(x[3]) : a;
      }
      if (op === "or") {
        return staticTruth(a) ? a : staticValue(x[3]);
      }
      const b = staticValue(x[3]);
      if (a.type !== "const" || b.type !== "const") {
        fail("Expected scalar operands");
      }
      const v = a.value,
        w = b.value;
      if (
        op === ".." &&
        ["number", "string"].includes(typeof v) &&
        ["number", "string"].includes(typeof w)
      ) {
        return cn(String(v) + String(w));
      }
      if (op === "==") {
        return cn(v === w);
      }
      if (op === "~=") {
        return cn(v !== w);
      }
      if (typeof v === typeof w && ["string", "number"].includes(typeof v)) {
        if (op === "<") {
          return cn(v < w);
        }
        if (op === ">") {
          return cn(v > w);
        }
        if (op === "<=") {
          return cn(v <= w);
        }
        if (op === ">=") {
          return cn(v >= w);
        }
      }
      if (typeof v === "number" && typeof w === "number") {
        const f = {
          "+": () => v + w,
          "-": () => v - w,
          "*": () => v * w,
          "/": () => v / w,
          "//": () => Math.floor(v / w),
          "%": () => v - Math.floor(v / w) * w,
        }[op];
        if (f) {
          const r = f();
          if (!Number.isFinite(r)) {
            fail("Invalid static arithmetic");
          }
          return cn(r);
        }
      }
      fail("Unsupported static operator " + op);
    }
    if (kind(x, "var") || kind(x, "get")) {
      const r = resolve(x);
      if (r) {
        return r;
      }
      if (kind(x, "var") && ["DESEGMENT_ONE_MORE_SEGMENT", "DESEGMENT_UNTIL_FIN"].includes(x[1])) {
        return cn(x[1] === "DESEGMENT_ONE_MORE_SEGMENT" ? 0x0fffffff : 0x0ffffffe);
      }
      if (kind(x, "get") && resolve(x[1])?.type === "table") {
        return cn(null);
      }
      fail("Unknown static variable " + path(x));
    }
    if (kind(x, "table")) {
      const d = { type: "table", entries: new Map() };
      for (const [k, v] of x[1]) {
        const key = scalar(k),
          val = declaration(v);
        if (!["number", "string"].includes(typeof key)) {
          fail("Unsupported static table key");
        }
        if (val.type !== "const" || val.value !== null) {
          d.entries.set(key, val);
        }
      }
      return d;
    }
    if (kind(x, "method") && ["lower", "upper"].includes(x[2]) && !x[3].length) {
      const value = scalar(x[1]);
      if (typeof value !== "string") {
        fail("Expected string");
      }
      return cn(
        x[2] === "lower"
          ? value.replace(/[A-Z]/g, (c) => c.toLowerCase())
          : value.replace(/[a-z]/g, (c) => c.toUpperCase())
      );
    }
    if (kind(x, "method") && x[2] === "format") {
      return cn(psPortFormat(scalar(x[1]), ...x[3].map(scalar)));
    }
    if (kind(x, "call")) {
      if (
        ["string.lower", "string.upper"].includes(path(x[1])) &&
        !vars.has("string") &&
        x[2].length === 1
      ) {
        const value = scalar(x[2][0]);
        if (typeof value !== "string") {
          fail("Expected string");
        }
        return cn(
          path(x[1]) === "string.lower"
            ? value.replace(/[A-Z]/g, (c) => c.toLowerCase())
            : value.replace(/[a-z]/g, (c) => c.toUpperCase())
        );
      }
      if (call(x, "string.format") && !vars.has("string")) {
        return cn(psPortFormat(...x[2].map(scalar)));
      }
      if (call(x, "require") && !vars.has("require")) {
        if (x[2].length !== 1 || !kind(x[2][0], "lit")) {
          fail("require needs a literal module name");
        }
        return loadModule(lit(x[2][0]));
      }
      const d = resolve(x[1]);
      if (d?.type === "function") {
        const fn = d.fn,
          args = x[2].map(declaration);
        if (fn[1].length !== args.length || fn[2].length !== 1 || fn[2][0][0] !== "return") {
          fail("Static helper requires a single return expression");
        }
        return staticHelper(d, args);
      }
      if (call(x, "tostring") && x[2].length === 1) {
        const v = scalar(x[2][0]);
        return cn(v === null ? "nil" : String(v));
      }
      if (call(x, "tonumber") && x[2].length === 1) {
        const v = scalar(x[2][0]);
        return cn(
          typeof v === "number"
            ? v
            : typeof v === "string" && v.trim() && Number.isFinite(Number(v))
              ? Number(v)
              : null
        );
      }
    }
    fail(
      "Unsupported static expression " +
        (kind(x, "call") ? path(x[1]) || "call" : kind(x, "method") ? x[2] : path(x) || x?.[0])
    );
  }
  function scoped(names, values, fn) {
    const saved = names.map((n) => [n, savedBinding(n)]);
    try {
      names.forEach((n, i) => defineLocal(n, values[i] ?? cn(null)));
      return fn();
    } finally {
      for (const [n, b] of saved) {
        restoreBinding(n, b);
      }
    }
  }
  let next = 0;
  const jsname = (name) => (name ? "lua_" + name + "_" + ++next : "l" + ++next);
  function declaration(x) {
    if (call(x, "Proto") || call(x, "Proto.new")) {
      if (x[2].length !== 2) {
        fail("Expected Proto(name, description)");
      }
      scalar(x[2][1]);
      const id = scalar(x[2][0]);
      if (typeof id !== "string" || !/^([a-z][a-z0-9_]{0,47})$/.test(id)) {
        fail("Protocol id must be lowercase JS API identifier");
      }
      if (protos.some((p) => p.id === id)) {
        fail("Duplicate protocol");
      }
      const p = {
        type: "proto",
        id,
        description: scalar(x[2][1]),
        fieldTable: { type: "table", entries: new Map() },
        expertTable: { type: "table", entries: new Map() },
        prefs: { type: "table", entries: new Map() },
        routes: [],
        fn: null,
        fields: [],
        bindings: new Map(),
      };
      protos.push(p);
      return p;
    }
    if (kind(x, "call") && path(x[1]).startsWith("ProtoField.")) {
      let t = path(x[1]).split(".")[1],
        a = x[2],
        f;
      if (t === "new") {
        if (a.length > 7) {
          fail("Extra field arguments");
        }
        const type = path(a[2]).split(".")[1]?.toLowerCase();
        t = type;
        a = [a[1], a[0], a[4], a[3], a[5], a[6]];
      }
      if (t === "framenum") {
        if (
          (a[2] && !(kind(a[2], "lit") && a[2][1] === null) && path(a[2]) !== "base.NONE") ||
          (a[3] &&
            !(kind(a[3], "lit") && a[3][1] === null) &&
            ![
              "frametype.NONE",
              "frametype.REQUEST",
              "frametype.RESPONSE",
              "frametype.ACK",
              "frametype.DUP_ACK",
            ].includes(path(a[3]))) ||
          (a[4] && scalar(a[4]) !== 0 && scalar(a[4]) !== null)
        ) {
          fail("Invalid ProtoField.framenum options");
        }
        t = "uint32";
        a = [a[0], a[1], a[2], null, null, a[5]];
      }
      if (!widths[t] && !["string", "stringz", "bool", "bytes"].includes(t)) {
        fail("Unsupported ProtoField type " + t);
      }
      const isText = ["string", "stringz"].includes(t),
        isBytes = t === "bytes";
      if ((isText || isBytes) && path(x[1]) !== "ProtoField.new") {
        if (a.length > 4) {
          fail("Extra string field arguments");
        }
        if (a[3]) {
          scalar(a[3]);
        }
        a = [a[0], a[1], a[2]];
      }
      const key = scalar(a[0]),
        desc = a[1] ? (scalar(a[1]) ?? key) : key;
      if (typeof key !== "string" || typeof desc !== "string") {
        fail("Static field name/description required");
      }
      if (
        a[2] &&
        !(kind(a[2], "lit") && a[2][1] === null) &&
        !["base.DEC", "base.HEX", "base.OCT", "base.NONE", "base.DEC_HEX", "base.HEX_DEC"].includes(
          path(a[2])
        ) &&
        !(isText && path(a[2]) === "base.ASCII") &&
        !(isBytes && ["base.DOT", "base.DASH", "base.COLON", "base.SPACE"].includes(path(a[2]))) &&
        !(t === "bool" && kind(a[2], "lit") && a[2][1] === 8)
      ) {
        fail("Unsupported ProtoField base " + (path(a[2]) || "expression") + " for " + key);
      }
      const mask = a[4] ? scalar(a[4]) : null;
      if (
        mask !== null &&
        (!Number.isInteger(mask) ||
          mask < 0 ||
          mask > 0xffffffff ||
          !(/^u?int/.test(t) || t === "bool"))
      ) {
        fail("Unsupported field mask");
      }
      if (wide(t) && mask) {
        fail("64-bit field masks require manual port");
      }
      let mapping = null;
      if (a[3] && !(kind(a[3], "lit") && a[3][1] === null)) {
        const d = declaration(a[3]);
        if (
          d.type !== "table" ||
          !(/^u?int/.test(t) || t === "bool") ||
          [...d.entries].some(
            ([k, v]) =>
              !Number.isSafeInteger(k) || v.type !== "const" || typeof v.value !== "string"
          )
        ) {
          fail("Unsupported value mapping");
        }
        mapping = [...d.entries].map(([k, v]) => [k, v.value]);
        if (
          t === "bool" &&
          (mapping.length !== 2 ||
            !mapping.some((x) => x[0] === 1) ||
            !mapping.some((x) => x[0] === 2))
        ) {
          fail("Expected boolean valuestring {trueLabel,falseLabel}");
        }
      }
      if (a[6] || a.length > 7) {
        fail("Extra field arguments");
      }
      if (a[5]) {
        scalar(a[5]);
      }
      f = { type: "field", kind: t, key, desc, mapping, mask };
      return f;
    }
    if (kind(x, "call") && ["Pref.string", "Pref.bool", "Pref.uint"].includes(path(x[1]))) {
      if (x[2].length !== 3) {
        fail("Expected preference label, default and description");
      }
      scalar(x[2][0]);
      const value = scalar(x[2][1]);
      scalar(x[2][2]);
      const t = path(x[1]);
      if (
        t === "Pref.string"
          ? typeof value !== "string"
          : t === "Pref.bool"
            ? typeof value !== "boolean"
            : !Number.isSafeInteger(value) || value < 0
      ) {
        fail("Invalid preference default");
      }
      return cn(value);
    }
    if (call(x, "ProtoExpert.new")) {
      if (
        x[2].length !== 4 ||
        !path(x[2][2]).startsWith("expert.group.") ||
        !path(x[2][3]).startsWith("expert.severity.")
      ) {
        fail("Unsupported expert declaration");
      }
      return {
        type: "expert",
        key: scalar(x[2][0]),
        desc: scalar(x[2][1]),
        group: path(x[2][2]).split(".").at(-1),
        severity: path(x[2][3]).split(".").at(-1),
      };
    }
    if (call(x, "Dissector.get")) {
      if (x[2].length !== 1) {
        fail("Expected one dissector name");
      }
      const id = scalar(x[2][0]),
        p = protos.find((p) => p.id === id);
      if (!p) {
        fail("Dissector.get: no locally declared Proto named " + id);
      }
      return { type: "dissector", proto: p };
    }
    if (call(x, "DissectorTable.get")) {
      if (x[2].length !== 1) {
        fail("Expected one table name");
      }
      const t = scalar(x[2][0]);
      if (!["udp.port", "tcp.port"].includes(t)) {
        fail("Only TCP/UDP port tables supported");
      }
      return { type: "route", transport: t.split(".")[0] };
    }
    return staticValue(x);
  }
  function assign(lhs, x) {
    if (kind(lhs, "var")) {
      setStatic(lhs[1], declaration(x));
      return;
    }
    if (!kind(lhs, "get")) {
      fail("Unsupported initialization assignment");
    }
    const parent = resolve(lhs[1]),
      k = scalar(lhs[2]);
    if (parent?.type === "proto" && k === "dissector") {
      const d = declaration(x);
      if (d.type !== "function") {
        fail("Proto.dissector must be a function");
      }
      if (parent.fn) {
        fail("Duplicate dissector");
      }
      parent.fn = d.fn;
      parent.fnClosure = d.closure;
      return;
    }
    if (parent?.type === "proto" && ["packetscope_framing", "packetscope_fragment"].includes(k)) {
      const d = declaration(x);
      if (d.type !== "function") {
        fail("Proto." + k + " must be a function");
      }
      if (parent[k]) {
        fail("Duplicate " + k);
      }
      parent[k] = d;
      return;
    }
    if (parent?.type === "proto" && k === "experts") {
      const t = declaration(x);
      if (t.type !== "table" || [...t.entries.values()].some((v) => v.type !== "expert")) {
        fail("Unsupported expert table");
      }
      parent.expertTable = t;
      return;
    }
    if (parent?.type === "proto" && k === "fields") {
      const t = declaration(x);
      if (t.type !== "table") {
        fail("Expected field table");
      }
      parent.fieldTable = t;
      return;
    }
    if (parent?.type === "table") {
      if (protos.some((p) => p.prefs === parent)) {
        top.push(
          warn(
            null,
            "Preference " +
              String(k) +
              " uses its Lua default; JS API v1 has no editable preference UI"
          )
        );
      }
      const v = declaration(x);
      if (v.type === "const" && v.value === null) {
        parent.entries.delete(k);
      } else {
        parent.entries.set(k, v);
      }
      return;
    }
    fail(
      "Unsupported initialization assignment " +
        (path(lhs) || "indexed target") +
        " (target " +
        (parent?.type ?? "not resolved") +
        ")"
    );
  }
  function initCall(x) {
    if (call(x, "print") && !vars.has("print")) {
      const a = x[2].map(scalar);
      top.push("psPrint(" + a.map(q).join(", ") + ");");
      return;
    }
    if (kind(x, "method") && x[2] === "add") {
      const d = declaration(x[1]);
      if (d.type !== "route" || x[3].length !== 2) {
        fail("Expected TCP/UDP DissectorTable:add(port, Proto or Dissector)");
      }
      const port = scalar(x[3][0]),
        target = declaration(x[3][1]),
        p = target.type === "dissector" ? target.proto : target;
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        fail("Invalid static TCP/UDP port: " + port);
      }
      if (p.type !== "proto") {
        fail(
          "DissectorTable:add expects a Proto or Dissector, not " +
            p.type +
            " (" +
            (path(x[3][1]) || "expression") +
            "). Assign a function to Proto.dissector and register the Proto."
        );
      }
      p.routes.push({ transport: d.transport, port });
      return;
    }
    if (call(x, "set_plugin_info")) {
      return;
    }
    if (call(x, "table.insert") || call(x, "table.sort")) {
      const a = x[2],
        d = declaration(a[0]),
        arr = seq(d);
      if (d.entries.size !== arr.length) {
        fail("Only dense initialization lists supported");
      }
      if (call(x, "table.insert")) {
        if (![2, 3].includes(a.length)) {
          fail("Invalid table.insert");
        }
        const i = a.length === 2 ? arr.length + 1 : scalar(a[1]);
        if (!Number.isInteger(i) || i < 1 || i > arr.length + 1) {
          fail("Invalid table.insert index");
        }
        arr.splice(i - 1, 0, declaration(a.at(-1)));
      } else {
        if (
          a.length !== 1 ||
          arr.some((v) => v.type !== "const" || !["string", "number"].includes(typeof v.value)) ||
          new Set(arr.map((v) => typeof v.value)).size > 1
        ) {
          fail("Unsupported static table.sort");
        }
        arr.sort((a, b) => (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
      }
      if (arr.length > 256) {
        fail("Static table limit");
      }
      d.entries.clear();
      arr.forEach((v, i) => d.entries.set(i + 1, v));
      return;
    }
    fail("Unsupported initialization call");
  }
  function initBlock(list, scope = true) {
    const saved = new Map();
    try {
      for (const s of list) {
        initStep();
        switch (s[0]) {
          case "local":
          case "localfn": {
            const n = s[1];
            if (scope && !saved.has(n)) {
              saved.set(n, savedBinding(n));
            }
            if (s[0] === "localfn") {
              defineLocal(n, cn(null));
              setStatic(n, declaration(s[2]));
            } else {
              defineLocal(n, declaration(s[2]));
            }
            break;
          }
          case "localmulti": {
            const values = s[2].map(declaration);
            for (let i = 0; i < s[1].length; i++) {
              const n = s[1][i];
              if (scope && !saved.has(n)) {
                saved.set(n, savedBinding(n));
              }
              defineLocal(n, values[i] ?? cn(null));
            }
            break;
          }
          case "set":
            assign(s[1], s[2]);
            break;
          case "setmulti": {
            if (
              s[1].some((x) => !kind(x, "var")) ||
              s[2].some((x) => kind(x, "call") || kind(x, "method"))
            ) {
              fail(
                "Unsupported initialization multiple assignment (table targets or multi-return calls)"
              );
            }
            const values = s[2].map(declaration);
            s[1].forEach((x, i) => setStatic(x[1], values[i] ?? cn(null)));
            break;
          }
          case "exec":
            initCall(s[1]);
            break;
          case "if": {
            const b = s[1].find(([c]) => staticTruth(declaration(c)));
            if (initBlock(b ? b[1] : s[2])) {
              return true;
            }
            break;
          }
          case "for": {
            const a = scalar(s[2]),
              b = scalar(s[3]),
              d = scalar(s[4]);
            if (
              ![a, b, d].every(Number.isSafeInteger) ||
              !d ||
              Math.abs(b - a) / Math.abs(d) > 256
            ) {
              fail("Static for limit");
            }
            for (let i = a; d > 0 ? i <= b : i >= b; i += d) {
              initStep();
              if (scoped([s[1]], [cn(i)], () => initBlock(s[5]))) {
                break;
              }
            }
            break;
          }
          case "pairs":
          case "ipairs": {
            const d = declaration(s[2]),
              entries = s[0] === "ipairs" ? seq(d).map((v, i) => [i + 1, v]) : [...d.entries];
            if (entries.length > 256) {
              fail("Static iterator limit");
            }
            for (const [k, v] of entries) {
              initStep();
              if (scoped(s[1], [cn(k), v], () => initBlock(s[3]))) {
                break;
              }
            }
            break;
          }
          case "while": {
            while (staticTruth(declaration(s[1]))) {
              initStep();
              if (initBlock(s[2])) {
                break;
              }
            }
            break;
          }
          case "break":
            if (!scope) {
              fail("Break outside loop");
            }
            return true;
          default:
            fail("Unsupported initialization statement " + s[0]);
        }
      }
      return false;
    } finally {
      for (const [n, b] of saved) {
        restoreBinding(n, b);
      }
    }
  }
  function loadModule(key) {
    if (typeof key !== "string" || !/^([A-Za-z_][\w]*)(\.[A-Za-z_][\w]*)*$/.test(key)) {
      fail("Invalid literal module name");
    }
    if (moduleCache.has(key)) {
      return moduleCache.get(key);
    }
    if (moduleLoading.has(key)) {
      fail("Cyclic require: " + key);
    }
    const file = moduleFiles.get(key);
    if (!file) {
      fail("Missing Lua module " + key + " — import as Lua module before converting the entry");
    }
    if (moduleLoading.size >= 16) {
      fail("Module depth limit");
    }
    moduleLoading.add(key);
    usedModules.set(file.name, file.code);
    const saved = vars,
      savedLocals = locals,
      savedGlobals = globals,
      before = protos.length;
    vars = new Map();
    locals = new Map();
    globals = new Map();
    try {
      const a = psLuaParse(file.code, file.name, true),
        last = a.at(-1);
      if (last?.[0] !== "return") {
        fail("Module must end with one explicit return");
      }
      for (const st of a.slice(0, -1)) {
        if (
          !["local", "localmulti", "localfn", "set"].includes(st[0]) &&
          !(st[0] === "exec" && call(st[1], "print") && !vars.has("print"))
        ) {
          fail("Module initialization statement requires review: " + st[0]);
        }
        if (st[0] === "set" && kind(st[1], "var") && !vars.has(st[1][1])) {
          fail("Module global assignment requires review");
        }
        initBlock([st], false);
      }
      const result = declaration(last[1]);
      if (result.type !== "table" || protos.length !== before) {
        fail("Only static table-export modules supported");
      }
      const closure = new Map([...vars].map(([k, v]) => [k, { type: "static", static: v }]));
      closure.set(moduleScope, true);
      const visited = new Set();
      function bind(d) {
        if (!d || visited.has(d)) {
          return;
        }
        visited.add(d);
        if (d.type === "function" && !d.closure) {
          d.closure = closure;
        } else if (d.type === "table") {
          for (const v of d.entries.values()) {
            bind(v);
          }
        }
      }
      for (const v of vars.values()) {
        bind(v);
      }
      bind(result);
      moduleCache.set(key, result);
      return result;
    } catch (e) {
      fail(file.name + ": " + e.message);
    } finally {
      vars = saved;
      locals = savedLocals;
      globals = savedGlobals;
      moduleLoading.delete(key);
    }
  }
  for (const st of ast) {
    try {
      initBlock([st], false);
    } catch (e) {
      top.push(issue(st, e.message));
    }
  }
  for (const p of protos) {
    try {
      if (!p.fn || !p.routes.length) {
        fail("Missing dissector or TCP/UDP route for " + p.id);
      }
      const transports = [...new Set(p.routes.map((r) => r.transport))],
        mixed = transports.length > 1;
      if (p.fn[1].length !== 3 || new Set(p.fn[1]).size !== 3) {
        fail("Expected three distinct dissector parameters");
      }
      if (!p.fieldTable.entries.size) {
        fail("No fields declared");
      }
      const names = new Set();
      for (const f of [...p.fieldTable.entries.values(), ...p.expertTable.entries.values()]) {
        if (!["field", "expert"].includes(f.type) || !f.key.startsWith(p.id + ".")) {
          fail("Field must use protocol prefix " + p.id + ".");
        }
        if (p.bindings.has(f)) {
          continue;
        }
        const n = f.key.slice(p.id.length + 1);
        if (
          !/^([a-zA-Z_][\w]*)(\.[a-zA-Z_][\w]*)*$/.test(n) ||
          ["status", "error"].includes(n) ||
          names.has(n)
        ) {
          fail("Invalid or duplicate field " + n);
        }
        names.add(n);
        const binding = { index: p.fields.length };
        p.bindings.set(f, binding);
        p.fields.push({ name: n, description: f.desc });
        if (f.mapping) {
          if (names.has(n + ".label")) {
            fail("Duplicate enum label");
          }
          names.add(n + ".label");
          binding.labelIndex = p.fields.length;
          p.fields.push({ name: n + ".label", description: f.desc + " label" });
          binding.mapName = jsname();
          top.push("const " + binding.mapName + " = new Map(" + q(f.mapping) + ");");
        }
      }
      if (p.fields.length > 256) {
        fail("Too many fields");
      }
      const transport = p.routes[0].transport;
      const dynamicFraming = p.packetscope_framing,
        dynamicFragment = p.packetscope_fragment,
        dynamic = !!(dynamicFraming || dynamicFragment);
      const staticFramed = transports.includes("tcp")
        ? psLuaTcpPduSpec(
            p.fn,
            (x) => capturedLookup(p.fn, x)?.fn,
            (x) => capturedLookup(p.fn, x)?.value,
            !capturedLookup(p.fn, ["var", "dissect_tcp_pdus"])
          )
        : null;
      if (
        dynamic &&
        (!dynamicFraming || mixed || !!dynamicFragment !== (transport === "udp") || staticFramed)
      ) {
        fail(
          "PacketExplorer framing requires a TCP-only framing function, or UDP-only framing + fragment functions; do not combine with dissect_tcp_pdus"
        );
      }
      const nativeDesegment = psLuaUsesDesegment(p.fn, (x) => capturedLookup(p.fn, x)?.fn);
      if (nativeDesegment && (mixed || transport !== "tcp" || dynamic || staticFramed)) {
        fail(
          "Native Wireshark desegment properties require a TCP-only direct dissector without other framing"
        );
      }
      const framed = dynamic || nativeDesegment ? { decoder: p.fn } : staticFramed;
      if (mixed && framed) {
        fail("Mixed UDP/TCP with a TCP-only wrapper requires manual split");
      }
      const framingName = dynamic ? jsname("framing") : null,
        fragmentName = dynamicFragment ? jsname("fragment") : null;
      const decoder = framed?.decoder ?? p.fn;
      const [buf, info, tree] = decoder[1];
      // Choose the actual DataView binding before emitting any expressions. The
      // source name is safe unless it collides with JS syntax or emitted symbols.
      const reservedBufferNames = new Set(
        "await break case catch class const continue debugger default delete do else enum export extends false finally for function if implements import in instanceof interface let new null package private protected public return static super switch this throw true try typeof var void while with yield arguments eval async of undefined Infinity NaN emit meta tree readText checkTextRange checkedOffset removeList insertList luaStrings String Number BigInt Math Set Map Array Object Error RangeError Uint8Array DataView ArrayBuffer RegExp JSON Function Boolean Symbol Promise Date globalThis".split(
          " "
        )
      );
      const chooseBufferName = (n) =>
        /^[A-Za-z_][A-Za-z0-9_]*$/.test(n) &&
        !reservedBufferNames.has(n) &&
        !/^(?:lua_|ps|l[0-9]+$)/.test(n)
          ? n
          : "view";
      let bufferName = chooseBufferName(buf),
        localNames = new Set([bufferName, "emit", "meta", "tree"]);
      const localName = (n) => {
        const safe = chooseBufferName(n) === n && !localNames.has(n);
        const id = safe ? n : jsname(n);
        localNames.add(id);
        return id;
      };
      const withLocalNames = (fn) => {
        const before = localNames;
        localNames = new Set(before);
        try {
          return fn();
        } finally {
          localNames = before;
        }
      };
      const scopedBlock = (list, e, depth) => withLocalNames(() => block(list, e, depth));
      const sourceIdentifiers = new Set(
        [source, ...modules.map((m) => m.code ?? "")].join("\n").match(/[A-Za-z_][A-Za-z0-9_]*/g) ??
          []
      );
      function loopTemp(n, role) {
        const candidate = n + "_" + role;
        if (
          chooseBufferName(candidate) === candidate &&
          !localNames.has(candidate) &&
          !sourceIdentifiers.has(candidate)
        ) {
          localNames.add(candidate);
          return candidate;
        }
        return jsname(candidate);
      }
      const unresolved = (name, d) => {
        if (d?.type === "unresolved") {
          const err = Error("Depends on unresolved Lua binding " + name + " (line " + d.line + ")");
          err.dependency = true;
          throw err;
        }
        return d;
      };
      const lookup = (x, e) => {
        const n = path(x);
        return unresolved(n, e.get(n));
      };
      const isBuffer = (d) => d?.type === "buf" || d?.type === "range";
      // The root DataView must remain immutable for message-relative byte offsets, even if a Lua formal is reassigned.
      const assigned = (node, name) =>
        Array.isArray(node) &&
        ((node[0] === "set" && kind(node[1], "var") && node[1][1] === name) ||
          (node[0] === "setmulti" && node[1].some((x) => kind(x, "var") && x[1] === name)) ||
          node.some((x) => Array.isArray(x) && assigned(x, name)));
      const decoderSetup = [],
        env = new Map(
          (decoder === p.fn
            ? p.fnClosure
            : staticFramed
              ? capturedLookup(p.fn, staticFramed.callback)?.closure
              : null) ??
            functionClosures.get(decoder) ??
            []
        );
      for (const [name, type, js] of [
        [buf, "buf", bufferName],
        [info, "info", "meta"],
        [tree, "tree", "tree"],
      ]) {
        if (assigned(decoder[2], name)) {
          const n = localName(name);
          decoderSetup.push("let " + n + " = " + js + ";");
          env.set(name, { type, js: n, local: true });
        } else {
          env.set(name, { type, js });
        }
      }
      if (transport === "tcp" && !framed && !mixed) {
        top.push(
          warn(
            null,
            "TCP segment mode preserved: no reassembly API is used by the source. Add native desegment properties or explicit framing only if complete reconstructed messages are required."
          )
        );
      }
      if (mixed) {
        top.push(
          warn(
            null,
            "Original mixed UDP/TCP decoder has no TCP reassembly wrapper; TCP is decoded per segment, matching the original Lua. Add framing separately if required."
          )
        );
      }
      const baseVar = (x) => (kind(x, "get") ? baseVar(x[1]) : kind(x, "var") ? x[1] : null);
      const staticResolve = (x, e) => {
        if (!x) {
          return null;
        }
        if (kind(x, "var")) {
          return e.has(x[1])
            ? (unresolved(x[1], e.get(x[1])).static ?? null)
            : runtimeGlobals(e).get(x[1]);
        }
        if (!kind(x, "get")) {
          return null;
        }
        const parent = staticResolve(x[1], e);
        if (!parent) {
          return null;
        }
        if (!kind(x[2], "lit")) {
          const k = staticResolve(x[2], e);
          if (k?.type !== "const") {
            return null;
          }
          return parent.type === "table" ? parent.entries.get(k.value) : null;
        }
        const k = lit(x[2]);
        return parent.type === "table"
          ? parent.entries.get(k)
          : parent.type === "proto" && k === "name"
            ? cn(parent.id.toUpperCase())
            : parent.type === "proto" && k === "description"
              ? cn(String(parent.description))
              : parent.type === "proto" && k === "fields"
                ? parent.fieldTable
                : parent.type === "proto" && k === "prefs"
                  ? parent.prefs
                  : null;
      };
      function dictionary(d) {
        if (dictionaryNames.has(d)) {
          return dictionaryNames.get(d);
        }
        if (
          !d.entries.size ||
          [...d.entries].some(
            ([k, v]) =>
              !["number", "string"].includes(typeof k) ||
              v.type !== "const" ||
              !["number", "string"].includes(typeof v.value)
          )
        ) {
          fail("Unsupported dictionary");
        }
        const types = new Set([...d.entries.values()].map((v) => typeof v.value));
        if (types.size !== 1) {
          fail("Mixed dictionary values");
        }
        const name = jsname(),
          type = [...types][0];
        top.push(
          "const " + name + " = new Map(" + q([...d.entries].map(([k, v]) => [k, v.value])) + ");"
        );
        const result = { name, type };
        dictionaryNames.set(d, result);
        return result;
      }
      const helperStack = new Set();
      function helper(d, args, e, multi = false) {
        return withLocalNames(() => helperImpl(d, args, e, multi));
      }
      function helperImpl(d, args, e, multi) {
        const fn = d.fn;
        if (helperStack.has(fn) || helperStack.size >= 16) {
          fail("Recursive helper requires manual port");
        }
        if (fn[1].length !== args.length) {
          fail("Helper argument count requires review");
        }
        const scope = new Map(d.closure ?? []),
          params = [],
          values = [],
          out = [];
        let resultType = null;
        for (let i = 0; i < args.length; i++) {
          const arg = args[i],
            name = fn[1][i],
            alias = e.get(path(arg));
          if (alias && ["buf", "range", "tree", "info"].includes(alias.type) && kind(arg, "var")) {
            if (assigned(fn[2], name)) {
              const id = localName(name);
              params.push(id);
              values.push(alias.js);
              scope.set(name, { ...alias, js: id, local: true });
            } else {
              scope.set(name, { ...alias, local: false });
            }
            continue;
          }
          const desc = staticResolve(arg, e);
          if (desc && ["field", "expert", "proto", "table"].includes(desc.type)) {
            scope.set(name, { type: "static", static: desc });
            continue;
          }
          const a = exp(arg, e),
            id = localName(name);
          params.push(id);
          values.push(a.js);
          scope.set(name, { ...a, js: id, local: true });
        }
        const pureStringChain = (x) =>
          (kind(x, "var") && x[1] === fn[1][0]) ||
          (kind(x, "method") &&
            ["gsub", "sub", "upper", "lower"].includes(x[2]) &&
            x[3].every((v) => kind(v, "lit")) &&
            pureStringChain(x[1]));
        if (
          !multi &&
          fn[1].length === 1 &&
          fn[2].length === 1 &&
          fn[2][0][0] === "return" &&
          values.length === 1 &&
          /^[A-Za-z_][A-Za-z_0-9]*$/.test(values[0]) &&
          pureStringChain(fn[2][0][1])
        ) {
          const sc = new Map(scope);
          for (const [n, d] of sc) {
            const i = params.indexOf(d.js);
            if (i >= 0) {
              sc.set(n, { ...d, js: values[i] });
            }
          }
          helperStack.add(fn);
          try {
            return exp(fn[2][0][1], sc);
          } finally {
            helperStack.delete(fn);
          }
        }
        function statements(list, sc) {
          const code = [];
          for (const st of list) {
            switch (st[0]) {
              case "local":
                code.push(block([st], sc));
                break;
              case "return":
              case "returnmulti": {
                const a = (st[0] === "returnmulti" ? st[1] : [st[1]]).map((x) => exp(x, sc));
                const types = multi ? a.map((x) => x.type) : a[0].type;
                if (resultType !== null && q(resultType) !== q(types)) {
                  fail("Mixed helper return types");
                }
                resultType = types;
                code.push(
                  "return " + (multi ? "[" + a.map((x) => x.js).join(", ") + "]" : a[0].js) + ";"
                );
                break;
              }
              case "if":
                code.push(
                  st[1]
                    .map(
                      ([c, b], i) =>
                        (i ? "else if" : "if") +
                        " (" +
                        condition(exp(c, sc)) +
                        ") { " +
                        withLocalNames(() => statements(b, new Map(sc))) +
                        " }"
                    )
                    .join(" ") +
                    (st[2].length
                      ? " else { " + withLocalNames(() => statements(st[2], new Map(sc))) + " }"
                      : "")
                );
                break;
              case "for":
              case "while":
              case "repeat":
              case "exec":
              case "set": {
                const prev = returnOverride;
                returnOverride = (ret, scope) => statements([ret], scope);
                try {
                  code.push(block([st], sc));
                } finally {
                  returnOverride = prev;
                }
                break;
              }
              default:
                fail("Unsupported helper statement " + st[0]);
            }
          }
          return code.join("\n") + "\n";
        }
        helperStack.add(fn);
        try {
          const body = statements(fn[2], scope);
          if (!resultType || !["return", "returnmulti"].includes(fn[2].at(-1)?.[0])) {
            fail("Helper needs explicit final return");
          }
          return {
            type: resultType,
            js: "((" + params.join(", ") + ") => { " + body + " })(" + values.join(", ") + ")",
          };
        } finally {
          helperStack.delete(fn);
        }
      }
      let stringLibUsed = false,
        dynamicPatternUsed = false,
        byteStringUsed = false,
        stringLimitUsed = false,
        replaceCountUsed = false;
      const patterns = new Map(),
        regexes = new Map();
      function staticScalar(x, e) {
        if (!x) {
          return undefined;
        }
        if (kind(x, "lit")) {
          return x[1];
        }
        if (kind(x, "un") && x[1] === "-" && kind(x[2], "lit") && typeof x[2][1] === "number") {
          return -x[2][1];
        }
        const d = staticResolve(x, e);
        return d?.type === "const" ? d.value : undefined;
      }
      function parsePattern(value, anchor = true) {
        return psLuaPatternParser(psPortByteString)(value, anchor);
      }
      function patternCode(value, anchor = true) {
        const key = q([value, anchor]);
        if (!patterns.has(key)) {
          const id = jsname("pattern");
          top.push(
            "const " + id + " = " + psPortPreparedPattern(parsePattern(value, anchor)) + ";"
          );
          patterns.set(key, id);
        }
        return patterns.get(key);
      }
      function regexCode(source) {
        if (!regexes.has(source)) {
          const id = jsname("regex");
          top.push("const " + id + " = /" + source + "/g;");
          regexes.set(source, id);
        }
        return regexes.get(source);
      }
      function byteCode(a) {
        if (a.byteSafe) {
          return "(" + a.js + ")";
        }
        byteStringUsed = true;
        return "psPortByteString(" + a.js + ")";
      }
      function limitCode(js) {
        stringLimitUsed = true;
        return "psPortStringLimit(" + js + ")";
      }

      const stringMethods = new Set([
        "format",
        "sub",
        "gsub",
        "match",
        "find",
        "len",
        "upper",
        "lower",
      ]);
      function stringCaptureTypes(x, e, anchor = true) {
        const value = staticScalar(x, e);
        if (typeof value !== "string") {
          fail("A static Lua pattern is required to infer capture types");
        }
        const p = parsePattern(value, anchor),
          types = Array(p.ncap).fill("string");
        for (const t of p.tokens) {
          if (t.kind === "pos") {
            types[t.k] = "number";
          }
        }
        return types;
      }
      function stringExpr(m, args, e, multi = false) {
        if (m === "format") {
          if (multi) {
            fail("string.format returns one value");
          }
          return formatExpr(args, e);
        }
        const a = args.map((x) => exp(x, e)),
          arity = {
            sub: [2, 3],
            gsub: [3, 4],
            match: [2, 3],
            find: [2, 3, 4],
            len: [1],
            upper: [1],
            lower: [1],
          }[m];
        if (!arity?.includes(a.length) || a[0]?.type !== "string") {
          fail("Invalid string." + m + " arguments");
        }
        const requireType = (i, types) => {
          if (a[i] && !types.includes(a[i].type)) {
            fail("Invalid string." + m + " argument " + (i + 1));
          }
        };
        if (m === "sub") {
          requireType(1, ["number"]);
          requireType(2, ["number"]);
        }
        if (["gsub", "match", "find"].includes(m)) {
          requireType(1, ["string"]);
          if (m === "gsub") {
            requireType(2, ["string", "number"]);
            requireType(3, ["number"]);
          } else {
            requireType(2, ["number"]);
            requireType(3, ["boolean"]);
          }
        }
        let types;
        if (m === "gsub") {
          types = ["string", "number"];
        }
        if (m === "match") {
          const caps = stringCaptureTypes(args[1], e);
          types = (caps.length ? caps : ["string"]).map((t) => t + "?");
        }
        if (m === "find") {
          const plain = args[3];
          const caps =
            plain && kind(plain, "lit") && lit(plain) === true
              ? []
              : stringCaptureTypes(args[1], e);
          types = ["number?", "number?", ...caps.map((t) => t + "?")];
        }
        const value = staticScalar(args[1], e),
          replacement = staticScalar(args[2], e);
        if (m === "len") {
          return { type: "number", js: byteCode(a[0]) + ".length" };
        }
        if (m === "upper" || m === "lower") {
          return {
            type: "string",
            byteSafe: true,
            js:
              byteCode(a[0]) +
              ".replace(/" +
              (m === "upper" ? "[a-z]" : "[A-Z]") +
              "/g, c => c.to" +
              (m === "upper" ? "Upper" : "Lower") +
              "Case())",
          };
        }
        if (
          m === "sub" &&
          Number.isSafeInteger(value) &&
          (a.length === 2 || Number.isSafeInteger(replacement))
        ) {
          const start = value < 0 ? value : Math.max(1, value) - 1,
            end =
              a.length === 2 || replacement === -1
                ? ""
                : ", " + (replacement < 0 ? replacement + 1 : replacement);
          return {
            type: "string",
            byteSafe: true,
            js: byteCode(a[0]) + ".slice(" + start + end + ")",
          };
        }
        if (
          m === "gsub" &&
          a.length === 3 &&
          typeof value === "string" &&
          typeof replacement === "string" &&
          !replacement.replace(/%%/g, "").includes("%")
        ) {
          const pat = parsePattern(value),
            rep = replacement.replace(/%%/g, "%");
          const literal =
            pat.tokens.length &&
            pat.tokens.every(
              (t) =>
                t.kind === "char" &&
                !t.quant &&
                psPortPatternRanges(t.test).length === 1 &&
                psPortPatternRanges(t.test)[0][0] === psPortPatternRanges(t.test)[0][1]
            ) &&
            !pat.anchored
              ? pat.tokens
                  .map((t) => String.fromCharCode(psPortPatternRanges(t.test)[0][0]))
                  .join("")
              : null;
          const re = literal === null ? psPortRegex(pat, "gsub") : null;
          const minMatch = pat.tokens.filter(
            (t) => t.kind === "char" && (!t.quant || t.quant === "+")
          ).length;
          if (
            (literal !== null || re !== null) &&
            rep.length <= 8192 &&
            (rep.length <= 16 || rep.length <= minMatch)
          ) {
            const pattern = literal !== null ? q(literal) : regexCode(re),
              input = byteCode(a[0]);
            if (multi) {
              replaceCountUsed = true;
              stringLimitUsed = true;
              return {
                type: types,
                js: "psPortReplaceCount(" + input + ", " + pattern + ", " + q(rep) + ")",
              };
            }
            const result =
              input + ".replaceAll(" + pattern + ", " + q(rep.replace(/\$/g, "$$$$")) + ")";
            return {
              type: "string",
              byteSafe: true,
              js: rep.length <= minMatch ? result : limitCode(result),
            };
          }
        }
        stringLibUsed = true;
        const operands = a.map((t) => t.js);
        if (["gsub", "match", "find"].includes(m)) {
          const plain = m === "find" && a.length === 4 ? staticScalar(args[3], e) : false;
          if (plain === true) {
            /* literal string search */
          } else if (
            typeof value === "string" &&
            (m !== "find" || a.length < 4 || plain === false)
          ) {
            operands[1] = patternCode(value);
          } else {
            dynamicPatternUsed = true;
          }
        }
        const js = "luaStrings." + m + "(" + operands.join(", ") + ")";
        if (multi) {
          if (!types) {
            fail("string." + m + " returns one value");
          }
          return { type: types, js };
        }
        return {
          type: types ? types[0] : m === "len" ? "number" : "string",
          js: types ? "(" + js + "[0] ?? null)" : js,
        };
      }
      function stringCall(x, e, multi = false) {
        if (
          kind(x, "call") &&
          path(x[1]).startsWith("string.") &&
          !e.has("string") &&
          !runtimeGlobals(e).has("string")
        ) {
          const m = path(x[1]).slice(7);
          if (stringMethods.has(m)) {
            return stringExpr(m, x[2], e, multi);
          }
        }
        if (kind(x, "method") && stringMethods.has(x[2])) {
          const recv = x[1];
          if (
            kind(recv, "var") &&
            ["buf", "range", "tree", "info"].includes(unresolved(recv[1], e.get(recv[1]))?.type)
          ) {
            return null;
          }
          // Direct TvbRange calls have their own string/len semantics; do not evaluate them as a scalar.
          if (isRangeNode(recv, e)) {
            return null;
          }
          return stringExpr(x[2], [recv, ...x[3]], e, multi);
        }
        return null;
      }
      // Keep a wrapped form for embedders; only unwrap a genuinely emitted binary expression.
      // A binding copied from an expression must NOT inherit its original expression text.
      const bare = (a) => (a.bare !== undefined && a.js === "(" + a.bare + ")" ? a.bare : a.js);
      const precedence = {
        "||": 1,
        "&&": 2,
        "===": 3,
        "!==": 3,
        "<": 4,
        ">": 4,
        "<=": 4,
        ">=": 4,
        "+": 5,
        "-": 5,
        "*": 6,
        "/": 6,
      };
      function binary(a, op, b, type) {
        const p = precedence[op];
        const operand = (v, right) =>
          v.bare !== undefined &&
          v.js === "(" + v.bare + ")" &&
          (v.prec > p || (v.prec === p && !right))
            ? v.bare
            : v.js;
        const code = operand(a, false) + " " + op + " " + operand(b, true);
        return { js: "(" + code + ")", bare: code, prec: p, type };
      }
      function hexExpr(value, args, e) {
        if (args.length > 2) {
          fail("ByteArray:tohex accepts lowercase and separator");
        }
        const lower = args[0] ? exp(args[0], e) : { type: "nil", js: "null" },
          separator = args[1] ? exp(args[1], e) : { type: "nil", js: "null" };
        if (!["string", "string?", "nil"].includes(separator.type)) {
          fail("ByteArray:tohex separator must be a string");
        }
        support.set(
          "psPortHex",
          'function psPortHex(view, lowercase = false, separator = "") {\n    if (separator === null) separator = "";\n    if (typeof separator !== "string" || separator.length > 16 || /[^\\x00-\\xff]/.test(separator) || view.byteLength * (2 + separator.length) > 8192) throw new RangeError("ByteArray hex limit");\n    const bytes = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);\n    let result = "";\n    for (let i = 0; i < bytes.length; i++) {\n        if (i) result += separator;\n        const hex = bytes[i].toString(16).padStart(2, "0");\n        result += lowercase ? hex : hex.toUpperCase();\n    }\n    return result;\n}'
        );
        return {
          type: "string",
          byteSafe: true,
          js:
            "psPortHex(" +
            value.js +
            (args.length ? ", " + truth(lower) : "") +
            (args.length > 1 ? ", " + separator.js : "") +
            ")",
        };
      }
      const exp = (x, e) => {
        if (kind(x, "call")) {
          if (isBuffer(lookup(x[1], e))) {
            return sliceExpr(range(x, e));
          }
          const d = staticResolve(x[1], e);
          if (d?.type === "function") {
            if (dynamic && d.fn === dynamicFraming.fn) {
              if (
                helperStack.has(d.fn) ||
                x[2].length !== 1 ||
                !kind(x[2][0], "var") ||
                !isBuffer(lookup(x[2][0], e))
              ) {
                fail("Framing helper requires one TVB and must not be recursive");
              }
              return {
                type: "number",
                js: framingName + "(" + lookup(x[2][0], e).js + ")",
              };
            }
            return helper(d, x[2], e);
          }
          const n = path(x[1]);
          if (e.has(baseVar(x[1]))) {
            fail(
              "Cannot call Lua local " +
                baseVar(x[1]) +
                " (" +
                unresolved(baseVar(x[1]), e.get(baseVar(x[1]))).type +
                ") as " +
                (n.includes(".") ? "a library function: " + n : "a function or TVB")
            );
          }
          if (runtimeGlobals(e).has(baseVar(x[1]))) {
            fail("Cannot call non-function Lua binding " + n);
          }
          const stringResult = stringCall(x, e);
          if (stringResult) {
            return stringResult;
          }
          if (["math.min", "math.max"].includes(n)) {
            const args = x[2].map((a) => exp(a, e));
            if (!args.length || args.some((a) => a.type !== "number")) {
              fail("Expected numeric " + n + " arguments");
            }
            return {
              type: "number",
              js: "Math." + n.slice(5) + "(" + args.map((a) => a.js).join(", ") + ")",
            };
          }
          if (["table.remove", "table.concat"].includes(n)) {
            const args = x[2],
              d = kind(args[0], "var") ? e.get(args[0][1]) : null;
            if (d?.type !== "list" || !["string", "number"].includes(d.element)) {
              fail("Expected typed packet-local list");
            }
            if (n === "table.remove") {
              if (![1, 2].includes(args.length)) {
                fail("Unsupported table.remove arguments");
              }
              const index = args[1] ? exp(args[1], e) : { type: "number", js: d.js + ".length" };
              if (index.type !== "number") {
                fail("Expected numeric list index");
              }
              listRead = true;
              return {
                type: d.element,
                js: "removeList(" + d.js + ", " + index.js + ")",
              };
            }
            if (![1, 2].includes(args.length)) {
              fail("Unsupported table.concat arguments");
            }
            const sep = args[1] ? exp(args[1], e) : { type: "string", js: '""' };
            if (sep.type !== "string") {
              fail("Expected string separator");
            }
            return { type: "string", js: d.js + ".join(" + sep.js + ")" };
          }
          if (n === "tostring" && x[2].length === 1) {
            const a = exp(x[2][0], e);
            if (a.type === "bytearray") {
              return hexExpr(a, [], e);
            }
            if (["number", "bigint", "string", "boolean", "nil"].includes(a.type)) {
              return {
                type: "string",
                js: a.type === "nil" ? '"nil"' : "String(" + a.js + ")",
              };
            }
          }
        }
        if (kind(x, "lit")) {
          const v = lit(x);
          return {
            js: typeof v === "bigint" ? String(v) + "n" : q(v),
            type: v === null ? "nil" : typeof v,
          };
        }
        if (kind(x, "var")) {
          const d = unresolved(x[1], e.get(x[1]));
          if (d) {
            if (d.static?.type === "const") {
              return exp(["lit", d.static.value], e);
            }
            if (
              [
                "number",
                "bigint",
                "string",
                "boolean",
                "nil",
                "number?",
                "string?",
                "tree",
                "buf",
                "range",
                "bytearray",
                "info",
              ].includes(d.type)
            ) {
              return d;
            }
            fail("Unsupported local " + x[1]);
          }
          const a = runtimeGlobals(e).get(x[1]);
          if (a?.type === "const") {
            return exp(["lit", a.value], e);
          }
          if (!a && ["DESEGMENT_ONE_MORE_SEGMENT", "DESEGMENT_UNTIL_FIN"].includes(x[1])) {
            return {
              type: "number",
              js: x[1] === "DESEGMENT_ONE_MORE_SEGMENT" ? "0x0fffffff" : "0x0ffffffe",
            };
          }
          fail("Unsupported variable " + x[1]);
        }
        if (kind(x, "method")) {
          if (["tohex", "toHex"].includes(x[2])) {
            const a = exp(x[1], e);
            if (a.type !== "bytearray") {
              fail("Expected ByteArray receiver for " + x[2]);
            }
            return hexExpr(a, x[3], e);
          }
          if (treeMethod(x[1], e)) {
            return { type: "tree", js: treeExpr(x, e) };
          }
          if (isRangeNode(x[1], e)) {
            const recv = x[1],
              m = x[2],
              d = kind(recv, "var") ? lookup(recv, e) : null;
            if (m === "tvb" && !x[3].length) {
              const v = d ?? exp(recv, e);
              return { ...v, type: "buf" };
            }
            if (m === "range") {
              return sliceExpr(range(["call", recv, x[3]], e));
            }
            if (m === "bytes") {
              const v = d ?? exp(recv, e);
              if (x[3].length) {
                if (v.type !== "buf" || x[3].length > 2) {
                  fail(
                    "TvbRange:bytes encoding is unsupported; Tvb:bytes accepts offset and length"
                  );
                }
                const args = x[3].map((arg, i) =>
                  kind(arg, "lit") && arg[1] === null ? ["lit", i === 0 ? 0 : -1] : arg
                );
                return {
                  ...sliceExpr(range(["call", recv, args], e)),
                  type: "bytearray",
                };
              }
              return { ...v, type: "bytearray" };
            }

            if (["len", "captured_len", "reported_len"].includes(m) && !x[3].length) {
              const v = d ?? exp(recv, e);
              return { js: v.js + ".byteLength", type: "number" };
            }
            if (m === "offset" && !x[3].length) {
              const v = d ?? exp(recv, e);
              return {
                js: "(" + v.js + ".byteOffset - " + bufferName + ".byteOffset)",
                type: "number",
              };
            }
            if (m === "reported_length_remaining" && x[3].length <= 1) {
              const pos = exp(x[3][0] ?? ["lit", 0], e),
                v = d ?? exp(recv, e);
              if (pos.type !== "number") {
                fail("Expected numeric TVB offset");
              }
              support.set(
                "psPortRemaining",
                'function psPortRemaining(view,pos) { if (!Number.isSafeInteger(pos)||pos<0||pos>view.byteLength) throw new RangeError("Invalid Lua TVB offset"); return view.byteLength-pos; }'
              );
              return {
                js: "psPortRemaining(" + v.js + ", " + pos.js + ")",
                type: "number",
              };
            }
            if (m === "raw" && x[3].length) {
              return {
                js: textRead(range(["call", recv, x[3]], e)),
                type: "string",
                byteSafe: true,
              };
            }
            if (x[3].length) {
              fail("Unsupported TvbRange method arguments: " + m);
            }
            const r = range(recv, e),
              le = m.startsWith("le_"),
              method = le ? m.slice(3) : m;
            if (["string", "stringz", "raw"].includes(m)) {
              return {
                js: textRead(r, m === "stringz"),
                type: "string",
                byteSafe: true,
              };
            }
            if (["uint", "int", "uint64", "int64", "float"].includes(method)) {
              return numericRange(method, r, le);
            }
            fail("Unsupported Tvb/TVbRange method " + m);
          }
          const recv = x[1],
            local = kind(recv, "var") ? lookup(recv, e) : null,
            byteReceiver =
              local?.type === "bytearray" || (kind(recv, "method") && recv[2] === "bytes");
          const a = byteReceiver ? exp(recv, e) : null;
          if (a?.type === "bytearray") {
            if (x[2] === "len" && !x[3].length) {
              return { js: a.js + ".byteLength", type: "number" };
            }
            if (x[2] === "raw" && x[3].length <= 2) {
              const args = x[3].map((n, i) =>
                kind(n, "lit") && n[1] === null
                  ? { type: "number", js: i ? " -1" : "0" }
                  : exp(n, e)
              );
              if (args.some((n) => n.type !== "number")) {
                fail("ByteArray:raw requires numeric offset/length");
              }
              stringRead = true;
              return {
                type: "string",
                byteSafe: true,
                js:
                  "readText(" +
                  a.js +
                  ", " +
                  (args[0]?.js ?? "0") +
                  ", " +
                  (args[1]?.js ?? "-1") +
                  ")",
              };
            }
            fail("Unsupported ByteArray method " + x[2]);
          }
          const stringResult = stringCall(x, e);
          if (stringResult) {
            return stringResult;
          }
          fail("Unsupported method " + x[2] + " on " + (a ?? exp(recv, e)).type);
        }

        if (kind(x, "get")) {
          const dk = desegmentKey(x, e);
          if (dk) {
            return { type: "number", js: "meta." + dk };
          }
          const ck = columnKey(x, e);
          if (ck) {
            columnUsed = true;
            return { type: "string", js: "meta.getColumn(" + q(ck) + ")" };
          }
          const fixed = staticResolve(x, e);
          if (fixed?.type === "const") {
            return exp(["lit", fixed.value], e);
          }
          if (
            lookup(x[1], e)?.type === "info" &&
            [
              "src_port",
              "dst_port",
              "number",
              "abs_ts",
              "src",
              "dst",
              "packetscope_stage",
            ].includes(lit(x[2]))
          ) {
            const key = lit(x[2]);
            return {
              js:
                "meta." +
                {
                  src_port: "srcPort",
                  dst_port: "dstPort",
                  number: "frame",
                  abs_ts: "timestamp",
                  src: "src",
                  dst: "dst",
                  packetscope_stage: "stage",
                }[key],
              type: ["src", "dst", "packetscope_stage"].includes(key) ? "string" : "number",
            };
          }
          const dict = staticResolve(x[1], e);
          if (dict?.type === "table") {
            const key = exp(x[2], e);
            if (!["number", "string"].includes(key.type)) {
              fail("Unsupported dictionary key");
            }
            const d = dictionary(dict);
            return {
              js: "(" + d.name + ".get(" + key.js + ") ?? null)",
              type: d.type + "?",
            };
          }
          const a = staticResolve(x, e);
          if (a?.type === "const") {
            return exp(["lit", a.value], e);
          }
          fail("Unsupported table access " + path(x));
        }
        if (kind(x, "un")) {
          if (x[1] === "#") {
            const local = kind(x[2], "var") ? e.get(x[2][1]) : null;
            if (local?.type === "list") {
              return { type: "number", js: local.js + ".length" };
            }
            const d = staticResolve(x[2], e);
            if (d?.type === "table") {
              return { js: String(seq(d).length), type: "number" };
            }
          }
          const a = exp(x[2], e);
          if (x[1] === "#" && (isBuffer(a) || a.type === "bytearray")) {
            return { js: a.js + ".byteLength", type: "number" };
          }
          if (x[1] === "#" && a.type === "string") {
            return { js: "(" + a.js + ").length", type: "number" };
          }
          if (x[1] === "-" && a.type === "number") {
            return { js: "(-" + a.js + ")", type: "number" };
          }
          if (x[1] === "not") {
            return { js: "(!" + truth(a) + ")", type: "boolean" };
          }
          fail("Unsupported unary operation " + x[1]);
        }
        if (kind(x, "bin")) {
          const op = x[1];
          if (["==", "~="].includes(op)) {
            const item =
              kind(x[2], "lit") && x[2][1] === null
                ? x[3]
                : kind(x[3], "lit") && x[3][1] === null
                  ? x[2]
                  : null;
            if (kind(item, "get")) {
              const tbl = staticResolve(item[1], e);
              if (tbl?.type === "table") {
                const key = exp(item[2], e);
                if (!["number", "string"].includes(key.type)) {
                  fail("Unsupported table key");
                }
                const keys = jsname();
                top.push("const " + keys + " = new Set(" + q([...tbl.entries.keys()]) + ");");
                return {
                  js: (op === "==" ? "!" : "") + keys + ".has(" + key.js + ")",
                  type: "boolean",
                };
              }
            }
          }
          const a = exp(x[2], e),
            b = exp(x[3], e);
          if (["+", "-", "*", "/"].includes(op) && a.type === "number" && b.type === "number") {
            return binary(a, op, b, "number");
          }
          if (op === "%" && a.type === "number" && b.type === "number") {
            support.set(
              "psPortModulo",
              'function psPortModulo(a,b) { if(b===0) throw new RangeError("Lua modulo by zero"); const r=a%b; return r===0?0:((r<0)!==(b<0)?r+b:r); }'
            );
            return {
              js: "psPortModulo(" + a.js + ", " + b.js + ")",
              type: "number",
            };
          }
          if (
            a.type === b.type &&
            ((["==", "~="].includes(op) &&
              ["number", "boolean", "string", "nil"].includes(a.type)) ||
              (["<", ">", "<=", ">="].includes(op) && ["number", "string"].includes(a.type)))
          ) {
            return binary(a, { "==": "===", "~=": "!==" }[op] || op, b, "boolean");
          }
          if (
            ["==", "~="].includes(op) &&
            ((a.type === "nil" && b.type.endsWith("?")) ||
              (b.type === "nil" && a.type.endsWith("?")))
          ) {
            return binary(a, op === "==" ? "===" : "!==", b, "boolean");
          }
          if (op === "or" && a.type === b.type + "?" && ["number", "string"].includes(b.type)) {
            return { js: "(" + a.js + " ?? " + b.js + ")", type: b.type };
          }
          if (
            op === ".." &&
            ["string", "number", "bigint"].includes(a.type) &&
            ["string", "number", "bigint"].includes(b.type)
          ) {
            return {
              js: "(String(" + a.js + ") + String(" + b.js + "))",
              type: "string",
            };
          }
          if (["and", "or"].includes(op) && a.type === "boolean" && b.type === "boolean") {
            return binary(a, op === "and" ? "&&" : "||", b, "boolean");
          }
          fail("Unsupported operator/type " + op);
        }
        fail("Unsupported expression " + x?.[0]);
      };
      const truth = (a) =>
        a.type === "boolean"
          ? a.js
          : a.type.endsWith("?")
            ? "(" + a.js + " !== null)"
            : a.type === "nil"
              ? "false"
              : "(void (" + a.js + "), true)";
      const condition = (a) => (a.type === "boolean" ? bare(a) : truth(a));
      function isRangeNode(x, e) {
        if (kind(x, "var")) {
          return isBuffer(lookup(x, e));
        }
        if (kind(x, "call")) {
          return isRangeNode(x[1], e);
        }
        if (kind(x, "method") && ["range", "tvb"].includes(x[2])) {
          return isRangeNode(x[1], e);
        }
        return false;
      }
      function spanFor(base, o, size, n, constant) {
        const absolute =
          base === bufferName
            ? o
            : "(" + base + ".byteOffset - " + bufferName + ".byteOffset + " + o + ")";
        return {
          base,
          o,
          n,
          size:
            base !== bufferName && size === "-1" ? "(" + base + ".byteLength - " + o + ")" : size,
          absolute,
          constant,
        };
      }
      function range(x, e) {
        if (kind(x, "var") && isBuffer(lookup(x, e))) {
          const d = lookup(x, e);
          return spanFor(d.js, "0", d.js + ".byteLength", d.width, true);
        }
        if (kind(x, "method") && ["range", "tvb"].includes(x[2]) && isRangeNode(x, e)) {
          const d = exp(x, e);
          return spanFor(d.js, "0", d.js + ".byteLength", d.width, true);
        }
        if (!kind(x, "call") || !isRangeNode(x[1], e) || x[2].length > 2) {
          fail("Expected a Tvb or TvbRange expression");
        }
        const recv = exp(x[1], e),
          o = exp(x[2][0] ?? ["lit", 0], e),
          raw = x[2][1],
          n = raw
            ? kind(raw, "lit")
              ? lit(raw)
              : kind(raw, "un") && raw[1] === "-" && kind(raw[2], "lit")
                ? -lit(raw[2])
                : staticResolve(raw, e)?.value
            : -1;
        if (o.type !== "number") {
          fail("Expected numeric offset");
        }
        const size = Number.isInteger(n)
          ? String(n)
          : exp(raw, e).type === "number"
            ? exp(raw, e).js
            : fail("Expected numeric length");
        if (Number.isInteger(n) && n < -1) {
          fail("Invalid range length");
        }
        return spanFor(
          recv.js,
          o.js,
          size,
          n,
          o.js === String(Number(o.js)) && Number.isSafeInteger(Number(o.js))
        );
      }
      function sliceExpr(r) {
        stringRead = true;
        support.set(
          "psPortSlice",
          "function psPortSlice(view,o,n) { n=checkTextRange(view,o,n); return new DataView(view.buffer,view.byteOffset+o,n); }"
        );
        return {
          type: "range",
          js: "psPortSlice(" + r.base + ", " + r.o + ", " + r.size + ")",
          width: Number.isInteger(r.n) && r.n >= 0 ? r.n : undefined,
        };
      }
      let listRead = false;
      let stringRead = false;
      function textRead(r, z = false) {
        stringRead = true;
        return "readText(" + r.base + ", " + r.o + ", " + r.size + (z ? ", true" : "") + ")";
      }
      let offsetCheck = false;
      function read(t, r, le) {
        if (!getters[t] || (Number.isInteger(r.n) && r.n >= 0 && widths[t] !== r.n)) {
          fail("Field/range width mismatch");
        }
        if (!Number.isInteger(r.n) || r.n < 0) {
          const v = sliceExpr(r);
          support.set(
            "psPortWidth",
            'function psPortWidth(view,n) { if(view.byteLength!==n) throw new RangeError("Field/range width mismatch"); return view; }'
          );
          return (
            "psPortWidth(" +
            v.js +
            ", " +
            widths[t] +
            ")." +
            getters[t] +
            "(0" +
            (widths[t] > 1 ? ", " + le : "") +
            ")"
          );
        }
        if (!r.constant) {
          offsetCheck = true;
        }
        return (
          r.base +
          "." +
          getters[t] +
          "(" +
          (r.constant ? r.o : "checkedOffset(" + r.o + ")") +
          (r.n > 1 ? ", " + le : "") +
          ")"
        );
      }
      function numericRange(m, r, le) {
        const isWide = m.endsWith("64"),
          signed = m.startsWith("int");
        if (m === "float" && [4, 8].includes(r.n)) {
          return {
            js: read(r.n === 4 ? "float" : "double", r, le),
            type: "number",
          };
        }
        if (!isWide && m !== "float" && [1, 2, 4].includes(r.n)) {
          return { js: read(m + r.n * 8, r, le), type: "number" };
        }
        if (isWide && r.n === 8) {
          return { js: read(m, r, le), type: "bigint" };
        }
        if (isWide && [1, 2, 4].includes(r.n)) {
          return {
            js: "BigInt(" + read(m.slice(0, -2) + r.n * 8, r, le) + ")",
            type: "bigint",
          };
        }
        const v = sliceExpr(r);
        support.set(
          "psPortNumber",
          'function psPortNumber(v,kind,le) { const n=v.byteLength; if(kind==="float"){if(n===4)return v.getFloat32(0,le);if(n===8)return v.getFloat64(0,le);throw new RangeError("Float width");} const wide=kind.endsWith("64"),signed=kind.startsWith("int");if(n<1||n>(wide?8:4))throw new RangeError("Integer width");if(wide){let x=0n;for(let i=0;i<n;i++)x=x*256n+BigInt(v.getUint8(le?n-1-i:i));return signed?BigInt.asIntN(n*8,x):x}let x=0;for(let i=0;i<n;i++)x=x*256+v.getUint8(le?n-1-i:i);return signed&&x>=2**(n*8-1)?x-2**(n*8):x; }'
        );
        return {
          js: "psPortNumber(" + v.js + ", " + q(m) + ", " + le + ")",
          type: isWide ? "bigint" : "number",
        };
      }
      function add(x, e, asExpr = false) {
        if (!kind(x, "method")) {
          fail("Expected tree:add");
        }
        if (!["add", "add_le"].includes(x[2])) {
          fail("Unsupported TreeItem method " + x[2]);
        }
        if (lookup(x[1], e)?.type !== "tree") {
          fail(
            "Expected TreeItem receiver for " +
              path(x[1]) +
              ":" +
              x[2] +
              " (found " +
              (lookup(x[1], e)?.type ?? "unresolved expression") +
              ")"
          );
        }
        const a = x[3],
          parent = lookup(x[1], e).js,
          f = staticResolve(a[0], e),
          binding = p.bindings.get(f);
        if (!binding && kind(a[0], "get")) {
          const tbl = staticResolve(a[0][1], e);
          if (
            tbl?.type === "table" &&
            tbl.entries.size &&
            tbl.entries.size <= 256 &&
            [...tbl.entries.values()].every((v) => p.bindings.has(v))
          ) {
            const key = exp(a[0][2], e);
            if (!["number", "string"].includes(key.type)) {
              fail("Unsupported field index");
            }
            const tmp = jsname();
            const cases = [...tbl.entries].map(([k, v]) => {
              const sc = new Map(e);
              sc.set(tmp, { type: "field", static: v });
              let body;
              try {
                body = asExpr
                  ? "return " +
                    add(["method", x[1], x[2], [["var", tmp], ...a.slice(1)]], sc, true) +
                    ";"
                  : add(["method", x[1], x[2], [["var", tmp], ...a.slice(1)]], sc) + " break;";
              } catch (err) {
                if (
                  !["Field/range width mismatch", "Explicit value type mismatch"].includes(
                    err.message
                  )
                ) {
                  throw err;
                }
                body = "throw new RangeError(" + q(err.message) + ");";
              }
              return "case " + q(k) + ": { " + body + " }";
            });
            const code =
              "switch (" +
              key.js +
              ") { " +
              cases.join(" ") +
              ' default: throw new RangeError("Unknown Lua field index"); }';
            return asExpr ? "(() => { " + code + " })()" : code;
          }
        }
        if (f?.type !== "field" || !binding) {
          fail("Expected registered ProtoField");
        }
        let value,
          raw = false;
        if (
          (a.length === 3 && ((kind(a[1], "lit") && a[1][1] === null) || isRangeNode(a[1], e))) ||
          (a.length === 2 && !isRangeNode(a[1], e))
        ) {
          const v = exp(a.at(-1), e);
          if (f.kind === "bytes") {
            if (v.type === "bytearray") {
              value = hexExpr(v, [["lit", true]], e).js;
            } else if (v.type === "string") {
              value = v.js;
            } else {
              fail("Explicit value type mismatch");
            }
          } else {
            if (
              wide(f.kind)
                ? !["bigint", "number"].includes(v.type)
                : v.type !==
                  (f.kind === "bool"
                    ? "boolean"
                    : ["string", "stringz"].includes(f.kind)
                      ? "string"
                      : "number")
            ) {
              fail("Explicit value type mismatch");
            }
            value = v.js;
          }
        } else if (a.length === 2) {
          const r = range(a[1], e);
          raw = true;
          value =
            f.kind === "bytes"
              ? hexExpr(sliceExpr(r), [["lit", true]], e).js
              : ["string", "stringz"].includes(f.kind)
                ? textRead(r, f.kind === "stringz")
                : read(f.kind === "bool" ? "uint" + r.n * 8 : f.kind, r, x[2] === "add_le");
        } else {
          fail("Unsupported tree:add overload");
        }
        if (f.kind === "bytes") {
          support.set(
            "psPortBytesField",
            'function psPortBytesField(value) { if(typeof value!=="string"||value.length>4096) throw new RangeError("Field string limit"); return value; }'
          );
          value = "psPortBytesField(" + value + ")";
        }
        if (raw && f.mask) {
          let m = f.mask >>> 0,
            shift = 0;
          while (!(m & 1)) {
            m >>>= 1;
            shift++;
          }
          value = "(((" + value + " & " + f.mask + ") >>> " + shift + "))";
          if (f.kind.startsWith("int")) {
            const bits = 32 - Math.clz32(m),
              z = jsname();
            value =
              "((" +
              z +
              ") => " +
              z +
              " >= " +
              2 ** (bits - 1) +
              " ? " +
              z +
              " - " +
              2 ** bits +
              " : " +
              z +
              ")(" +
              value +
              ")";
          }
        }
        if (raw && f.kind === "bool") {
          value = "(" + value + " !== 0)";
        }
        if (!raw && f.mask) {
          fail("Explicit masked value requires review");
        }
        const r = isRangeNode(a[1], e) ? range(a[1], e) : null;
        const span = r ? r.absolute + ", " + r.size : "-1, 0";
        const args = span + ", " + parent;
        let expr = "emit(" + binding.index + ", " + value + ", " + args + ")";
        if (f.mapping) {
          const z = jsname(),
            item = jsname();
          expr =
            "((" +
            z +
            ") => { const " +
            item +
            " = emit(" +
            binding.index +
            ", " +
            z +
            ", " +
            args +
            "); emit(" +
            binding.labelIndex +
            ", " +
            binding.mapName +
            ".get(" +
            (f.kind === "bool" ? "(" + z + " ? 1 : 2)" : wide(f.kind) ? "Number(" + z + ")" : z) +
            ') ?? "Unknown", -1, 0, undefined, false); return ' +
            item +
            "; })(" +
            value +
            ")";
        }
        return asExpr ? expr : expr + ";";
      }
      let columnUsed = false,
        formatUsed = false;
      const columnKey = (x, e) => {
        if (callbackCompiling || !kind(x, "get") || !kind(x[1], "get")) {
          return null;
        }
        const a = x[1],
          k = kind(x[2], "lit") ? x[2][1] : null;
        return lookup(a[1], e)?.type === "info" &&
          kind(a[2], "lit") &&
          ["cols", "columns"].includes(a[2][1]) &&
          ["protocol", "info"].includes(k)
          ? k
          : null;
      };
      const isColumn = (x, e) => columnKey(x, e) !== null;
      const desegmentKey = (x, e) =>
        nativeDesegment && kind(x, "get") && lookup(x[1], e)?.type === "info" && kind(x[2], "lit")
          ? ({
              desegment_len: "desegmentLen",
              desegment_offset: "desegmentOffset",
              can_desegment: "canDesegment",
              saved_can_desegment: "savedCanDesegment",
            }[x[2][1]] ?? null)
          : null;
      function columnValueExpr(x, e) {
        const a = exp(x, e);
        if (!["string", "number", "bigint", "boolean", "nil"].includes(a.type)) {
          fail("Column expression requires scalar");
        }
        return a.js;
      }
      function formatExpr(args, e) {
        const a = args.map((x) => exp(x, e));
        if (
          !a.length ||
          a[0].type !== "string" ||
          a.some((x) => !["string", "number", "bigint", "boolean", "nil"].includes(x.type))
        ) {
          fail("Unsupported format arguments");
        }
        formatUsed = true;
        return {
          type: "string",
          js: "psPortFormat(" + a.map((x) => x.js).join(", ") + ")",
        };
      }

      function treeMethod(x, e) {
        return (
          (kind(x, "var") && lookup(x, e)?.type === "tree") ||
          (kind(x, "method") && treeMethod(x[1], e))
        );
      }
      function treeExpr(x, e) {
        if (kind(x, "var") && lookup(x, e)?.type === "tree") {
          return lookup(x, e).js;
        }
        if (!kind(x, "method") || !treeMethod(x[1], e)) {
          fail("Expected TreeItem");
        }
        const m = x[2],
          a = x[3],
          parent = treeExpr(x[1], e);
        const textArg = (x) => {
          const t = exp(x, e);
          if (!["string", "number"].includes(t.type)) {
            fail("Expected TreeItem text");
          }
          return t.js;
        };
        if (["add", "add_le"].includes(m)) {
          const f = staticResolve(a[0], e);
          if (f === p && a.length === 1) {
            return parent + "?.addSubtree(" + q(p.description) + ")";
          }
          if (f === p && a.length === 2 && !isRangeNode(a[1], e)) {
            return parent + "?.addSubtree(" + textArg(a[1]) + ")";
          }
          if (f === p && [2, 3].includes(a.length)) {
            const r = range(a[1], e);
            stringRead = true;
            return (
              "(checkTextRange(" +
              r.base +
              ", " +
              r.o +
              ", " +
              r.size +
              "), " +
              parent +
              "?." +
              (nativeDesegment ? "addProtocol" : "addSubtree") +
              "(" +
              (a[2] ? textArg(a[2]) : q(p.description)) +
              ", " +
              r.absolute +
              ", " +
              r.size +
              "))"
            );
          }
          if ([1, 2].includes(a.length) && isRangeNode(a[0], e)) {
            const r = range(a[0], e);
            stringRead = true;
            return (
              "(checkTextRange(" +
              r.base +
              ", " +
              r.o +
              ", " +
              r.size +
              "), " +
              parent +
              "?.addSubtree(" +
              (a[1] ? textArg(a[1]) : '""') +
              ", " +
              r.absolute +
              ", " +
              r.size +
              "))"
            );
          }
          if (a.length === 1 && !f && safePresentation(a[0], e) && exp(a[0], e).type === "string") {
            return parent + "?.addSubtree(" + textArg(a[0]) + ")";
          }
          if (lookup(x[1], e)?.type !== "tree") {
            const id = jsname(),
              sc = new Map(e);
            sc.set(id, { type: "tree", js: id });
            return (
              "((" +
              id +
              ") => " +
              add(["method", ["var", id], m, a], sc, true) +
              ")(" +
              parent +
              ")"
            );
          }
          return add(x, e, true);
        }
        if (
          m === "add_proto_expert_info" &&
          lookup(x[1], e)?.type === "tree" &&
          staticResolve(a[0], e)?.type === "expert" &&
          a.length <= 2
        ) {
          const f = staticResolve(a[0], e),
            b = p.bindings.get(f);
          if (!b) {
            fail("Expected registered expert");
          }
          const value = a[1] ? exp(a[1], e) : { type: "string", js: q(f.desc) };
          if (value.type !== "string") {
            fail("Expert message requires string");
          }
          const v = jsname();
          return (
            "((" +
            v +
            ") => { emit(" +
            b.index +
            ", " +
            v +
            ", -1, 0, undefined, false); " +
            parent +
            "?.addExpertInfo(" +
            v +
            ", " +
            q(f.group ?? "") +
            ", " +
            q(f.severity ?? "") +
            ", " +
            b.index +
            "); return " +
            parent +
            "; })(" +
            value.js +
            ")"
          );
        }
        const methods = {
          set_generated: "setGenerated",
          set_hidden: "setHidden",
          set_text: "setText",
          append_text: "appendText",
          prepend_text: "prependText",
          set_len: "setLength",
        };
        if (!methods[m]) {
          fail("Unsupported TreeItem method " + m);
        }
        if (["set_generated", "set_hidden"].includes(m)) {
          if (a.length > 1 || a.some((x) => !["boolean", "nil"].includes(exp(x, e).type))) {
            fail("Expected optional boolean");
          }
        } else if (a.length !== 1) {
          fail("Tree display arguments require review");
        }
        return (
          "(" + parent + ")?." + methods[m] + "(" + a.map((x) => exp(x, e).js).join(", ") + ")"
        );
      }
      function presentation(x, e, s) {
        if (!kind(x, "method")) {
          return null;
        }
        const m = x[2];
        if (isColumn(x[1], e) && ["set", "append", "prepend", "clear"].includes(m)) {
          if (!(m === "clear" ? [0] : m === "set" ? [1] : [1, 2]).includes(x[3].length)) {
            fail("Column method argument count");
          }
          columnUsed = true;
          return (
            "meta." +
            m +
            "Column(" +
            q(columnKey(x[1], e)) +
            x[3].map((a) => ", " + columnValueExpr(a, e)).join("") +
            ");"
          );
        }
        if (treeMethod(x[1], e)) {
          if (
            ["add", "add_le"].includes(m) &&
            lookup(x[1], e)?.type === "tree" &&
            staticResolve(x[3][0], e)?.type === "field"
          ) {
            return add(x, e);
          }
          if (
            ["add", "add_le"].includes(m) &&
            lookup(x[1], e)?.type === "tree" &&
            kind(x[3][0], "get") &&
            staticResolve(x[3][0][1], e)?.type === "table" &&
            !staticResolve(x[3][0], e)
          ) {
            return add(x, e);
          }
          return treeExpr(x, e) + ";";
        }
        return null;
      }
      function safePresentation(x, e) {
        try {
          exp(x, e);
          return true;
        } catch {
          return false;
        }
      }
      function helperStatement(d, args, e) {
        return withLocalNames(() => helperStatementImpl(d, args, e));
      }
      function helperStatementImpl(d, args, e) {
        const fn = d.fn;
        if (helperStack.has(fn) || helperStack.size >= 16) {
          fail("Recursive helper requires manual port");
        }
        if (fn[1].length !== args.length) {
          fail("Helper argument count requires review");
        }
        const scope = new Map(d.closure ?? []),
          params = [],
          values = [];
        for (let i = 0; i < args.length; i++) {
          const arg = args[i],
            name = fn[1][i],
            alias = kind(arg, "var") ? lookup(arg, e) : null,
            desc = staticResolve(arg, e);
          if (alias && ["buf", "range", "tree", "info"].includes(alias.type)) {
            if (assigned(fn[2], name)) {
              const id = localName(name);
              params.push(id);
              values.push(alias.js);
              scope.set(name, { ...alias, js: id, local: true });
            } else {
              scope.set(name, { ...alias, local: false });
            }
            continue;
          }
          if (desc && ["field", "expert", "proto", "table"].includes(desc.type)) {
            scope.set(name, { type: "static", static: desc });
            continue;
          }
          const v = exp(arg, e),
            id = localName(name);
          params.push(id);
          values.push(v.js);
          scope.set(name, { ...v, js: id, local: true });
        }
        const prev = returnOverride;
        returnOverride = (ret) => {
          if (ret[0] !== "return" || !kind(ret[1], "lit") || ret[1][1] !== null) {
            fail("Ignored helper return value requires review");
          }
          return "return;";
        };
        helperStack.add(fn);
        try {
          return (
            "((" +
            params.join(", ") +
            ") => {\n" +
            block(fn[2], scope, 0) +
            "\n})(" +
            values.join(", ") +
            ");"
          );
        } finally {
          helperStack.delete(fn);
          returnOverride = prev;
        }
      }
      let translatedStatements = 0,
        returnOverride = null,
        callbackCompiling = false;
      function block(list, e, depth = 0) {
        const out = [];
        for (const s of list) {
          if (++translatedStatements > 8192) {
            fail("Generated code expansion limit");
          }
          let str;
          try {
            switch (s[0]) {
              case "localfn": {
                e.set(s[1], {
                  type: "function",
                  static: { type: "function", fn: s[2], closure: new Map(e) },
                });
                str = "// Local helper " + s[1] + " (specialized at call sites).";
                break;
              }
              case "localmulti": {
                const x = s[2][0];
                if (
                  s[2].length === 1 &&
                  kind(x, "method") &&
                  x[2] === "add_packet_field" &&
                  lookup(x[1], e)?.type === "tree" &&
                  s[1].length <= 3
                ) {
                  const a = x[3],
                    f = staticResolve(a[0], e),
                    b = p.bindings.get(f),
                    r = range(a[1], e),
                    enc = path(a[2]);
                  if (
                    !b ||
                    a.length !== 3 ||
                    !["ENC_BIG_ENDIAN", "ENC_LITTLE_ENDIAN"].includes(enc) ||
                    f.mask ||
                    f.mapping ||
                    !widths[f.kind]
                  ) {
                    fail("Unsupported add_packet_field");
                  }
                  const v = jsname(),
                    o = jsname(),
                    absolute =
                      r.base === bufferName
                        ? o
                        : "(" + r.base + ".byteOffset - " + bufferName + ".byteOffset + " + o + ")",
                    val = read(f.kind, { ...r, o, constant: false }, enc === "ENC_LITTLE_ENDIAN");
                  const item = localName(s[1][0]);
                  e.set(s[1][0], { type: "tree", js: item, local: true });
                  str =
                    "const " +
                    o +
                    " = " +
                    r.o +
                    ";\nconst " +
                    v +
                    " = " +
                    val +
                    "; const " +
                    item +
                    " = emit(" +
                    b.index +
                    ", " +
                    v +
                    ", " +
                    absolute +
                    ", " +
                    r.size +
                    ", " +
                    lookup(x[1], e).js +
                    ");";
                  if (s[1].length >= 2) {
                    const n = localName(s[1][1]);
                    e.set(s[1][1], {
                      type: wide(f.kind) ? "bigint" : "number",
                      js: n,
                      local: true,
                    });
                    str += "\nlet " + n + " = " + v + ";";
                  }
                  if (s[1].length >= 3) {
                    const n = localName(s[1][2]);
                    e.set(s[1][2], { type: "number", js: n, local: true });
                    str += "\nlet " + n + " = " + absolute + " + " + r.size + ";";
                  }
                  break;
                }
                const multiString =
                  s[2].length === 1 &&
                  !x.parenthesized &&
                  ((kind(x, "method") && ["gsub", "match", "find"].includes(x[2])) ||
                    (kind(x, "call") &&
                      ["string.gsub", "string.match", "string.find"].includes(path(x[1]))))
                    ? stringCall(x, e, true)
                    : null;
                if (multiString) {
                  const ids = s[1].map(localName);
                  s[1].forEach((n, i) =>
                    e.set(n, {
                      type: multiString.type[i] ?? "nil",
                      js: ids[i],
                      local: true,
                    })
                  );
                  str =
                    "let [" +
                    ids.map((n) => n + " = null").join(", ") +
                    "] = " +
                    multiString.js +
                    ";";
                  break;
                }
                const d = kind(x, "call") ? staticResolve(x[1], e) : null;
                if (s[2].length === 1 && d?.type === "function") {
                  const a = helper(d, x[2], e, true);
                  if (a.type.length !== s[1].length) {
                    fail("Helper return count requires review");
                  }
                  const ids = s[1].map(localName);
                  s[1].forEach((n, i) => e.set(n, { type: a.type[i], js: ids[i], local: true }));
                  str = "let [" + ids.join(", ") + "] = " + a.js + ";";
                  break;
                }
                if (
                  s[1].length !== s[2].length ||
                  s[2].some((x) => kind(x, "call") || kind(x, "method"))
                ) {
                  fail("Multiple return values require review");
                }
                const a = s[2].map((x) => exp(x, e)),
                  ids = s[1].map(localName);
                s[1].forEach((n, i) => e.set(n, { ...a[i], js: ids[i], local: true }));
                str = "let [" + ids.join(", ") + "] = [" + a.map((v) => v.js).join(", ") + "];";
                break;
              }
              case "setmulti": {
                if (
                  s[1].length !== s[2].length ||
                  s[2].some((x) => kind(x, "call") || kind(x, "method"))
                ) {
                  fail("Unsupported multiple assignment");
                }
                const targets = s[1].map((x) => kind(x, "var") && e.get(x[1])),
                  a = s[2].map((x) => exp(x, e));
                if (targets.some((d, i) => !d?.local || d.type !== a[i].type)) {
                  fail("Multiple assignment type mismatch");
                }
                for (const d of targets) {
                  if (isBuffer(d)) {
                    d.width = undefined;
                  }
                }
                str =
                  "[" +
                  targets.map((d) => d.js).join(", ") +
                  "] = [" +
                  a.map((v) => v.js).join(", ") +
                  "];";
                break;
              }
              case "pairs":
              case "ipairs": {
                const d = staticResolve(s[2], e);
                if (d?.type !== "table") {
                  fail("Only static pairs/ipairs tables supported");
                }
                const entries =
                  s[0] === "ipairs" ? seq(d).map((v, i) => [i + 1, v]) : [...d.entries];
                if (entries.length > 256) {
                  fail("Iterator size limit");
                }
                str =
                  "do {\n" +
                  entries
                    .map(([k, v]) => {
                      const sc = new Map(e);
                      s[1].forEach((n, i) =>
                        sc.set(n, {
                          type: "static",
                          static: i === 0 ? cn(k) : i === 1 ? v : cn(null),
                        })
                      );
                      return "{\n" + scopedBlock(s[3], sc, depth + 1) + "\n}";
                    })
                    .join("\n") +
                  "\n} while (false);";
                break;
              }
              case "genericfor": {
                const before = localNames;
                localNames = new Set(before);
                try {
                  const x = s[2][0];
                  let args;
                  if (s[2].length !== 1 || !s[1].length || s[1].length > 32) {
                    fail("Unsupported generic iterator");
                  }
                  if (kind(x, "method") && x[2] === "gmatch") {
                    args = [x[1], ...x[3]];
                  } else if (
                    call(x, "string.gmatch") &&
                    !e.has("string") &&
                    !runtimeGlobals(e).has("string")
                  ) {
                    args = x[2];
                  } else {
                    fail("Unsupported generic iterator");
                  }
                  if (![2, 3].includes(args.length)) {
                    fail("Unsupported gmatch arguments");
                  }
                  const a = args.map((x) => exp(x, e));
                  if (
                    a[0].type !== "string" ||
                    a[1].type !== "string" ||
                    (a[2] && a[2].type !== "number")
                  ) {
                    fail("Invalid gmatch argument type");
                  }
                  const pattern = kind(args[1], "lit")
                    ? lit(args[1])
                    : staticResolve(args[1], e)?.value;
                  if (
                    args.length === 2 &&
                    s[1].length === 1 &&
                    typeof pattern === "string" &&
                    pattern.startsWith("(.-)") &&
                    pattern.length === 5 &&
                    !"[%].*+-?^$()".includes(pattern[4])
                  ) {
                    const t = jsname(),
                      start = jsname(),
                      end = jsname(),
                      v = localName(s[1][0]),
                      sc = new Map(e);
                    sc.set(s[1][0], { type: "string", js: v, local: true });
                    str =
                      "for (let " +
                      t +
                      " = " +
                      a[0].js +
                      ", " +
                      start +
                      " = 0, " +
                      end +
                      "; (" +
                      end +
                      " = " +
                      t +
                      ".indexOf(" +
                      q(pattern[4]) +
                      ", " +
                      start +
                      ")) !== -1; " +
                      start +
                      " = " +
                      end +
                      " + 1) {\n    let " +
                      v +
                      " = " +
                      t +
                      ".slice(" +
                      start +
                      ", " +
                      end +
                      ");\n" +
                      block(s[3], sc, depth + 1) +
                      "\n}";
                    break;
                  }
                  const caps = stringCaptureTypes(args[1], e, false),
                    types = caps.length ? caps : ["string"],
                    ids = s[1].map(localName),
                    sc = new Map(e);
                  s[1].forEach((n, i) =>
                    sc.set(n, {
                      type: types[i] ?? "nil",
                      js: ids[i],
                      local: true,
                    })
                  );
                  const native =
                    args.length === 2 ? psPortRegex(parsePattern(pattern, false), "gmatch") : null;
                  let iterator, bindings;
                  if (native !== null) {
                    iterator = byteCode(a[0]) + ".matchAll(" + regexCode(native) + ")";
                    bindings = (caps.length ? ", " : "") + ids.map((n) => n + " = null").join(", ");
                  } else {
                    stringLibUsed = true;
                    iterator =
                      "luaStrings.gmatch(" +
                      [a[0].js, patternCode(pattern, false), ...a.slice(2).map((v) => v.js)].join(
                        ", "
                      ) +
                      ")";
                    bindings = ids.map((n) => n + " = null").join(", ");
                  }
                  str =
                    "for (let [" +
                    bindings +
                    "] of " +
                    iterator +
                    ") {\n" +
                    block(s[3], sc, depth + 1) +
                    "\n}";
                  break;
                } finally {
                  localNames = before;
                }
              }
              case "while":
              case "repeat": {
                const before = localNames;
                localNames = new Set(before);
                try {
                  const sc = new Map(e),
                    lim = jsname();
                  if (s[0] === "while") {
                    const c = condition(exp(s[1], sc));
                    str =
                      "{ let " +
                      lim +
                      " = 0; while (" +
                      c +
                      ") { if (++" +
                      lim +
                      ' > 65536) throw new RangeError("Lua loop limit");\n' +
                      block(s[2], sc, depth + 1) +
                      "\n} }";
                  } else {
                    const body = block(s[2], sc, depth + 1),
                      c = truth(exp(s[1], sc));
                    if ([...sc.keys()].some((k) => !e.has(k) || sc.get(k) !== e.get(k))) {
                      fail("Repeat with local declarations requires manual review");
                    }
                    str =
                      "{ let " +
                      lim +
                      " = 0; do { if (++" +
                      lim +
                      ' > 65536) throw new RangeError("Lua loop limit");\n' +
                      body +
                      "\n} while (!(" +
                      c +
                      ")); }";
                  }
                  break;
                } finally {
                  localNames = before;
                }
              }
              case "local": {
                const x = s[2];
                if (kind(x, "table")) {
                  const vals = x[1];
                  if (vals.some(([k], i) => !kind(k, "lit") || k[1] !== i + 1)) {
                    fail("Only dense packet-local list literals supported");
                  }
                  const a = vals.map(([, v]) => exp(v, e)),
                    types = new Set(a.map((v) => v.type));
                  if (types.size > 1 || a.some((v) => !["number", "string"].includes(v.type))) {
                    fail("Mixed/non-scalar list values");
                  }
                  const n = localName(s[1]);
                  e.set(s[1], {
                    type: "list",
                    js: n,
                    element: a[0]?.type ?? null,
                  });
                  str = "const " + n + " = [" + a.map((v) => v.js).join(", ") + "];";
                  break;
                }
                if (kind(x, "method") && treeMethod(x[1], e)) {
                  const n = localName(s[1]),
                    expr = treeExpr(x, e);
                  e.set(s[1], { type: "tree", js: n, local: true });
                  str = "let " + n + " = " + expr + ";";
                  break;
                }
                const a = exp(x, e),
                  n = localName(s[1]);
                e.set(s[1], { ...a, js: n, local: true });
                str = "let " + n + " = " + bare(a) + ";" + (n === s[1] ? "" : " // Lua: " + s[1]);
                break;
              }
              case "set": {
                if (
                  kind(s[1], "var") &&
                  kind(s[2], "fn") &&
                  e.get(s[1][1])?.local &&
                  e.get(s[1][1])?.type === "nil"
                ) {
                  e.set(s[1][1], {
                    type: "function",
                    static: { type: "function", fn: s[2], closure: new Map(e) },
                  });
                  str = "// Named local helper " + s[1][1] + " (specialized at call sites).";
                  break;
                }
                const dk = desegmentKey(s[1], e);
                if (dk) {
                  if (dk === "savedCanDesegment") {
                    fail("saved_can_desegment is read-only");
                  }
                  const v = exp(s[2], e);
                  if (v.type !== "number") {
                    fail("Desegment property requires a numeric value");
                  }
                  str = "meta." + dk + " = " + v.js + ";";
                  break;
                }
                if (isColumn(s[1], e)) {
                  columnUsed = true;
                  str =
                    "meta.setColumn(" +
                    q(columnKey(s[1], e)) +
                    ", " +
                    columnValueExpr(s[2], e) +
                    ");";
                  break;
                }
                const d = kind(s[1], "var") && e.get(s[1][1]);
                const a = exp(s[2], e);
                if (
                  !d?.local ||
                  (d.type !== a.type &&
                    !(isBuffer(d) && isBuffer(a)) &&
                    !(d.type === "tree" && a.type === "nil"))
                ) {
                  fail("Unsupported assignment or type change");
                }
                if (isBuffer(d)) {
                  d.width = undefined;
                }
                str = d.js + " = " + bare(a) + ";";
                break;
              }
              case "exec": {
                const x = s[1],
                  d = kind(x, "call") ? staticResolve(x[1], e) : null;
                if (call(x, "print") && !e.has("print") && !runtimeGlobals(e).has("print")) {
                  const a = x[2].map((n) => exp(n, e));
                  if (
                    a.some(
                      (n) =>
                        ![
                          "number",
                          "bigint",
                          "string",
                          "boolean",
                          "nil",
                          "number?",
                          "string?",
                          "buf",
                          "range",
                          "bytearray",
                        ].includes(n.type)
                    )
                  ) {
                    fail("Unsupported print argument type");
                  }
                  str =
                    "psPrint(" +
                    a
                      .map((n) =>
                        n.type === "bytearray"
                          ? '("ByteArray (" + ' + n.js + '.byteLength + " bytes)")'
                          : isBuffer(n)
                            ? '("Tvb (" + ' + n.js + '.byteLength + " bytes)")'
                            : n.js
                      )
                      .join(", ") +
                    ");";
                  break;
                }
                if (d?.type === "function") {
                  str = helperStatement(d, x[2], e);
                  break;
                }
                if (call(x, "table.insert") || call(x, "table.sort")) {
                  if (e.has("table") || runtimeGlobals(e).has("table")) {
                    fail("Shadowed table library");
                  }
                  const args = x[2],
                    d = kind(args[0], "var") ? e.get(args[0][1]) : null;
                  if (d?.type !== "list") {
                    fail("Expected packet-local list");
                  }
                  if (call(x, "table.insert")) {
                    if (![2, 3].includes(args.length)) {
                      fail("Unsupported table.insert arguments");
                    }
                    const a = exp(args.at(-1), e);
                    if (
                      !["string", "number"].includes(a.type) ||
                      (d.element && d.element !== a.type)
                    ) {
                      fail("Mixed/non-scalar list values");
                    }
                    d.element = a.type;
                    if (args.length === 2) {
                      str = d.js + ".push(" + a.js + ");";
                    } else {
                      const i = exp(args[1], e);
                      if (i.type !== "number") {
                        fail("Expected numeric insert index");
                      }
                      listRead = true;
                      str = "insertList(" + d.js + ", " + i.js + ", " + a.js + ");";
                    }
                    break;
                  }
                  if (!["string", "number"].includes(d.element) || ![1, 2].includes(args.length)) {
                    fail("Unsupported table.sort");
                  }
                  const a = jsname(),
                    b = jsname();
                  if (args.length === 1) {
                    str =
                      d.js +
                      ".sort((" +
                      a +
                      ", " +
                      b +
                      ") => " +
                      a +
                      " < " +
                      b +
                      " ? -1 : " +
                      a +
                      " > " +
                      b +
                      " ? 1 : 0);";
                    break;
                  }
                  const fn = args[1];
                  if (
                    !kind(fn, "fn") ||
                    fn[1].length !== 2 ||
                    fn[2].length !== 1 ||
                    fn[2][0][0] !== "return"
                  ) {
                    fail("Unsupported comparator");
                  }
                  const r = fn[2][0][1];
                  if (
                    !kind(r, "bin") ||
                    !["<", ">"].includes(r[1]) ||
                    !kind(r[2], "var") ||
                    !kind(r[3], "var") ||
                    r[2][1] !== fn[1][0] ||
                    r[3][1] !== fn[1][1]
                  ) {
                    fail("Only ascending/descending scalar comparators supported");
                  }
                  const op = r[1],
                    rev = op === "<" ? ">" : "<";
                  str =
                    d.js +
                    ".sort((" +
                    a +
                    ", " +
                    b +
                    ") => " +
                    a +
                    " " +
                    op +
                    " " +
                    b +
                    " ? -1 : " +
                    a +
                    " " +
                    rev +
                    " " +
                    b +
                    " ? 1 : 0);";
                  break;
                }
                str = presentation(x, e, s) ?? add(x, e);
                break;
              }
              case "return":
              case "returnmulti":
                if (returnOverride) {
                  str = returnOverride(s, e);
                  break;
                }
                if (s[0] === "returnmulti") {
                  fail("Multiple dissector return values require review");
                }
                if (nativeDesegment) {
                  const v = exp(s[1], e);
                  if (!["nil", "number"].includes(v.type)) {
                    fail("Native TCP dissector return requires nil or a byte count");
                  }
                  str = v.type === "nil" ? "return;" : "return " + v.js + ";";
                  break;
                }
                const v = exp(s[1], e);
                if (v.type === "nil") {
                  str = "return;";
                  break;
                }
                if (v.type !== "number") {
                  fail("Dissector return must be nil or a numeric byte count");
                }
                if (kind(s[1], "lit") && s[1][1] === 0) {
                  str = "return false; // Lua return 0: reject this payload";
                  break;
                }
                if (
                  kind(s[1], "method") &&
                  ["len", "captured_len", "reported_len"].includes(s[1][2]) &&
                  lookup(s[1][1], e)?.js === bufferName &&
                  !s[1][3].length
                ) {
                  str = "return " + bufferName + ".byteLength !== 0;";
                  break;
                }
                support.set(
                  "psPortConsumed",
                  'function psPortConsumed(n,given) { if(!Number.isSafeInteger(n)||n<0||n>given) throw new RangeError("Invalid dissector consumed-byte count"); return n!==0; }'
                );
                str = "return psPortConsumed(" + v.js + ", " + bufferName + ".byteLength);";
                break;
              case "if":
                str =
                  s[1]
                    .map(
                      ([c, b], i) =>
                        (i ? "else if" : "if") +
                        " (" +
                        condition(exp(c, e)) +
                        ") {\n" +
                        scopedBlock(b, new Map(e), depth) +
                        "\n}"
                    )
                    .join(" ") +
                  (s[2].length ? " else {\n" + scopedBlock(s[2], new Map(e), depth) + "\n}" : "");
                break;
              case "for": {
                const a = exp(s[2], e),
                  b = exp(s[3], e),
                  step = kind(s[4], "lit")
                    ? lit(s[4])
                    : kind(s[4], "un") && s[4][1] === "-" && kind(s[4][2], "lit")
                      ? -lit(s[4][2])
                      : staticResolve(s[4], e)?.value;
                if (
                  a.type !== "number" ||
                  b.type !== "number" ||
                  !Number.isSafeInteger(step) ||
                  step === 0
                ) {
                  fail("Numeric for requires fixed nonzero integer step");
                }
                const av = staticScalar(s[2], e),
                  bv = staticScalar(s[3], e),
                  fixedStart = Number.isSafeInteger(av),
                  fixedEnd = Number.isSafeInteger(bv),
                  setup = [];
                // A literal or unassigned numeric local is stable for the whole loop.
                // Deliberately conservative: any assignment in the source prevents this optimization.
                const stable = (x) =>
                  (kind(x, "lit") && typeof x[1] === "number") ||
                  (kind(x, "var") && e.get(x[1])?.type === "number" && !assigned(ast, x[1])) ||
                  (kind(x, "bin") && ["+", "-"].includes(x[1]) && stable(x[2]) && stable(x[3]));
                const directEnd = fixedEnd || (!usedModules.size && stable(s[3]));
                const first = fixedStart ? bare(a) : loopTemp(s[1], "start"),
                  last = directEnd ? bare(b) : loopTemp(s[1], "end");
                if (!fixedStart) {
                  setup.push("const " + first + " = " + bare(a) + ";");
                }
                if (!directEnd) {
                  setup.push("const " + last + " = " + bare(b) + ";");
                }
                if (!(fixedStart && fixedEnd && Math.abs(bv - av) / Math.abs(step) <= 65536)) {
                  support.set(
                    "psPortValidLoop",
                    "// Lua numeric for: evaluate bounds once and retain the migration loop limit.\nfunction psPortValidLoop(first, last, step) {\n    return Number.isSafeInteger(first) && Number.isSafeInteger(last)\n        && Math.abs(last - first) / Math.abs(step) <= 65536;\n}"
                  );
                  setup.push(
                    "if (!psPortValidLoop(" +
                      first +
                      ", " +
                      last +
                      ", " +
                      step +
                      ")) " +
                      (returnOverride ? 'throw new RangeError("Lua loop limit");' : "return false;")
                  );
                }
                const loop = withLocalNames(() => {
                  const n = localName(s[1]),
                    scope = new Map(e);
                  scope.set(s[1], { type: "number", js: n });
                  const update =
                    step === 1
                      ? n + "++"
                      : step === -1
                        ? n + "--"
                        : n + (step > 0 ? " += " : " -= ") + Math.abs(step);
                  return (
                    "for (let " +
                    n +
                    " = " +
                    first +
                    "; " +
                    n +
                    (step > 0 ? " <= " : " >= ") +
                    last +
                    "; " +
                    update +
                    ") {\n" +
                    block(s[5], scope, depth + 1) +
                    "\n}"
                  );
                });
                str = [...setup, loop].join("\n");
                break;
              }
              case "break":
                if (!depth) {
                  fail("Break outside loop");
                }
                str = "break;";
                break;
              default:
                fail("Unsupported statement " + s[0]);
            }
          } catch (err) {
            const names =
              s[0] === "local" || s[0] === "localfn" ? [s[1]] : s[0] === "localmulti" ? s[1] : [];
            for (const n of names) {
              e.set(n, { type: "unresolved", line: s.line || 1 });
            }
            str = err.dependency
              ? comment("Skipped Lua line " + (s.line || 1) + ": " + err.message)
              : issue(s, err.message);
          }
          out.push(
            str
              .split("\n")
              .map((l) => "    " + l)
              .join("\n")
          );
        }
        return out.join("\n");
      }
      function emitCallback(d, name, fragment) {
        const fn = d.fn,
          params = fn[1],
          argc = fragment ? 2 : 1;
        if (
          params.length !== argc ||
          new Set(params).size !== argc ||
          fn[2].at(-1)?.[0] !== "return"
        ) {
          fail(
            "Expected " +
              (fragment ? "fragment(TVB,pinfo)" : "framing(TVB)") +
              " with an explicit final return"
          );
        }
        const previousBuffer = bufferName,
          prev = returnOverride,
          previousNames = localNames;
        bufferName = chooseBufferName(params[0]);
        localNames = new Set([bufferName, "emit", "meta", "tree"]);
        const scope = new Map(d.closure ?? []),
          setup = [];
        for (const [n, type, js] of [
          [params[0], "buf", bufferName],
          ...(fragment ? [[params[1], "info", "meta"]] : []),
        ]) {
          if (assigned(fn[2], n)) {
            const id = localName(n);
            setup.push("    let " + id + " = " + js + ";");
            scope.set(n, { type, js: id, local: true });
          } else {
            scope.set(n, { type, js });
          }
        }
        returnOverride = (st, e) => {
          if (st[0] !== "return") {
            fail("Reassembly callback must return exactly one value");
          }
          const x = st[1];
          if (!fragment) {
            const v = exp(x, e);
            if (v.type !== "number") {
              fail("Framing callback must return a numeric length");
            }
            return "return " + v.js + ";";
          }
          if (kind(x, "lit") && x[1] === null) {
            return "return null;";
          }
          if (!kind(x, "table")) {
            fail("Fragment callback must return nil or a descriptor table literal");
          }
          const keys = new Set(),
            props = [];
          for (const [k, value] of x[1]) {
            const n = lit(k);
            if (!["id", "offset", "dataOffset"].includes(n) || keys.has(n)) {
              fail("Fragment descriptor requires unique id, offset and dataOffset keys");
            }
            keys.add(n);
            const v = exp(value, e);
            if (n === "id" ? !["number", "string"].includes(v.type) : v.type !== "number") {
              fail("Invalid fragment descriptor field " + n);
            }
            props.push(n + ": " + v.js);
          }
          if (keys.size !== 3) {
            fail("Fragment descriptor requires id, offset and dataOffset");
          }
          return "return { " + props.join(", ") + " };";
        };
        helperStack.add(fn);
        callbackCompiling = true;
        try {
          const code = block(fn[2], scope);
          return (
            "function " +
            name +
            "(" +
            bufferName +
            (fragment ? ", meta" : "") +
            ") {\n" +
            [...setup, code].join("\n") +
            "\n}"
          );
        } finally {
          helperStack.delete(fn);
          callbackCompiling = false;
          returnOverride = prev;
          bufferName = previousBuffer;
          localNames = previousNames;
        }
      }
      if (dynamic) {
        top.push(emitCallback(dynamicFraming, framingName, false));
        if (dynamicFragment) {
          top.push(emitCallback(dynamicFragment, fragmentName, true));
        }
      }
      const body = block(decoder[2], env);
      if (offsetCheck && dynamic) {
        support.set(
          "checkedOffset",
          'function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }'
        );
      }
      if (stringRead) {
        support.set(
          "readText",
          'function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }\nfunction readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }'
        );
      }
      for (const [used, fn] of [
        [formatUsed, psPortFormat],
        [byteStringUsed, psPortByteString],
        [stringLimitUsed, psPortStringLimit],
        [replaceCountUsed, psPortReplaceCount],
        [stringLibUsed, psLuaPatternMatcher],
        [stringLibUsed, psPortStrings],
        [dynamicPatternUsed, psLuaPatternParser],
      ]) {
        if (used) {
          support.set(fn.name, fn.toString());
        }
      }
      top.push(
        "register({\n    id: " +
          q(p.id) +
          (mixed
            ? ", transports: " +
              q(
                Object.fromEntries(
                  transports.map((t) => [
                    t,
                    [...new Set(p.routes.filter((r) => r.transport === t).map((r) => r.port))],
                  ])
                )
              )
            : ", transport: " +
              q(transport) +
              ", ports: " +
              q([...new Set(p.routes.map((r) => r.port))])) +
          ",\n    " +
          (transports.includes("udp") && !dynamic
            ? "workerSafe: true, // stateless decoder; review before enabling\n    "
            : "") +
          (nativeDesegment
            ? "desegment: true,\n    "
            : dynamic
              ? "framing: " +
                framingName +
                ",\n    " +
                (dynamicFragment ? "fragment: " + fragmentName + ",\n    " : "")
              : framed
                ? "framing: " + q(framed.framing) + ",\n    "
                : "") +
          (columnUsed ? "columns: true,\n    " : "") +
          "fields: " +
          q(p.fields) +
          ",\n    decode(" +
          bufferName +
          ", emit, meta, tree) {\n" +
          (stringLibUsed
            ? "        const luaStrings = psPortStrings(psLuaPatternMatcher" +
              (dynamicPatternUsed ? ", psLuaPatternParser" : "") +
              ");\n"
            : "") +
          (offsetCheck && !dynamic
            ? '        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }\n'
            : "") +
          (listRead
            ? '        function removeList(a,i) { if(!Number.isSafeInteger(i)||i<1||i>a.length) throw new RangeError("Invalid Lua list index"); return i===a.length?a.pop():a.splice(i-1,1)[0]; }\n        function insertList(a,i,v) { if(!Number.isSafeInteger(i)||i<1||i>a.length+1) throw new RangeError("Invalid Lua list index"); a.splice(i-1,0,v); }\n'
            : "") +
          (decoderSetup.length ? decoderSetup.map((l) => "        " + l).join("\n") + "\n" : "") +
          body
            .split("\n")
            .map((l) => "    " + l)
            .join("\n") +
          "\n    }\n});"
      );
    } catch (e) {
      top.push(issue(null, e.message));
    }
  }
  if (!protos.length) {
    top.push(issue(null, "No protocol declarations migrated"));
  }
  return finish([...support.values(), ...top].join("\n\n") + "\n");
}
