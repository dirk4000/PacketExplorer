// PacketExplorer bounded Lua subset, IR v1. No eval, Function, JS member lookup or host access.
function psLuaParse(source, name = "plugin", retainSource = false, sourceFile = false) {
  if (typeof source !== "string" || source.length > 131072) {
    throw Error(name + ": source limit (128 KiB)");
  }
  let i = 0,
    line = 1,
    tokens = [];
  const fail = (m) => {
    throw Error(name + ":" + line + ": " + m);
  };
  while (i < source.length) {
    const c = source[i];
    if (/\s/.test(c)) {
      if (c === "\n") {
        line++;
      }
      i++;
      continue;
    }
    if (source.startsWith("--", i)) {
      if (source.startsWith("--[[", i)) {
        let end = source.indexOf("]]", i + 4);
        if (end < 0) {
          fail("unterminated comment");
        }
        line += (source.slice(i, end + 2).match(/\n/g) || []).length;
        i = end + 2;
      } else {
        while (i < source.length && source[i] !== "\n") {
          i++;
        }
      }
      continue;
    }
    let m;
    const tokenStart = i;
    if (c === '"' || c === "'") {
      let v = "",
        closed = false;
      i++;
      while (i < source.length) {
        let d = source[i++];
        if (d === c) {
          closed = true;
          break;
        }
        if (d === "\n" || d === "\r") {
          fail("newline in string");
        }
        if (d === "\\") {
          d = source[i++];
          const esc = {
            n: "\n",
            r: "\r",
            t: "\t",
            "\\": "\\",
            '"': '"',
            "'": "'",
          };
          if (/[0-9]/.test(d)) {
            let q = d;
            while (q.length < 3 && /[0-9]/.test(source[i] ?? "")) {
              q += source[i++];
            }
            if (Number(q) > 255) {
              fail("invalid byte escape");
            }
            v += String.fromCharCode(Number(q));
            continue;
          }
          if (d === "x") {
            const q = source.slice(i, i + 2);
            if (!/^[0-9a-fA-F]{2}$/.test(q)) {
              fail("invalid hex escape");
            }
            i += 2;
            v += String.fromCharCode(parseInt(q, 16));
            continue;
          }
          if (!Object.hasOwn(esc, d)) {
            fail("unsupported string escape");
          }
          d = esc[d];
        }
        if (d.charCodeAt(0) > 127) {
          fail("non-ASCII Lua string not supported");
        }
        v += d;
      }
      if (!closed) {
        fail("unterminated string");
      }
      tokens.push({ k: "str", v, line });
    } else if (
      (m = source.slice(i).match(/^(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)/))
    ) {
      let raw = m[0];
      if (raw.endsWith(".") && source[i + raw.length] === ".") {
        raw = raw.slice(0, -1);
      }
      let v = Number(raw);
      if (/^0x/i.test(raw) || /^\d+$/.test(raw)) {
        const z = BigInt(raw);
        if (/^0x/i.test(raw) || z <= 9223372036854775807n) {
          const q = BigInt.asIntN(64, z);
          v = q >= -9007199254740991n && q <= 9007199254740991n ? Number(q) : q;
        } else {
          fail("numeric literal outside exact range");
        }
      } else if (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v))) {
        fail("numeric literal outside exact range");
      }
      tokens.push({ k: "num", v, line });
      i += raw.length;
    } else if ((m = source.slice(i).match(/^[A-Za-z_][A-Za-z_0-9]*/))) {
      tokens.push({ k: "id", v: m[0], line });
      i += m[0].length;
    } else {
      let op =
        ["==", "~=", "<=", ">=", "<<", ">>", "..", "//"].find((x) => source.startsWith(x, i)) || c;
      if (!"(){}[],;.:=+-*/%<>#&|~^".includes(c) && !["~="].includes(op)) {
        fail("unsupported token " + c);
      }
      tokens.push({ k: "op", v: op, line });
      i += op.length;
    }
    tokens.at(-1).start = tokenStart;
    tokens.at(-1).end = i;
    if (tokens.length > 12000) {
      fail("token limit");
    }
  }
  tokens.push({ k: "eof", v: "<eof>", line });
  let p = 0,
    depth = 0;
  const at = () => tokens[p],
    is = (v) => at().k !== "str" && at().v === v,
    err = (m) => {
      throw Error(name + ":" + at().line + ": " + m);
    },
    take = () => tokens[p++],
    eat = (v) => (is(v) ? (p++, true) : false),
    need = (v) => {
      if (!eat(v)) {
        err("expected " + v + ", got " + at().v);
      }
    },
    ident = () => {
      let t = take();
      if (
        t.k !== "id" ||
        [
          "local",
          "function",
          "if",
          "then",
          "else",
          "elseif",
          "end",
          "return",
          "true",
          "false",
          "nil",
          "and",
          "or",
          "not",
          "while",
          "for",
          "repeat",
          "until",
          "do",
          "break",
          "goto",
          "in",
        ].includes(t.v)
      ) {
        throw Error(name + ":" + t.line + ": expected identifier");
      }
      return t.v;
    };
  const guarded = (f) => {
    if (++depth > 80) {
      err("nesting limit");
    }
    try {
      return f();
    } finally {
      depth--;
    }
  };
  const prec = {
    or: 1,
    and: 2,
    "==": 3,
    "~=": 3,
    "<": 3,
    ">": 3,
    "<=": 3,
    ">=": 3,
    "|": 4,
    "~": 5,
    "&": 6,
    "<<": 7,
    ">>": 7,
    "..": 8,
    "+": 9,
    "-": 9,
    "*": 10,
    "/": 10,
    "//": 10,
    "%": 10,
    "^": 12,
  };
  function args() {
    need("(");
    let a = [];
    if (!eat(")")) {
      do {
        a.push(expr());
      } while (eat(","));
      need(")");
    }
    return a;
  }
  function expr(min = 1) {
    return guarded(() => {
      let a,
        t = at();
      if (eat("not") || eat("-") || eat("#") || eat("~")) {
        a = ["un", t.v, expr(11)];
      } else if (eat("function")) {
        a = func();
      } else if (eat("(")) {
        a = expr();
        a.parenthesized = true;
        need(")");
      } else if (eat("{")) {
        let entries = [],
          n = 1;
        while (!eat("}")) {
          let key;
          if (eat("[")) {
            key = expr();
            need("]");
            need("=");
          } else if (at().k === "id" && tokens[p + 1]?.v === "=") {
            key = ["lit", ident()];
            need("=");
          } else {
            key = ["lit", n++];
          }
          entries.push([key, expr()]);
          if (!eat(",") && !eat(";")) {
            need("}");
            break;
          }
        }
        a = ["table", entries];
      } else if (t.k === "str" || t.k === "num") {
        take();
        a = ["lit", t.v];
      } else if (eat("true")) {
        a = ["lit", true];
      } else if (eat("false")) {
        a = ["lit", false];
      } else if (eat("nil")) {
        a = ["lit", null];
      } else {
        a = ["var", ident()];
      }
      for (;;) {
        if (eat(".")) {
          a = ["get", a, ["lit", ident()]];
        } else if (eat("[")) {
          let k = expr();
          need("]");
          a = ["get", a, k];
        } else if (eat(":")) {
          const k = ident();
          a = ["method", a, k, args()];
        } else if (is("(")) {
          a = ["call", a, args()];
        } else {
          break;
        }
      }
      while (at().k !== "str" && Object.hasOwn(prec, at().v) && prec[at().v] >= min) {
        let op = take().v;
        a = ["bin", op, a, expr(prec[op] + (op === ".." || op === "^" ? 0 : 1))];
      }
      return a;
    });
  }
  function block(stops) {
    return guarded(() => {
      let list = [];
      while (!stops.some(is)) {
        if (eat(";")) {
          continue;
        }
        const start = at().line,
          startOffset = at().start;
        if (eat("local")) {
          if (eat("function")) {
            const n = ident();
            list.push(["localfn", n, func()]);
          } else {
            const n = ident();
            if (eat(",")) {
              const names = [n];
              do {
                names.push(ident());
              } while (eat(","));
              const values = [];
              if (eat("=")) {
                do {
                  values.push(expr());
                } while (eat(","));
              }
              list.push(["localmulti", names, values]);
            } else if (eat("=")) {
              const v = expr();
              if (eat(",")) {
                const values = [v];
                do {
                  values.push(expr());
                } while (eat(","));
                list.push(["localmulti", [n], values]);
              } else {
                list.push(["local", n, v]);
              }
            } else {
              list.push(["local", n, ["lit", null]]);
            }
          }
        } else if (eat("function")) {
          let lhs = ["var", ident()];
          while (eat(".")) {
            lhs = ["get", lhs, ["lit", ident()]];
          }
          list.push(["set", lhs, func()]);
        } else if (eat("if")) {
          let c = expr();
          need("then");
          let yes = block(["elseif", "else", "end"]);
          let branches = [[c, yes]];
          while (eat("elseif")) {
            c = expr();
            need("then");
            branches.push([c, block(["elseif", "else", "end"])]);
          }
          let no = eat("else") ? block(["end"]) : [];
          need("end");
          list.push(["if", branches, no]);
        } else if (eat("for")) {
          const n = ident();
          if (eat("=")) {
            const first = expr();
            need(",");
            const last = expr(),
              delta = eat(",") ? expr() : ["lit", 1];
            need("do");
            const body = block(["end"]);
            need("end");
            list.push(["for", n, first, last, delta, body]);
          } else {
            const names = [n];
            while (eat(",")) {
              names.push(ident());
            }
            need("in");
            if (is("ipairs") || is("pairs")) {
              const iterator = take().v;
              need("(");
              const source = expr();
              need(")");
              need("do");
              const body = block(["end"]);
              need("end");
              list.push([iterator, names, source, body]);
            } else {
              const sources = [];
              do {
                sources.push(expr());
              } while (eat(","));
              need("do");
              const body = block(["end"]);
              need("end");
              list.push(["genericfor", names, sources, body]);
            }
          }
        } else if (eat("while")) {
          const c = expr();
          need("do");
          const body = block(["end"]);
          need("end");
          list.push(["while", c, body]);
        } else if (eat("repeat")) {
          const body = block(["until"]);
          need("until");
          const c = expr();
          list.push(["repeat", c, body]);
        } else if (eat("break")) {
          list.push(["break"]);
        } else if (eat("return")) {
          let v = stops.some(is) || is(";") ? ["lit", null] : expr();
          if (eat(",")) {
            const values = [v];
            do {
              values.push(expr());
            } while (eat(","));
            list.push(["returnmulti", values]);
          } else {
            list.push(["return", v]);
          }
          eat(";");
          if (!stops.some(is)) {
            err("return must be last in block");
          }
        } else {
          let lhs = expr();
          if (eat(",")) {
            const names = [lhs];
            do {
              names.push(expr());
            } while (eat(","));
            if (names.some((x) => x[0] !== "var" && x[0] !== "get")) {
              err("invalid assignment target");
            }
            need("=");
            const values = [];
            do {
              values.push(expr());
            } while (eat(","));
            list.push(["setmulti", names, values]);
          } else if (eat("=")) {
            if (lhs[0] !== "var" && lhs[0] !== "get") {
              err("assignment requires local or table member");
            }
            const v = expr();
            if (eat(",")) {
              const values = [v];
              do {
                values.push(expr());
              } while (eat(","));
              list.push(["setmulti", [lhs], values]);
            } else {
              list.push(["set", lhs, v]);
            }
          } else if (["call", "method"].includes(lhs[0])) {
            list.push(["exec", lhs]);
          } else {
            err("unsupported statement");
          }
        }
        list.at(-1).line = start;
        if (retainSource) {
          list.at(-1).source = source.slice(startOffset, tokens[p - 1].end);
        }
        if (sourceFile) {
          list.at(-1).file = name;
        }
      }
      return list;
    });
  }
  function func() {
    need("(");
    let a = [];
    if (!eat(")")) {
      do {
        a.push(ident());
      } while (eat(","));
      need(")");
    }
    let b = block(["end"]);
    need("end");
    return ["fn", a, b];
  }
  const ast = block(["<eof>"]);
  const stack = [[ast, 0]];
  let nodes = 0;
  while (stack.length) {
    const [v, d] = stack.pop();
    if (++nodes > 24000 || d > 160) {
      throw Error(name + ": AST complexity limit");
    }
    for (const x of v) {
      if (Array.isArray(x)) {
        stack.push([x, d + 1]);
      }
    }
  }
  return ast;
}
// RC42: recognize the standard Wireshark TCP helper without running arbitrary length callbacks.
// A single direct call, a fixed length or unsigned fixed-offset length (+constant), and a named PDU callback.
function psLuaUsesDesegment(ast, resolveFn = null, seen = new Set()) {
  if (!Array.isArray(ast) || seen.has(ast)) {
    return false;
  }
  seen.add(ast);
  if (
    ast[0] === "get" &&
    ast[2]?.[0] === "lit" &&
    ["desegment_len", "desegment_offset"].includes(ast[2][1])
  ) {
    return true;
  }
  if (ast[0] === "call" && resolveFn) {
    let fn;
    try {
      fn = resolveFn(ast[1]);
    } catch {}
    if (fn && psLuaUsesDesegment(fn, resolveFn, seen)) {
      return true;
    }
  }
  return ast.some((x) => Array.isArray(x) && psLuaUsesDesegment(x, resolveFn, seen));
}
function psLuaTcpPduSpec(ast, resolveFn, resolveConst, allowHelper = true) {
  const isVar = (x, k) => x?.[0] === "var" && x[1] === k;
  const list = ast?.[2],
    stmt = list?.[0],
    x = stmt?.[0] === "exec" ? stmt[1] : null;
  if (!allowHelper || !x || x[0] !== "call" || !isVar(x[1], "dissect_tcp_pdus")) {
    return null;
  }
  const fail = (m) => {
      throw Error("dissect_tcp_pdus: " + m);
    },
    a = x[2],
    params = ast[1];
  if (
    list.length !== 1 ||
    params.length !== 3 ||
    params.includes("dissect_tcp_pdus") ||
    ![5, 6].includes(a.length) ||
    !isVar(a[0], params[0]) ||
    !isVar(a[1], params[2])
  ) {
    fail("expected a single direct wrapper call");
  }
  const constant = (e) => {
    const v = e?.[0] === "lit" ? e[1] : e?.[0] === "var" ? resolveConst(e) : undefined;
    return v;
  };
  const min = constant(a[2]);
  if (!Number.isInteger(min) || min < 1 || min > 65536) {
    fail("minimum header must be a static positive integer");
  }
  if (a.length === 6 && constant(a[5]) !== true) {
    fail("only enabled TCP desegmentation is supported");
  }
  if ([a[3], a[4]].some((x) => x?.[0] !== "var" || params.includes(x[1]))) {
    fail("expected external named callbacks");
  }
  const length = resolveFn(a[3]),
    decoder = resolveFn(a[4]);
  if (
    !length ||
    !decoder ||
    length[1].length !== 3 ||
    decoder[1].length !== 3 ||
    length[2].length !== 1 ||
    length[2][0][0] !== "return"
  ) {
    fail("expected named length and PDU callbacks, with a single length return");
  }
  // Do not guess captured/local constants in a callback with a different lexical environment.
  const lengthConst = (e) => (e?.[0] === "lit" ? e[1] : undefined);
  const e = length[2][0][1],
    fixed = lengthConst(e);
  let framing;
  if (Number.isSafeInteger(fixed) && fixed >= min && fixed <= 32 * 1024 * 1024) {
    framing = { type: "fixed", size: fixed };
  } else {
    let r = e,
      add = 0;
    if (e?.[0] === "bin" && e[1] === "+") {
      const left = lengthConst(e[2]),
        right = lengthConst(e[3]);
      if (Number.isSafeInteger(right)) {
        r = e[2];
        add = right;
      } else if (Number.isSafeInteger(left)) {
        r = e[3];
        add = left;
      } else {
        fail("length addition must be static");
      }
    }
    if (r?.[0] !== "method" || !["uint", "le_uint"].includes(r[2]) || r[3].length) {
      fail("expected unsigned length field or fixed length");
    }
    const b = r[1],
      off = b?.[2]?.[0],
      width = lengthConst(b?.[2]?.[1]),
      [tvb, , offset] = length[1];
    if (b?.[0] !== "call" || !isVar(b[1], tvb) || b[2].length !== 2 || ![1, 2, 4].includes(width)) {
      fail("expected tvb(offset + constant, width)");
    }
    let o = 0;
    if (!isVar(off, offset)) {
      if (
        off?.[0] !== "bin" ||
        off[1] !== "+" ||
        !isVar(off[2], offset) ||
        !Number.isInteger(lengthConst(off[3]))
      ) {
        fail("offset must be relative to PDU start");
      }
      o = lengthConst(off[3]);
    }
    if (o < 0 || o + width !== min) {
      fail("minimum header must end at the length field (other patterns require review)");
    }
    framing = {
      type: "length",
      offset: o,
      bits: width * 8,
      endian: r[2] === "le_uint" ? "le" : "be",
      add,
    };
  }
  return { framing, decoder, callback: a[4] };
}
function psLuaPatternParser(byteString) {
  function luaPattern(pattern, allowAnchor = true) {
    const p = byteString(pattern);
    if (p.length > 256) {
      throw Error("Lua pattern limit");
    }
    let i = 0,
      ncap = 0;
    const open = [];
    const tokens = [];
    let anchored = allowAnchor && p[0] === "^";
    if (anchored) {
      i++;
    }
    const classes = {
      a: (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122),
      c: (c) => c < 32 || c === 127,
      d: (c) => c >= 48 && c <= 57,
      g: (c) => c >= 33 && c <= 126,
      l: (c) => c >= 97 && c <= 122,
      p: (c) => c >= 33 && c <= 126 && !classes.a(c) && !classes.d(c),
      s: (c) => c === 32 || (c >= 9 && c <= 13),
      u: (c) => c >= 65 && c <= 90,
      w: (c) => classes.a(c) || classes.d(c),
      x: (c) => classes.d(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102),
      z: (c) => c === 0,
    };
    const cls = (k) => {
      const f = classes[k.toLowerCase()];
      return f ? (k === k.toLowerCase() ? f : (c) => !f(c)) : (c) => c === k.charCodeAt(0);
    };
    function set() {
      let neg = p[i] === "^";
      if (neg) {
        i++;
      }
      const tests = [];
      let first = true;
      while (i < p.length && (p[i] !== "]" || first)) {
        first = false;
        let a = p[i++];
        if (a === "%") {
          if (i === p.length) {
            throw Error("Malformed Lua pattern set");
          }
          tests.push(cls(p[i++]));
        } else if (p[i] === "-" && i + 1 < p.length && p[i + 1] !== "]") {
          i++;
          const b = p.charCodeAt(i++),
            lo = a.charCodeAt(0);
          tests.push((c) => c >= lo && c <= b);
        } else {
          tests.push((c) => c === a.charCodeAt(0));
        }
      }
      if (p[i++] !== "]") {
        throw Error("Malformed Lua pattern set");
      }
      return (c) => (neg ? !tests.some((f) => f(c)) : tests.some((f) => f(c)));
    }
    while (i < p.length) {
      let c = p[i++],
        t;
      if (c === "(") {
        if (++ncap > 32) {
          throw Error("Lua capture limit");
        }
        const k = ncap - 1;
        if (p[i] === ")") {
          i++;
          tokens.push({ kind: "pos", k });
        } else {
          open.push(k);
          tokens.push({ kind: "start", k });
        }
        continue;
      }
      if (c === ")") {
        if (!open.length) {
          throw Error("Invalid Lua capture");
        }
        tokens.push({ kind: "end", k: open.pop() });
        continue;
      }
      if (c === "$" && i === p.length) {
        tokens.push({ kind: "endstr" });
        continue;
      }
      if (c === "%") {
        if (i >= p.length) {
          throw Error("Malformed Lua pattern escape");
        }
        const k = p[i++];
        if (k === "b") {
          if (i + 2 > p.length) {
            throw Error("Malformed balanced pattern");
          }
          tokens.push({
            kind: "balance",
            a: p.charCodeAt(i++),
            b: p.charCodeAt(i++),
          });
          continue;
        }
        if (k === "f") {
          if (p[i++] !== "[") {
            throw Error("Missing frontier set");
          }
          tokens.push({ kind: "frontier", test: set() });
          continue;
        }
        if (/[1-9]/.test(k)) {
          const j = Number(k) - 1;
          if (j >= ncap || open.includes(j)) {
            throw Error("Invalid capture reference");
          }
          tokens.push({ kind: "ref", k: j });
          continue;
        }
        t = { kind: "char", test: cls(k) };
      } else if (c === "[") {
        t = { kind: "char", test: set() };
      } else if (c === ".") {
        t = { kind: "char", test: () => true };
      } else {
        t = { kind: "char", test: (x) => x === c.charCodeAt(0) };
      }
      if (i < p.length && "*+?-".includes(p[i])) {
        t.quant = p[i++];
      }
      tokens.push(t);
    }
    if (open.length) {
      throw Error("Unfinished Lua capture");
    }
    return { tokens, anchored, ncap };
  }
  return luaPattern;
}
function psLuaPatternMatcher(step) {
  function patternSearch(s, pat, start = 0, anchor = true) {
    const { tokens, anchored, ncap } = pat,
      n = s.length;
    if (start > n) {
      return null;
    }
    function match(t, j, caps) {
      step();
      if (t === tokens.length) {
        return { end: j, caps };
      }
      const z = tokens[t],
        next = (k = j, c = caps) => match(t + 1, k, c);
      switch (z.kind) {
        case "start":
        case "end":
        case "pos": {
          const c = caps.slice();
          c[z.k] =
            z.kind === "start" ? { start: j } : z.kind === "end" ? s.slice(c[z.k].start, j) : j + 1;
          return next(j, c);
        }
        case "endstr":
          return j === n ? next() : null;
        case "frontier":
          return !z.test(j === 0 ? 0 : s.charCodeAt(j - 1)) && z.test(j === n ? 0 : s.charCodeAt(j))
            ? next()
            : null;
        case "ref": {
          const v = caps[z.k];
          return typeof v === "string" && s.startsWith(v, j) ? next(j + v.length) : null;
        }
        case "balance": {
          if (s.charCodeAt(j) !== z.a) {
            return null;
          }
          let depth = 1;
          for (let k = j + 1; k < n; k++) {
            step();
            const b = s.charCodeAt(k);
            if (b === z.b) {
              if (--depth === 0) {
                return next(k + 1);
              }
            } else if (b === z.a) {
              depth++;
            }
          }
          return null;
        }
      }
      const test = (k) => k < n && z.test(s.charCodeAt(k));
      if (!z.quant) {
        return test(j) ? next(j + 1) : null;
      }
      if (z.quant === "?") {
        if (test(j)) {
          const r = next(j + 1);
          if (r) {
            return r;
          }
        }
        return next();
      }
      if (z.quant === "-") {
        for (let k = j; ; k++) {
          step();
          const r = next(k);
          if (r) {
            return r;
          }
          if (!test(k)) {
            return null;
          }
        }
      }
      let k = j;
      while (test(k)) {
        step();
        k++;
      }
      const min = j + (z.quant === "+" ? 1 : 0);
      for (; k >= min; k--) {
        const r = next(k);
        if (r) {
          return r;
        }
      }
      return null;
    }
    for (let j = start; j <= n; j++) {
      const r = match(0, j, Array(ncap));
      if (r) {
        return { start: j, ...r };
      }
      if (anchored && anchor) {
        break;
      }
    }
    return null;
  }
  return patternSearch;
}
function psLuaPatternEngine(byteString, step) {
  return {
    luaPattern: psLuaPatternParser(byteString),
    patternSearch: psLuaPatternMatcher(step),
  };
}
function psLuaExtractableName(name) {
  return (
    typeof name === "string" &&
    name.length <= 128 &&
    /^(?:frame\.(?:number|source_number|len|cap_len|time_epoch|interface_id|section_number|link_type|capture_id)|trdp(?:\.(?:comid|sequence|dataset_length|version|msgtype|md(?:\.(?:reply_status|session_id|reply_timeout_us|src_uri|dst_uri))?))?|(?:eth|vlan|ip|ipv6|tcp|udp)(?:\.[A-Za-z0-9_]+)*)$/.test(
      name
    ) &&
    (name.startsWith("frame.") ||
      !/\.(?:analysis|reassembl\w*|time_\w+|payload|checksum\.status)(?:\.|$)/.test(name))
  );
}
function psLuaFieldScalar(v) {
  return (
    typeof v === "boolean" ||
    (typeof v === "string" && v.length <= 4096) ||
    (typeof v === "number" && Number.isFinite(v))
  );
}
function psLuaFieldInputs(keys, packet) {
  if (!keys?.length || !packet?.f) {
    return undefined;
  }
  const out = Object.create(null);
  for (const k of keys) {
    if (
      !psLuaExtractableName(k) ||
      (/^trdp(?:\.|$)/.test(k) && (!packet.f.trdp || !["TRDP", "TRDP MD"].includes(packet.proto)))
    ) {
      continue;
    }
    const v = packet.f[k];
    if (Array.isArray(v)) {
      const values = v.slice(0, 256).filter(psLuaFieldScalar);
      if (values.length) {
        out[k] = values;
      }
    } else if (psLuaFieldScalar(v)) {
      out[k] = v;
    }
  }
  return out;
}
function psCollectPluginEvents(stage, reconstructed, probe) {
  return (
    !probe &&
    ((stage ?? "packet") === "packet" ||
      (reconstructed === true && ["pdu", "message", "datagram"].includes(stage)))
  );
}
// Analyze assignments without executing source. A global is distinct from a
// lexical local, even when it first appears inside a nested callback or branch.
function psLuaImplicitGlobals(ast, file) {
  const names = new Set(),
    warnings = [],
    seen = new Set();
  const walk = (list, outer) => {
    const scope = new Set(outer),
      ex = (x) => {
        if (!Array.isArray(x)) {
          return;
        }
        if (x[0] === "fn") {
          walk(x[2], new Set([...scope, ...x[1]]));
          return;
        }
        for (const a of x) {
          if (Array.isArray(a)) {
            ex(a);
          }
        }
      },
      assign = (lhs, s) => {
        if (lhs[0] === "var" && !scope.has(lhs[1])) {
          const name = lhs[1];
          names.add(name);
          const key = name + ":" + s.line;
          if (warnings.length < 256 && !seen.has(key)) {
            seen.add(key);
            warnings.push({
              file,
              line: s.line ?? 1,
              name,
              message:
                'Implicit global "' +
                name +
                '" (missing local declaration). Compiled IR isolates globals per file; packet-time scratch values reset for each packet. Use Wasmoon for persistent state.',
            });
          }
        } else {
          ex(lhs);
        }
      };
    for (const s of list) {
      switch (s[0]) {
        case "localfn":
          scope.add(s[1]);
          ex(s[2]);
          break;
        case "local":
          ex(s[2]);
          scope.add(s[1]);
          break;
        case "localmulti":
          s[2].forEach(ex);
          s[1].forEach((n) => scope.add(n));
          break;
        case "set":
          assign(s[1], s);
          ex(s[2]);
          break;
        case "setmulti":
          s[1].forEach((x) => assign(x, s));
          s[2].forEach(ex);
          break;
        case "if":
          for (const [cond, body] of s[1]) {
            ex(cond);
            walk(body, scope);
          }
          walk(s[2], scope);
          break;
        case "for":
          ex(s[2]);
          ex(s[3]);
          ex(s[4]);
          walk(s[5], new Set([...scope, s[1]]));
          break;
        case "ipairs":
        case "pairs":
        case "genericfor":
          ex(s[2]);
          walk(s[3], new Set([...scope, ...s[1]]));
          break;
        case "while":
          ex(s[1]);
          walk(s[2], scope);
          break;
        case "repeat": {
          const inner = walk(s[2], scope);
          exWith(s[1], inner);
          break;
        }
        default:
          for (const x of s.slice(1)) {
            ex(x);
          }
      }
    }
    return scope;
    function exWith(x, lexical) {
      if (!Array.isArray(x)) {
        return;
      }
      if (x[0] === "fn") {
        walk(x[2], new Set([...lexical, ...x[1]]));
        return;
      }
      for (const a of x) {
        if (Array.isArray(a)) {
          exWith(a, lexical);
        }
      }
    }
  };
  walk(ast, new Set());
  return { names, warnings };
}
function psLuaCompile(entries, options = {}) {
  function luaExpertAdd(list, protocol, key, message, group, severity) {
    if (!list || list.length >= 16) {
      return;
    }
    const e = {
      protocol: String(protocol ?? "").slice(0, 128),
      key: String(key ?? "").slice(0, 128),
      message: String(message ?? "").slice(0, 512),
      group:
        String(group ?? "")
          .toUpperCase()
          .slice(0, 64) || "UNSPECIFIED",
      severity:
        String(severity ?? "")
          .toUpperCase()
          .slice(0, 32) || "UNSPECIFIED",
    };
    if (e.severity === "WARNING") {
      e.severity = "WARN";
    }
    if (
      !list.some(
        (x) =>
          x.protocol === e.protocol &&
          x.key === e.key &&
          x.message === e.message &&
          x.group === e.group &&
          x.severity === e.severity
      )
    ) {
      list.push(e);
    }
  }
  const packetBudget = options.packetBudget ?? 4096;
  if (![4096, 32768, 131072, 262144].includes(packetBudget)) {
    throw Error("Invalid Lua IR packet budget");
  }
  const fnMeta = new WeakMap(),
    debugTrace = options.debugTrace;
  // Instrument only the isolated debug compilation. Each invocation has its
  // own site, even when recursive or nested inside the same source statement.
  const debugFrames = debugTrace ? [] : null;
  function tracedBody(body, name) {
    return (local) => {
      if (phase !== "packet") {
        return body(local);
      }
      debugFrames.push({ name, site: null });
      try {
        return body(local);
      } finally {
        debugFrames.pop();
      }
    };
  }
  function debugName(target) {
    if (typeof target === "string") {
      return target;
    }
    if (target?.[0] === "var") {
      return target[1];
    }
    if (target?.[0] === "get" && target[2]?.[0] === "lit") {
      return debugName(target[1]) + "." + target[2][1];
    }
    return "<anonymous>";
  }
  const optimize = options.optimize !== false,
    optimization = { rangeFieldSites: 0, rangeReadSites: 0, constantSites: 0 };
  if (!Array.isArray(entries) || entries.length > 64) {
    throw Error("Plugin limit (64)");
  }
  let sourceSize = 0;
  for (const e of entries) {
    if (!e || typeof e.name !== "string" || e.name.length > 512 || typeof e.code !== "string") {
      throw Error("Invalid Lua source entry");
    }
    sourceSize += e.code.length;
    if (sourceSize > 1048576) {
      throw Error("Combined Lua source limit (1 Mi characters)");
    }
  }
  const extractorNames = new Set();
  let nativeFieldContext = null;
  const fields = Object.create(null),
    fieldOwners = Object.create(null),
    routes = { udp: new Map(), tcp: new Map() },
    modules = new Map(),
    asts = [],
    cache = new Map(),
    loading = new Set(),
    protos = new Map();
  let steps = 0,
    callDepth = 0,
    phase = "load",
    loadingFile = "",
    printContext = null;
  const printLog = options.printLog;
  const loadEnvs = [],
    pluginInfo = Object.create(null);
  const step = () => {
    if (--steps < 0) {
      throw Error(
        "Lua IR instruction budget exceeded (" +
          (phase === "packet" ? packetBudget : 100000) +
          " steps; " +
          phase +
          " phase)"
      );
    }
  };
  const truth = (v) => v !== null && v !== false;
  const env = (parent) => {
    const e = { parent, vars: new Map() };
    if (phase === "load") {
      loadEnvs.push(e);
    }
    return e;
  };
  const globalCatalog = new Map(),
    warnings = [];
  let scratchEnvs = null;
  const clearScratch = () => {
    if (scratchEnvs) {
      for (const e of scratchEnvs) {
        e.packetVars = null;
      }
      scratchEnvs = null;
    }
  };
  const getvar = (e, k) => {
    for (; e; e = e.parent) {
      if (e.packetVars?.has(k)) {
        return e.packetVars.get(k);
      }
      if (e.vars.has(k)) {
        return e.vars.get(k);
      }
      if (e.globalNames?.has(k)) {
        return null;
      }
    }
    throw Error("Unknown or unsupported identifier: " + k);
  };
  const setvar = (e, k, v) => {
    for (; e; e = e.parent) {
      if (e.globalNames?.has(k)) {
        if (phase === "load") {
          if (e.vars.size >= 1024) {
            throw Error("Global variable limit");
          }
          e.vars.set(k, v);
          return;
        }
        if (!e.packetVars) {
          e.packetVars = new Map();
          (scratchEnvs ??= new Set()).add(e);
        }
        if (!e.packetVars.has(k) && e.packetVars.size >= 1024) {
          throw Error("Packet global variable limit");
        }
        e.packetVars.set(k, v);
        return;
      }
      if (e.vars.has(k)) {
        if (e.readonly || (phase === "packet" && e.static)) {
          throw Error("Cannot modify persistent local " + k);
        }
        e.vars.set(k, v);
        return;
      }
    }
    throw Error("Unknown or unsupported identifier: " + k);
  };
  const chunkEnv = () => {
    const g = env(root);
    g.globalNames = globalCatalog.get(loadingFile) ?? new Set();
    return env(g);
  };
  const addrKind = (k) => ["ipv4", "ipv6", "ether"].includes(k);
  function addrFromBytes(kind, bytes) {
    const type = kind === "ether" ? 1 : kind === "ipv4" ? 2 : kind === "ipv6" ? 3 : 0;
    const len = type === 1 ? 6 : type === 2 ? 4 : type === 3 ? 16 : 0;
    if (bytes.length !== len) {
      throw Error("Address width");
    }
    let text = "";
    if (type === 3) {
      const w = Array.from({ length: 8 }, (_, i) => bytes[2 * i] * 256 + bytes[2 * i + 1]);
      let best = -1,
        n = 1;
      for (let i = 0; i < 8; ) {
        if (w[i]) {
          i++;
          continue;
        }
        let j = i;
        while (j < 8 && !w[j]) {
          j++;
        }
        if (j - i > n) {
          best = i;
          n = j - i;
        }
        i = j;
      }
      const t = w.map((x) => x.toString(16));
      text =
        best < 0 ? t.join(":") : t.slice(0, best).join(":") + "::" + t.slice(best + n).join(":");
    } else if (type) {
      text = Array.from(bytes, (b) =>
        type === 2 ? String(b) : b.toString(16).padStart(2, "0")
      ).join(type === 2 ? "." : ":");
    }
    return {
      tag: "address",
      kind,
      type,
      type_name: ["AT_NONE", "AT_ETHER", "AT_IPv4", "AT_IPv6"][type],
      length: len,
      bytes: Array.from(bytes),
      text,
    };
  }
  function parseAddr(kind, x) {
    if (typeof x !== "string" || x.length > 64) {
      throw Error("Invalid literal Address");
    }
    if (kind === "ipv4") {
      const a = x.split(".");
      if (a.length !== 4 || a.some((v) => !/^\d{1,3}$/.test(v) || Number(v) > 255)) {
        throw Error("Invalid IPv4 literal");
      }
      return addrFromBytes(kind, a.map(Number));
    }
    if (kind === "ether") {
      if (!/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(x)) {
        throw Error("Invalid Ethernet literal");
      }
      return addrFromBytes(
        kind,
        x.split(":").map((v) => parseInt(v, 16))
      );
    }
    if (kind !== "ipv6") {
      throw Error("Unsupported Address type");
    }
    if (x.includes(".")) {
      const i = x.lastIndexOf(":");
      if (i < 0) {
        throw Error("Invalid IPv6 literal");
      }
      const b = parseAddr("ipv4", x.slice(i + 1)).bytes;
      x =
        x.slice(0, i + 1) +
        (b[0] * 256 + b[1]).toString(16) +
        ":" +
        (b[2] * 256 + b[3]).toString(16);
    }
    const halves = x.split("::");
    if (halves.length > 2) {
      throw Error("Invalid IPv6 literal");
    }
    const parts = (t) => (t ? t.split(":") : []);
    let a = parts(halves[0]),
      b = halves.length === 2 ? parts(halves[1]) : [];
    if (halves.length === 1 ? a.length !== 8 : a.length + b.length >= 8) {
      throw Error("Invalid IPv6 literal");
    }
    if ([...a, ...b].some((v) => !/^[0-9a-f]{1,4}$/i.test(v))) {
      throw Error("Invalid IPv6 literal");
    }
    if (halves.length === 2) {
      a = [...a, ...Array(8 - a.length - b.length).fill("0"), ...b];
    }
    return addrFromBytes(
      kind,
      a.flatMap((v) => {
        const n = parseInt(v, 16);
        return [n >> 8, n & 255];
      })
    );
  }
  function inputAddr(x, kind) {
    if (typeof x !== "string" || !x) {
      return addrFromBytes("none", []);
    }
    try {
      return parseAddr(kind || (x.includes(":") ? "ipv6" : "ipv4"), x);
    } catch {
      return addrFromBytes("none", []);
    }
  }
  function packetAddrInfo(m) {
    const src = inputAddr(m.src),
      dst = inputAddr(m.dst);
    return {
      src,
      dst,
      net_src: src,
      net_dst: dst,
      dl_src: inputAddr(m.dlSrc, "ether"),
      dl_dst: inputAddr(m.dlDst, "ether"),
    };
  }
  function typedFieldAddress(name, v) {
    const m = /^(ip|ipv6|eth)\.(?:src|dst|addr)$/.exec(name);
    return m && typeof v === "string"
      ? inputAddr(v, m[1] === "ip" ? "ipv4" : m[1] === "eth" ? "ether" : "ipv6")
      : v;
  }
  function addrBinary(op, u, v) {
    if (u?.tag !== "address" || v?.tag !== "address") {
      if (op === "==" || op === "~=") {
        return op === "~=";
      }
      throw Error("Address comparison requires two addresses");
    }
    let d = u.type - v.type || u.length - v.length;
    for (let i = 0; !d && i < u.length; i++) {
      d = u.bytes[i] - v.bytes[i];
    }
    switch (op) {
      case "==":
        return d === 0;
      case "~=":
        return d !== 0;
      case "<":
        return d < 0;
      case ">":
        return d > 0;
      case "<=":
        return d <= 0;
      case ">=":
        return d >= 0;
      default:
        throw Error("Unsupported Address operator " + op);
    }
  }
  const wideTag = (x) => x?.tag === "wide64";
  const wrapWide = (x, unsigned) => ({
    tag: "wide64",
    unsigned,
    bits: BigInt.asUintN(64, x),
  });
  const wideNum = (x) => (x.unsigned ? x.bits : BigInt.asIntN(64, x.bits));
  const wideText = (x) => String(wideNum(x));
  function wideRaw(v) {
    if (wideTag(v)) {
      return v.bits;
    }
    if (typeof v === "bigint") {
      return BigInt.asUintN(64, v);
    }
    if (Number.isSafeInteger(v)) {
      return BigInt.asUintN(64, BigInt(v));
    }
    throw Error("64-bit operand requires exact integer or Int64/UInt64");
  }
  function newWide(a, unsigned) {
    if (a.length > 2) {
      throw Error("64-bit constructor argument count");
    }
    const v = a[0] ?? 0;
    if (a[1] != null) {
      const lo = int(v),
        hi = int(a[1]);
      if (lo < 0 || lo > 0xffffffff || hi < -0x80000000 || hi > 0xffffffff) {
        throw Error("64-bit high/low word out of range");
      }
      return wrapWide(BigInt(lo) | (BigInt(hi) << 32n), unsigned);
    }
    if (typeof v === "string") {
      if (!/^-?\d{1,20}$/.test(v)) {
        throw Error("Invalid 64-bit decimal");
      }
      const x = BigInt(v);
      if (x < -(1n << 63n) || x > (unsigned ? (1n << 64n) - 1n : (1n << 63n) - 1n)) {
        throw Error("64-bit decimal out of range");
      }
      return wrapWide(x, unsigned);
    }
    return wrapWide(wideRaw(v), unsigned);
  }
  function wideOperand(x, u) {
    const n = wideRaw(x);
    return u ? n : BigInt.asIntN(64, n);
  }
  function widePow(x, y, u) {
    if (y < 0n) {
      if (x === 0n) {
        throw Error("64-bit zero to negative power");
      }
      return wrapWide(x === 1n ? 1n : x === -1n ? (y & 1n ? -1n : 1n) : 0n, u);
    }
    let r = 1n;
    while (y) {
      step();
      if (y & 1n) {
        r = BigInt.asUintN(64, r * x);
      }
      x = BigInt.asUintN(64, x * x);
      y >>= 1n;
    }
    return wrapWide(r, u);
  }
  function wideOp(op, a, b) {
    const lhs = wideTag(a) ? a : b,
      u = lhs.unsigned;
    if (op === "==" || op === "~=") {
      const same = wideTag(a) && wideTag(b) && a.unsigned === b.unsigned && a.bits === b.bits;
      return op === "==" ? same : !same;
    }
    if (
      wideTag(a) &&
      wideTag(b) &&
      a.unsigned !== b.unsigned &&
      !["&", "|", "~", "<<", ">>"].includes(op)
    ) {
      throw Error("Mixed Int64/UInt64 requires explicit conversion");
    }
    const x = wideOperand(a, u),
      y = wideOperand(b, u);
    switch (op) {
      case "+":
        return wrapWide(x + y, u);
      case "-":
        return wrapWide(x - y, u);
      case "*":
        return wrapWide(x * y, u);
      case "^":
        return widePow(x, y, u);
      case "/":
      case "//":
      case "%":
        if (y === 0n) {
          throw Error("64-bit division by zero");
        }
        return wrapWide(op === "%" ? x % y : op === "//" ? floor64(x, y) : x / y, u);
      case "<":
        return x < y;
      case ">":
        return x > y;
      case "<=":
        return x <= y;
      case ">=":
        return x >= y;
      case "&":
        return wrapWide(x & y, u);
      case "|":
        return wrapWide(x | y, u);
      case "~":
        return wrapWide(x ^ y, u);
      case "<<":
      case ">>":
        if (!wideTag(a)) {
          throw Error("64-bit shift requires left operand");
        }
        return wideShift(a, op === "<<" ? "lshift" : "rshift", b);
      default:
        throw Error("Unsupported 64-bit operator " + op);
    }
  }
  function wideShift(o, k, v) {
    if (!Number.isSafeInteger(v) || v < 0 || v > 63) {
      throw Error("64-bit shift count must be 0..63");
    }
    const n = BigInt(v),
      x = o.bits;
    let z;
    if (k === "lshift") {
      z = x << n;
    } else if (k === "rshift") {
      z = x >> n;
    } else if (k === "arshift") {
      z = BigInt.asIntN(64, x) >> n;
    } else if (k === "rol") {
      z = (x << n) | (x >> (64n - n));
    } else {
      z = (x >> n) | (x << (64n - n));
    }
    return wrapWide(z, o.unsigned);
  }
  function wideEndian(v) {
    if (v != null && typeof v !== "boolean") {
      throw Error("64-bit endian must be boolean");
    }
    return v ?? true;
  }
  function wideEncode(o, le) {
    let v = o.bits;
    const b = [];
    for (let i = 0; i < 8; i++) {
      b.push(Number(v & 255n));
      v >>= 8n;
    }
    return String.fromCharCode(...(le ? b : b.reverse()));
  }
  function wideDecode(a, u) {
    if (typeof a[0] !== "string" || a[0].length !== 8) {
      return null;
    }
    const t = byteString(a[0]),
      le = wideEndian(a[1]);
    let x = 0n;
    for (let i = 0; i < 8; i++) {
      x = x * 256n + BigInt(t.charCodeAt(le ? 7 - i : i));
    }
    return wrapWide(x, u);
  }
  function wideMethod(o, k, a) {
    const u = o.unsigned,
      x = o.bits;
    if (k === "tonumber") {
      return Number(wideNum(o));
    }
    if (k === "higher") {
      return Number(u ? x >> 32n : BigInt.asIntN(32, x >> 32n));
    }
    if (k === "lower") {
      return Number(x & 0xffffffffn);
    }
    if (k === "tohex") {
      const n = int(a[0] ?? 16);
      if (n === 0 || Math.abs(n) > 16) {
        throw Error("64-bit hex width must be 1..16");
      }
      const t = x.toString(16).padStart(16, "0").slice(-Math.abs(n));
      return n < 0 ? t.toUpperCase() : t;
    }
    if (k === "encode") {
      return wideEncode(o, wideEndian(a[0]));
    }
    if (k === "bswap") {
      return wideDecode([wideEncode(o, true), false], u);
    }
    if (k === "bnot") {
      return wrapWide(~x, u);
    }
    if (["band", "bor", "bxor"].includes(k)) {
      let z = x;
      for (const v of a) {
        step();
        const b = wideRaw(v);
        z = k === "band" ? z & b : k === "bor" ? z | b : z ^ b;
      }
      return wrapWide(z, u);
    }
    if (["lshift", "rshift", "arshift", "rol", "ror"].includes(k)) {
      return wideShift(o, k, a[0]);
    }
    throw Error("Unsupported 64-bit method " + k);
  }
  const timeKind = (k) => k === "absolute_time" || k === "relative_time" || k === "nstime";
  function nsTotal(t) {
    return BigInt(t.secs) * 1000000000n + BigInt(t.nsecs);
  }
  function nsFromTotal(t) {
    const secs = t / 1000000000n,
      nsecs = t % 1000000000n;
    if (secs > 9007199254740991n || secs < -9007199254740991n) {
      throw Error("NSTime seconds exceed exact range");
    }
    return { tag: "nstime", secs: Number(secs), nsecs: Number(nsecs) };
  }
  function newNS(a) {
    if (a.length > 2) {
      throw Error("NSTime argument count");
    }
    return nsFromTotal(BigInt(int(a[0] ?? 0)) * 1000000000n + BigInt(int(a[1] ?? 0)));
  }
  function nsText(v) {
    const t = nsTotal(v),
      a = t < 0n ? -t : t;
    return (t < 0n ? "-" : "") + a / 1000000000n + "." + String(a % 1000000000n).padStart(9, "0");
  }
  function nsBinary(op, u, v) {
    if (u?.tag !== "nstime" || v?.tag !== "nstime") {
      if (op === "==" || op === "~=") {
        return op === "~=";
      }
      throw Error("NSTime requires two time operands");
    }
    const a = nsTotal(u),
      b = nsTotal(v);
    switch (op) {
      case "+":
        return nsFromTotal(a + b);
      case "-":
        return nsFromTotal(a - b);
      case "==":
        return a === b;
      case "~=":
        return a !== b;
      case "<":
        return a < b;
      case ">":
        return a > b;
      case "<=":
        return a <= b;
      case ">=":
        return a >= b;
      default:
        throw Error("Unsupported NSTime operator " + op);
    }
  }
  const table = () => ({ tag: "table", map: new Map() }),
    fn = (run) => ({ tag: "fn", run }),
    range = (
      a,
      o = 0,
      n = a.byteLength,
      tvb = false,
      limit = tvb ? o + n : a.byteLength,
      origin = tvb ? o : 0
    ) => ({ tag: "range", a, o, n, tvb, limit, origin }),
    key = (k) => {
      if (typeof k !== "string" && typeof k !== "number") {
        throw Error("Only string or number table keys supported");
      }
      return k;
    };
  const put = (o, k, v) => {
    if (o?.tag === "nstime") {
      if (k !== "secs" && k !== "nsecs") {
        throw Error("Unsupported NSTime property " + k);
      }
      if (phase === "packet" && o.static) {
        throw Error("Packet-time writes to persistent NSTime unsupported");
      }
      const t = newNS([k === "secs" ? v : o.secs, k === "nsecs" ? v : o.nsecs]);
      o.secs = t.secs;
      o.nsecs = t.nsecs;
      return;
    }
    if (o?.columns) {
      if (!["protocol", "info"].includes(k)) {
        throw Error("Unsupported column " + k);
      }
      const c = column(o, k);
      c.text = v == null ? "" : str(v);
      c.touched = true;
      if (c.text.length > 8192) {
        throw Error("Column text limit");
      }
      return;
    }
    if (o?.tag !== "table" || o.locked) {
      throw Error("Cannot assign member");
    }
    if (o.proto && ["name", "description"].includes(k)) {
      throw Error("Proto metadata is read-only");
    }
    if (phase === "packet" && o.static) {
      throw Error("Packet-time writes to persistent tables are unsupported");
    }
    k = key(k);
    if (v === null) {
      o.map.delete(k);
    } else {
      if (o.map.size >= 256 && !o.map.has(k)) {
        throw Error("Table size limit");
      }
      o.map.set(k, v);
    }
  };
  const obj = (o) => {
    const t = table();
    for (const [k, v] of Object.entries(o)) {
      t.map.set(k, v);
    }
    return t;
  };
  const column = (o, k) => {
    if (!["protocol", "info"].includes(k)) {
      throw Error("Unsupported column " + k);
    }
    if (!o.map.has(k)) {
      o.map.set(k, { tag: "column", text: "", touched: false });
    }
    return o.map.get(k);
  };
  const read = (o, k) => {
    if (o?.tag === "address") {
      if (["type", "type_name", "length"].includes(k)) {
        return o[k];
      }
      throw Error("Unsupported Address property " + k);
    }
    if (o?.tag === "nstime") {
      if (k === "secs" || k === "nsecs") {
        return o[k];
      }
      throw Error("Unsupported NSTime property " + k);
    }
    if (o?.tag === "fn" && (o.protoClass || o.fieldClass) && k === "new") {
      return o;
    }
    if (o?.tag === "fn" && o.extractor) {
      if (k === "name" || k === "display") {
        return o.extractor;
      }
      if (k === "type") {
        return null;
      }
      throw Error("Unsupported Field property " + k);
    }
    if (o?.tag === "fieldinfo") {
      if (k === "value") {
        return o.value;
      }
      if (k === "name") {
        return o.name;
      }
      if (k === "label" || k === "display") {
        return str(o.value);
      }
      if (
        ["source", "range", "offset", "len", "type", "generated", "hidden", "is_url"].includes(k)
      ) {
        return null;
      }
      throw Error("Unsupported FieldInfo property " + k);
    }
    if (o?.tag === "range" || o?.tag === "bytearray") {
      if (k === "length") {
        return o.n;
      }
      if (k === "position" && o.tag === "range") {
        return o.o;
      }
      throw Error("Unsupported buffer property " + k);
    }
    if (o?.columns) {
      return column(o, k);
    }
    if (o?.proto && k === "name") {
      return o.proto.replace(/[a-z]/g, (c) => c.toUpperCase());
    }
    if (o?.proto && k === "description") {
      return o.description;
    }
    if (o?.tag !== "table") {
      throw Error("Member access on non-table");
    }
    return o.map.get(key(k)) ?? null;
  };
  const numeric = (x) => {
    if (
      typeof x !== "number" ||
      !Number.isFinite(x) ||
      (Number.isInteger(x) && !Number.isSafeInteger(x))
    ) {
      throw Error("Expected finite exact number");
    }
    return x;
  };
  const int = (x) => {
    if (!Number.isSafeInteger(x)) {
      throw Error("Expected exact integer");
    }
    return x;
  };
  const str = (x) => {
    if (wideTag(x)) {
      return wideText(x);
    }
    if (x?.tag === "address") {
      return x.text;
    }
    if (x?.tag === "nstime") {
      return nsText(x);
    }
    if (x?.tag === "fieldinfo") {
      return str(x.value);
    }
    if (x?.tag === "fn" && x.extractor) {
      return x.extractor;
    }
    if (x?.tag === "column") {
      return x.text;
    }
    if (x?.tag === "bytearray") {
      return byteHex(x, false);
    }
    if (typeof x === "string" || typeof x === "number" || typeof x === "bigint") {
      return String(x);
    }
    if (x === null) {
      return "nil";
    }
    if (typeof x === "boolean") {
      return String(x);
    }
    throw Error("Unsupported string conversion");
  };
  // RC15: native Lua 5.4 integer operators; never truncate to JS int32.
  const i64 = (x) => {
    if (typeof x === "bigint") {
      return BigInt.asIntN(64, x);
    }
    if (!Number.isSafeInteger(x)) {
      throw Error("Bitwise operand has no exact integer representation");
    }
    return BigInt(x);
  };
  const compact64 = (x) => {
    x = BigInt.asIntN(64, x);
    return x >= -9007199254740991n && x <= 9007199254740991n ? Number(x) : x;
  };
  const floor64 = (a, b) => {
    if (b === 0n) {
      throw Error("Integer division by zero");
    }
    const q = a / b,
      r = a % b;
    return r !== 0n && a < 0n !== b < 0n ? q - 1n : q;
  };
  function bitOp(op, a, b) {
    if (
      op === "&" &&
      Number.isSafeInteger(a) &&
      Number.isSafeInteger(b) &&
      a >= 0 &&
      b >= 0 &&
      a <= 0x7fffffff &&
      b <= 0x7fffffff
    ) {
      return a & b;
    }
    let x = i64(a);
    if (op === "not") {
      return compact64(~x);
    }
    let y = i64(b);
    if (op === "&") {
      return compact64(x & y);
    }
    if (op === "|") {
      return compact64(x | y);
    }
    if (op === "~") {
      return compact64(x ^ y);
    }
    if (y >= 64n || y <= -64n) {
      return 0;
    }
    const left = (op === "<<") === y >= 0n;
    if (y < 0n) {
      y = -y;
    }
    return compact64(left ? x << y : BigInt.asUintN(64, x) >> y);
  }
  const isInteger64 = (x) => typeof x === "bigint" || Number.isSafeInteger(x);
  const equal64 = (a, b) => {
    if (a?.tag === b?.tag && ["range", "bytearray"].includes(a?.tag)) {
      if (a.n !== b.n) {
        return false;
      }
      for (let i = 0; i < a.n; i++) {
        step();
        if (a.a[a.o + i] !== b.a[b.o + i]) {
          return false;
        }
      }
      return true;
    }
    return (
      a === b ||
      ((typeof a === "bigint" || typeof b === "bigint") &&
        isInteger64(a) &&
        isInteger64(b) &&
        i64(a) === i64(b))
    );
  };
  function sub(r, a = []) {
    let o = a[0] ?? 0,
      n = a[1] ?? r.n - o;
    if (n === -1) {
      n = r.n - o;
    }
    int(o);
    int(n);
    if (o < 0 || n < 0 || o > r.n || n > r.n - o) {
      throw Error("Tvb bounds");
    }
    return range(r.a, r.o + o, n, false, r.limit, r.origin);
  }
  function extract(r, kind, le = false) {
    if (r?.tag !== "range") {
      throw Error("Expected TvbRange");
    }
    const { a, o, n } = r,
      v = new DataView(a.buffer, a.byteOffset + o, n);
    if (timeKind(kind)) {
      if (n !== 4 && n !== 8) {
        throw Error("NSTime width must be 4 or 8");
      }
      const nanos = n === 8 ? v.getUint32(4, le) : 0;
      if (nanos >= 1000000000) {
        throw Error("NSTime nanoseconds out of range");
      }
      return newNS([v.getUint32(0, le), nanos]);
    }
    if (kind === "float") {
      if (n === 4) {
        return v.getFloat32(0, le);
      }
      if (n === 8) {
        return v.getFloat64(0, le);
      }
      throw Error("Float width");
    }
    if (kind === "string" || kind === "stringz") {
      let x = "";
      if (n > 4096) {
        throw Error("String field limit");
      }
      for (let i = 0; i < n; i++) {
        let b = v.getUint8(i);
        if (!b && kind === "stringz") {
          break;
        }
        x += String.fromCharCode(b);
      }
      return x;
    }
    if (kind === "bytes") {
      if (n > 4096) {
        throw Error("Bytes field limit");
      }
      let s = "";
      for (let i = 0; i < n; i++) {
        s += v.getUint8(i).toString(16).padStart(2, "0");
      }
      return s;
    }
    if (kind === "oid" || kind === "rel_oid") {
      if (!n || n > 1024) {
        throw Error("OID length");
      }
      let arcs = [],
        x = 0,
        continued = false;
      for (let i = 0; i < n; i++) {
        step();
        const b = v.getUint8(i);
        if (!continued && b === 128) {
          throw Error("Malformed OID arc");
        }
        if (x > Math.floor((Number.MAX_SAFE_INTEGER - (b & 127)) / 128)) {
          throw Error("OID arc overflow");
        }
        x = x * 128 + (b & 127);
        continued = !!(b & 128);
        if (!continued) {
          arcs.push(x);
          x = 0;
        }
      }
      if (continued) {
        throw Error("Truncated OID arc");
      }
      if (kind === "oid") {
        const first = arcs.shift(),
          root = first < 40 ? 0 : first < 80 ? 1 : 2;
        arcs.unshift(root, first - 40 * root);
      }
      return arcs.join(".");
    }
    if (kind === "eui64") {
      if (n !== 8) {
        throw Error("EUI64 width");
      }
      return Array.from({ length: 8 }, (_, i) =>
        v
          .getUint8(le ? 7 - i : i)
          .toString(16)
          .padStart(2, "0")
      ).join(":");
    }
    if (kind === "guid") {
      if (n !== 16) {
        throw Error("GUID width");
      }
      const h = (x, w) => x.toString(16).padStart(w, "0"),
        tail = Array.from(a.subarray(o + 8, o + 16), (x) => h(x, 2)).join("");
      return (
        h(v.getUint32(0, le), 8) +
        "-" +
        h(v.getUint16(4, le), 4) +
        "-" +
        h(v.getUint16(6, le), 4) +
        "-" +
        tail.slice(0, 4) +
        "-" +
        tail.slice(4)
      );
    }
    if (addrKind(kind)) {
      const bytes = Array.from(a.subarray(o, o + n));
      if (kind === "ipv4" && le) {
        bytes.reverse();
      }
      return addrFromBytes(kind, bytes);
    }
    const wide = kind.endsWith("64"),
      signed = kind.startsWith("int");
    if (n < 1 || n > (wide ? 8 : 4)) {
      throw Error("Integer width");
    }
    if (wide) {
      if (n === 8) {
        return wrapWide(signed ? v.getBigInt64(0, le) : v.getBigUint64(0, le), !signed);
      }
      let x = 0n;
      for (let i = 0; i < n; i++) {
        x = x * 256n + BigInt(v.getUint8(le ? n - 1 - i : i));
      }
      return wrapWide(signed ? BigInt.asIntN(n * 8, x) : x, !signed);
    }
    let x = 0;
    for (let i = 0; i < n; i++) {
      x = x * 256 + v.getUint8(le ? n - 1 - i : i);
    }
    return signed && x >= 2 ** (n * 8 - 1) ? x - 2 ** (n * 8) : x;
  }
  function invoke(f, a, all = false) {
    step();
    if (++callDepth > 32) {
      callDepth--;
      throw Error("Lua IR call depth limit");
    }
    try {
      if (f?.tag === "range") {
        return sub(f, a);
      }
      if (f?.bytearrayClass) {
        return newByteArray(a);
      }
      if (f?.nstimeClass) {
        return newNS(a);
      }
      if (f?.wideClass !== undefined) {
        return newWide(a, f.wideClass);
      }
      if (f?.tag === "fieldinfo") {
        if (a.length) {
          throw Error("FieldInfo takes no arguments");
        }
        return f.value;
      }
      if (f?.tag !== "fn") {
        throw Error("Unsupported call");
      }
      const v = f.run(a);
      return v?.tag === "multi" && !all ? (v.values[0] ?? null) : v;
    } finally {
      callDepth--;
    }
  }
  const widths = {
    uint8: 1,
    int8: 1,
    uint16: 2,
    int16: 2,
    uint24: 3,
    int24: 3,
    uint32: 4,
    int32: 4,
    uint64: 8,
    int64: 8,
    float: 4,
    double: 8,
    ipv4: 4,
    ipv6: 16,
    ether: 6,
    guid: 16,
    eui64: 8,
  };
  const valueKind = (k) =>
    k === "bool"
      ? "uint"
      : k === "double"
        ? "float"
        : /^(u?int)(8|16|24|32)$/.test(k)
          ? k.replace(/\d+$/, "")
          : k;
  function maskValue(f, v) {
    const kind = f.kind;
    if ((kind === "uint64" || kind === "int64") && f.mask) {
      let m = BigInt(f.mask),
        x = v.bits & m;
      while (!(m & 1n)) {
        m >>= 1n;
        x >>= 1n;
      }
      if (kind === "int64") {
        x = BigInt.asIntN(m.toString(2).length, x);
      }
      return wrapWide(x, kind === "uint64");
    }
    if (f.mask !== null && f.mask !== 0) {
      if (
        !Number.isSafeInteger(v) ||
        !Number.isInteger(f.mask) ||
        f.mask < 0 ||
        f.mask > 0xffffffff
      ) {
        throw Error("Unsupported field mask");
      }
      let m = f.mask >>> 0;
      v = (v & m) >>> 0;
      while (!(m & 1)) {
        m >>>= 1;
        v >>>= 1;
      }
      if (kind.startsWith("int")) {
        const bits = 32 - Math.clz32(m);
        if (v >= 2 ** (bits - 1)) {
          v -= 2 ** bits;
        }
      }
    }
    return kind === "bool" ? v !== 0 : v;
  }
  function checkWidth(f, n) {
    if (widths[f.kind] && n !== widths[f.kind]) {
      throw Error("ProtoField width mismatch: " + f.name);
    }
  }
  const asByteArray = (r) => ({ tag: "bytearray", a: r.a, o: r.o, n: r.n });
  const asRange = (b) => range(b.a, b.o, b.n);
  function byteHex(b, lower = true, sep = "") {
    if (typeof sep !== "string" || sep.length > 16 || b.n * (2 + sep.length) > 8192) {
      throw Error("ByteArray hex limit");
    }
    let s = "";
    for (let i = 0; i < b.n; i++) {
      step();
      if (i) {
        s += sep;
      }
      const h = b.a[b.o + i].toString(16).padStart(2, "0");
      s += lower ? h : h.toUpperCase();
    }
    return s;
  }
  function newByteArray(a) {
    const s = byteString(a[0] ?? "");
    let bytes;
    if (truth(a[1] ?? false) && a[1] === true) {
      bytes = Uint8Array.from(s, (c) => c.charCodeAt(0));
    } else {
      const sep = a[1] ?? " ";
      if (typeof sep !== "string") {
        throw Error("Unsupported ByteArray separator");
      }
      const h = sep ? s.split(sep).join("") : s;
      if (h.length % 2 || !/^[0-9a-f]*$/i.test(h)) {
        throw Error("Invalid ByteArray hex");
      }
      bytes = new Uint8Array(h.length / 2);
      for (let i = 0; i < bytes.length; i++) {
        step();
        bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
      }
    }
    return asByteArray(range(bytes));
  }
  function uintBytesRange(r, le) {
    if (r.n < 1 || r.n > 4) {
      throw Error("UINT_BYTES length prefix width");
    }
    const n = extract(r, "uint", le);
    if (n > 2048) {
      throw Error("UINT_BYTES length limit");
    }
    if (r.o + r.n + n > r.limit) {
      throw Error("UINT_BYTES truncated payload");
    }
    return range(r.a, r.o + r.n, n, false, r.limit, r.origin);
  }
  function fieldSpan(f, r, le) {
    if (f.kind !== "uint_bytes") {
      return r;
    }
    const body = uintBytesRange(r, le);
    return range(r.a, r.o, r.n + body.n, false, r.limit, r.origin);
  }
  const fieldValue = (f, r, le) => {
    if (r?.tag !== "range") {
      throw Error("Expected TvbRange");
    }
    if (f.kind === "uint_bytes") {
      return extract(uintBytesRange(r, le), "bytes");
    }
    checkWidth(f, r.n);
    return maskValue(f, extract(r, valueKind(f.kind), le));
  };
  function hexPacketRange(r, enc) {
    const known = 0x021f0002;
    if ((enc & ~known) !== 0 || (enc & 0x02000000) === 0) {
      throw Error("Unsupported hexadecimal encoding");
    }
    const allowed = enc & 0x001f0000;
    if (!allowed) {
      throw Error("Missing hexadecimal separator encoding");
    }
    if (r.n > 4096) {
      throw Error("Hexadecimal input limit");
    }
    const raw = extract(r, "string"),
      out = [];
    let i = 0;
    while (i < raw.length) {
      const pair = raw.slice(i, i + 2);
      if (!/^[a-f0-9]{2}$/i.test(pair)) {
        return null;
      }
      out.push(parseInt(pair, 16));
      i += 2;
      if (i === raw.length) {
        break;
      }
      const sep = { ":": 0x20000, "-": 0x40000, ".": 0x80000, " ": 0x100000 }[raw[i]];
      if (sep) {
        if (!(allowed & sep)) {
          return null;
        }
        i++;
        if (i === raw.length) {
          return null;
        }
      } else if (!(allowed & 0x10000)) {
        return null;
      }
    }
    return asByteArray(range(Uint8Array.from(out)));
  }
  function packetFieldRead(f, r, enc) {
    if (!Number.isSafeInteger(enc) || enc < 0 || enc > 0xffffffff) {
      throw Error("Unsupported add_packet_field encoding");
    }
    if (enc & 0x02000000) {
      if (f.kind !== "bytes") {
        throw Error("Hexadecimal encoding requires bytes field");
      }
      const v = hexPacketRange(r, enc);
      return { v, display: v, span: r, failed: v === null };
    }
    if (enc !== 0 && enc !== 0x80000000) {
      throw Error("Unsupported add_packet_field encoding");
    }
    const le = enc === 0x80000000;
    let span = fieldSpan(f, r, le);
    if (f.kind === "stringz") {
      let n = 0;
      while (n < r.n && r.a[r.o + n] !== 0) {
        n++;
      }
      if (n === r.n) {
        throw Error("Unterminated stringz");
      }
      span = range(r.a, r.o, n + 1, false, r.limit, r.origin);
    }
    const display = fieldValue(f, f.kind === "stringz" ? span : r, le);
    const v =
      f.kind === "uint_bytes"
        ? asByteArray(uintBytesRange(r, le))
        : ["bytes", "oid", "rel_oid"].includes(f.kind)
          ? asByteArray(r)
          : display;
    return { v, display, span };
  }

  function storeField(o, f, v) {
    if (wideTag(v)) {
      if (!["uint64", "int64", "string", "stringz"].includes(f.kind)) {
        throw Error("64-bit object requires wide or string field");
      }
      if (f.kind === "uint64" || f.kind === "int64") {
        v = wideText(wrapWide(v.bits, f.kind === "uint64"));
      } else {
        v = wideText(v);
      }
    }
    if (addrKind(f.kind)) {
      if (v?.tag === "address" && v.kind !== f.kind) {
        throw Error("Address field type mismatch");
      }
      v = v?.tag === "address" ? v.text : parseAddr(f.kind, v).text;
    } else if (v?.tag === "address") {
      if (f.kind !== "string" && f.kind !== "stringz") {
        throw Error("Address requires address or string field");
      }
      v = v.text;
    }
    if (timeKind(f.kind)) {
      if (v?.tag !== "nstime") {
        throw Error("NSTime field requires NSTime value");
      }
      v = nsText(v);
    }
    if (v?.tag === "bytearray") {
      if (!["bytes", "uint_bytes", "oid", "rel_oid"].includes(f.kind)) {
        throw Error("ByteArray requires bytes field");
      }
      v = ["oid", "rel_oid"].includes(f.kind) ? extract(asRange(v), f.kind) : byteHex(v);
    }
    if (typeof v === "bigint") {
      v = String(v);
    }
    if (
      !["string", "boolean", "number"].includes(typeof v) ||
      (typeof v === "number" && !Number.isFinite(v))
    ) {
      throw Error("Unsupported field value");
    }
    if (typeof v === "string" && v.length > 4096) {
      throw Error("Field string limit");
    }
    if (o.repeated) {
      if (++o.repeated.writes > 4096) {
        throw Error("Output limit: 4096 values");
      }
      const old = o.values[f.name];
      if (old === undefined) {
        o.values[f.name] = v;
      } else if (Array.isArray(old)) {
        old.push(v);
      } else {
        o.values[f.name] = [old, v];
      }
    } else {
      o.values[f.name] = v;
    }
    if (f.valueMapping) {
      const k =
        f.kind === "bool"
          ? v === true || v === 1
            ? 1
            : v === false || v === 0
              ? 2
              : null
          : f.kind.endsWith("64") && typeof v === "string" && /^-?\d+$/.test(v)
            ? Number(v)
            : v;
      const label =
        typeof k === "number" && Number.isSafeInteger(k) ? f.valueMapping.get(k) : undefined;
      const name = f.name + ".label",
        value = label ?? "Unknown";
      if (o.repeated) {
        if (++o.repeated.writes > 4096) {
          throw Error("Output limit: 4096 values");
        }
        const old = o.values[name];
        if (old === undefined) {
          o.values[name] = value;
        } else if (Array.isArray(old)) {
          old.push(value);
        } else {
          o.values[name] = [old, value];
        }
      } else {
        o.values[name] = value;
      }
    }
    return o;
  }
  // Only literal fixed ranges are specialized. Runtime tags guard against aliasing or shadowing.
  function fixedRange(x) {
    if (
      x?.[0] !== "call" ||
      x[2].length !== 2 ||
      !x[2].every((a) => a[0] === "lit" && Number.isSafeInteger(a[1]))
    ) {
      return null;
    }
    const [o, n] = x[2].map((a) => a[1]);
    return { base: expression(x[1]), o, n };
  }
  function checkRangeCall(r, o, n) {
    step();
    if (callDepth >= 32) {
      throw Error("Lua IR call depth limit");
    }
    if (o < 0 || n < 0 || o > r.n || n > r.n - o) {
      throw Error("Tvb bounds");
    }
  }
  function directNumeric(r, o, n, kind, le) {
    const p = r.o + o;
    const v = r.dv || (r.dv = new DataView(r.a.buffer, r.a.byteOffset, r.a.byteLength));
    if (kind === "float") {
      if (n === 4) {
        return v.getFloat32(p, le);
      }
      if (n === 8) {
        return v.getFloat64(p, le);
      }
      throw Error("Float width");
    }
    const signed = kind === "int";
    if (n === 1) {
      return signed ? v.getInt8(p) : v.getUint8(p);
    }
    if (n === 2) {
      return signed ? v.getInt16(p, le) : v.getUint16(p, le);
    }
    if (n === 4) {
      return signed ? v.getInt32(p, le) : v.getUint32(p, le);
    }
    if (n === 3) {
      const u = le
        ? v.getUint16(p, true) + v.getUint8(p + 2) * 65536
        : v.getUint8(p) * 65536 + v.getUint16(p + 1, false);
      return signed && u >= 8388608 ? u - 16777216 : u;
    }
    throw Error("Integer width");
  }
  const directKinds = new Set(["uint", "int", "float"]);
  function directField(o, f, r, off, n, le) {
    step();
    if (!Object.hasOwn(fields, f.name)) {
      throw Error("Unregistered field");
    }
    checkWidth(f, n);
    const k = valueKind(f.kind);
    if (f.kind === "uint_bytes") {
      const rr = range(r.a, r.o + off, n, false, r.limit, r.origin),
        v = fieldValue(f, rr, le);
      storeField(o, f, v);
      return o.details ? treeChild(o, f.label, fieldSpan(f, rr, le), f.name, v) : o;
    }
    const v = maskValue(
      f,
      directKinds.has(k)
        ? directNumeric(r, off, n, k, le)
        : extract(range(r.a, r.o + off, n), k, le)
    );
    storeField(o, f, v);
    return o.details ? treeChild(o, f.label, range(r.a, r.o + off, n), f.name, v) : o;
  }

  function treeChild(o, label, r = null, key = null, value = null) {
    if (!o.details) {
      return o;
    }
    if (o.details.length >= 1024) {
      throw Error("Tree detail item limit");
    }
    const text = str(label);
    if (text.length > 4096) {
      throw Error("Tree text limit");
    }
    const item = {
      text,
      depth: (o.depth ?? -1) + 1,
      off: r?.tag === "range" && r.a === o.source ? r.o : -1,
      len: r?.tag === "range" && r.a === o.source ? r.n : 0,
      key,
      value: wideTag(value)
        ? wideText(value)
        : value?.tag === "bytearray"
          ? byteHex(value)
          : value?.tag === "address"
            ? value.text
            : value?.tag === "nstime"
              ? nsText(value)
              : typeof value === "bigint"
                ? String(value)
                : value,
    };
    o.details.push(item);
    return {
      tag: "tree",
      values: o.values,
      details: o.details,
      depth: item.depth,
      item,
      source: o.source,
      repeated: o.repeated,
      probe: o.probe,
      presence: o.presence,
      experts: o.experts,
    };
  }
  function treeText(o, k, a) {
    const text = str(a[0]);
    if (text.length > 4096) {
      throw Error("Tree text limit");
    }
    if (o.item) {
      const next =
        k === "set_text" ? text : k === "append_text" ? o.item.text + text : text + o.item.text;
      if (next.length > 4096) {
        throw Error("Tree text limit");
      }
      o.item.text = next;
    }
    return o;
  }
  function method(o, k, a) {
    step();
    if (wideTag(o)) {
      return wideMethod(o, k, a);
    }
    if (o?.tag === "nstime") {
      if (k === "tonumber" && !a.length) {
        return o.secs + o.nsecs / 1e9;
      }
      throw Error("Unsupported NSTime method " + k);
    }
    if (typeof o === "string") {
      return invoke(read(root.vars.get("string"), k), [o, ...a], true);
    }
    if (o?.tag === "column") {
      const old = o.text;
      let text;
      if (k === "set") {
        text = str(a[0]);
      } else if (k === "clear") {
        text = "";
      } else if (k === "append") {
        text = old + (old && a[1] != null ? str(a[1]) : "") + str(a[0]);
      } else if (k === "prepend") {
        text = str(a[0]) + (old && a[1] != null ? str(a[1]) : "") + old;
      } else {
        throw Error("Unsupported column method " + k);
      }
      if (text.length > 8192) {
        throw Error("Column text limit");
      }
      o.text = text;
      o.touched = true;
      return null;
    }
    if (o?.tag === "bytearray") {
      if (k === "len") {
        return o.n;
      }
      if (k === "raw") {
        return extract(sub(asRange(o), a), "string");
      }
      if (k === "tohex" || k === "toHex") {
        if (a.length > 2) {
          throw Error("ByteArray:tohex argument count");
        }
        return byteHex(o, truth(a[0] ?? false), a[1] ?? "");
      }
      if (k === "get_index") {
        const i = int(a[0]);
        if (i < 0 || i >= o.n) {
          throw Error("ByteArray bounds");
        }
        return o.a[o.o + i];
      }
      if (k === "subset") {
        return asByteArray(sub(asRange(o), a));
      }
      if (k === "tvb") {
        return range(o.a, o.o, o.n, true);
      }
      const le = k.startsWith("le_"),
        kind = le ? k.slice(3) : k;
      if (["uint", "int", "uint64", "int64"].includes(kind)) {
        return extract(sub(asRange(o), a), kind, le);
      }
    }
    if (o?.tag === "range") {
      if (k === "raw") {
        return extract(sub(o, a), "string");
      }
      if (k === "bytes") {
        if (a.length && (!o.tvb || a.length > 2)) {
          throw Error("Unsupported TvbRange bytes encoding or Tvb bytes arguments");
        }
        return asByteArray(a.length ? sub(o, a) : o);
      }
      if (k === "offset") {
        return o.o - o.origin;
      }
      if (["len", "captured_len", "reported_len"].includes(k)) {
        return o.n;
      }
      if (k === "reported_length_remaining") {
        const pos = int(a[0] ?? 0);
        if (pos < 0 || pos > o.n) {
          throw Error("Tvb bounds");
        }
        return o.n - pos;
      }
      if (k === "range") {
        return sub(o, a);
      }
      if (k === "tvb") {
        return range(o.a, o.o, o.n, true);
      }
      if (k === "bitfield") {
        let pos = int(a[0]),
          n = int(a[1] ?? 1),
          v = 0;
        if (pos < 0 || n < 1 || n > 32 || pos + n > o.n * 8) {
          throw Error("Bitfield bounds");
        }
        for (let j = pos; j < pos + n; j++) {
          v = v * 2 + ((o.a[o.o + (j >> 3)] >> (7 - (j % 8))) & 1);
        }
        return v;
      }
      let le = k.startsWith("le_"),
        kind = le ? k.slice(3) : k;
      if (kind === "nstime") {
        if (
          (le && a.length) ||
          (!le && (a.length > 1 || (a[0] != null && a[0] !== 0 && a[0] !== 0x80000000)))
        ) {
          throw Error("Unsupported NSTime encoding");
        }
        const v = extract(o, kind, le || a[0] === 0x80000000);
        return le ? v : { tag: "multi", values: [v, o.n] };
      }
      if (
        [
          "uint",
          "int",
          "uint64",
          "int64",
          "float",
          "string",
          "stringz",
          "ipv4",
          "ipv6",
          "ether",
        ].includes(kind)
      ) {
        return extract(o, kind, le);
      }
    }
    if (o?.tag === "rawdissector" && k === "call") {
      const [r, pinfo, t] = a;
      if (r?.tag !== "range" || pinfo?.tag !== "table" || t?.tag !== "tree") {
        throw Error("Invalid data dissector arguments");
      }
      if (r.n) {
        treeChild(t, "Data (" + r.n + " bytes)", r);
      }
      return r.n;
    }
    if (o?.tag === "dissector" && k === "call") {
      const [r, pinfo, t] = a;
      if (r?.tag !== "range" || pinfo?.tag !== "table" || t?.tag !== "tree") {
        throw Error("Invalid subdissector arguments");
      }
      const before = t.experts?.length;
      const result = invoke(read(o.proto, "dissector"), [r, pinfo, t]);
      if (result === 0 && t.experts) {
        t.experts.length = before;
      }
      return result ?? r.n;
    }
    if (o?.tag === "route" && k === "get_dissector") {
      const p = o.routes.get(int(a[0]));
      return p ? { tag: "dissector", proto: p } : null;
    }
    if (o?.tag === "route" && k === "try") {
      const p = o.routes.get(int(a[0]));
      return p ? method({ tag: "dissector", proto: p }, "call", a.slice(1)) : 0;
    }
    if (o?.tag === "route" && k === "add") {
      if (phase !== "load") {
        throw Error("Registration only at load");
      }
      const port = int(a[0]),
        p = a[1]?.tag === "dissector" ? a[1].proto : a[1];
      if (port < 0 || port > 65535 || p?.tag !== "table" || !p.proto) {
        throw Error(
          "Invalid route: DissectorTable:add expects a valid port and a Proto or Dissector object"
        );
      }
      if (o.routes.has(port)) {
        throw Error(
          "Duplicate route " + port + " (already registered by " + o.routes.get(port).owner + ")"
        );
      }
      o.routes.set(port, p);
      return null;
    }
    if (o?.tag === "tree") {
      if (["set_text", "append_text", "prepend_text"].includes(k)) {
        return treeText(o, k, a);
      }
      if (k === "set_hidden") {
        if (a.length > 1 || (a[0] != null && typeof a[0] !== "boolean")) {
          throw Error("set_hidden expects optional boolean");
        }
        if (o.item) {
          o.item.hidden = a[0] ?? true;
        }
        return o;
      }
      if (k === "set_len") {
        if (a.length !== 1 || !Number.isSafeInteger(a[0]) || a[0] < 0) {
          throw Error("Invalid TreeItem length");
        }
        if (o.item) {
          if (o.item.off < 0 || o.item.off + a[0] > o.source.byteLength) {
            throw Error("Invalid TreeItem range");
          }
          o.item.len = a[0];
        }
        return o;
      }
      if (k === "set_generated") {
        if (a.length > 1 || (a[0] != null && typeof a[0] !== "boolean")) {
          throw Error("set_generated expects optional boolean");
        }
        if (o.item) {
          o.item.generated = a[0] ?? true;
        }
        return o;
      }
      if (k === "add" || k === "add_le") {
        const [f, r, explicit] = a;
        if (f?.proto) {
          o.presence?.push(f.proto);
          const item = treeChild(
            o,
            (r?.tag === "range" ? explicit : r) ?? f.description ?? f.proto,
            r
          );
          if (o.probe && item.item && item !== o) {
            item.item.protocolRoot = true;
          }
          return item;
        }
        if (f?.tag === "range") {
          return treeChild(o, r ?? "", f);
        }
        if (typeof f === "string") {
          return treeChild(o, f);
        }
        if (f?.tag !== "field") {
          throw Error("Unsupported tree field");
        }
        if (!Object.hasOwn(fields, f.name)) {
          throw Error("Unregistered field");
        }
        let v =
          explicit !== undefined && explicit !== null && (r == null || r?.tag === "range")
            ? explicit
            : r?.tag === "range"
              ? fieldValue(f, r, k === "add_le")
              : r;
        if (addrKind(f.kind) && typeof v === "string") {
          v = parseAddr(f.kind, v);
        }
        if (wideTag(v) && (f.kind === "uint64" || f.kind === "int64")) {
          v = wrapWide(v.bits, f.kind === "uint64");
        }
        storeField(o, f, v);
        const span =
          f.kind === "uint_bytes" && r?.tag === "range" && explicit == null
            ? fieldSpan(f, r, k === "add_le")
            : r;
        return treeChild(
          o,
          f.label,
          span,
          f.name,
          v?.tag === "bytearray" && ["oid", "rel_oid"].includes(f.kind)
            ? extract(asRange(v), f.kind)
            : v
        );
      }
      if (k === "add_packet_field") {
        const [f, r, enc, ...labels] = a;
        if (f?.tag !== "field" || !Object.hasOwn(fields, f.name) || r?.tag !== "range") {
          throw Error("Invalid add_packet_field");
        }
        const { v, display, span, failed } = packetFieldRead(f, r, enc);
        const label = f.label + (labels.length ? " " + labels.map(str).join(" ") : "");
        if (label.length > 4096) {
          throw Error("Tree text limit");
        }
        if (failed) {
          return multi([treeChild(o, label + " (invalid hexadecimal bytes)", span), null, null]);
        }
        storeField(o, f, display);
        return multi([
          treeChild(o, label, span, f.name, display),
          v,
          span.o - span.origin + span.n,
        ]);
      }
      if (k === "add_proto_expert_info") {
        const f = a[0];
        if (f?.tag !== "expert" || !Object.hasOwn(fields, f.name)) {
          throw Error("Unregistered expert");
        }
        o.values[f.name] = str(a[1] ?? f.label);
        if (o.experts) {
          luaExpertAdd(
            o.experts,
            f.name.split(".")[0],
            f.name,
            o.values[f.name],
            f.group,
            f.severity
          );
        }
        if (o.details) {
          const item = treeChild(o, o.values[f.name], null, f.name);
          if (item.item) {
            item.item.expert = {
              group: f.group ?? "",
              severity: f.severity ?? "",
            };
          }
        }
        return o;
      }
    }
    if (o?.tag === "table") {
      return invoke(read(o, k), [o, ...a]);
    }
    throw Error("Unsupported method " + k);
  }
  function evalList(xs) {
    const values = xs.map((x, i) => expression(x, i === xs.length - 1 && !x.parenthesized));
    return (e) => {
      const out = values.map((f) => f(e)),
        last = out.at(-1);
      if (last?.tag === "multi") {
        out.pop();
        out.push(...last.values);
      }
      return out;
    };
  }
  function expression(x, all = false) {
    switch (x[0]) {
      case "lit":
        return () => x[1];
      case "var":
        return (e) => getvar(e, x[1]);
      case "get": {
        let a = expression(x[1]),
          b = expression(x[2]);
        return (e) => read(a(e), b(e));
      }
      case "table": {
        let a = x[1].map(([k, v]) => [expression(k), expression(v)]);
        return (e) => {
          let t = table();
          for (let [k, v] of a) {
            put(t, k(e), v(e));
          }
          return t;
        };
      }
      case "call": {
        let a = expression(x[1]),
          b = evalList(x[2]);
        return (e) => invoke(a(e), b(e), all && !x.parenthesized);
      }
      case "method": {
        const k = x[2];
        if (optimize) {
          if ((k === "add" || k === "add_le") && x[3].length === 2) {
            const q = fixedRange(x[3][1]);
            if (q) {
              optimization.rangeFieldSites++;
              const target = expression(x[1]),
                field = expression(x[3][0]),
                le = k === "add_le";
              return (e) => {
                const t = target(e),
                  f = field(e),
                  r = q.base(e);
                if (r?.tag === "range" && t?.tag === "tree" && f?.tag === "field") {
                  checkRangeCall(r, q.o, q.n);
                  return directField(t, f, r, q.o, q.n, le);
                }
                return method(t, k, [f, invoke(r, [q.o, q.n])]);
              };
            }
          }
          const le = k.startsWith("le_"),
            kind = le ? k.slice(3) : k;
          if (x[3].length === 0 && directKinds.has(kind)) {
            const q = fixedRange(x[1]);
            if (q) {
              optimization.rangeReadSites++;
              return (e) => {
                const r = q.base(e);
                if (r?.tag === "range") {
                  checkRangeCall(r, q.o, q.n);
                  step();
                  return directNumeric(r, q.o, q.n, kind, le);
                }
                return method(invoke(r, [q.o, q.n]), k, []);
              };
            }
          }
        }
        let a = expression(x[1]),
          b = evalList(x[3]);
        return (e) => {
          const v = method(a(e), k, b(e));
          return v?.tag === "multi" && (!all || x.parenthesized) ? (v.values[0] ?? null) : v;
        };
      }
      case "un": {
        let a = expression(x[2]);
        return (e) => {
          let v = a(e);
          if (x[1] === "not") {
            return !truth(v);
          }
          if (x[1] === "~") {
            return wideTag(v) ? wrapWide(~v.bits, v.unsigned) : bitOp("not", v);
          }
          if (x[1] === "-") {
            return wideTag(v)
              ? wrapWide(v.unsigned ? v.bits : -wideNum(v), v.unsigned)
              : v?.tag === "nstime"
                ? nsFromTotal(-nsTotal(v))
                : typeof v === "bigint"
                  ? compact64(-v)
                  : numeric(-numeric(v));
          }
          if (typeof v === "string") {
            return v.length;
          }
          if (v?.tag === "range" || v?.tag === "bytearray") {
            return v.n;
          }
          if (v?.tag === "table") {
            let n = 0;
            for (;;) {
              step();
              if (!v.map.has(n + 1)) {
                return n;
              }
              n++;
            }
          }
          throw Error("Unsupported length operand");
        };
      }
      case "bin": {
        let a = expression(x[2]),
          b = expression(x[3]),
          op = x[1];
        const run = (e) => {
          let u = a(e);
          if (op === "and") {
            return truth(u) ? b(e) : u;
          }
          if (op === "or") {
            return truth(u) ? u : b(e);
          }
          let v = b(e);
          if (wideTag(u) || wideTag(v)) {
            return wideOp(op, u, v);
          }
          if (u?.tag === "address" || v?.tag === "address") {
            return addrBinary(op, u, v);
          }
          if (u?.tag === "nstime" || v?.tag === "nstime") {
            return nsBinary(op, u, v);
          }
          if (op === "==") {
            return equal64(u, v);
          }
          if (op === "~=") {
            return !equal64(u, v);
          }
          if (["&", "|", "~", "<<", ">>"].includes(op)) {
            return bitOp(op, u, v);
          }
          if (op === "..") {
            if (
              !["string", "number", "bigint"].includes(typeof u) ||
              !["string", "number", "bigint"].includes(typeof v)
            ) {
              throw Error("Invalid concatenation");
            }
            let s = str(u) + str(v);
            if (s.length > 8192) {
              throw Error("String limit");
            }
            return s;
          }
          if (["<", ">", "<=", ">="].includes(op)) {
            if (
              !(typeof u === "string" && typeof v === "string") &&
              !(["number", "bigint"].includes(typeof u) && ["number", "bigint"].includes(typeof v))
            ) {
              throw Error("Invalid comparison");
            }
            return op === "<" ? u < v : op === ">" ? u > v : op === "<=" ? u <= v : u >= v;
          }
          if (op === "^") {
            const n = Math.pow(Number(u), Number(v));
            return numeric(n);
          }
          if (
            isInteger64(u) &&
            isInteger64(v) &&
            op !== "/" &&
            (typeof u === "bigint" ||
              typeof v === "bigint" ||
              (op === "+" && !Number.isSafeInteger(u + v)) ||
              (op === "-" && !Number.isSafeInteger(u - v)) ||
              (op === "*" && !Number.isSafeInteger(u * v)))
          ) {
            const a = i64(u),
              b = i64(v);
            return compact64(
              op === "+"
                ? a + b
                : op === "-"
                  ? a - b
                  : op === "*"
                    ? a * b
                    : op === "//"
                      ? floor64(a, b)
                      : a - floor64(a, b) * b
            );
          }
          if (typeof u === "bigint" || typeof v === "bigint") {
            u = Number(u);
            v = Number(v);
          }
          u = numeric(u);
          v = numeric(v);
          return numeric(
            op === "+"
              ? u + v
              : op === "-"
                ? u - v
                : op === "*"
                  ? u * v
                  : op === "/"
                    ? u / v
                    : op === "//"
                      ? Math.floor(u / v)
                      : u % v !== 0 && u < 0 !== v < 0
                        ? (u % v) + v
                        : u % v
          );
        };
        if (optimize && x[2][0] === "lit" && x[3][0] === "lit") {
          try {
            const v = run(null);
            optimization.constantSites++;
            return () => v;
          } catch {}
        }
        return run;
      }
      case "fn": {
        let body = program(x[2]);
        if (debugTrace) {
          body = tracedBody(body, x.debugName || "<anonymous>");
        }
        return (e) => {
          for (let scope = e; scope && !scope.readonly; scope = scope.parent) {
            scope.captured = true;
          }
          const f = fn((a) => {
            let local = env(e);
            x[1].forEach((k, i) => local.vars.set(k, a[i] ?? null));
            return body(local)?.value ?? null;
          });
          fnMeta.set(f, { ast: x, env: e });
          return f;
        };
      }
      default:
        throw Error("Invalid IR");
    }
  }
  function program(list) {
    const ops = list.map((s) => {
      let code = s[0];
      if (debugTrace) {
        if (["local", "localfn", "set"].includes(code) && s[2]?.[0] === "fn") {
          s[2].debugName = debugName(s[1]);
        }
        if (code === "localmulti" || code === "setmulti") {
          s[2].forEach((value, i) => {
            if (value[0] === "fn") {
              value.debugName = debugName(s[1][i]);
            }
          });
        }
      }
      if (code === "local" || code === "localfn") {
        let v = expression(s[2]);
        return (e) => {
          if (code === "localfn") {
            const local = e.captured ? env(e) : e;
            local.vars.set(s[1], null);
            local.vars.set(s[1], v(local));
            if (local !== e) {
              return { lexical: local };
            }
            return;
          }
          const value = v(e),
            local = e.captured ? env(e) : e;
          local.vars.set(s[1], value);
          if (local !== e) {
            return { lexical: local };
          }
        };
      }
      if (code === "localmulti") {
        const names = s[1],
          values = s[2].map((x, i) => expression(x, i === s[2].length - 1));
        return (e) => {
          const out = values.map((f) => f(e)),
            last = out.at(-1);
          if (last?.tag === "multi") {
            out.pop();
            out.push(...last.values);
          }
          const local = e.captured ? env(e) : e;
          names.forEach((n, i) => local.vars.set(n, out[i] ?? null));
          if (local !== e) {
            return { lexical: local };
          }
        };
      }
      if (code === "setmulti") {
        const targets = s[1].map((lhs) => {
            if (lhs[0] === "var") {
              return (e) => (v) => setvar(e, lhs[1], v);
            }
            const a = expression(lhs[1]),
              k = expression(lhs[2]);
            return (e) => {
              const t = a(e),
                key = k(e);
              return (v) => put(t, key, v);
            };
          }),
          values = evalList(s[2]);
        return (e) => {
          const setters = targets.map((f) => f(e)),
            out = values(e);
          setters.forEach((f, i) => f(out[i] ?? null));
        };
      }
      if (code === "set") {
        let lhs = s[1],
          v = expression(s[2]);
        if (lhs[0] === "var") {
          return (e) => setvar(e, lhs[1], v(e));
        }
        let a = expression(lhs[1]);
        if (lhs[2][0] === "lit") {
          return (e) => put(a(e), lhs[2][1], v(e));
        }
        const k = expression(lhs[2]);
        return (e) => put(a(e), k(e), v(e));
      }
      if (code === "for") {
        const first = expression(s[2]),
          last = expression(s[3]),
          delta = expression(s[4]),
          body = program(s[5]);
        return (e) => {
          let i = int(first(e));
          const end = int(last(e)),
            d = int(delta(e));
          if (!d) {
            throw Error("Numeric for step must not be zero");
          }
          while (d > 0 ? i <= end : i >= end) {
            step();
            const local = env(e);
            local.vars.set(s[1], i);
            const r = body(local);
            if (r) {
              if (r.breakLoop) {
                return null;
              }
              return r;
            }
            if (i === end) {
              break;
            }
            const next = i + d;
            if (d > 0 ? next > end : next < end) {
              break;
            }
            i = int(next);
          }
          return null;
        };
      }
      if (code === "ipairs") {
        const source = expression(s[2]),
          body = program(s[3]),
          names = s[1];
        return (e) => {
          const t = source(e);
          if (t?.tag !== "table") {
            throw Error("ipairs expects a table");
          }
          for (let i = 1; ; i++) {
            step();
            const v = read(t, i);
            if (v === null) {
              break;
            }
            const local = env(e);
            local.vars.set(names[0], i);
            for (let j = 1; j < names.length; j++) {
              local.vars.set(names[j], j === 1 ? v : null);
            }
            const r = body(local);
            if (r) {
              if (r.breakLoop) {
                return null;
              }
              return r;
            }
          }
          return null;
        };
      }
      if (code === "pairs") {
        const source = expression(s[2]),
          body = program(s[3]),
          names = s[1];
        return (e) => {
          const t = source(e);
          if (t?.tag !== "table") {
            throw Error("pairs expects a table");
          }
          const keys = Array.from(t.map.keys());
          for (const k of keys) {
            step();
            if (!t.map.has(k)) {
              continue;
            }
            const local = env(e);
            local.vars.set(names[0], k);
            for (let j = 1; j < names.length; j++) {
              local.vars.set(names[j], j === 1 ? t.map.get(k) : null);
            }
            const r = body(local);
            if (r) {
              if (r.breakLoop) {
                return null;
              }
              return r;
            }
          }
          return null;
        };
      }
      if (code === "genericfor") {
        const source = evalList(s[2]),
          body = program(s[3]),
          names = s[1];
        return (e) => {
          const [iterator, state = null, initial = null, closing = null] = source(e);
          if (closing !== null) {
            throw Error("Generic for closing value unsupported");
          }
          if (iterator?.tag !== "fn") {
            throw Error("Expected iterator function");
          }
          let control = initial;
          for (;;) {
            step();
            const result = invoke(iterator, [state, control], true),
              values = result?.tag === "multi" ? result.values : [result];
            control = values[0] ?? null;
            if (control === null) {
              return null;
            }
            const local = env(e);
            names.forEach((n, i) => local.vars.set(n, values[i] ?? null));
            const r = body(local);
            if (r) {
              if (r.breakLoop) {
                return null;
              }
              return r;
            }
          }
        };
      }
      if (code === "while" || code === "repeat") {
        const condition = expression(s[1]),
          body = program(s[2]),
          post = code === "repeat";
        return (e) => {
          const tail = post ? {} : null;
          for (;;) {
            step();
            if (!post && !truth(condition(e))) {
              return null;
            }
            const local = env(e),
              r = body(local, tail);
            if (r) {
              if (r.breakLoop) {
                return null;
              }
              return r;
            }
            if (post && truth(condition(tail.env ?? local))) {
              return null;
            }
          }
        };
      }
      if (code === "break") {
        return () => ({ breakLoop: true });
      }
      if (code === "returnmulti") {
        const v = evalList(s[1]);
        return (e) => ({ value: multi(v(e)) });
      }
      if (code === "return") {
        let v = expression(s[1], !s[1].parenthesized);
        return (e) => ({ value: v(e) });
      }
      if (code === "exec") {
        let v = expression(s[1]);
        return (e) => {
          v(e);
        };
      }
      if (code === "if") {
        let b = s[1].map(([c, p]) => [expression(c), program(p)]),
          n = program(s[2]);
        return (e) => {
          for (let [c, p] of b) {
            if (truth(c(e))) {
              return p(env(e));
            }
          }
          return n(env(e));
        };
      }
      throw Error("Unsupported IR instruction");
    });
    // Debug builds wrap statement sites at compile time. Normal bulk code has no hook or snapshot branch.
    if (debugTrace) {
      for (let i = 0; i < ops.length; i++) {
        const run = ops[i],
          s = list[i];
        ops[i] = (e) => {
          if (phase !== "packet") {
            return run(e);
          }
          const frame = debugFrames.at(-1),
            previous = frame?.site;
          const site = debugTrace(s.file, s.line, callDepth, e, debugFrames);
          if (!frame) {
            return run(e);
          }
          frame.site = site;
          try {
            return run(e);
          } finally {
            frame.site = previous;
          }
        };
      }
    }
    return (e, tail = null) => {
      for (let i = 0; i < ops.length; i++) {
        step();
        try {
          const r = ops[i](e);
          if (r?.lexical) {
            e = r.lexical;
            continue;
          }
          if (r) {
            return r;
          }
        } catch (err) {
          throw Error("line " + list[i].line + ": " + err.message);
        }
      }
      if (tail) {
        tail.env = e;
      }
      return null;
    };
  }
  const root = env(null);
  root.readonly = true;
  root.vars.set("DESEGMENT_ONE_MORE_SEGMENT", 0x0fffffff);
  root.vars.set("DESEGMENT_UNTIL_FIN", 0x0ffffffe);
  const builtin = (k, f) => root.vars.set(k, fn(f));
  builtin("print", (a) => {
    if (printLog?.enabled) {
      const context = printContext ?? {
        engine: "Lua IR",
        file: phase === "load" ? loadingFile : "",
        stage: phase === "load" ? "initialization" : "callback",
      };
      {
        const args = a.map((v) =>
          v?.tag === "range"
            ? "Tvb (" + v.n + " bytes)"
            : v?.tag === "bytearray"
              ? "ByteArray (" + v.n + " bytes)"
              : v?.tag === "column"
                ? v.text
                : v?.tag
                  ? "[" + v.tag + "]"
                  : v
        );
        printLog.append(context, args);
      }
    }
    return null;
  });
  builtin("dissect_tcp_pdus", () => {
    throw Error("Unsupported TCP helper: use the canonical fixed/length-field wrapper");
  });
  const lib = (k, o) => root.vars.set(k, obj(o));
  builtin("Field", (a) => {
    if (
      phase !== "load" ||
      a.length !== 1 ||
      typeof a[0] !== "string" ||
      !psLuaExtractableName(a[0])
    ) {
      throw Error("Field.new requires a supported literal field name at load time");
    }
    const name = a[0];
    if (extractorNames.size >= 128 && !extractorNames.has(name)) {
      throw Error("Field extractor limit (128)");
    }
    extractorNames.add(name);
    const f = fn((args) => {
      if (args.length || nativeFieldContext === null) {
        throw Error("Field extractor requires packet callback");
      }
      const v = Object.hasOwn(nativeFieldContext, name) ? nativeFieldContext[name] : undefined;
      const values = Array.isArray(v) ? v : v === undefined ? [] : [v];
      return multi(
        values
          .slice(0, 256)
          .filter(psLuaFieldScalar)
          .map((value) => {
            step();
            return {
              tag: "fieldinfo",
              name,
              value: typedFieldAddress(name, value),
            };
          })
      );
    });
    f.extractor = name;
    return f;
  });
  getvar(root, "Field").fieldClass = true;
  const fieldKinds = [
    "uint8",
    "int8",
    "uint16",
    "int16",
    "uint24",
    "int24",
    "uint32",
    "int32",
    "uint64",
    "int64",
    "float",
    "double",
    "bool",
    "string",
    "stringz",
    "bytes",
    "ipv4",
    "ipv6",
    "ether",
    "guid",
    "oid",
    "rel_oid",
    "eui64",
    "uint_bytes",
    "absolute_time",
    "relative_time",
  ]; // RC27: copy numeric enum / true-false valuestring tables once at registration.
  function compileValueMapping(kind, t) {
    if (t == null) {
      return null;
    }
    if (!/^(?:u?int(?:8|16|24|32|64)|bool)$/.test(kind)) {
      throw Error("Value mappings supported only for integer and boolean ProtoFields");
    }
    if (t.tag !== "table") {
      throw Error("ProtoField valuestring must be a table");
    }
    const m = new Map();
    for (const [k, v] of t.map) {
      if (!Number.isSafeInteger(k) || typeof v !== "string" || v.length > 4096) {
        throw Error(
          "ProtoField valuestring requires exact integer keys and string labels (max 4096 characters)"
        );
      }
      if (kind === "bool" && k !== 1 && k !== 2) {
        throw Error("Boolean valuestring requires {trueLabel, falseLabel}");
      }
      m.set(k, v);
    }
    if (kind === "bool" && (!m.has(1) || !m.has(2))) {
      throw Error("Boolean valuestring requires {trueLabel, falseLabel}");
    }
    return m;
  }
  const descriptor = (name, label, tag, kind, mask = null, valueMapping = null) => {
    if (
      typeof name !== "string" ||
      !/^[a-zA-Z_][\w]*(?:\.[\w]+)+$/.test(name) ||
      name.length > 128
    ) {
      throw Error("Invalid field name");
    }
    if (Object.hasOwn(fields, name)) {
      throw Error("Duplicate field " + name + " (already registered by " + fieldOwners[name] + ")");
    }
    if (valueMapping && (name.length + 6 > 128 || Object.hasOwn(fields, name + ".label"))) {
      throw Error("Invalid or duplicate enum label field " + name + ".label");
    }
    if (Object.keys(fields).length + (valueMapping ? 2 : 1) > 4096) {
      throw Error("Field limit");
    }
    const text = str(label ?? name);
    if (text.length > 512) {
      throw Error("Field label limit");
    }
    fields[name] = text;
    fieldOwners[name] = loadingFile;
    if (valueMapping) {
      fields[name + ".label"] = text.slice(0, 499) + " (enum label)";
      fieldOwners[name + ".label"] = loadingFile;
    }
    return { tag, name, label: fields[name], kind, mask, valueMapping };
  };
  builtin("Proto", (a) => {
    if (phase !== "load" || typeof a[0] !== "string") {
      throw Error("Invalid Proto");
    }
    if (protos.has(a[0])) {
      throw Error(
        "Duplicate Proto " + a[0] + " (already registered by " + protos.get(a[0]).owner + ")"
      );
    }
    const p = obj({ prefs: table(), fields: table(), experts: table() });
    p.proto = a[0];
    p.description = str(a[1] ?? a[0]);
    p.owner = loadingFile;
    protos.set(a[0], p);
    return p;
  });
  getvar(root, "Proto").protoClass = true;
  function makeField(k, name, label, mapping, mask, displayBase) {
    if (
      timeKind(k) &&
      (mapping != null ||
        (mask != null && mask !== 0) ||
        (k === "absolute_time" &&
          displayBase != null &&
          !["local", "utc", "doy_utc"].includes(displayBase)) ||
        (k === "relative_time" && displayBase != null && displayBase !== 0))
    ) {
      throw Error("Invalid ProtoField time options");
    }
    if (k === "framenum") {
      if (
        (mapping != null && (!Number.isInteger(mapping) || mapping < 0 || mapping > 4)) ||
        (mask != null && mask !== 0) ||
        (displayBase != null && displayBase !== 0)
      ) {
        throw Error("Invalid ProtoField.framenum options");
      }
      k = "uint32";
      mapping = null;
      mask = null;
    }
    if (["oid", "rel_oid", "eui64", "uint_bytes"].includes(k) && mask != null && mask !== 0) {
      throw Error("Unsupported field mask");
    }
    if (displayBase === "range_string" || displayBase === "unit_string") {
      throw Error("Unsupported ProtoField display base " + displayBase);
    }
    if (phase !== "load") {
      throw Error("Field registration only at load");
    }
    if (!fieldKinds.includes(k)) {
      throw Error("Unsupported ProtoField type " + k);
    }
    const valueMapping = compileValueMapping(k, mapping);
    if (mask != null && (k === "uint64" || k === "int64")) {
      let m;
      if (typeof mask === "string") {
        if (!/^(?:0x[0-9a-f]{1,16}|[0-9]{1,20})$/i.test(mask)) {
          throw Error("Invalid 64-bit mask");
        }
        m = BigInt(mask);
        if (m > (1n << 64n) - 1n) {
          throw Error("64-bit mask out of range");
        }
      } else {
        m = wideRaw(mask);
      }
      mask = m === 0n ? 0 : "0x" + m.toString(16);
    } else if (mask != null && (!Number.isInteger(mask) || mask < 0 || mask > 0xffffffff)) {
      throw Error("Unsupported field mask");
    }
    return descriptor(name, label, "field", k, mask ?? null, valueMapping);
  }
  const types = Object.fromEntries(fieldKinds.map((k) => [k.toUpperCase(), k]));
  Object.assign(types, {
    BOOLEAN: "bool",
    IPv4: "ipv4",
    IPv6: "ipv6",
    CHAR: "uint8",
    FRAMENUM: "framenum",
  });
  lib("frametype", { NONE: 0, REQUEST: 1, RESPONSE: 2, ACK: 3, DUP_ACK: 4 });
  lib("ftypes", types);
  lib("ProtoField", {
    ...Object.fromEntries(
      fieldKinds.map((k) => [
        k,
        fn((a) => {
          if (k === "absolute_time" || k === "relative_time") {
            return makeField(k, a[0], a[1], null, null, k === "absolute_time" ? a[2] : null);
          }
          if (
            [
              "string",
              "stringz",
              "bytes",
              "ipv4",
              "ipv6",
              "ether",
              "guid",
              "oid",
              "rel_oid",
              "eui64",
              "uint_bytes",
            ].includes(k)
          ) {
            return makeField(k, a[0], a[1], null, null, a[2]);
          }
          if (k === "float" || k === "double") {
            if (a[2]?.tag === "table") {
              throw Error("Unit mappings unsupported");
            }
            return makeField(k, a[0], a[1], null, null, null);
          }
          return makeField(k, a[0], a[1], a[3], a[4], a[2]);
        }),
      ])
    ),
    char: fn((a) => makeField("uint8", a[0], a[1], a[3], a[4], a[2])),
    framenum: fn((a) => makeField("framenum", a[0], a[1], a[3], a[4], a[2])),
    new: fn((a) => makeField(a[2], a[1], a[0], a[3], a[5], a[4])),
  });
  for (const [name, u] of [
    ["UInt64", true],
    ["Int64", false],
  ]) {
    lib(name, {
      new: fn((a) => newWide(a, u)),
      min: fn(() => wrapWide(u ? 0n : -(1n << 63n), u)),
      max: fn(() => wrapWide(u ? (1n << 64n) - 1n : (1n << 63n) - 1n, u)),
      fromhex: fn((a) => {
        const t = a[0];
        if (typeof t !== "string" || !/^[0-9a-f]{1,16}$/i.test(t)) {
          throw Error("Invalid 64-bit hex");
        }
        return wrapWide(BigInt("0x" + t), u);
      }),
      decode: fn((a) => wideDecode(a, u)),
    });
    getvar(root, name).wideClass = u;
  }
  lib("Address", {
    ip: fn((a) => parseAddr("ipv4", a[0])),
    ipv6: fn((a) => parseAddr("ipv6", a[0])),
    ether: fn((a) => parseAddr("ether", a[0])),
  });
  lib("NSTime", { new: fn(newNS) });
  getvar(root, "NSTime").nstimeClass = true;
  lib("ByteArray", {
    new: fn(newByteArray),
    tvb: fn((a) => {
      if (a[0]?.tag !== "bytearray") {
        throw Error("Expected ByteArray");
      }
      return asRange(a[0]);
    }),
  });
  getvar(root, "ByteArray").bytearrayClass = true;
  root.vars.set("ENC_BIG_ENDIAN", 0);
  root.vars.set("ENC_LITTLE_ENDIAN", 0x80000000);
  root.vars.set("ENC_ASCII", 0);
  for (const [k, v] of Object.entries({
    ENC_NA: 0,
    ENC_UTF_8: 2,
    ENC_STR_HEX: 0x02000000,
    ENC_SEP_NONE: 0x10000,
    ENC_SEP_COLON: 0x20000,
    ENC_SEP_DASH: 0x40000,
    ENC_SEP_DOT: 0x80000,
    ENC_SEP_SPACE: 0x100000,
  })) {
    root.vars.set(k, v);
  }
  lib("base", {
    DEC: 10,
    HEX: 16,
    NONE: 0,
    OCT: 8,
    DEC_HEX: 10,
    HEX_DEC: 16,
    ASCII: 0,
    UNICODE: 0,
    DOT: 0,
    DASH: 0,
    COLON: 0,
    SPACE: 0,
    RANGE_STRING: "range_string",
    UNIT_STRING: "unit_string",
    LOCAL: "local",
    UTC: "utc",
    DOY_UTC: "doy_utc",
  });
  lib("ProtoExpert", {
    new: fn((a) => {
      if (phase !== "load") {
        throw Error("Expert registration only at load");
      }
      return {
        ...descriptor(a[0], a[1], "expert", "string"),
        group:
          {
            1: "MALFORMED",
            2: "PROTOCOL",
            3: "SEQUENCE",
            4: "CHECKSUM",
            5: "REASSEMBLE",
            6: "UNDECODED",
            7: "REQUEST_CODE",
            8: "RESPONSE_CODE",
            9: "SECURITY",
            10: "DEBUG",
          }[a[2]] ?? "",
        severity: { 1: "WARN", 2: "ERROR", 3: "NOTE", 4: "CHAT" }[a[3]] ?? "",
      };
    }),
  });
  lib("expert", {
    group: obj({
      MALFORMED: 1,
      PROTOCOL: 2,
      SEQUENCE: 3,
      CHECKSUM: 4,
      REASSEMBLE: 5,
      UNDECODED: 6,
      REQUEST_CODE: 7,
      RESPONSE_CODE: 8,
      SECURITY: 9,
      DEBUG: 10,
    }),
    severity: obj({ WARN: 1, ERROR: 2, NOTE: 3, CHAT: 4 }),
  });
  lib(
    "Pref",
    Object.fromEntries(["string", "bool", "uint", "enum"].map((k) => [k, fn((a) => a[1] ?? null)]))
  );
  lib("Dissector", {
    get: fn((a) => {
      if (a[0] === "data") {
        return { tag: "rawdissector" };
      }
      if (typeof a[0] !== "string" || !protos.has(a[0])) {
        throw Error("Unknown or unsupported Lua dissector " + a[0]);
      }
      return { tag: "dissector", proto: protos.get(a[0]) };
    }),
  });
  lib("DissectorTable", {
    get: fn((a) => {
      let proto = a[0] === "udp.port" ? "udp" : a[0] === "tcp.port" ? "tcp" : null;
      if (!proto) {
        throw Error("Unsupported dissector table");
      }
      return { tag: "route", routes: routes[proto] };
    }),
  });
  builtin("set_plugin_info", (a) => {
    if (phase !== "load" || a[0]?.tag !== "table") {
      throw Error("set_plugin_info requires a load-time table");
    }
    const m = Object.create(null);
    for (const [k, v] of a[0].map) {
      if (typeof k !== "string" || typeof v !== "string" || k.length > 64 || v.length > 4096) {
        throw Error("Invalid plugin metadata");
      }
      m[k] = v;
    }
    pluginInfo[loadingFile] = m;
    return null;
  });
  lib(
    "math",
    Object.fromEntries(
      ["floor", "ceil", "abs", "sqrt", "min", "max"].map((k) => [
        k,
        fn((a) => numeric(Math[k](...a.map(numeric)))),
      ])
    )
  );
  builtin("tostring", (a) => str(a[0]));
  builtin("tonumber", (a) => {
    if (typeof a[0] === "number") {
      return a[0];
    }
    if (typeof a[0] !== "string" || a[1] !== undefined) {
      throw Error("Unsupported tonumber");
    }
    const v = Number(a[0]);
    return a[0].trim() && Number.isFinite(v) && (!Number.isInteger(v) || Number.isSafeInteger(v))
      ? v
      : null;
  });
  // Internal standard-library modules are resolved without plugin files.
  const binaryString = (x) => {
    if (typeof x !== "string") {
      throw Error("Expected string");
    }
    return x;
  };
  // RC14: bounded byte-oriented Lua string operations. No host RegExp execution of plugin patterns.
  const multi = (values) => ({ tag: "multi", values });
  const byteString = (x) => {
    const s = binaryString(x);
    if (s.length > 8192) {
      throw Error("String limit");
    }
    for (let i = 0; i < s.length; i++) {
      if (s.charCodeAt(i) > 255) {
        throw Error("Expected byte string");
      }
    }
    return s;
  };
  const stringLimit = (s) => {
    if (s.length > 8192) {
      throw Error("String limit");
    }
    return s;
  };
  const strArgs = (a, min, max) => {
    if (a.length < min || a.length > max) {
      throw Error("Invalid string function arguments");
    }
  };
  const asciiCase = (s, upper) =>
    s.replace(upper ? /[a-z]/g : /[A-Z]/g, (c) => (upper ? c.toUpperCase() : c.toLowerCase()));
  const relative = (i, n) => (i < 0 ? n + i + 1 : i);
  const { luaPattern, patternSearch } = psLuaPatternEngine(byteString, step);
  function stringSearch(a, find) {
    strArgs(a, 2, find ? 4 : 3);
    const s = byteString(a[0]),
      p = byteString(a[1]),
      i = Math.max(1, relative(int(a[2] ?? 1), s.length)) - 1;
    if (i > s.length) {
      return multi([null]);
    }
    if (find && truth(a[3] ?? null)) {
      const j = s.indexOf(p, i);
      return multi(j < 0 ? [null] : [j + 1, j + p.length]);
    }
    const m = patternSearch(s, luaPattern(p), i);
    if (!m) {
      return multi([null]);
    }
    return multi(
      find ? [m.start + 1, m.end, ...m.caps] : m.caps.length ? m.caps : [s.slice(m.start, m.end)]
    );
  }
  function stringGmatch(a) {
    strArgs(a, 2, 3);
    const s = byteString(a[0]),
      pat = luaPattern(a[1], false),
      createdPhase = phase;
    let search = Math.max(1, relative(int(a[2] ?? 1), s.length)) - 1,
      last = -1;
    return fn(() => {
      if (phase !== createdPhase) {
        throw Error("Persistent gmatch iterator unsupported");
      }
      while (search <= s.length) {
        const m = patternSearch(s, pat, search);
        if (!m) {
          search = s.length + 1;
          return null;
        }
        if (m.end === last) {
          search = m.start + 1;
          continue;
        }
        last = m.end;
        search = m.end;
        return multi(m.caps.length ? m.caps : [s.slice(m.start, m.end)]);
      }
      return null;
    });
  }
  function stringReplace(a) {
    strArgs(a, 3, 4);
    const s = byteString(a[0]),
      p = luaPattern(a[1]),
      rep = a[2],
      limit = int(a[3] ?? s.length + 1);
    if (!["string", "number"].includes(typeof rep) && !["fn", "table"].includes(rep?.tag)) {
      throw Error("Invalid gsub replacement");
    }
    let out = "",
      cursor = 0,
      search = 0,
      count = 0,
      last = -1;
    while (search <= s.length && count < limit) {
      const m = patternSearch(s, p, search);
      if (!m) {
        break;
      }
      if (m.end === last) {
        if (p.anchored) {
          break;
        }
        search = m.start + 1;
        continue;
      }
      const whole = s.slice(m.start, m.end),
        args = m.caps.length ? m.caps : [whole];
      let v;
      if (rep?.tag === "fn") {
        v = invoke(rep, args);
      } else if (rep?.tag === "table") {
        v = read(rep, args[0]);
      } else {
        v = "";
        const text = byteString(str(rep));
        for (let j = 0; j < text.length; j++) {
          let c = text[j];
          if (c === "%") {
            c = text[++j];
            if (c === "%") {
              v += "%";
            } else if (c === "0") {
              v += whole;
            } else if (c && /[1-9]/.test(c) && Number(c) <= args.length) {
              v += str(args[Number(c) - 1]);
            } else {
              throw Error("Invalid gsub replacement capture");
            }
          } else {
            v += c;
          }
          stringLimit(v);
        }
      }
      if (v === null || v === false) {
        v = whole;
      }
      if (!["string", "number"].includes(typeof v)) {
        throw Error("Invalid gsub replacement value");
      }
      out = stringLimit(out + s.slice(cursor, m.start) + str(v));
      cursor = m.end;
      last = m.end;
      count++;
      search = m.end;
      if (p.anchored) {
        break;
      }
    }
    return multi([stringLimit(out + s.slice(cursor)), count]);
  }
  function stringFormat(a) {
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
      step();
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
        text = String.fromCharCode(n);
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
  // Explicit portable packing ABI: little endian native, 32-bit C int, 64-bit long/Lua integer/size_t, no default padding.
  function packSpec(fmt) {
    fmt = byteString(fmt);
    if (fmt.length > 256) {
      throw Error("Pack format limit");
    }
    let le = true,
      align = 1,
      items = [];
    for (let i = 0; i < fmt.length; i++) {
      const c = fmt[i];
      if (c === " ") {
        continue;
      }
      if (c === "<" || c === ">" || c === "=") {
        le = c !== ">";
        continue;
      }
      const m = fmt.slice(i + 1).match(/^\d+/),
        has = !!m;
      let n = has ? Number(m[0]) : null;
      if ("iIcs!".includes(c) && has) {
        i += m[0].length;
      } else if (has) {
        throw Error("Unexpected pack size");
      }
      if (c === "!") {
        align = n ?? 8;
        if (![1, 2, 4, 8, 16].includes(align)) {
          throw Error("Invalid pack alignment");
        }
        continue;
      }
      let size,
        kind,
        signed = false;
      if ("bBhHlLjJTiI".includes(c)) {
        kind = "int";
        signed = "bh lji".replaceAll(" ", "").includes(c);
        size = {
          b: 1,
          B: 1,
          h: 2,
          H: 2,
          l: 8,
          L: 8,
          j: 8,
          J: 8,
          T: 8,
          i: n ?? 4,
          I: n ?? 4,
        }[c];
        if (!Number.isInteger(size) || size < 1 || size > 16) {
          throw Error("Invalid pack integer size");
        }
      } else if ("fdn".includes(c)) {
        kind = "float";
        size = c === "f" ? 4 : 8;
      } else if (c === "c") {
        kind = "fixed";
        size = n;
        if (size === null || size > 8192) {
          throw Error("Invalid fixed string size");
        }
      } else if (c === "s") {
        kind = "sized";
        size = n ?? 8;
        if (size < 1 || size > 16) {
          throw Error("Invalid size prefix");
        }
      } else if (c === "z") {
        kind = "zero";
        size = 1;
      } else if (c === "x") {
        kind = "pad";
        size = 1;
      } else {
        throw Error("Unsupported pack format " + c);
      }
      const boundary = ["fixed", "zero", "pad"].includes(kind) ? 1 : Math.min(size, align);
      if (boundary & (boundary - 1)) {
        throw Error("Invalid pack alignment");
      }
      items.push({ kind, size, le, signed, boundary });
    }
    return items;
  }
  function stringPack(a, unpack = false) {
    strArgs(a, unpack ? 2 : 1, unpack ? 3 : 257);
    const items = packSpec(a[0]),
      s = unpack ? byteString(a[1]) : "",
      scratch = new Uint8Array(8);
    let data = unpack ? scratch : new Uint8Array(64),
      dv = new DataView(data.buffer),
      pos = unpack ? relative(int(a[2] ?? 1), s.length) - 1 : 0,
      arg = 1;
    const values = [];
    if (pos < 0 || pos > s.length) {
      throw Error("Unpack position out of bounds");
    }
    const bound = (n) => {
      if (n < 0 || n > (unpack ? s.length : 8192) - pos) {
        throw Error(unpack ? "Unpack data too short" : "String limit");
      }
      if (!unpack && pos + n > data.length) {
        const grown = new Uint8Array(Math.min(8192, Math.max(pos + n, data.length * 2)));
        grown.set(data);
        data = grown;
        dv = new DataView(data.buffer);
      }
    };
    const writeInt = (v, n, le, signed) => {
      let b = BigInt(int(v)),
        bits = BigInt(n * 8),
        min = signed ? -(1n << (bits - 1n)) : 0n,
        max = signed ? (1n << (bits - 1n)) - 1n : (1n << bits) - 1n;
      if (!signed && n >= 8 && b < 0n) {
        b = BigInt.asUintN(64, b);
      }
      if (b < min || b > max) {
        throw Error("Pack integer overflow");
      }
      b = BigInt.asUintN(n * 8, b);
      bound(n);
      for (let i = 0; i < n; i++) {
        data[pos + (le ? i : n - 1 - i)] = Number(b & 255n);
        b >>= 8n;
      }
      pos += n;
    };
    const readInt = (n, le, signed) => {
      bound(n);
      let b = 0n;
      for (let i = 0; i < n; i++) {
        b = b * 256n + BigInt(s.charCodeAt(pos + (le ? n - 1 - i : i)));
      }
      pos += n;
      if (signed) {
        b = BigInt.asIntN(n * 8, b);
      }
      const v = Number(b);
      if (!Number.isSafeInteger(v)) {
        throw Error("Unpack integer outside exact range");
      }
      return v;
    };
    const writeString = (t) => {
      bound(t.length);
      for (let i = 0; i < t.length; i++) {
        data[pos++] = t.charCodeAt(i);
      }
    };
    for (const z of items) {
      step();
      const { kind, size, le, signed, boundary } = z,
        pad = (boundary - (pos % boundary)) % boundary;
      bound(pad);
      pos += pad;
      if (kind === "pad") {
        bound(1);
        pos++;
        continue;
      }
      if (unpack) {
        let v;
        if (kind === "int") {
          v = readInt(size, le, signed);
        } else if (kind === "float") {
          bound(size);
          for (let i = 0; i < size; i++) {
            data[i] = s.charCodeAt(pos + i);
          }
          v = numeric(size === 4 ? dv.getFloat32(0, le) : dv.getFloat64(0, le));
          pos += size;
        } else if (kind === "zero") {
          const end = s.indexOf("\0", pos);
          if (end < 0) {
            throw Error("Unterminated packed string");
          }
          v = s.slice(pos, end);
          pos = end + 1;
        } else {
          const n = kind === "fixed" ? size : readInt(size, le, false);
          bound(n);
          v = s.slice(pos, pos + n);
          pos += n;
        }
        values.push(v);
      } else {
        const v = a[arg++];
        if (v === undefined) {
          throw Error("Missing pack argument");
        }
        if (kind === "int") {
          writeInt(v, size, le, signed);
        } else if (kind === "float") {
          bound(size);
          const n = numeric(v);
          if (size === 4) {
            if (!Number.isFinite(Math.fround(n))) {
              throw Error("Pack float overflow");
            }
            dv.setFloat32(pos, n, le);
          } else {
            dv.setFloat64(pos, n, le);
          }
          pos += size;
        } else {
          const t = byteString(v);
          if (kind === "fixed") {
            if (t.length > size) {
              throw Error("Packed string too long");
            }
            bound(size);
            writeString(t);
            pos += size - t.length;
          } else if (kind === "zero") {
            if (t.includes("\0")) {
              throw Error("Embedded zero in packed string");
            }
            writeString(t);
            bound(1);
            pos++;
          } else {
            writeInt(t.length, size, le, false);
            writeString(t);
          }
        }
      }
    }
    return unpack ? multi([...values, pos + 1]) : String.fromCharCode(...data.subarray(0, pos));
  }
  lib("string", {
    upper: fn((a) => {
      strArgs(a, 1, 1);
      return asciiCase(byteString(a[0]), true);
    }),
    lower: fn((a) => {
      strArgs(a, 1, 1);
      return asciiCase(byteString(a[0]), false);
    }),
    format: fn(stringFormat),
    find: fn((a) => stringSearch(a, true)),
    match: fn((a) => stringSearch(a, false)),
    gsub: fn(stringReplace),
    gmatch: fn(stringGmatch),
    pack: fn((a) => stringPack(a)),
    unpack: fn((a) => stringPack(a, true)),
    len: fn((a) => binaryString(a[0]).length),
    sub: fn((a) => {
      let s = binaryString(a[0]),
        n = s.length,
        i = int(a[1]),
        j = int(a[2] ?? -1);
      if (i < 0) {
        i = n + i + 1;
      }
      if (j < 0) {
        j = n + j + 1;
      }
      i = Math.max(1, i);
      j = Math.min(n, j);
      return j < i ? "" : s.slice(i - 1, j);
    }),
    byte: fn((a) => {
      let s = binaryString(a[0]),
        i = int(a[1] ?? 1);
      if (a.length > 2) {
        throw Error("Multiple string.byte returns unsupported");
      }
      if (i < 0) {
        i = s.length + i + 1;
      }
      return i < 1 || i > s.length ? null : s.charCodeAt(i - 1);
    }),
    char: fn((a) => {
      if (a.length > 256) {
        throw Error("String argument limit");
      }
      return String.fromCharCode(
        ...a.map((x) => {
          x = int(x);
          if (x < 0 || x > 255) {
            throw Error("Invalid byte");
          }
          return x;
        })
      );
    }),
    rep: fn((a) => {
      let s = binaryString(a[0]),
        n = int(a[1]),
        sep = binaryString(a[2] ?? "");
      if (n <= 0) {
        return "";
      }
      if (n > 8192 || s.length * n + sep.length * (n - 1) > 8192) {
        throw Error("String limit");
      }
      return Array(n).fill(s).join(sep);
    }),
  });
  // Bounded sequence operations over the same tagged tables as the IR.
  function sequenceLength(t) {
    if (t?.tag !== "table") {
      throw Error("Expected table");
    }
    let n = 0;
    while (t.map.has(n + 1)) {
      step();
      n++;
    }
    return n;
  }
  function mutableSequence(t) {
    if (t?.tag !== "table" || t.locked) {
      throw Error("Cannot assign member");
    }
    if (phase === "packet" && t.static) {
      throw Error("Packet-time writes to persistent tables are unsupported");
    }
    return sequenceLength(t);
  }
  function tableArgs(a, min, max) {
    if (a.length < min || a.length > max) {
      throw Error("Invalid table function arguments");
    }
  }
  lib("table", {
    insert: fn((a) => {
      tableArgs(a, 2, 3);
      const t = a[0],
        n = mutableSequence(t),
        pos = a.length === 2 ? n + 1 : int(a[1]),
        v = a.at(-1);
      if (pos < 1 || pos > n + 1) {
        throw Error("table.insert position out of bounds");
      }
      if (v !== null && t.map.size >= 256) {
        throw Error("Table size limit");
      }
      if (v === null && pos <= n && t.map.size >= 256) {
        const first = read(t, pos);
        put(t, pos, null);
        for (let i = n; i > pos; i--) {
          step();
          const item = read(t, i);
          put(t, i, null);
          put(t, i + 1, item);
        }
        put(t, pos + 1, first);
      } else {
        for (let i = n; i >= pos; i--) {
          step();
          put(t, i + 1, read(t, i));
        }
        put(t, pos, v);
      }
      return null;
    }),
    remove: fn((a) => {
      tableArgs(a, 1, 2);
      const t = a[0],
        n = mutableSequence(t),
        pos = int(a[1] ?? n);
      if (pos === n + 1 || (n === 0 && pos === 0)) {
        return null;
      }
      if (pos < 1 || pos > n) {
        throw Error("table.remove position out of bounds");
      }
      const v = read(t, pos);
      for (let i = pos; i < n; i++) {
        step();
        put(t, i, read(t, i + 1));
      }
      put(t, n, null);
      return v;
    }),
    concat: fn((a) => {
      tableArgs(a, 1, 4);
      const t = a[0];
      if (t?.tag !== "table") {
        throw Error("Expected table");
      }
      const sep = binaryString(a[1] ?? ""),
        first = int(a[2] ?? 1),
        last = a[3] == null ? sequenceLength(t) : int(a[3]);
      if (last < first) {
        return "";
      }
      let out = "";
      for (let i = first; ; i++) {
        step();
        const v = read(t, i);
        if (typeof v !== "string" && typeof v !== "number") {
          throw Error("table.concat expects strings or numbers at index " + i);
        }
        out += (i === first ? "" : sep) + str(v);
        if (out.length > 8192) {
          throw Error("String limit");
        }
        if (i === last) {
          break;
        }
      }
      return out;
    }),
    sort: fn((a) => {
      tableArgs(a, 1, 2);
      const t = a[0],
        n = mutableSequence(t),
        cmp = a[1] ?? null;
      if (cmp !== null && cmp?.tag !== "fn") {
        throw Error("table.sort expects a comparator function");
      }
      const less = (x, y) => {
        step();
        if (cmp !== null) {
          return truth(invoke(cmp, [x, y]));
        }
        if (typeof x !== typeof y || !["number", "string"].includes(typeof x)) {
          throw Error("Invalid table.sort comparison");
        }
        return x < y;
      };
      let src = Array.from({ length: n }, (_, i) => read(t, i + 1)),
        dst = new Array(n);
      for (let width = 1; width < n; width *= 2) {
        for (let start = 0; start < n; start += 2 * width) {
          const mid = Math.min(start + width, n),
            end = Math.min(start + 2 * width, n);
          let i = start,
            j = mid,
            k = start;
          while (i < mid && j < end) {
            dst[k++] = less(src[j], src[i]) ? src[j++] : src[i++];
          }
          while (i < mid) {
            dst[k++] = src[i++];
          }
          while (j < end) {
            dst[k++] = src[j++];
          }
        }
        [src, dst] = [dst, src];
      }
      for (let i = 0; i < n; i++) {
        step();
        put(t, i + 1, src[i]);
      }
      return null;
    }),
  });
  const builtinModules = new Set(["math", "string", "table"]);
  const moduleName = (s) =>
    typeof s === "string" && /^[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*$/.test(s) && s.length <= 160;
  for (const e of entries) {
    if (e.module) {
      const n = e.name
        .replace(/\/init\.lua$/i, "")
        .replace(/\.lua$/i, "")
        .replace(/\//g, ".");
      if (!moduleName(n) || modules.has(n) || builtinModules.has(n)) {
        throw Error("Invalid or duplicate module " + n);
      }
      modules.set(n, e);
    }
    asts.push({
      name: e.name,
      module: !!e.module,
      ast: psLuaParse(e.code, e.name, false, !!debugTrace),
    });
  }
  const byName = new Map(asts.map((e) => [e.name, e]));
  if (byName.size !== asts.length) {
    throw Error("Duplicate plugin file");
  }
  // Literal require only, resolve all dependencies before executing registration.
  const edges = new Map();
  function dependencies(ast, out) {
    if (!Array.isArray(ast)) {
      return;
    }
    if (ast[0] === "var" && ast[1] === "require") {
      throw Error("require must be called with a literal module name");
    }
    if (ast[0] === "call" && ast[1][0] === "var" && ast[1][1] === "require") {
      if (ast[2].length !== 1 || ast[2][0][0] !== "lit" || !moduleName(ast[2][0][1])) {
        throw Error("require needs one literal module name");
      }
      out.add(ast[2][0][1]);
      return;
    }
    for (const a of ast) {
      if (Array.isArray(a)) {
        dependencies(a, out);
      }
    }
  }
  for (const e of asts) {
    let d = new Set();
    dependencies(e.ast, d);
    edges.set(e.name, d);
  }
  const done = new Set(),
    visiting = new Set();
  function visit(n) {
    if (visiting.has(n)) {
      throw Error("Cyclic require: " + n);
    }
    if (done.has(n)) {
      return;
    }
    visiting.add(n);
    for (const d of edges.get(n)) {
      if (builtinModules.has(d)) {
        continue;
      }
      if (!modules.has(d)) {
        throw Error(n + ": missing module " + d);
      }
      visit(modules.get(d).name);
    }
    visiting.delete(n);
    done.add(n);
  }
  for (const e of asts) {
    visit(e.name);
  }
  // Explicit SDU plugins need every field occurrence in the packet-wide/legacy
  // index as well as their scoped tree. Propagate opt-in through literal modules,
  // but preserve classic last-write-wins and native layout for unrelated plugins.
  const sduOwners = new Set(entries.filter((e) => /SDU\s*:/i.test(e.code)).map((e) => e.name));
  for (let changed = true; changed; ) {
    changed = false;
    for (const [name, deps] of edges) {
      if (sduOwners.has(name)) {
        continue;
      }
      for (const dep of deps) {
        if (sduOwners.has(modules.get(dep)?.name)) {
          sduOwners.add(name);
          changed = true;
          break;
        }
      }
    }
  }

  builtin("require", (a) => {
    if (phase !== "load") {
      throw Error("require is load-time only");
    }
    let n = a[0];
    if (builtinModules.has(n)) {
      return getvar(root, n);
    }
    if (cache.has(n)) {
      return cache.get(n);
    }
    if (loading.has(n) || !modules.has(n)) {
      throw Error("Invalid require " + n);
    }
    loading.add(n);
    const previousFile = loadingFile;
    try {
      const m = byName.get(modules.get(n).name);
      loadingFile = m.name;
      let v = program(m.ast)(chunkEnv())?.value ?? true;
      if (v?.tag === "multi") {
        v = v.values[0] ?? true;
      }
      if (v === false) {
        throw Error("Module must return a truthy export");
      }
      cache.set(n, v);
      return v;
    } finally {
      loadingFile = previousFile;
      loading.delete(n);
    }
  });
  // Lexical validation of the whole supported AST, including inactive branches.
  let validateGlobals = new Set();
  function validate(list, outer, inFn = false, loopDepth = 0, tail = null) {
    const scope = new Set(),
      has = (k) => scope.has(k) || outer.has(k) || validateGlobals.has(k),
      child = () => new Set([...outer, ...scope]);
    function ex(x) {
      switch (x[0]) {
        case "lit":
          return;
        case "var":
          if (!has(x[1])) {
            throw Error("Unknown or unsupported identifier: " + x[1]);
          }
          return;
        case "fn": {
          const names = child();
          if (new Set(x[1]).size !== x[1].length || x[1].includes("require")) {
            throw Error("Invalid function parameters");
          }
          for (const n of x[1]) {
            names.add(n);
          }
          validate(x[2], names, true);
          return;
        }
        case "get":
          ex(x[1]);
          ex(x[2]);
          return;
        case "table":
          for (const [k, v] of x[1]) {
            ex(k);
            ex(v);
          }
          return;
        case "call":
          if (inFn && x[1][0] === "var" && x[1][1] === "require") {
            throw Error("require is load-time only");
          }
          ex(x[1]);
          x[2].forEach(ex);
          return;
        case "method":
          ex(x[1]);
          x[3].forEach(ex);
          return;
        case "un":
          ex(x[2]);
          return;
        case "bin":
          ex(x[2]);
          ex(x[3]);
          return;
        default:
          throw Error("Invalid expression");
      }
    }
    for (const s of list) {
      try {
        if (s[0] === "local" || s[0] === "localfn") {
          if (s[1] === "require") {
            throw Error("Unsupported local redeclaration: " + s[1]);
          }
          if (s[0] === "localfn") {
            scope.add(s[1]);
          }
          ex(s[2]);
          scope.add(s[1]);
        } else if (s[0] === "localmulti") {
          if (new Set(s[1]).size !== s[1].length || s[1].includes("require")) {
            throw Error("Unsupported local redeclaration");
          }
          s[2].forEach(ex);
          s[1].forEach((n) => scope.add(n));
        } else if (s[0] === "returnmulti") {
          s[1].forEach(ex);
        } else if (s[0] === "setmulti") {
          for (const lhs of s[1]) {
            if (lhs[0] === "var" && root.vars.has(lhs[1]) && !scope.has(lhs[1])) {
              throw Error("Built-in assignment unsupported");
            }
            if (lhs[0] !== "var" || has(lhs[1]) || inFn) {
              ex(lhs);
            }
          }
          s[2].forEach(ex);
          for (const lhs of s[1]) {
            if (lhs[0] === "var" && !has(lhs[1])) {
              scope.add(lhs[1]);
            }
          }
        } else if (s[0] === "set") {
          const lhs = s[1];
          if (lhs[0] === "var" && root.vars.has(lhs[1]) && !scope.has(lhs[1])) {
            throw Error("Built-in assignment unsupported");
          }
          if (lhs[0] === "var" && !has(lhs[1]) && !inFn) {
            if (s[2][0] === "fn") {
              scope.add(lhs[1]);
            }
            ex(s[2]);
            scope.add(lhs[1]);
          } else {
            ex(lhs);
            ex(s[2]);
          }
        } else if (s[0] === "if") {
          for (const [c, b] of s[1]) {
            ex(c);
            validate(b, child(), inFn, loopDepth);
          }
          validate(s[2], child(), inFn, loopDepth);
        } else if (s[0] === "for") {
          if (s[1] === "require") {
            throw Error("Unsupported loop variable: require");
          }
          ex(s[2]);
          ex(s[3]);
          ex(s[4]);
          const names = child();
          names.add(s[1]);
          validate(s[5], names, inFn, loopDepth + 1);
        } else if (s[0] === "ipairs" || s[0] === "pairs") {
          const iterator = s[0];
          if (has(iterator)) {
            throw Error("Shadowed " + iterator + " is unsupported");
          }
          if (new Set(s[1]).size !== s[1].length || s[1].includes("require")) {
            throw Error("Invalid " + iterator + " loop variables");
          }
          ex(s[2]);
          const names = child();
          for (const n of s[1]) {
            names.add(n);
          }
          validate(s[3], names, inFn, loopDepth + 1);
        } else if (s[0] === "genericfor") {
          if (new Set(s[1]).size !== s[1].length || s[1].includes("require")) {
            throw Error("Invalid generic for loop variables");
          }
          s[2].forEach(ex);
          const names = child();
          for (const n of s[1]) {
            names.add(n);
          }
          validate(s[3], names, inFn, loopDepth + 1);
        } else if (s[0] === "while") {
          ex(s[1]);
          validate(s[2], child(), inFn, loopDepth + 1);
        } else if (s[0] === "repeat") {
          validate(s[2], child(), inFn, loopDepth + 1, s[1]);
        } else if (s[0] === "break") {
          if (!loopDepth) {
            throw Error("break outside loop");
          }
        } else {
          ex(s[1]);
        }
      } catch (e) {
        throw Error("line " + s.line + ": " + e.message);
      }
    }
    if (tail) {
      ex(tail);
    }
  }
  for (const e of asts) {
    try {
      const info = psLuaImplicitGlobals(e.ast, e.name);
      validateGlobals = info.names;
      globalCatalog.set(e.name, info.names);
      warnings.push(...info.warnings);
      validate(e.ast, new Set(root.vars.keys()));
    } catch (err) {
      throw Error(e.name + ": " + err.message);
    }
  }
  // Freeze load-time tables and environments, so packet execution cannot grow persistent state.
  function lock(t) {
    if (t?.tag === "table" && !t.locked) {
      t.locked = true;
      for (const v of t.map.values()) {
        lock(v);
      }
    }
  }
  for (const v of root.vars.values()) {
    lock(v);
  }
  steps = 100000;
  for (const e of asts) {
    if (!e.module) {
      try {
        loadingFile = e.name;
        program(e.ast)(chunkEnv());
      } catch (err) {
        throw Error(e.name + ": " + err.message);
      }
    }
  }
  for (const route of Object.values(routes)) {
    for (const p of route.values()) {
      if (read(p, "dissector")?.tag !== "fn") {
        throw Error("Registered Proto has no dissector");
      }
    }
  }
  if (!routes.udp.size && !routes.tcp.size) {
    throw Error("No supported UDP/TCP routes registered");
  }
  const seen = new Set();
  function freeze(t) {
    if (t?.tag === "nstime") {
      t.static = true;
      return;
    }
    if (t?.tag !== "table" || seen.has(t)) {
      return;
    }
    seen.add(t);
    t.static = true;
    for (const v of t.map.values()) {
      freeze(v);
    }
  }
  for (const e of loadEnvs) {
    e.static = true;
    for (const v of e.vars.values()) {
      freeze(v);
    }
  }
  for (const v of protos.values()) {
    freeze(v);
  }
  for (const v of cache.values()) {
    freeze(v);
  }
  phase = "packet";
  // Native fixed-layout plan. Only recognized, side-effect-free operations are accepted.
  // All binding takes place AFTER module initialization and persistent-state freeze.
  const nativePlans = new Map(),
    nativeInfo = [],
    framedPlans = new Map();
  function framingInvoke(callback, view, args = []) {
    steps = packetBudget;
    callDepth = 0;
    const a = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    try {
      return invoke(callback, [range(a, 0, a.byteLength, true), ...args]);
    } finally {
      clearScratch();
    }
  }
  for (const p of new Set([...routes.tcp.values(), ...routes.udp.values()])) {
    const callback = read(p, "packetscope_framing"),
      fragment = read(p, "packetscope_fragment");
    if (callback == null && fragment == null) {
      continue;
    }
    const desegMeta = fnMeta.get(read(p, "dissector"));
    if (desegMeta && psLuaUsesDesegment(desegMeta.ast)) {
      throw Error("Do not combine native desegment properties with PacketExplorer framing");
    }
    const tcp = [...routes.tcp.values()].includes(p),
      udp = [...routes.udp.values()].includes(p);
    if (
      callback?.tag !== "fn" ||
      tcp === udp ||
      (udp && fragment?.tag !== "fn") ||
      (tcp && fragment != null) ||
      read(p, "dissector")?.tag !== "fn"
    ) {
      throw Error(
        "PacketExplorer Lua reassembly requires a framing function, a dissector and, for UDP-only, a fragment function"
      );
    }
    const framing = {
      type: "js",
      sizeFn: (view) => framingInvoke(callback, view),
    };
    const fragmentFn = udp
      ? (view, m) => {
          const desc = framingInvoke(fragment, view, [
            obj({
              number: m.frame ?? 0,
              src: m.src ?? "",
              dst: m.dst ?? "",
              src_port: m.srcPort,
              dst_port: m.dstPort,
              abs_ts: m.timestamp ?? 0,
              packetscope_stage: "fragment",
            }),
          ]);
          if (desc == null) {
            return null;
          }
          if (desc.tag !== "table") {
            throw Error("Lua fragment must return nil or a table");
          }
          return {
            id: read(desc, "id"),
            offset: read(desc, "offset"),
            dataOffset: read(desc, "dataOffset"),
          };
        }
      : null;
    framedPlans.set(p, {
      framing,
      callback: read(p, "dissector"),
      fragment: fragmentFn,
      dynamic: true,
    });
  }
  for (const p of new Set(routes.tcp.values())) {
    if (framedPlans.has(p)) {
      continue;
    }
    const meta = fnMeta.get(read(p, "dissector"));
    if (!meta) {
      continue;
    }
    const resolve = (x) => {
      if (x?.[0] !== "var") {
        return undefined;
      }
      try {
        return getvar(meta.env, x[1]);
      } catch {
        return undefined;
      }
    };
    const spec = psLuaTcpPduSpec(
      meta.ast,
      (x) => fnMeta.get(resolve(x))?.ast,
      resolve,
      resolve(["var", "dissect_tcp_pdus"]) === root.vars.get("dissect_tcp_pdus")
    );
    if (spec) {
      if (psLuaUsesDesegment(meta.ast, (x) => fnMeta.get(resolve(x))?.ast)) {
        throw Error("Do not combine native desegment properties with dissect_tcp_pdus");
      }
      if ([...routes.udp.values()].includes(p)) {
        throw Error("TCP helper cannot also serve UDP");
      }
      framedPlans.set(p, {
        framing: spec.framing,
        callback: resolve(spec.callback),
      });
    } else if (psLuaUsesDesegment(meta.ast, (x) => fnMeta.get(resolve(x))?.ast)) {
      if ([...routes.udp.values()].includes(p)) {
        throw Error("Native desegment callback must be TCP-only");
      }
      const framing = {
        type: "js",
        desegment: true,
        probe: (view, m) =>
          project.decode({
            id: m.id,
            sp: m.sp,
            dp: m.dp,
            src: m.src,
            dst: m.dst,
            ts: m.ts,
            dlSrc: m.dlSrc,
            dlDst: m.dlDst,
            proto: "tcp",
            stage: "pdu",
            bytes: new Uint8Array(view.buffer, view.byteOffset, view.byteLength),
            probe: true,
          }),
      };
      framedPlans.set(p, {
        framing,
        callback: read(p, "dissector"),
        nativeDesegment: true,
      });
    }
  }
  const framedRoutes = new Map(
    [...framedPlans].map(([p, plan]) => [p, { ...plan.framing, luaId: p.proto }])
  );
  const udpFragmentRoutes = new Map(
    [...framedPlans]
      .filter(([, plan]) => plan.fragment)
      .map(([p, plan]) => [
        p,
        { id: p.proto, fragment: plan.fragment, framing: framedRoutes.get(p) },
      ])
  );

  function makeNative(p) {
    const meta = fnMeta.get(read(p, "dissector"));
    if (!meta || meta.ast[1].length !== 3) {
      return null;
    }
    const [buf, info, tree] = meta.ast[1],
      params = new Set([buf, info, tree]);
    if (params.size !== 3) {
      return null;
    }
    const isVar = (x, k) => x?.[0] === "var" && x[1] === k;
    const literal = (x) => x?.[0] === "lit";
    const reject = () => {
      throw Error("not a fixed-layout decoder");
    };
    function bind(x, excluded = params, scope = meta.env) {
      if (x[0] === "var") {
        if (excluded.has(x[1])) {
          reject();
        }
        return getvar(scope, x[1]);
      }
      if (x[0] === "get" && literal(x[2])) {
        return read(bind(x[1], excluded, scope), x[2][1]);
      }
      reject();
    }
    let nodes = 0;
    const limit = () => {
      if (++nodes > 128) {
        reject();
      }
    };
    function fixed(x, name) {
      if (
        x?.[0] !== "call" ||
        !isVar(x[1], name) ||
        x[2].length !== 2 ||
        !x[2].every((v) => literal(v) && Number.isSafeInteger(v[1]) && v[1] >= 0)
      ) {
        return null;
      }
      return x[2].map((v) => v[1]);
    }
    function bounds(r, o, n) {
      if (o > r.n || n > r.n - o) {
        throw Error("Tvb bounds");
      }
    }
    function wrap(line, run) {
      return (s) => {
        try {
          return run(s);
        } catch (e) {
          throw Error("line " + line + ": " + e.message);
        }
      };
    }
    const layout = [];
    function value(x, name = buf, allowHelper = true) {
      limit();
      if (literal(x)) {
        return () => x[1];
      }
      if (x[0] === "method" && !x[3].length) {
        const q = fixed(x[1], name),
          le = x[2].startsWith("le_"),
          kind = le ? x[2].slice(3) : x[2];
        if (q && directKinds.has(kind)) {
          const [o, n] = q;
          return (s) => {
            bounds(s.r, o, n);
            return directNumeric(s.r, o, n, kind, le);
          };
        }
      }
      if (x[0] === "bin" && x[1] === ".." && allowHelper) {
        const a = value(x[2], name),
          b = value(x[3], name);
        return (s) => {
          const u = a(s),
            v = b(s);
          if (
            !["string", "number"].includes(typeof u) ||
            !["string", "number"].includes(typeof v)
          ) {
            throw Error("Invalid concatenation");
          }
          const z = str(u) + str(v);
          if (z.length > 8192) {
            throw Error("String limit");
          }
          return z;
        };
      }
      if (x[0] === "call" && allowHelper && x[2].length === 1 && isVar(x[2][0], name)) {
        const helper = fnMeta.get(bind(x[1]));
        if (
          helper &&
          helper.ast[1].length === 1 &&
          helper.ast[2].length === 1 &&
          helper.ast[2][0][0] === "return"
        ) {
          const st = helper.ast[2][0],
            expr = st[1];
          if (expr[0] !== "method") {
            reject();
          }
          return wrap(st.line, value(expr, helper.ast[1][0], false));
        }
      }
      if (allowHelper && (x[0] === "var" || x[0] === "get")) {
        const v = bind(x);
        if (v === null || ["number", "string", "boolean"].includes(typeof v)) {
          return () => v;
        }
      }
      reject();
    }
    function block(list, aliases, conditional = false) {
      const ops = [];
      for (const st of list) {
        limit();
        let run,
          code = st[0];
        const isTree = (x) => x?.[0] === "var" && aliases.has(x[1]);
        if (code === "local" && !conditional) {
          const x = st[2];
          if (
            params.has(st[1]) ||
            aliases.has(st[1]) ||
            x[0] !== "method" ||
            x[2] !== "add" ||
            !isTree(x[1]) ||
            x[3].length !== 2 ||
            !bind(x[3][0])?.proto ||
            x[3][1][0] !== "call" ||
            !isVar(x[3][1][1], buf) ||
            x[3][1][2].length
          ) {
            reject();
          }
          aliases.add(st[1]);
          params.add(st[1]);
          continue;
        }
        if (code === "return" && literal(st[1]) && st[1][1] === null) {
          run = () => true;
        } else if (code === "if" && !conditional && st[1].length === 1 && !st[2].length) {
          const [c, body] = st[1][0];
          if (
            c[0] !== "bin" ||
            c[1] !== "<" ||
            c[2][0] !== "method" ||
            !isVar(c[2][1], buf) ||
            c[2][2] !== "len" ||
            c[2][3].length ||
            !literal(c[3]) ||
            !Number.isSafeInteger(c[3][1]) ||
            c[3][1] < 0
          ) {
            reject();
          }
          const n = c[3][1];
          layout.push({ op: "length-guard", minLength: n });
          const inner = block(body, new Set(aliases), true);
          run = (s) => (s.r.n < n ? inner(s) : false);
        } else if (code === "exec") {
          const x = st[1];
          if (x[0] !== "method" || !isTree(x[1])) {
            reject();
          }
          const f = bind(x[3][0]);
          if ((x[2] === "add" || x[2] === "add_le") && x[3].length === 2 && f?.tag === "field") {
            const q = fixed(x[3][1], buf);
            if (!q) {
              reject();
            }
            const [o, n] = q,
              le = x[2] === "add_le",
              kind = valueKind(f.kind);
            layout.push({
              op: "field",
              name: f.name,
              type: f.kind,
              offset: o,
              length: n,
              littleEndian: le,
              mask: f.mask,
              conditional,
            });
            run = (s) => {
              bounds(s.r, o, n);
              checkWidth(f, n);
              storeField(
                s,
                f,
                f.kind === "uint_bytes"
                  ? fieldValue(f, range(s.r.a, o, n), le)
                  : maskValue(
                      f,
                      directKinds.has(kind)
                        ? directNumeric(s.r, o, n, kind, le)
                        : extract(range(s.r.a, o, n), kind, le)
                    )
              );
            };
          } else if (
            x[2] === "add_proto_expert_info" &&
            f?.tag === "expert" &&
            (x[3].length === 1 || (x[3].length === 2 && literal(x[3][1])))
          ) {
            const text = str(x[3][1]?.[1] ?? f.label);
            layout.push({ op: "expert", name: f.name, conditional });
            run = (s) => {
              s.values[f.name] = text;
              if (s.experts) {
                luaExpertAdd(s.experts, f.name.split(".")[0], f.name, text, f.group, f.severity);
              }
            };
          } else {
            reject();
          }
        } else if (code === "set") {
          const x = st[1];
          if (
            x[0] !== "get" ||
            !literal(x[2]) ||
            !["protocol", "info"].includes(x[2][1]) ||
            x[1][0] !== "get" ||
            !isVar(x[1][1], info) ||
            !literal(x[1][2]) ||
            x[1][2][1] !== "cols"
          ) {
            reject();
          }
          const k = x[2][1],
            v = value(st[2]);
          run = (s) => {
            const x = v(s);
            s.cols[k] = x == null ? "" : str(x);
            if (s.cols[k].length > 8192) {
              throw Error("Column text limit");
            }
          };
        } else {
          reject();
        }
        ops.push(wrap(st.line, run));
      }
      return (s) => {
        for (const run of ops) {
          if (run(s) === true) {
            return true;
          }
        }
        return false;
      };
    }
    try {
      const run = block(meta.ast[2], new Set([tree]));
      if (!layout.some((x) => x.op === "field")) {
        return null;
      }
      return {
        layout,
        hasExpert: layout.some((x) => x.op === "expert"),
        run(a, values, experts) {
          const s = { r: range(a), values, experts, cols: Object.create(null) };
          run(s);
          for (const k of ["protocol", "info"]) {
            if (typeof s.cols[k] === "string") {
              values[k] = s.cols[k];
            }
          }
        },
      };
    } catch {
      return null;
    }
  }
  for (const p of new Set([...routes.udp.values(), ...routes.tcp.values()])) {
    const plan =
      optimize &&
      !debugTrace &&
      options.native !== false &&
      !framedPlans.has(p) &&
      !sduOwners.has(p.owner)
        ? makeNative(p)
        : null;
    if (plan) {
      nativePlans.set(p, plan);
    }
    nativeInfo.push({
      protocol: p.proto,
      engine: plan ? "Native fixed layout" : "Generic/optimized IR",
      layout: plan?.layout ?? [],
    });
  }

  const project = {
    fields,
    fieldOwners,
    warnings,
    extractors: [...extractorNames],
    pluginInfo,
    protocols: [...protos.keys()],
    framing(sp, dp) {
      const p = routes.tcp.get(dp) || routes.tcp.get(sp);
      return framedRoutes.get(p) ?? null;
    },
    udpFragment(sp, dp) {
      return udpFragmentRoutes.get(routes.udp.get(dp) || routes.udp.get(sp)) ?? null;
    },
    routeInfo: Object.entries(routes).flatMap(([transport, route]) =>
      [...route].map(([port, p]) => ({
        transport,
        port,
        protocol: p.proto,
        file: p.owner,
        ...(framedRoutes.has(p)
          ? {
              framing: framedRoutes.get(p),
              ...(udpFragmentRoutes.has(p) ? { fragment: true } : {}),
            }
          : {}),
      }))
    ),
    loadedModules: [...cache.keys()],
    nativeInfo,
    packetBudget,
    optimization: Object.freeze({ ...optimization }),
    ports: { udp: [...routes.udp.keys()], tcp: [...routes.tcp.keys()] },
    ir: asts,
    dependencies: [...edges].map(([name, d]) => ({ name, requires: [...d] })),
    builtinModules: [...builtinModules],
    decode(m) {
      let p = routes[m.proto]?.get(m.dp) || routes[m.proto]?.get(m.sp);
      if (!p) {
        return { id: m.id, values: {} };
      }
      const framed = framedPlans.get(p);
      if (framed && m.stage !== (framed.fragment ? "message" : "pdu")) {
        return { id: m.id, values: {} };
      }
      try {
        if (printLog?.enabled) {
          printContext = {
            engine: "Lua IR",
            file: p.owner,
            protocol: p.proto,
            frame: m.id,
            stage: m.probe
              ? "probe " + (m.stage ?? "packet")
              : m.detail
                ? "selected " + (m.stage ?? "packet")
                : (m.stage ?? "packet"),
            probe: m.probe,
          };
        }
        steps = packetBudget;
        callDepth = 0;
        nativeFieldContext = extractorNames.size
          ? m.stage === "packet" || m.stage === undefined
            ? (m.nativeFields ?? Object.create(null))
            : Object.create(null)
          : null;
        const a = m.bytes;
        if (!(a instanceof Uint8Array)) {
          throw Error("Expected binary payload");
        }
        let values = Object.create(null);
        const plan = nativePlans.get(p);
        if (plan && !m.detail) {
          const experts =
            plan.hasExpert && psCollectPluginEvents(m.stage, m.reconstructed, m.probe) ? [] : null;
          plan.run(a, values, experts);
          if (
            m.protocolPresence &&
            Object.keys(values).length &&
            !Object.hasOwn(values, p.proto) &&
            !["protocol", "info"].includes(p.proto)
          ) {
            values[p.proto] = true;
          }
          return { id: m.id, values, ...(experts?.length ? { experts } : {}) };
        }
        let cols = table();
        cols.columns = true;
        const presence = m.protocolPresence ? [] : null,
          details = m.detail || m.probe ? [] : null,
          info = obj({
            cols,
            columns: cols,
            number: m.id ?? 0,
            ...packetAddrInfo(m),
            src_port: m.sp,
            dst_port: m.dp,
            abs_ts: m.ts ?? 0,
            packetscope_stage: m.stage ?? "packet",
          });
        const experts = psCollectPluginEvents(m.stage, m.reconstructed, m.probe) ? [] : null;
        const comments = [];
        info.map.set(
          "add_packet_comment",
          fn((a) => {
            if (!psCollectPluginEvents(m.stage, m.reconstructed, m.probe)) {
              return null;
            }
            const t = a[1];
            if (typeof t !== "string") {
              throw Error("Packet comment must be a string");
            }
            if (t.length > 2048) {
              throw Error("Packet comment length limit");
            }
            if (t.trim() && !comments.includes(t)) {
              if (comments.length >= 8 || comments.join("\n").length + t.length + 1 > 4096) {
                throw Error("Packet comment limit");
              }
              comments.push(t);
            }
            return null;
          })
        );
        if (framed?.nativeDesegment) {
          for (const [k, v] of [
            ["can_desegment", 2],
            ["saved_can_desegment", 2],
            ["desegment_len", 0],
            ["desegment_offset", 0],
          ]) {
            info.map.set(k, v);
          }
        }
        const consumed = invoke(framed?.callback ?? read(p, "dissector"), [
          range(a, 0, a.byteLength, true),
          info,
          {
            tag: "tree",
            values,
            details,
            source: a,
            repeated: framed || sduOwners.has(p.owner) ? { writes: 0 } : null,
            probe: m.probe,
            presence,
            experts,
          },
        ]);
        if (framed?.nativeDesegment) {
          const len = read(info, "desegment_len"),
            offset = read(info, "desegment_offset"),
            n = consumed ?? a.length;
          if (m.probe) {
            return {
              len,
              offset,
              consumed: n,
              roots: details.filter((x) => x.depth === 0 && x.protocolRoot && !x.hidden),
            };
          }
          if (len || n !== a.length) {
            return m.detail ? { id: m.id, values: {}, details: [] } : { id: m.id, values: {} };
          }
        }
        if (consumed === 0) {
          return m.detail ? { id: m.id, values: {}, details: [] } : { id: m.id, values: {} };
        }
        if (comments.length) {
          values["frame.plugin_comment.lua"] = comments.join("\n");
        }
        for (const k of ["protocol", "info"]) {
          const c = cols.map.get(k);
          if (c?.touched) {
            values[k] = c.text;
          }
        }
        if (
          presence &&
          (Object.keys(values).length ||
            (typeof consumed === "number" && consumed > 0) ||
            presence.length)
        ) {
          presence.push(p.proto);
          for (const name of presence) {
            if (!Object.hasOwn(values, name) && !["protocol", "info"].includes(name)) {
              values[name] = true;
            }
          }
        }
        return {
          ...(details ? { id: m.id, values, details } : { id: m.id, values }),
          ...(experts?.length ? { experts } : {}),
        };
      } catch (e) {
        return { id: m.id, error: e.message.slice(0, 1024) };
      } finally {
        printContext = null;
        nativeFieldContext = null;
        clearScratch();
      }
    },
  };
  return project;
}

// RC59: selected-payload Lua debugger. A bounded, immutable statement trace is
// generated by an independent IR instance; navigation never executes the plugin again.
const PS_LUA_TRACE_LIMIT = 1024,
  PS_LUA_TRACE_VARS = 48;
function psLuaDebugValue(v) {
  const clip = (s, n = 132) => (s.length > n ? s.slice(0, n) + "…" : s);
  if (v === null || v === undefined) {
    return { type: "nil", value: "nil" };
  }
  if (typeof v === "string") {
    return { type: "string", value: JSON.stringify(clip(v)) };
  }
  if (typeof v === "number" || typeof v === "bigint") {
    return { type: "number", value: String(v) };
  }
  if (typeof v === "boolean") {
    return { type: "boolean", value: String(v) };
  }
  if (v.tag === "range" || v.tag === "bytearray") {
    const preview =
      Array.from(v.a.subarray(v.o, v.o + Math.min(v.n, 24)), (x) =>
        x.toString(16).padStart(2, "0")
      ).join(" ") + (v.n > 24 ? " …" : "");
    return {
      type: v.tag === "bytearray" ? "ByteArray" : v.tvb ? "Tvb" : "TvbRange",
      value: "length=" + v.n + " · offset=" + v.o + " · " + preview,
    };
  }
  if (v.tag === "wide64") {
    return {
      type: v.unsigned ? "UInt64" : "Int64",
      value: String(v.unsigned ? v.bits : BigInt.asIntN(64, v.bits)),
    };
  }
  if (v.tag === "address") {
    return { type: "Address", value: v.text || "(unset)" };
  }
  if (v.tag === "nstime") {
    const t = BigInt(v.secs) * 1000000000n + BigInt(v.nsecs),
      a = t < 0n ? -t : t;
    return {
      type: "NSTime",
      value:
        (t < 0n ? "-" : "") +
        String(a / 1000000000n) +
        "." +
        String(a % 1000000000n).padStart(9, "0"),
    };
  }
  if (v.tag === "column") {
    return { type: "Column", value: clip(v.text) };
  }
  if (v.tag === "fn") {
    return { type: "function", value: "function" };
  }
  if (v.tag === "tree") {
    return {
      type: "TreeItem",
      value: "TreeItem (" + (v.details?.length ?? 0) + " entries)",
    };
  }
  if (v.tag === "field") {
    return { type: "ProtoField", value: clip(v.name ?? "") };
  }
  if (v.tag === "fieldinfo") {
    return {
      type: "FieldInfo",
      value: clip(v.name + " = " + (v.value?.tag === "address" ? v.value.text : String(v.value))),
    };
  }
  if (v.proto) {
    return { type: "Proto", value: clip(v.proto) };
  }
  if (v.tag === "table") {
    const list = [];
    for (const [k, x] of v.map) {
      if (list.length === 6) {
        break;
      }
      const brief =
        x === null
          ? "nil"
          : typeof x === "string"
            ? JSON.stringify(clip(x, 28))
            : ["number", "bigint", "boolean"].includes(typeof x)
              ? String(x)
              : x?.tag === "column"
                ? clip(x.text, 28)
                : x?.tag === "range"
                  ? "TvbRange (" + x.n + ")"
                  : "[" + (x?.tag ?? "value") + "]";
      list.push(clip(String(k), 24) + " = " + brief);
    }
    return {
      type: "table",
      value: clip("{ " + list.join(", ") + (v.map.size > 6 ? ", …" : "") + " }", 216),
    };
  }
  return {
    type: "value",
    value: "[" + clip(String(v?.tag ?? "object"), 48) + "]",
  };
}
// One compact copy of the input payload and one copy per distinct auxiliary
// backing array. IR ranges/ByteArrays are read-only; snapshot descriptors do
// not retain the Lua environment or duplicate bytes at every trace point.
const PS_LUA_MEMORY_AUX_BYTES = 2 * 1024 * 1024,
  PS_LUA_MEMORY_AUX_BUFFERS = 1024,
  PS_LUA_MEMORY_PAGE = 512;
function psLuaDebugMemoryStore(payload) {
  const buffers = [payload],
    ids = new WeakMap([[payload, 0]]);
  let extra = 0;
  const capture = (v) => {
    if (
      !v ||
      !["range", "bytearray"].includes(v.tag) ||
      !(v.a instanceof Uint8Array) ||
      !Number.isSafeInteger(v.o) ||
      !Number.isSafeInteger(v.n) ||
      v.o < 0 ||
      v.n < 0 ||
      v.o + v.n > v.a.byteLength
    ) {
      return null;
    }
    let id = ids.get(v.a);
    if (id === undefined) {
      if (
        buffers.length - 1 >= PS_LUA_MEMORY_AUX_BUFFERS ||
        extra + v.a.byteLength > PS_LUA_MEMORY_AUX_BYTES
      ) {
        id = -1;
      } else {
        id = buffers.length;
        buffers.push(new Uint8Array(v.a));
        extra += v.a.byteLength;
      }
      ids.set(v.a, id);
    }
    return { buffer: id, off: v.o, len: v.n };
  };
  return { buffers, capture };
}
function psLuaDebugSnapshot(e, memory) {
  const vars = [],
    seen = new Set();
  let truncated = false;
  for (let scope = e; scope && !scope.readonly; scope = scope.parent) {
    for (const [name, v] of scope.packetVars ? [...scope.packetVars, ...scope.vars] : scope.vars) {
      if (seen.has(name)) {
        continue;
      }
      seen.add(name);
      if (vars.length >= PS_LUA_TRACE_VARS) {
        truncated = true;
        continue;
      }
      const span = memory?.capture(v);
      vars.push({
        name,
        scope: scope.globalNames
          ? scope.packetVars?.has(name)
            ? "Packet global"
            : "File global"
          : scope.static
            ? "File / captured"
            : "Local / closure",
        ...psLuaDebugValue(v),
        ...(span ? { memory: span } : {}),
      });
    }
  }
  return { vars, truncated };
}
function psLuaDebugRun(entries, m, options = {}) {
  const limit = options.limit ?? PS_LUA_TRACE_LIMIT;
  if (!Number.isInteger(limit) || limit < 1 || limit > PS_LUA_TRACE_LIMIT) {
    throw Error("Invalid debug trace limit");
  }
  if (!(m.bytes instanceof Uint8Array)) {
    throw Error("Debug payload must be binary");
  }
  const payload = new Uint8Array(m.bytes),
    memory = psLuaDebugMemoryStore(payload),
    points = [];
  let truncated = false;
  const project = psLuaCompile(entries, {
    packetBudget: options.packetBudget ?? 32768,
    native: false,
    debugTrace(file, line, depth, e, frames) {
      if (points.length >= limit) {
        truncated = true;
        return;
      }
      const site = {
        file,
        line,
        depth,
        name: frames.at(-1)?.name || "<chunk>",
        ...psLuaDebugSnapshot(e, memory),
      };
      // Reuse immutable pre-statement snapshots for all suspended callers.
      const stack = [site];
      for (let i = frames.length - 2; i >= 0; i--) {
        if (frames[i].site) {
          stack.push(frames[i].site);
        }
      }
      points.push({ ...site, stack });
      return site;
    },
  });
  const route =
    project.routeInfo.find((r) => r.transport === m.proto && r.port === m.dp) ??
    project.routeInfo.find((r) => r.transport === m.proto && r.port === m.sp);
  if (!route) {
    throw Error("No active compiled Lua route for this selection.");
  }
  if (route.framing && m.stage !== (route.fragment ? "message" : "pdu")) {
    throw Error("Select the reconstructed application message for this Lua route.");
  }
  const result = project.decode({
    ...m,
    bytes: payload,
    detail: true,
    protocolPresence: true,
  });
  return { points, truncated, result, route, buffers: memory.buffers };
}
// Memory watch addresses are offsets into the selected Lua TVB or into an
// independently allocated ByteArray, never addresses of the JavaScript heap.
function psLuaMemoryWatch(trace, point, key) {
  if (key === "payload") {
    return {
      key,
      buffer: 0,
      bytes: trace.buffers[0],
      off: 0,
      len: trace.buffers[0].length,
      label: "Payload",
    };
  }
  const name = key.slice(2),
    v = point?.vars.find((x) => x.name === name);
  if (!v || !v.memory) {
    return {
      key,
      label: name,
      error: v
        ? "Variable is not a buffer at this step."
        : "Variable is not in scope at this step.",
    };
  }
  const { buffer, off, len } = v.memory,
    bytes = trace.buffers[buffer];
  if (!bytes) {
    return {
      key,
      label: name,
      error: "Auxiliary memory snapshot limit reached; only the variable preview is available.",
    };
  }
  return { key, buffer, bytes, off, len, label: name, type: v.type };
}
function psLuaMemoryOffset(input, limit) {
  const token = String(input).trim();
  if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(token)) {
    throw Error("Enter a decimal or 0x hexadecimal offset.");
  }
  const n = Number(token);
  if (!Number.isSafeInteger(n) || n < 0 || n >= limit) {
    throw Error("Offset is outside the selected buffer.");
  }
  return n;
}
function psLuaMemoryWindow(bytes, offset = 0, range = null, cursor = null, columns = 16) {
  const per = columns === 8 ? 8 : 16;
  const size = bytes.byteLength,
    start = Math.max(
      0,
      Math.min(Math.floor(offset / 16) * 16, Math.max(0, Math.floor((size - 1) / 16) * 16))
    ),
    end = Math.min(size, start + PS_LUA_MEMORY_PAGE),
    rows = [];
  for (let i = start; i < end; i += per) {
    const cells = [];
    for (let j = i; j < Math.min(end, i + per); j++) {
      const b = bytes[j];
      cells.push({
        off: j,
        hex: b.toString(16).padStart(2, "0"),
        ascii: b >= 32 && b <= 126 ? String.fromCharCode(b) : ".",
        marked: !!range && j >= range.off && j < range.off + range.len,
        cursor: j === cursor,
      });
    }
    rows.push({ off: i, cells });
  }
  return { start, end, rows };
}
function psLuaDebugNext(points, at, action, breakpoints) {
  if (action === "back") {
    return Math.max(0, at - 1);
  }
  const current = points[at];
  for (let i = at + 1; i < points.length; i++) {
    const p = points[i],
      hit = breakpoints?.get(p.file)?.has(p.line);
    if (
      action === "continue"
        ? hit
        : action === "into"
          ? true
          : action === "over"
            ? !current || p.depth <= current.depth || hit
            : action === "out"
              ? !current || p.depth < current.depth || hit
              : false
    ) {
      return i;
    }
  }
  return points.length;
}
// A WebSocket carries raw capture bytes; message boundaries are not record boundaries.
class LiveAnalysisCadence {
  constructor(mode = "adaptive", interval = 1000) {
    this.mode = mode === "every" ? "every" : "adaptive";
    this.fast = this.mode === "adaptive" && interval <= 250;
    this.minGap = this.fast ? Math.max(250, interval * 2) : 0;
    this.appended = 0;
    this.analyzed = 0;
    this.fullRuns = 0;
    this.deferredBatches = 0;
    this.lastMs = 0;
    this.nextAt = 0;
    this.firstUnanalyzed = null;
  }
  get pending() {
    return this.appended > this.analyzed;
  }
  appendedBatch(records, from, now = 0) {
    if (records > this.analyzed && this.firstUnanalyzed === null) {
      this.firstUnanalyzed = from;
      if (this.fast && !this.fullRuns) {
        this.nextAt = now + this.minGap;
      }
    }
    this.appended = records;
  }
  shouldAnalyze(now, connected, finalBatch = true) {
    if (this.mode === "every") {
      return true;
    }
    if (!connected) {
      return finalBatch;
    }
    if (!this.fullRuns) {
      return this.fast ? this.pending && now >= this.nextAt : true;
    }
    return now >= this.nextAt;
  }
  complete(records, ms, now) {
    this.analyzed = records;
    this.firstUnanalyzed = null;
    this.fullRuns++;
    this.lastMs = Math.max(0, ms || 0);
    this.nextAt =
      now +
      Math.max(
        this.minGap,
        this.mode === "adaptive" && this.lastMs >= 250
          ? Math.min(15000, Math.max(1000, this.lastMs * 3))
          : 0
      );
  }
  wait(now, connected) {
    return connected ? Math.max(0, this.nextAt - now) : 0;
  }
}
// Bounded, monotonic browser-side timings; never mix a remote capture clock with performance.now().
// Interaction timing: event handler -> grid return -> second foreground animation frame.
// The last stage is an opportunity for display, not a guarantee of actual paint.
function trackFilterInteraction(stats, requested, start, end, { now, visible, schedule, current }) {
  const sample = {
    queueMs: Math.max(0, start - requested),
    applyMs: Math.max(0, end - start),
    gridReturnMs: Math.max(0, end - requested),
    frameOpportunityMs: null,
    frameState: "unavailable",
  };
  stats.filterInteraction = sample;
  if (!schedule || !visible()) {
    return sample;
  }
  sample.frameState = "pending";
  const valid = () => {
    if (stats.filterInteraction !== sample || sample.frameState !== "pending") {
      return false;
    }
    if (!visible()) {
      sample.frameState = "hidden";
      return false;
    }
    if (!current()) {
      sample.frameState = "superseded";
      return false;
    }
    return true;
  };
  schedule(() => {
    if (!valid()) {
      return;
    }
    schedule(() => {
      if (!valid()) {
        return;
      }
      sample.frameOpportunityMs = Math.max(0, now() - requested);
      sample.frameState = "observed";
    });
  });
  return sample;
}
class LiveLatencyStats {
  constructor() {
    this.groups = [];
    this.head = 0;
    this.received = 0;
    this.committed = 0;
    this.samples = [];
    this.sampleAt = 0;
    this.runs = 0;
    this.last = null;
    this.coalesced = 0;
    this.manual = null;
  }
  receive(records, now) {
    if (records <= this.received) {
      return;
    }
    const tail = this.groups.at(-1);
    if (tail && this.groups.length > this.head && tail.at === now) {
      tail.end = records;
    } else if (this.groups.length - this.head >= 4096) {
      tail.end = records;
      this.coalesced++;
    } else {
      this.groups.push({ end: records, at: now });
    }
    this.received = records;
  }
  oldest(now) {
    return this.groups[this.head] ? Math.max(0, now - this.groups[this.head].at) : null;
  }
  commit(records, start, end, stages = {}) {
    if (records <= this.committed) {
      return;
    }
    const first = this.groups[this.head],
      count = records - this.committed;
    this.committed = records;
    if (!first) {
      return;
    }
    const sample = {
      records: count,
      queue: Math.max(0, start - first.at),
      processing: Math.max(0, end - start),
      total: Math.max(0, end - first.at),
      filter: stages.totalMs ?? null,
      grid: stages.gridMs ?? null,
      scan: stages.scanMs ?? null,
      mode: stages.mode ?? "",
    };
    this.last = sample;
    this.samples[this.sampleAt] = sample.total;
    this.sampleAt = (this.sampleAt + 1) % 256;
    this.runs++;
    while (this.head < this.groups.length && this.groups[this.head].end <= records) {
      this.head++;
    }
    if (this.head >= 1024 || this.head === this.groups.length) {
      this.groups = this.groups.slice(this.head);
      this.head = 0;
    }
  }
  filterApplied(requested, start, end) {
    this.manual = {
      queue: Math.max(0, start - requested),
      total: Math.max(0, end - requested),
    };
  }
  summary() {
    const a = this.samples.slice().sort((x, y) => x - y),
      q = (p) => (a.length ? a[Math.max(0, Math.ceil(p * a.length) - 1)] : null);
    return {
      samples: a.length,
      runs: this.runs,
      average: a.length ? a.reduce((x, y) => x + y, 0) / a.length : null,
      p95: q(0.95),
      p99: q(0.99),
      max: a.length ? a.at(-1) : null,
      last: this.last,
      coalesced: this.coalesced,
    };
  }
}
class CaptureStreamBuffer {
  constructor(
    limit = 256 * 1024 * 1024,
    block = 1024 * 1024,
    recordLimit = Number.MAX_SAFE_INTEGER
  ) {
    if (
      !Number.isSafeInteger(recordLimit) ||
      recordLimit < 1 ||
      !Number.isSafeInteger(limit) ||
      limit < 24 ||
      !Number.isSafeInteger(block) ||
      block < 16
    ) {
      throw Error("Invalid buffer size");
    }
    this.limit = limit;
    this.block = block;
    this.recordLimit = recordLimit;
    this.committed = null;
    this.releasedBytes = 0;
    this.parts = [];
    this.size = 0;
    this.complete = 0;
    this.format = null;
    this.le = true;
    this.records = 0;
    this.units = 0;
    this.error = "";
    this.scratch = new Uint8Array(24);
    this.section = false;
    this.interfaces = [];
    this.nano = false;
    this.checkpoints = [];
    this.checkpointOffset = 0;
    this.checkpointRecords = 0;
  }
  header(off, n) {
    const i = Math.floor(off / this.block),
      j = off % this.block;
    if (j + n <= this.block) {
      return new DataView(this.parts[i].buffer, j, n);
    }
    for (let pos = 0; pos < n; ) {
      const k = Math.floor((off + pos) / this.block),
        at = (off + pos) % this.block,
        len = Math.min(n - pos, this.block - at);
      this.scratch.set(this.parts[k].subarray(at, at + len), pos);
      pos += len;
    }
    return new DataView(this.scratch.buffer, 0, n);
  }
  append(a) {
    if (this.error) {
      throw Error(this.error);
    }
    if (!(a instanceof Uint8Array)) {
      throw Error("Binary capture data required");
    }
    if (a.length > this.limit - this.size) {
      this.error = "Receive buffer limit reached; last message not accepted";
      throw Error(this.error);
    }
    let o = 0;
    while (o < a.length) {
      const i = Math.floor(this.size / this.block),
        j = this.size % this.block;
      if (!j) {
        this.parts.push(new Uint8Array(this.block));
      }
      const n = Math.min(a.length - o, this.block - j);
      this.parts[i].set(a.subarray(o, o + n), j);
      o += n;
      this.size += n;
    }
    try {
      this.scan();
    } catch (e) {
      this.error = e.message;
      throw e;
    }
  }
  scan() {
    if (!this.format) {
      if (this.size < 4) {
        return;
      }
      const m = this.header(0, 4).getUint32(0);
      if (m === 0x0a0d0d0a) {
        this.format = "pcapng";
      } else if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(m)) {
        this.format = "pcap";
        this.le = m === 0xd4c3b2a1 || m === 0x4d3cb2a1;
        this.nano = m === 0xa1b23c4d || m === 0x4d3cb2a1;
      } else {
        throw Error("Unknown capture magic; expected PCAP or PCAPNG");
      }
    }
    if (this.format === "pcap") {
      if (!this.complete) {
        if (this.size < 24) {
          return;
        }
        const h = this.header(0, 24);
        if (h.getUint16(4, this.le) !== 2 || h.getUint16(6, this.le) !== 4) {
          throw Error("Unsupported PCAP version");
        }
        this.complete = 24;
      }
      while (this.size - this.complete >= 16) {
        const h = this.header(this.complete, 16),
          cap = h.getUint32(8, this.le),
          len = h.getUint32(12, this.le),
          n = 16 + cap;
        if (
          cap > len ||
          cap > 16777216 ||
          n > this.limit - 24 ||
          h.getUint32(4, this.le) >= (this.nano ? 1e9 : 1e6)
        ) {
          throw Error("Invalid or oversized PCAP record at " + this.complete);
        }
        if (this.size - this.complete < n) {
          return;
        }
        if (this.records >= this.recordLimit) {
          throw Error("Packet limit reached; complete prefix retained");
        }
        this.complete += n;
        this.records++;
        this.units++;
        this.checkpoint();
      }
      return;
    }
    while (this.size - this.complete >= 12) {
      const h = this.header(this.complete, 12),
        shb = h.getUint32(0) === 0x0a0d0d0a;
      let le = this.le;
      if (shb) {
        const b = h.getUint32(8);
        if (b !== 0x1a2b3c4d && b !== 0x4d3c2b1a) {
          throw Error("Invalid PCAPNG byte order");
        }
        le = b === 0x4d3c2b1a;
      } else if (!this.section) {
        throw Error("Missing PCAPNG section");
      }
      const type = h.getUint32(0, le),
        n = h.getUint32(4, le);
      if (
        n < 12 ||
        n % 4 ||
        n > this.limit ||
        (shb && n < 28) ||
        (type === 1 && n < 20) ||
        ([2, 6].includes(type) && n < 32) ||
        (type === 3 && n < 16)
      ) {
        throw Error("Invalid or oversized PCAPNG block at " + this.complete);
      }
      if (this.size - this.complete < n) {
        return;
      }
      if (this.header(this.complete + n - 4, 4).getUint32(0, le) !== n) {
        throw Error("PCAPNG block length mismatch at " + this.complete);
      }
      if ([2, 3, 6].includes(type) && this.records >= this.recordLimit) {
        throw Error("Packet limit reached; complete prefix retained");
      } // Match the structural checks of fileMetadata before publishing the complete prefix.
      if (shb) {
        this.le = le;
        this.section = true;
        this.interfaces = [];
      } else if (type === 1) {
        const it = this.header(this.complete + 8, 8),
          snap = it.getUint32(4, le),
          end = this.complete + n - 4;
        for (let q = this.complete + 16; q + 4 <= end; ) {
          const opt = this.header(q, 4),
            k = opt.getUint16(0, le),
            l = opt.getUint16(2, le);
          q += 4;
          if (!k) {
            break;
          }
          const padded = Math.ceil(l / 4) * 4;
          if (q + padded > end) {
            throw Error("Truncated IDB option at " + this.complete);
          }
          q += padded;
        }
        if (this.interfaces.length >= 65536) {
          throw Error("Too many interfaces in a PCAPNG section");
        }
        this.interfaces.push(snap);
      } else if (type === 6 || type === 2) {
        const pkt = this.header(this.complete + 8, 20),
          id = type === 6 ? pkt.getUint32(0, le) : pkt.getUint16(0, le),
          cap = pkt.getUint32(12, le),
          len = pkt.getUint32(16, le);
        if (id >= this.interfaces.length) {
          throw Error("Unknown PCAPNG interface " + id + " at " + this.complete);
        }
        if (cap > len || cap > 16777216 || Math.ceil(cap / 4) * 4 > n - 32) {
          throw Error("Invalid or truncated PCAPNG packet at " + this.complete);
        }
      } else if (type === 3) {
        if (!this.interfaces.length) {
          throw Error("Missing Simple Packet Block interface");
        }
        const len = this.header(this.complete + 8, 4).getUint32(0, le),
          cap = Math.min(len, this.interfaces[0] || len);
        if (cap > 16777216 || Math.ceil(cap / 4) * 4 > n - 16) {
          throw Error("Invalid or truncated Simple Packet Block at " + this.complete);
        }
      }
      this.complete += n;
      this.units++;
      if ([2, 3, 6].includes(type)) {
        this.records++;
      }
      this.checkpoint();
    }
  }
  // Sparse boundaries: no per-packet queue allocation, and never split a PCAP record or PCAPNG block.
  checkpoint() {
    if (
      this.records - this.checkpointRecords >= 4096 ||
      this.complete - this.checkpointOffset >= 4 * 1024 * 1024
    ) {
      this.checkpoints.push({ offset: this.complete, records: this.records });
      this.checkpointOffset = this.complete;
      this.checkpointRecords = this.records;
    }
  }
  nextBatch(cursor, maxRecords = 8192, maxBytes = 8 * 1024 * 1024) {
    const end = { offset: this.complete, records: this.records };
    if (
      !Number.isSafeInteger(cursor.offset) ||
      !Number.isSafeInteger(cursor.records) ||
      cursor.offset < 0 ||
      cursor.offset > end.offset ||
      cursor.records < 0 ||
      cursor.records > end.records
    ) {
      throw Error("Invalid live batch cursor");
    }
    if (end.offset === cursor.offset) {
      return null;
    }
    const fits = (x) =>
      x.records - cursor.records <= maxRecords && x.offset - cursor.offset <= maxBytes;
    if (fits(end)) {
      return end;
    }
    let best = null,
      first = null;
    for (const cp of this.checkpoints) {
      if (cp.offset <= cursor.offset) {
        continue;
      }
      first ??= cp;
      if (fits(cp)) {
        best = cp;
      } else {
        break;
      }
    }
    // A single large capture block (or the remaining checkpoint group) is indivisible.
    return best || first || end;
  }
  stats() {
    return {
      allocatedReceiveBytes: this.parts.reduce((n, b) => n + (b?.byteLength || 0), 0),
      committedBytes: this.committed?.size || 0,
      uncommittedBytes: this.size - (this.committed?.size || 0),
      releasedBytes: this.releasedBytes,
      checkpoints: this.checkpoints.length,
    };
  }
  // Immutable virtual files, one per batch. A cursor advances only after the load completes.
  rangeParts(start, end) {
    if (start < 0 || end > this.size || start > end) {
      throw Error("Invalid capture byte range");
    }
    const out = [];
    for (let p = start; p < end; ) {
      const i = Math.floor(p / this.block),
        j = p % this.block,
        n = Math.min(end - p, this.block - j);
      if (this.parts[i]) {
        out.push(this.parts[i].subarray(j, j + n));
        p += n;
      } else {
        if (!this.committed || p + n > this.committed.size) {
          throw Error("Missing committed capture bytes");
        }
        let stop = p + n;
        while (stop < end && !this.parts[Math.floor(stop / this.block)]) {
          stop = Math.min(end, stop + this.block);
        }
        out.push(this.committed.slice(p, stop));
        p = stop;
      }
    }
    return out;
  }
  // The immutable imported File owns the committed bytes. Keep block zero for PCAP magic and retain the incomplete tail.
  releaseCommitted(file, end) {
    if (
      !(file instanceof Blob) ||
      file.size !== end ||
      end > this.complete ||
      end < (this.committed?.size || 0)
    ) {
      throw Error("Invalid committed capture");
    }
    this.committed = file;
    while (this.checkpoints.length && this.checkpoints[0].offset <= end) {
      this.checkpoints.shift();
    }
    for (
      let i = Math.max(1, Math.floor(this.releasedBytes / this.block) + 1);
      i < Math.floor(end / this.block);
      i++
    ) {
      if (this.parts[i]) {
        this.parts[i] = null;
        this.releasedBytes += this.block;
      }
    }
  }
  sectionParts(start, end) {
    return [
      ...this.rangeParts(start, start + 16),
      new Uint8Array(8).fill(255),
      ...this.rangeParts(start + 24, end),
    ];
  }
  chunk(name, state = { offset: 0, records: 0, le: true, section: null, interfaces: [] }) {
    const end = this.complete,
      count = this.records - state.records;
    if (count <= 0) {
      return null;
    }
    if (state.offset < 0 || state.offset > end) {
      throw Error("Invalid live chunk cursor");
    }
    let parts = [],
      next = {
        offset: end,
        records: this.records,
        le: state.le,
        section: state.section,
        interfaces: [...state.interfaces],
      };
    if (this.format === "pcap") {
      parts = [...this.rangeParts(0, 24), ...this.rangeParts(Math.max(24, state.offset), end)];
    } else if (this.format === "pcapng") {
      let p = state.offset,
        run = p;
      const firstIsSection = this.header(p, 4).getUint32(0) === 0x0a0d0d0a;
      if (!firstIsSection) {
        if (!next.section) {
          throw Error("Missing live chunk section context");
        }
        parts.push(...this.sectionParts(...next.section));
        for (const d of next.interfaces) {
          parts.push(...this.rangeParts(...d));
        }
      }
      while (p < end) {
        const h = this.header(p, 12),
          shb = h.getUint32(0) === 0x0a0d0d0a;
        if (shb) {
          next.le = h.getUint32(8) === 0x4d3c2b1a;
        }
        const type = h.getUint32(0, next.le),
          n = h.getUint32(4, next.le);
        if (n < 12 || p + n > end) {
          throw Error("Invalid live chunk block");
        }
        if (shb) {
          parts.push(...this.rangeParts(run, p), ...this.sectionParts(p, p + n));
          run = p + n;
          next.section = [p, p + n];
          next.interfaces = [];
        } else if (type === 1) {
          next.interfaces.push([p, p + n]);
        }
        p += n;
      }
      parts.push(...this.rangeParts(run, end));
    } else {
      throw Error("Unknown live capture format");
    }
    return {
      file: new File(parts, name + "." + this.format, {
        type: "application/octet-stream",
      }),
      next,
      count,
    };
  }
  file(name) {
    if (!this.records) {
      throw Error("No complete packet received");
    }
    const end = this.committed?.size || 0,
      parts = [...(this.committed ? [this.committed] : []), ...this.rangeParts(end, this.complete)];
    return new File(parts, name + "." + this.format, {
      type: "application/octet-stream",
    });
  }
}
