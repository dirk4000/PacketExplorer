// Declarative custom protocol decoder. Offsets are relative to transport payload.
const CUSTOM_TYPES = {
  UINT8: [1, "getUint8"],
  INT8: [1, "getInt8"],
  UINT16: [2, "getUint16"],
  INT16: [2, "getInt16"],
  UINT32: [4, "getUint32"],
  INT32: [4, "getInt32"],
  UINT64: [8, "getBigUint64"],
  INT64: [8, "getBigInt64"],
  FLOAT32: [4, "getFloat32"],
  FLOAT64: [8, "getFloat64"],
  BOOL8: [1, "getUint8"],
  STRING: [1, "getUint8"],
};
const CUSTOM_LIMIT = 65536;
function compileCustom(defs) {
  if (!Array.isArray(defs) || defs.length > 100) {
    throw Error("Maximum 100 protocols");
  }
  const ids = new Set(),
    catalog = new Map(),
    byPort = new Map(),
    ident = /^[A-Za-z_][A-Za-z0-9_]*$/;
  const types = Object.create(null);
  const canon = (x) =>
    JSON.stringify(x, (_, v) =>
      v && typeof v === "object" && !Array.isArray(v)
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((k) => [k, v[k]])
          )
        : v
    );
  for (const raw of defs) {
    if (raw?.types == null) {
      continue;
    }
    if (typeof raw.types !== "object" || Array.isArray(raw.types)) {
      throw Error("Types must be an object");
    }
    for (const [name, t] of Object.entries(raw.types)) {
      if (
        !ident.test(name) ||
        !t ||
        typeof t !== "object" ||
        Array.isArray(t) ||
        typeof t.type !== "string"
      ) {
        throw Error("Invalid type: " + name);
      }
      if (Object.hasOwn(types, name) && canon(types[name]) !== canon(t)) {
        throw Error("Conflicting type definitions: " + name);
      }
      types[name] = t;
    }
  }
  if (Object.keys(types).length > 200) {
    throw Error("Maximum 200 named types");
  }
  function resolve(t, chain = []) {
    if (!t.startsWith("@")) {
      if (t !== "STRUCT" && !Object.hasOwn(CUSTOM_TYPES, t)) {
        throw Error("Unknown type " + t);
      }
      return { type: t };
    }
    const name = t.slice(1);
    if (chain.includes(name)) {
      throw Error("Recursive type: " + [...chain, name].join(" → "));
    }
    if (chain.length >= 8) {
      throw Error("Type alias nesting limit");
    }
    if (!Object.hasOwn(types, name)) {
      throw Error("Unknown named type: " + name);
    }
    const d = types[name],
      base = resolve(d.type, [...chain, name]);
    return { ...base, ...d, type: base.type };
  }
  const checked = new Set();
  function checkType(t, chain = []) {
    if (!t.startsWith("@")) {
      resolve(t);
      return;
    }
    if (chain.includes(t)) {
      throw Error("Recursive type: " + [...chain, t].join(" → "));
    }
    if (checked.has(t)) {
      return;
    }
    const r = resolve(t);
    if (r.type === "STRUCT") {
      if (!Array.isArray(r.fields) || !r.fields.length) {
        throw Error("Type " + t + " requires fields");
      }
      const visit = (fs, depth) => {
        if (depth > 8) {
          throw Error("Type nesting limit");
        }
        for (const f of fs) {
          if (typeof f?.type !== "string") {
            throw Error("Invalid field in " + t);
          }
          checkType(f.type, [...chain, t]);
          if (f.type === "STRUCT") {
            visit(f.fields || [], depth + 1);
          }
        }
      };
      visit(r.fields, 1);
    }
    checked.add(t);
  }
  for (const name of Object.keys(types)) {
    checkType("@" + name);
  }
  const expr = (v, known) => {
    if (typeof v !== "string" || !v.trim() || v.length > 1000) {
      throw Error("Invalid expression");
    }
    for (const m of v.matchAll(/([A-Za-z_]\w*)\s*\(/g)) {
      if (!["abs", "round", "floor", "ceil", "min", "max", "coalesce"].includes(m[1])) {
        throw Error("Only stateless functions in schema: " + m[1]);
      }
    }
    return compileVirtualExpression(v, known);
  };
  const offset = (v, known) => {
    if (v === "auto" || v == null || v === "") {
      return "auto";
    }
    if (typeof v === "string" && v.startsWith("=")) {
      return expr(v.slice(1), known);
    }
    if (!Number.isSafeInteger(Number(v)) || Number(v) < 0) {
      throw Error("Invalid offset");
    }
    return Number(v);
  };
  for (const raw of defs) {
    if (!raw || typeof raw.id !== "string" || !ident.test(raw.id) || ids.has(raw.id)) {
      throw Error("Invalid or duplicate protocol ID");
    }
    ids.add(raw.id);
    if (
      !["udp", "tcp"].includes(raw.transport) ||
      !Number.isInteger(Number(raw.port)) ||
      Number(raw.port) < 0 ||
      Number(raw.port) > 65535 ||
      !["be", "le"].includes(raw.endian)
    ) {
      throw Error("Invalid transport/port/byte order");
    }
    const prefix = "custom." + raw.id;
    let total = 0;
    function list(input, path, depth, inherited, knownParent) {
      if (depth > 8 || !Array.isArray(input) || !input.length) {
        throw Error("Structure: 1–8 levels, at least one field");
      }
      const names = new Set(),
        known = new Set(knownParent),
        fields = [];
      for (const original of input) {
        const named =
          typeof original?.type === "string" && original.type.startsWith("@")
            ? resolve(original.type)
            : null;
        const f = {
          ...named,
          ...original,
          type: named?.type ?? original.type,
          mode: original.mode || "scalar",
        };
        if (named?.type === "STRUCT") {
          f.fields = named.fields;
        }
        if (++total > 500) {
          throw Error("Maximum 500 schema fields");
        }
        if (
          !f ||
          typeof f.id !== "string" ||
          !ident.test(f.id) ||
          names.has(f.id) ||
          (depth === 1 && ["error", "matched"].includes(f.id))
        ) {
          throw Error("Invalid/duplicate field ID: " + f?.id);
        }
        names.add(f.id);
        if (f.type !== "STRUCT" && !Object.hasOwn(CUSTOM_TYPES, f.type)) {
          throw Error("Unknown type " + f.type);
        }
        if (!["scalar", "fixed", "dynamic", "expression"].includes(f.mode)) {
          throw Error("Invalid field mode");
        }
        const key = path + "." + f.id,
          x = {
            ...f,
            key,
            offset: offset(f.offset, known),
            endian: f.endian || inherited,
            scale: Number(f.scale ?? 1),
            bias: Number(f.bias ?? 0),
          };
        if (
          !["be", "le"].includes(x.endian) ||
          !Number.isFinite(x.scale) ||
          !Number.isFinite(x.bias)
        ) {
          throw Error("Invalid scaling/byte order");
        }
        if (f.when) {
          if (typeof f.when === "object") {
            if (!known.has(f.when.field)) {
              throw Error("Unknown condition field");
            }
            x.condition = (scope) =>
              Object.hasOwn(scope, f.when.field) && scope[f.when.field] === f.when.equals;
          } else {
            x.condition = expr(f.when, known);
          }
        }
        if (
          f.type === "STRING" &&
          (f.mode === "scalar" || x.scale !== 1 || x.bias !== 0 || f.bits || f.enum || f.checksum)
        ) {
          throw Error("STRING requires array mode without scaling/bits/enum/CRC");
        }
        if (f.mode === "fixed") {
          x.count = Number(f.count);
          if (!Number.isInteger(x.count) || x.count < 0 || x.count > CUSTOM_LIMIT) {
            throw Error("Invalid array size");
          }
        }
        if (f.mode === "expression") {
          x.countFn = expr(f.countExpr, known);
          x.lengthUnit = f.lengthUnit || "elements";
          if (!["elements", "bytes"].includes(x.lengthUnit)) {
            throw Error("Invalid length unit");
          }
        }
        if (f.mode === "dynamic") {
          x.lengthBits = Number(f.lengthBits);
          if (
            ![8, 16, 32, 64].includes(x.lengthBits) ||
            !["elements", "bytes"].includes(f.lengthUnit)
          ) {
            throw Error("Invalid length field");
          }
          x.lengthEndian = f.lengthEndian || x.endian;
          if (!["be", "le"].includes(x.lengthEndian)) {
            throw Error("Invalid length byte order");
          }
          x.dataOffset = offset(f.dataOffset, known);
          catalog.set(key + ".length", "Length field (raw value)");
        }
        if (f.type === "STRUCT") {
          if (x.scale !== 1 || x.bias !== 0 || f.bits || f.enum || f.checksum) {
            throw Error("STRUCT: no scaling, bits, enum or CRC");
          }
          if (
            f.mode !== "scalar" &&
            f.fields?.some((child) => ["count", "bytes", "length"].includes(child?.id))
          ) {
            throw Error("Reserved child name in struct array: count / bytes / length");
          }
          x.fields = list(f.fields, key, depth + 1, x.endian, known);
        } else {
          catalog.set(key, String(f.description || f.id));
          if (f.enum != null) {
            if (
              !f.enum ||
              typeof f.enum !== "object" ||
              Array.isArray(f.enum) ||
              Object.values(f.enum).some((v) => typeof v !== "string")
            ) {
              throw Error("Enum: expected value-to-text object");
            }
            catalog.set(key + ".label", "Enum label");
          }
          if (f.bits && !Array.isArray(f.bits)) {
            if (
              !/^U?INT/.test(f.type) ||
              !Number.isInteger(f.bits.start) ||
              !Number.isInteger(f.bits.width) ||
              f.bits.start < 0 ||
              f.bits.width < 1 ||
              f.bits.start + f.bits.width > CUSTOM_TYPES[f.type][0] * 8
            ) {
              throw Error("Invalid bitfield");
            }
            x.extract = f.bits;
            x.bits = [];
            delete f.bits;
          }
          if (f.bits != null) {
            if (!/^UINT/.test(f.type) || !Array.isArray(f.bits) || x.scale !== 1 || x.bias !== 0) {
              throw Error("Bitfields require an unscaled UINT type");
            }
            const bs = new Set();
            for (const b of f.bits) {
              if (
                !b ||
                !ident.test(b.id) ||
                bs.has(b.id) ||
                ["label", "count", "bytes", "length", "checksum_ok", "checksum_calc"].includes(
                  b.id
                ) ||
                !Number.isInteger(b.lsb) ||
                !Number.isInteger(b.width) ||
                b.lsb < 0 ||
                b.width < 1 ||
                b.lsb + b.width > CUSTOM_TYPES[f.type][0] * 8
              ) {
                throw Error("Invalid bitfield");
              }
              bs.add(b.id);
              catalog.set(key + "." + b.id, "Bitfield " + b.id);
            }
          }
          if (f.checksum) {
            const c = f.checksum;
            if (
              f.mode !== "scalar" ||
              x.scale !== 1 ||
              x.bias !== 0 ||
              !(
                (c.algorithm === "crc32" && f.type === "UINT32") ||
                (c.algorithm === "crc16" && f.type === "UINT16") ||
                (c.algorithm === "crc8" && f.type === "UINT8")
              )
            ) {
              throw Error("CRC32/16/8 requires matching UINT type (scalar)");
            }
            x.checksum = {
              ...c,
              from: offset(c.from ?? 0, known),
              to: offset(c.to ?? "auto", known),
            };
            catalog.set(key + ".checksum_ok", "Checksum valid");
            catalog.set(key + ".checksum_calc", "Calculated checksum");
          }
        }
        if (f.mode !== "scalar") {
          catalog.set(key + ".count", "Array elements");
          catalog.set(key + ".bytes", "Array data bytes");
        }
        fields.push(x);
        known.add(f.id);
        if (f.mode !== "scalar") {
          known.add(f.id + ".count");
          known.add(f.id + ".bytes");
          if (f.mode === "dynamic") {
            known.add(f.id + ".length");
          }
        }
      }
      return fields;
    }
    if (raw.framing != null) {
      const f = raw.framing;
      if (raw.transport !== "tcp" || !f || !["fixed", "length"].includes(f.type)) {
        throw Error("TCP framing: expected fixed or length");
      }
      if (f.type === "fixed") {
        if (!Number.isSafeInteger(f.size) || f.size < 1 || f.size > 32 * 1024 * 1024) {
          throw Error("Invalid TCP PDU size");
        }
      } else if (
        !Number.isSafeInteger(f.offset) ||
        f.offset < 0 ||
        f.offset > 65536 ||
        ![8, 16, 32, 64].includes(f.bits) ||
        !["be", "le"].includes(f.endian ?? raw.endian) ||
        !Number.isSafeInteger(f.add ?? 0) ||
        Math.abs(f.add ?? 0) > 32 * 1024 * 1024
      ) {
        throw Error("Invalid TCP length framing");
      }
    }
    const fields = list(raw.fields, prefix, 1, raw.endian, new Set());
    catalog.set(prefix + ".matched", "Custom protocol detected");
    catalog.set(prefix + ".error", "Decode error");
    if (raw.enabled !== false) {
      const d = { ...raw, port: Number(raw.port), fields, prefix };
      const k = d.transport + ":" + d.port;
      if (!byPort.has(k)) {
        byPort.set(k, []);
      }
      byPort.get(k).push(d);
    }
  }
  return { catalog, byPort };
}
function customCRC(bytes, algorithm) {
  if (algorithm === "crc8") {
    let c = 0;
    for (const b of bytes) {
      c ^= b;
      for (let i = 0; i < 8; i++) {
        c = ((c << 1) ^ (c & 128 ? 7 : 0)) & 255;
      }
    }
    return c;
  }
  let crc = algorithm === "crc32" ? 0xffffffff : 0xffff;
  for (const b of bytes) {
    if (algorithm === "crc32") {
      crc ^= b;
      for (let i = 0; i < 8; i++) {
        crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
      }
    } else {
      crc ^= b << 8;
      for (let i = 0; i < 8; i++) {
        crc = ((crc << 1) ^ (crc & 0x8000 ? 0x1021 : 0)) & 65535;
      }
    }
  }
  return algorithm === "crc32" ? (crc ^ 0xffffffff) >>> 0 : crc;
}
function customDecode(project, p, buf) {
  const kind = p.f.udp ? "udp" : p.f.tcp ? "tcp" : null;
  if (!kind) {
    return [];
  }
  const defs = new Set([
    ...(project.byPort.get(kind + ":" + p.f[kind + ".srcport"]) || []),
    ...(project.byPort.get(kind + ":" + p.f[kind + ".dstport"]) || []),
  ]);
  if (!defs.size) {
    return [];
  }
  const base = p.payload,
    n = p.payloadEnd - base;
  if (n < 0) {
    return [];
  }
  const d = new DataView(buf, p.off + base, n),
    groups = [],
    safe = (v) =>
      typeof v === "bigint"
        ? v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)
          ? Number(v)
          : v.toString()
        : v;
  for (const def of defs) {
    const result = new Map();
    let budget = 0;
    const add = (key, v, o = -1, l = 0, repeated = false) => {
      if ((budget += Array.isArray(v) ? Math.max(1, v.length) : 1) > 250000) {
        throw Error("Decode limit: 250,000 field values");
      }
      let entry = result.get(key);
      if (repeated) {
        if (!entry) {
          entry = { key, v: [], off: -1, len: 0 };
          result.set(key, entry);
        }
        if (Array.isArray(v)) {
          for (const item of v) {
            entry.v.push(item);
          }
        } else {
          entry.v.push(v);
        }
      } else {
        result.set(key, { key, v, off: o < 0 ? -1 : base + o, len: l });
      }
    };
    const bounds = (at, size, limit, start) => {
      if (
        !Number.isSafeInteger(at) ||
        !Number.isSafeInteger(size) ||
        at < start ||
        size < 0 ||
        at > limit - size
      ) {
        throw Error("Payload truncated at offset " + at + " (requires " + size + " Bytes)");
      }
    };
    function decodeList(fields, start, limit, parent, repeated, ipath = def.prefix) {
      let cursor = start;
      const scope = Object.assign(Object.create(null), parent);
      const pos = (o, auto) => {
        if (o === "auto") {
          return auto;
        }
        const v = typeof o === "function" ? o(scope) : o;
        if (!Number.isSafeInteger(v) || v < 0) {
          throw Error("Invalid computed offset");
        }
        return start + v;
      };
      for (const f of fields) {
        if (f.condition) {
          const v = f.condition(scope);
          if (v == null) {
            throw Error(f.id + ": Condition cannot be evaluated");
          }
          if (!v) {
            continue;
          }
        }
        const ik = ipath + "." + f.id;
        let at = pos(f.offset, cursor),
          count = f.mode === "fixed" ? f.count : 1,
          byteEnd = null,
          headerEnd = at;
        const isStruct = f.type === "STRUCT",
          size = isStruct ? 0 : CUSTOM_TYPES[f.type][0];
        bounds(at, 0, limit, start);
        if (f.mode === "dynamic" || f.mode === "expression") {
          let exact;
          if (f.mode === "dynamic") {
            const w = f.lengthBits / 8;
            bounds(at, w, limit, start);
            const val = d["get" + (w === 8 ? "Big" : "") + "Uint" + f.lengthBits](
              at,
              f.lengthEndian === "le"
            );
            exact = BigInt(val);
            add(f.key + ".length", safe(val), at, w, repeated);
            if (def.advanced && ik !== f.key) {
              add(ik + ".length", safe(val), at, w);
            }
            scope[f.id + ".length"] = safe(val);
            headerEnd = at + w;
            at = pos(f.dataOffset, headerEnd);
          } else {
            const v = f.countFn(scope);
            if (!Number.isSafeInteger(v) || v < 0) {
              throw Error(f.id + ": invalid length expression");
            }
            exact = BigInt(v);
          }
          if (f.lengthUnit === "bytes") {
            if (exact > BigInt(limit - at)) {
              throw Error(f.id + ": Array exceeds payload");
            }
            byteEnd = at + Number(exact);
            if (!isStruct) {
              if (exact % BigInt(size) !== 0n) {
                throw Error(f.id + ": Byte length not divisible by element size");
              }
              exact /= BigInt(size);
            }
          }
          if (byteEnd === null || !isStruct) {
            if (exact > BigInt(CUSTOM_LIMIT)) {
              throw Error(f.id + ": Array limit exceeded");
            }
            count = Number(exact);
          }
        }
        const array = f.mode !== "scalar";
        let end = at,
          value,
          raws = [];
        if (isStruct) {
          let i = 0;
          const cap = byteEnd ?? limit;
          while (byteEnd !== null ? end < byteEnd : i < count) {
            if (i >= CUSTOM_LIMIT) {
              throw Error(f.id + ": Array limit exceeded");
            }
            const next = decodeList(
              f.fields,
              end,
              cap,
              scope,
              repeated || array,
              array ? ik + "." + i : ik
            );
            if (next < end || (array && next === end)) {
              throw Error(f.id + ": Structure made no progress");
            }
            end = next;
            i++;
          }
          count = i;
          value = undefined;
        } else {
          bounds(at, count * size, limit, start);
          end = at + count * size;
          const get = (o) => {
            const raw = d[CUSTOM_TYPES[f.type][1]](o, f.endian === "le");
            raws.push(raw);
            let v = f.extract
              ? (BigInt(raw) >> BigInt(f.extract.start)) & ((1n << BigInt(f.extract.width)) - 1n)
              : raw;
            if (f.type === "BOOL8") {
              return v !== 0;
            }
            if (f.scale !== 1 || f.bias !== 0) {
              if (
                typeof v === "bigint" &&
                (v > BigInt(Number.MAX_SAFE_INTEGER) || v < BigInt(Number.MIN_SAFE_INTEGER))
              ) {
                throw Error(f.id + ": 64-bit value too large for scaling");
              }
              v = Number(v) * f.scale + f.bias;
            }
            return safe(v);
          };
          value = array ? Array.from({ length: count }, (_, i) => get(at + i * size)) : get(at);
          if (f.type === "STRING") {
            value = new TextDecoder("utf-8", { fatal: true }).decode(
              new Uint8Array(buf, p.off + base + at, end - at)
            );
          }
          add(f.key, value, at, end - at, repeated);
          scope[f.id] = value;
          if (def.advanced) {
            if (ik !== f.key) {
              add(ik, value, at, end - at);
            }
            if (array && f.type !== "STRING") {
              for (let j = 0; j < count; j++) {
                add(ik + "." + j, value[j], at + j * size, size);
              }
            }
          }
          if (f.enum) {
            const label = (raw) => {
              if (f.extract) {
                raw =
                  (BigInt(raw) >> BigInt(f.extract.start)) & ((1n << BigInt(f.extract.width)) - 1n);
              }
              return Object.hasOwn(f.enum, String(raw))
                ? f.enum[String(raw)]
                : "Unknown (" + raw + ")";
            };
            add(f.key + ".label", array ? raws.map(label) : label(raws[0]), at, end - at, repeated);
          }
          for (const b of f.bits || []) {
            const extract = (raw) =>
              safe((BigInt(raw) >> BigInt(b.lsb)) & ((1n << BigInt(b.width)) - 1n));
            add(
              f.key + "." + b.id,
              array ? raws.map(extract) : extract(raws[0]),
              at,
              end - at,
              repeated
            );
          }
          if (f.checksum) {
            const a = pos(f.checksum.from, start),
              z = pos(f.checksum.to, at);
            bounds(a, z - a, limit, start);
            const computed = customCRC(
              new Uint8Array(buf, p.off + base + a, z - a),
              f.checksum.algorithm
            );
            add(f.key + ".checksum_calc", computed, -1, 0, repeated);
            add(f.key + ".checksum_ok", computed === raws[0], at, size, repeated);
          }
        }
        if (array) {
          add(f.key + ".count", count, -1, 0, repeated);
          add(f.key + ".bytes", end - at, -1, 0, repeated);
          if (def.advanced && ik !== f.key) {
            add(ik + ".count", count);
            add(ik + ".bytes", end - at);
          }
          scope[f.id + ".count"] = count;
          scope[f.id + ".bytes"] = end - at;
        }
        cursor = Math.max(cursor, headerEnd, end);
      }
      return cursor;
    }
    try {
      decodeList(def.fields, 0, n, Object.create(null), false);
      add(def.prefix + ".matched", true);
      groups.push({ name: "Custom · " + def.id, fields: [...result.values()] });
    } catch (e) {
      groups.push({
        name: "Custom · " + def.id,
        fields: [{ key: def.prefix + ".error", v: e.message, off: -1, len: 0 }],
      });
    }
  }
  return groups;
}

// Bounded binary encoder using the same compiled schema as the decoder.
function customEncode(def, values) {
  const project = compileCustom([{ ...def, enabled: true }]),
    schema = project.byPort.get(def.transport + ":" + Number(def.port))[0];
  const cap = 4 * 1024 * 1024;
  let data = new Uint8Array(256),
    high = 0,
    budget = 0;
  function ensure(end) {
    if (!Number.isSafeInteger(end) || end < 0 || end > cap) {
      throw Error("Payload limit: 4 MiB");
    }
    if (end > data.length) {
      const next = new Uint8Array(Math.min(cap, Math.max(end, data.length * 2)));
      next.set(data);
      data = next;
    }
    high = Math.max(high, end);
  }
  function integer(v, bits, signed) {
    if (
      (typeof v === "number" && !Number.isSafeInteger(v)) ||
      !["number", "string", "bigint"].includes(typeof v) ||
      (typeof v === "string" && !/^-?\d+$/.test(v))
    ) {
      throw Error("Expected exact integer");
    }
    const b = BigInt(v),
      min = signed ? -(1n << BigInt(bits - 1)) : 0n,
      max = signed ? (1n << BigInt(bits - 1)) - 1n : (1n << BigInt(bits)) - 1n;
    if (b < min || b > max) {
      throw Error("Integer out of range");
    }
    return b;
  }
  function put(at, type, value, le) {
    const [w, get] = CUSTOM_TYPES[type];
    ensure(at + w);
    const d = new DataView(data.buffer);
    let v = value;
    if (type === "BOOL8") {
      if (typeof v !== "boolean") {
        throw Error("Expected boolean");
      }
      v = v ? 1 : 0;
    } else if (type.startsWith("FLOAT")) {
      if (
        typeof v !== "number" ||
        !Number.isFinite(v) ||
        (type === "FLOAT32" && !Number.isFinite(Math.fround(v)))
      ) {
        throw Error("Expected finite float");
      }
    } else {
      const b = integer(v, w * 8, type.startsWith("INT"));
      v = w === 8 ? b : Number(b);
    }
    d[get.replace("get", "set")](at, v, le);
    return at + w;
  }
  function walk(fields, start, source, parent) {
    if (!source || typeof source !== "object" || Array.isArray(source)) {
      throw Error("Expected structure values as JSON object");
    }
    let cursor = start;
    const scope = Object.assign(Object.create(null), parent);
    const pos = (o, auto) => {
      if (o === "auto") {
        return auto;
      }
      const v = typeof o === "function" ? o(scope) : o;
      if (!Number.isSafeInteger(v) || v < 0) {
        throw Error("Invalid offset");
      }
      return start + v;
    };
    for (const f of fields) {
      if (++budget > 100000) {
        throw Error("Encoder field limit");
      }
      if (f.condition) {
        const v = f.condition(scope);
        if (v == null) {
          throw Error(f.id + ": Condition cannot be evaluated");
        }
        if (!v) {
          continue;
        }
      }
      let at = pos(f.offset, cursor),
        head = at,
        v = Object.hasOwn(source, f.id) ? source[f.id] : undefined,
        expected = null;
      const array = f.mode !== "scalar",
        isString = f.type === "STRING";
      if (isString) {
        if (typeof v !== "string") {
          throw Error(f.id + ": Expected UTF-8 text");
        }
        v = Array.from(new TextEncoder().encode(v));
      }
      const vals = array ? v : [v];
      if (!Array.isArray(vals) || vals.length > CUSTOM_LIMIT) {
        throw Error(f.id + ": Expected array / array limit");
      }
      if (f.mode === "fixed" && vals.length !== f.count) {
        throw Error(f.id + ": Fixed array length mismatch");
      }
      if (f.mode === "expression") {
        expected = f.countFn(scope);
        if (!Number.isSafeInteger(expected) || expected < 0) {
          throw Error(f.id + ": invalid length expression");
        }
      }
      let lengthAt = -1;
      if (f.mode === "dynamic") {
        lengthAt = at;
        head = at + f.lengthBits / 8;
        ensure(head);
        at = pos(f.dataOffset, head);
        if (at < head) {
          throw Error(f.id + ": Data overlaps length field");
        }
        if (f.lengthUnit === "elements") {
          put(lengthAt, "UINT" + f.lengthBits, vals.length, f.lengthEndian === "le");
          scope[f.id + ".length"] = vals.length;
        }
      }
      const begin = at;
      ensure(at);
      for (let val of vals) {
        if (++budget > 100000) {
          throw Error("Encoder field limit");
        }
        if (f.type === "STRUCT") {
          const next = walk(f.fields, at, val, scope);
          if (array && next <= at) {
            throw Error("Structure made no progress");
          }
          at = next;
          continue;
        }
        if (f.checksum) {
          const a = pos(f.checksum.from, start),
            z = pos(f.checksum.to, at);
          if (a > z || z > at) {
            throw Error("CRC range must precede CRC field");
          }
          val = customCRC(data.subarray(a, z), f.checksum.algorithm);
        } else if (val === undefined) {
          throw Error("Missing value: " + f.id);
        }
        let raw = val;
        if (f.bits && val && typeof val === "object") {
          raw = 0n;
          for (const b of f.bits) {
            if (!Object.hasOwn(val, b.id)) {
              continue;
            }
            const mask = ((1n << BigInt(b.width)) - 1n) << BigInt(b.lsb);
            raw = (raw & ~mask) | (integer(val[b.id], b.width, false) << BigInt(b.lsb));
          }
        }
        if (f.scale !== 1 || f.bias !== 0) {
          if (!f.scale || typeof val !== "number") {
            throw Error(f.id + ": Scaling not invertible");
          }
          raw = (val - f.bias) / f.scale;
          if (/INT/.test(f.type)) {
            const rounded = Math.round(raw);
            if (Math.abs(raw - rounded) > 1e-8 * Math.max(1, Math.abs(raw))) {
              throw Error(f.id + ": Value not representable");
            }
            raw = rounded;
          }
        }
        if (f.extract) {
          const w = CUSTOM_TYPES[f.type][0];
          ensure(at + w);
          const d = new DataView(data.buffer),
            old = BigInt(d[CUSTOM_TYPES[f.type][1]](at, f.endian === "le")),
            mask = ((1n << BigInt(f.extract.width)) - 1n) << BigInt(f.extract.start);
          raw = BigInt.asUintN(
            w * 8,
            (old & ~mask) | (integer(val, f.extract.width, false) << BigInt(f.extract.start))
          );
          if (f.type.startsWith("INT")) {
            raw = BigInt.asIntN(w * 8, raw);
          }
        }
        at = put(at, isString ? "UINT8" : f.type, raw, f.endian === "le");
        if (!array) {
          const safe = (x) =>
            typeof x === "bigint"
              ? x >= BigInt(Number.MIN_SAFE_INTEGER) && x <= BigInt(Number.MAX_SAFE_INTEGER)
                ? Number(x)
                : String(x)
              : x;
          scope[f.id] = f.extract
            ? val
            : f.checksum
              ? val
              : f.type === "FLOAT32"
                ? Math.fround(raw) * f.scale + f.bias
                : f.scale !== 1 || f.bias !== 0
                  ? val
                  : safe(raw);
          if (f.type === "BOOL8") {
            scope[f.id] = val;
          }
        }
      }
      const bytes = at - begin;
      if (f.mode === "dynamic") {
        const length = f.lengthUnit === "bytes" ? bytes : vals.length;
        put(lengthAt, "UINT" + f.lengthBits, length, f.lengthEndian === "le");
        scope[f.id + ".length"] = length;
      }
      if (expected !== null && expected !== (f.lengthUnit === "bytes" ? bytes : vals.length)) {
        throw Error(f.id + ": Length expression mismatch");
      }
      if (array) {
        scope[f.id] = isString ? source[f.id] : v;
        scope[f.id + ".count"] = vals.length;
        scope[f.id + ".bytes"] = bytes;
      }
      cursor = Math.max(cursor, head, at);
    }
    return cursor;
  }
  walk(schema.fields, 0, values, Object.create(null));
  return data.slice(0, high);
}

const customKey = "PacketScope.custom.v1";
let customDefs = [],
  customProject = compileCustom([]),
  customIndexed = new Set(),
  designerDraft = [],
  designerGrid = null,
  designerRow = null,
  designerPath = [];
try {
  customDefs = JSON.parse(localStorage.getItem(customKey) || "[]");
  customProject = compileCustom(customDefs);
} catch (e) {
  customDefs = [];
  console.warn("Custom schema:", e);
}
for (const [k, v] of customProject.catalog) {
  config.knownLua[k] = v;
}
async function indexCustom(from = 0) {
  if (from === 0) {
    for (const k of customIndexed) {
      packetStores.fields.columns.get(k)?.reset();
    }
    customIndexed.clear();
  }
  if (!customProject.byPort.size) {
    virtualDirty = true;
    invalidatePostings();
    return;
  }
  for (let i = from; i < packets.length; i++) {
    const p = packets[i],
      kind = p.f.udp ? "udp" : p.f.tcp ? "tcp" : null;
    if (
      kind &&
      (customProject.byPort.has(kind + ":" + p.f[kind + ".srcport"]) ||
        customProject.byPort.has(kind + ":" + p.f[kind + ".dstport"]))
    ) {
      const { buf, packet } = await packetBuffer(captures[p.file], p);
      for (const g of customDecode(customProject, packet, buf)) {
        for (const x of g.fields) {
          fieldSet(p.f, x.key, x.v);
          customIndexed.add(x.key);
        }
      }
    }
    if (i % 2048 === 2047) {
      await tick();
    }
  }
  virtualDirty = true;
  invalidatePostings();
}
const customSample = {
  id: "protocol",
  transport: "udp",
  port: 45000,
  endian: "be",
  enabled: true,
  fields: [{ id: "value", type: "UINT8", mode: "scalar", offset: 0 }],
};
const cp = () => designerDraft[Number($("customSelect").value) || 0];
function customSync() {
  const p = cp();
  if (!p) {
    return;
  }
  Object.assign(p, {
    id: $("customId").value.trim(),
    transport: $("customTransport").value,
    port: Number($("customPort").value),
    endian: $("customEndian").value,
    enabled: $("customEnabled").checked,
  });
}
function customFieldList(p = cp()) {
  let a = p.fields;
  for (const i of designerPath) {
    a = a[i].fields;
  }
  return a;
}
function customRender(index = 0, keepPath = false) {
  typedRender(index, keepPath);
}
function customEdit(f) {
  const x = f || {
    id: "field",
    type: "UINT16",
    mode: "scalar",
    offset: "auto",
    count: 1,
    lengthBits: 16,
    lengthUnit: "elements",
    dataOffset: "auto",
    scale: 1,
    bias: 0,
  };
  for (const [k, v] of Object.entries({
    cfId: x.id,
    cfType: x.type,
    cfMode: x.mode || "scalar",
    cfOffset: x.offset ?? "auto",
    cfCount: x.count ?? 1,
    cfBits: x.lengthBits ?? 16,
    cfUnit: x.lengthUnit ?? "elements",
    cfData: x.dataOffset ?? "auto",
    cfEndian: x.endian || "",
    cfLE: x.lengthEndian || "",
    cfScale: x.scale ?? 1,
    cfBias: x.bias ?? 0,
    cfDescription: x.description || "",
    cfWhen: typeof x.when === "object" ? JSON.stringify(x.when) : x.when || "",
    cfCountExpr: x.countExpr || "",
    cfExprUnit: x.lengthUnit || "elements",
  })) {
    $(k).value = v;
  }
  $("cfExtra").value = JSON.stringify(
    Object.fromEntries(
      ["fields", "bits", "enum", "checksum"].filter((k) => x[k] != null).map((k) => [k, x[k]])
    ),
    null,
    2
  );
  $("cfAdvanced").open = x.type === "STRUCT" || !!(x.bits || x.enum || x.checksum || x.when);
  $("cfChildren").disabled = f?.type !== "STRUCT";
  $("cfApply").textContent = f ? "Update field" : "Add field";
  $("cfDelete").disabled = !f;
  $("cfUp").disabled = !f;
  $("cfDown").disabled = !f;
  customMode();
}
function customMode() {
  const m = $("cfMode").value;
  $("cfFixed").hidden = m !== "fixed";
  $("cfDynamic").hidden = m !== "dynamic";
  $("cfExpression").hidden = m !== "expression";
}
function customReadField() {
  const extra = JSON.parse($("cfExtra").value || "{}");
  if (
    !extra ||
    typeof extra !== "object" ||
    Array.isArray(extra) ||
    Object.keys(extra).some((k) => !["fields", "bits", "enum", "checksum"].includes(k))
  ) {
    throw Error("Unknown advanced field option");
  }
  return {
    ...extra,
    id: $("cfId").value.trim(),
    type: $("cfType").value,
    mode: $("cfMode").value,
    offset: $("cfOffset").value.trim(),
    count: Number($("cfCount").value),
    lengthBits: Number($("cfBits").value),
    lengthUnit: $("cfMode").value === "expression" ? $("cfExprUnit").value : $("cfUnit").value,
    countExpr: $("cfCountExpr").value.trim(),
    when: $("cfWhen").value.trim().startsWith("{")
      ? JSON.parse($("cfWhen").value)
      : $("cfWhen").value.trim(),
    dataOffset: $("cfData").value.trim(),
    endian: $("cfEndian").value,
    lengthEndian: $("cfLE").value,
    scale: Number($("cfScale").value),
    bias: Number($("cfBias").value),
    description: $("cfDescription").value,
  };
}
function customError(e) {
  $("customStatus").textContent = e.message || String(e);
}
function customOpen() {
  if (busy) {
    return;
  }
  designerDraft = JSON.parse(JSON.stringify(customDefs));
  $("customStatus").textContent = "";
  $("customDialog").showModal();
  customRender();
}
$("customButton").onclick = customOpen;
$("customSelect").onfocus = customSync;
$("customSelect").onchange = () => customRender(Number($("customSelect").value));
for (const k of ["customId", "customTransport", "customPort", "customEndian", "customEnabled"]) {
  $(k).onchange = customSync;
}
$("customNew").onclick = () => {
  customSync();
  let id = "protocol",
    i = 2;
  while (designerDraft.some((p) => p.id === id)) {
    id = "protocol" + i++;
  }
  designerDraft.push({ ...JSON.parse(JSON.stringify(customSample)), id });
  customRender(designerDraft.length - 1);
};
$("customDelete").onclick = () => {
  designerDraft.splice(Number($("customSelect").value), 1);
  customRender();
};
$("cfMode").onchange = customMode;
$("cfType").onchange = () => {
  if ($("cfType").value === "STRUCT") {
    try {
      const x = JSON.parse($("cfExtra").value || "{}");
      if (!x.fields) {
        x.fields = [{ id: "value", type: "UINT8", mode: "scalar", offset: "auto" }];
      }
      $("cfExtra").value = JSON.stringify(x, null, 2);
      $("cfAdvanced").open = true;
    } catch (e) {
      customError(e);
    }
  }
};
$("cfNew").onclick = () => {
  designerRow = null;
  customEdit(null);
};
$("cfApply").onclick = () => {
  try {
    customSync();
    const p = JSON.parse(JSON.stringify(cp())),
      f = customReadField(),
      a = customFieldList(p);
    if (designerRow == null) {
      a.push(f);
    } else {
      a[designerRow] = f;
    }
    compileCustom([p]);
    designerDraft[Number($("customSelect").value)] = p;
    customRender(Number($("customSelect").value), true);
    $("customStatus").textContent = "Field updated (not saved yet)";
  } catch (e) {
    customError(e);
  }
};
$("cfDelete").onclick = () => {
  if (designerRow != null) {
    const p = JSON.parse(JSON.stringify(cp())),
      a = customFieldList(p);
    a.splice(designerRow, 1);
    try {
      compileCustom([p]);
      designerDraft[Number($("customSelect").value)] = p;
      customRender(Number($("customSelect").value), true);
    } catch (e) {
      customError(e);
    }
  }
};
for (const [id, delta] of [
  ["cfUp", -1],
  ["cfDown", 1],
]) {
  $(id).onclick = () => {
    const p = JSON.parse(JSON.stringify(cp())),
      a = customFieldList(p),
      i = designerRow,
      j = i + delta;
    if (i == null || j < 0 || j >= a.length) {
      return;
    }
    [a[i], a[j]] = [a[j], a[i]];
    try {
      compileCustom([p]);
      designerDraft[Number($("customSelect").value)] = p;
      customRender(Number($("customSelect").value), true);
    } catch (e) {
      customError(e);
    }
  };
}
$("cfParent").onclick = () => {
  designerPath.pop();
  customRender(Number($("customSelect").value), true);
};
$("cfChildren").onclick = () => {
  if (designerRow != null && customFieldList()[designerRow]?.type === "STRUCT") {
    designerPath.push(designerRow);
    customRender(Number($("customSelect").value), true);
  }
};
$("customPreview").onclick = () => {
  try {
    customSync();
    const p = cp();
    if (!p) {
      throw Error("Select protocol");
    }
    const hex = $("customHex").value.replace(/\s+/g, "");
    if (hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) {
      throw Error("Invalid hex payload");
    }
    const a = Uint8Array.from(hex.match(/../g) || [], (x) => parseInt(x, 16)),
      f = { [p.transport]: true, [p.transport + ".dstport"]: Number(p.port) };
    const g = customDecode(
      compileCustom([{ ...p, enabled: true }]),
      { f, off: 0, payload: 0, payloadEnd: a.length },
      a.buffer
    );
    $("customResult").textContent = JSON.stringify(g, null, 2);
  } catch (e) {
    customError(e);
  }
};
$("customExport").onclick = () => {
  try {
    customSync();
    compileCustom(designerDraft);
    download(
      "packetexplorer-protocols.json",
      JSON.stringify(designerDraft, null, 2),
      "application/json"
    );
  } catch (e) {
    customError(e);
  }
};
$("customImport").onclick = () => $("customFile").click();
$("customFile").onchange = async (e) => {
  try {
    const f = e.target.files[0];
    if (!f) {
      return;
    }
    const d = JSON.parse(await f.text());
    compileCustom(d);
    designerDraft = d;
    customRender();
  } catch (e) {
    customError(e);
  } finally {
    e.target.value = "";
  }
};
$("customSave").onclick = async () => {
  try {
    customSync();
    const next = compileCustom(designerDraft);
    localStorage.setItem(customKey, JSON.stringify(designerDraft));
    customDefs = JSON.parse(JSON.stringify(designerDraft));
    customProject = next;
    for (const [k, v] of next.catalog) {
      config.knownLua[k] = v;
    }
    $("customDialog").close();
    setBusy(true);
    try {
      await indexCustom();
      await indexUnified();
      refreshRegistry();
      persist();
      await applyFilter(false, false);
      if (selected) {
        selectPacket(selected);
      }
      status("Custom protocols updated");
    } finally {
      setBusy(false);
    }
  } catch (e) {
    customError(e);
    status("Protocol Designer: " + e.message);
  }
};
$("customClose").onclick = () => $("customDialog").close();
$("customDialog").onclose = () => {
  designerGrid?.destroy();
  designerGrid = null;
};

// Compact basics workbench, uses the existing W2UI table helper.

function customTreeRender() {
  const host = $("customTree"),
    p = cp();
  host.replaceChildren();
  if (!p) {
    return;
  }
  let dragged = null;
  function make(fields, path, level) {
    for (const [i, f] of fields.entries()) {
      const loc = [...path, i],
        r = document.createElement("div"),
        b = document.createElement("button"),
        meta = document.createElement("span");
      r.style.cssText =
        "display:flex;align-items:center;gap:8px;padding:2px 0 2px " + level * 18 + "px";
      b.textContent = (f.type === "STRUCT" ? "▾ " : "· ") + f.id;
      b.type = "button";
      b.onclick = () => {
        customSync();
        designerPath = path.slice();
        customRender(Number($("customSelect").value), true);
        designerRow = i;
        customEdit(customFieldList()[i]);
        designerGrid?.select(i + 1);
      };
      meta.className = "muted";
      meta.textContent =
        f.type +
        " · " +
        (f.mode || "scalar") +
        (f.mode === "dynamic" ? " · U" + f.lengthBits + " " + f.lengthUnit : "");
      r.append(b, meta);
      r.draggable = true;
      r.addEventListener("dragstart", (e) => {
        dragged = loc;
        e.dataTransfer.setData("text/plain", loc.join("."));
        e.dataTransfer.effectAllowed = "move";
        e.stopPropagation();
      });
      r.addEventListener("dragover", (e) => {
        if (dragged && dragged.slice(0, -1).join(".") === path.join(".")) {
          e.preventDefault();
          e.dataTransfer.dropEffect = "move";
        }
      });
      r.addEventListener("drop", (e) => {
        e.preventDefault();
        if (!dragged || dragged.slice(0, -1).join(".") !== path.join(".")) {
          return;
        }
        try {
          customSync();
          const draft = JSON.parse(JSON.stringify(cp()));
          let a = draft.fields;
          for (const j of path) {
            a = a[j].fields;
          }
          const from = dragged.at(-1);
          if (from === i) {
            return;
          }
          const [item] = a.splice(from, 1);
          a.splice(i, 0, item);
          compileCustom([draft]);
          designerDraft[Number($("customSelect").value)] = draft;
          designerPath = path.slice();
          customRender(Number($("customSelect").value), true);
          $("customStatus").textContent = "Field moved (draft)";
        } catch (err) {
          customError(err);
        } finally {
          dragged = null;
        }
      });
      r.addEventListener("dragend", () => {
        dragged = null;
      });
      host.append(r);
      if (f.type === "STRUCT" && Array.isArray(f.fields)) {
        make(f.fields, loc, level + 1);
      }
    }
  }
  make(p.fields, [], 0);
}
function customHexBytes() {
  const h = $("customHex").value.replace(/\s+/g, "");
  if (h.length % 2 || !/^[0-9a-f]*$/i.test(h)) {
    throw Error("Invalid hex payload");
  }
  return Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
}
function customHexText(a) {
  return Array.from(a, (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(" ");
}
function customVectorResult(p, a) {
  const groups = customDecode(
    compileCustom([{ ...p, enabled: true }]),
    {
      f: { [p.transport]: true, [p.transport + ".dstport"]: Number(p.port) },
      off: 0,
      payload: 0,
      payloadEnd: a.length,
    },
    a.buffer
  );
  return Object.fromEntries(groups.flatMap((g) => g.fields.map((x) => [x.key, x.v])));
}
$("customGenerate").onclick = () => {
  try {
    customSync();
    const p = cp(),
      a = customEncode(p, JSON.parse($("customValues").value));
    const result = customVectorResult(p, a);
    if (result["custom." + p.id + ".error"]) {
      throw Error(result["custom." + p.id + ".error"]);
    }
    if (
      Object.entries(result).some(
        ([k, v]) =>
          k.endsWith(".checksum_ok") && (v === false || (Array.isArray(v) && v.includes(false)))
      )
    ) {
      throw Error("CRC validation failed after encoding");
    }
    $("customHex").value = customHexText(a);
    $("customPreview").onclick();
    $("customStatus").textContent = a.length + " bytes encoded and decoded";
  } catch (e) {
    customError(e);
  }
};
$("customValueExample").onclick = () => {
  try {
    const p = cp();
    let vals;
    if (p.id === "sensor") {
      vals = { messageId: 42, samples: [10, -2, 100], status: 7 };
    } else if (p.id === "devices" && p.fields.some((f) => f.id === "messageId")) {
      vals = {
        messageId: 42,
        devices: [
          {
            deviceId: 1,
            status: { ready: 1, mode: 1 },
            state: 1,
            signals: [10, -1],
          },
          { deviceId: 2, status: { fault: 1 }, state: 2, signals: [5, 20, 30] },
        ],
        diagnostic: 7,
      };
    } else {
      function sample(fields) {
        return Object.fromEntries(
          fields
            .filter((f) => !f.checksum)
            .map((f) => {
              const single = () =>
                f.type === "STRUCT" ? sample(f.fields) : f.type === "BOOL8" ? false : 0;
              return [
                f.id,
                f.type === "STRING"
                  ? ""
                  : f.mode === "fixed"
                    ? Array.from({ length: Math.min(Number(f.count), CUSTOM_LIMIT) }, single)
                    : ["dynamic", "expression"].includes(f.mode)
                      ? []
                      : single(),
              ];
            })
        );
      }
      vals = sample(p.fields);
    }
    $("customValues").value = JSON.stringify(vals, null, 2);
  } catch (e) {
    customError(e);
  }
};
$("customBin").onclick = () => {
  try {
    download(cp().id + ".bin", customHexBytes(), "application/octet-stream");
  } catch (e) {
    customError(e);
  }
};
$("customVector").onclick = () => {
  try {
    customSync();
    const p = cp(),
      a = customHexBytes();
    download(
      p.id + "-vector.json",
      JSON.stringify(
        {
          format: "packetscope-vector-1",
          schema: p,
          hex: customHexText(a),
          expected: customVectorResult(p, a),
        },
        null,
        2
      ),
      "application/json"
    );
  } catch (e) {
    customError(e);
  }
};
$("customVectorRun").onclick = () => $("customVectorFile").click();
$("customVectorFile").onchange = async (e) => {
  try {
    const file = e.target.files[0];
    if (!file) {
      return;
    }
    if (file.size > 16 * 1024 * 1024) {
      throw Error("Test vector too large");
    }
    const v = JSON.parse(await file.text());
    if (v.format !== "packetscope-vector-1" || typeof v.hex !== "string" || !v.expected) {
      throw Error("Invalid test vector");
    }
    const hex = v.hex.replace(/\s+/g, "");
    if (hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) {
      throw Error("Invalid hex");
    }
    const a = Uint8Array.from(hex.match(/../g) || [], (x) => parseInt(x, 16)),
      actual = customVectorResult(v.schema, a);
    const keys = new Set([...Object.keys(v.expected), ...Object.keys(actual)]),
      diff = [...keys].filter((k) => JSON.stringify(v.expected[k]) !== JSON.stringify(actual[k]));
    $("customResult").textContent = JSON.stringify(
      {
        passed: diff.length === 0,
        differences: diff.map((k) => ({
          field: k,
          expected: v.expected[k],
          actual: actual[k],
        })),
      },
      null,
      2
    );
    $("customStatus").textContent = diff.length
      ? "FAIL: " + diff.length + " mismatches"
      : "PASS: " + keys.size + " fields identical";
  } catch (err) {
    customError(err);
  } finally {
    e.target.value = "";
  }
};
$("advancedSchema").onclick = () => {
  customSync();
  const p = cp();
  if (!p) {
    return;
  }
  const d = document.createElement("dialog"),
    a = document.createElement("textarea"),
    ok = document.createElement("button"),
    cancel = document.createElement("button"),
    m = document.createElement("p");
  d.style.cssText = "width:min(900px,95vw);padding:16px";
  a.style.cssText = "width:100%;height:55vh;font-family:monospace";
  a.value = JSON.stringify(p, null, 2);
  ok.textContent = "Apply";
  cancel.textContent = "Cancel";
  cancel.onclick = () => d.close();
  ok.onclick = () => {
    try {
      const next = JSON.parse(a.value);
      compileCustom([next]);
      designerDraft[Number($("customSelect").value)] = next;
      d.close();
      customRender(Number($("customSelect").value));
    } catch (e) {
      m.textContent = e.message;
    }
  };
  d.append(a, ok, cancel, m);
  document.body.append(d);
  d.onclose = () => d.remove();
  d.showModal();
};
$("customJS").onclick = () => {
  try {
    customSync();
    compileCustom(designerDraft);
    const schema = JSON.stringify(designerDraft, null, 2);
    const js =
      "// PacketExplorer standalone custom payload decoder · ES2020\n" +
      [
        compileVirtualExpression.toString(),
        "const CUSTOM_TYPES=" + JSON.stringify(CUSTOM_TYPES) + ";",
        "const CUSTOM_LIMIT=" + CUSTOM_LIMIT + ";",
        compileCustom.toString(),
        customCRC.toString(),
        customDecode.toString(),
        customEncode.toString(),
        "const schema=" + schema + ";",
        "const project=compileCustom(schema);",
        `export function encode(id,values){const d=schema.find(x=>x.id===id);if(!d)throw Error('Unknown protocol');return customEncode(d,values)}`,
        `export function decode(payload,transport,port){if(!(payload instanceof Uint8Array))throw Error('Uint8Array required');const buf=payload.buffer.slice(payload.byteOffset,payload.byteOffset+payload.byteLength);return customDecode(project,{f:{[transport]:true,[transport+'.dstport']:port},off:0,payload:0,payloadEnd:payload.length},buf)}`,
      ].join("\n");
    download("packetexplorer-decoder.mjs", js, "text/javascript");
  } catch (e) {
    customError(e);
  }
};

const ipGroups = [];
function resetIPAnalysis() {
  for (const g of ipGroups) {
    psClearIPGroupFields(g, packets);
  }
  ipGroups.length = 0;
  psIPReplayCache.clear();
  fragmentGroups = [];
  virtualDirty = true;
  invalidatePostings();
}
async function indexIPReassembly(from, continuation = false) {
  if (!analysisOn("ip")) {
    return;
  }
  if (!packetStores.fields.columns.has("ip.fragment.declared_bytes")) {
    return;
  }
  if (continuation && ipGroups.some((g) => g.parts.at(-1).id > from)) {
    resetIPAnalysis();
    from = 0;
    continuation = false;
  }
  const appended = packets.slice(from),
    plan = psIPContinuationPlan(continuation ? ipGroups : [], appended);
  if (plan.resumed.size) {
    let keep = 0;
    for (const g of ipGroups) {
      if (plan.resumed.has(g)) {
        psClearIPGroupFields(g, packets);
      } else {
        ipGroups[keep++] = g;
      }
    }
    ipGroups.length = keep;
    fragmentGroups = [];
  }
  if (typeof perfStats !== "undefined") {
    perfStats.ipReassembly = {
      mode: continuation ? "append" : "scan",
      appendedPackets: appended.length,
      newFragments: plan.newFragments,
      resumedGroups: plan.resumed.size,
      reusedGroups: plan.reusedGroups,
      analyzedFragments: plan.input.length,
    };
  }
  if (!plan.input.length) {
    return;
  }
  status("IPv4 / IPv6 fragment reassembly …");
  await analyzeIPFragments(
    plan.input,
    captures,
    (g) => {
      ipGroups.push(g);
      const elapsed =
        g.completed != null && Number.isFinite(g.start) && Number.isFinite(g.parts.at(-1).p.ts)
          ? (g.parts.at(-1).p.ts - g.start) * 1000
          : null;
      for (const x of g.parts) {
        const f = x.p.f;
        for (const [k, v] of Object.entries({
          "ip.reassembly.id": g.first,
          "ip.reassembly.status": g.status,
          "ip.reassembly.fragments": g.parts.length,
          "ip.reassembly.missing": g.missing,
          "ip.reassembly.overlap": g.overlap,
          "ip.reassembly.conflict": g.conflict,
          "ip.reassembly.truncated": g.truncated,
          "ip.reassembly.complete": g.status === "Complete",
          "ip.reassembled.in": g.completed,
          "ip.reassembled.length": g.completed != null ? g.total : undefined,
          "ip.reassembled.protocol": g.protocol,
          "ip.reassembled.time_ms": elapsed,
        })) {
          if (v != null) {
            fieldSet(f, k, v);
          }
        }
      }
      if (g.completed != null) {
        const p = packets[g.completed - 1];
        fieldSet(p.f, "ip.reassembled.frame", true);
        for (const [k, v] of Object.entries(g.decoded)) {
          fieldSet(p.f, "reassembled." + k, v);
        }
      }
    },
    tick
  );
  if (plan.resumed.size) {
    ipGroups.sort((a, b) => a.first - b.first);
  }
  virtualDirty = true;
  invalidatePostings();
}
let fragDetailToken = 0;
async function showFragmentDetail() {
  const g = fragmentGroups.find((g) => g.first === basicSelected?.recid);
  if (!g) {
    return;
  }
  const token = ++fragDetailToken;
  $("fragDetailDialog").showModal();
  $("fragDetailText").textContent = "Reading original fragments …";
  try {
    const result = await fragmentPayload(g, captures);
    if (token !== fragDetailToken) {
      return;
    }
    let text = JSON.stringify(
      {
        version: g.version,
        status: g.status,
        protocol: g.protocol,
        bytes: g.bytes,
        missing: g.missing,
        overlap: g.overlap,
        conflict: g.conflict,
        truncated: g.truncated,
        frames: g.parts.map((x) => ({
          frame: x.id,
          offset: x.off,
          captured: x.length,
          declared: x.declared,
          more: x.more,
        })),
        fields: g.decoded,
      },
      null,
      2
    );
    if (g.status === "Complete") {
      text +=
        "\n\nReconstructed IP payload:\n" +
        Array.from(result.data.subarray(0, 16384), (v) => hex2[v]).join(" ") +
        (result.data.length > 16384 ? " …" : "");
    }
    $("fragDetailText").textContent = text;
  } catch (e) {
    $("fragDetailText").textContent = e.message;
  }
}
$("fragDetail").onclick = showFragmentDetail;
$("fragDetailClose").onclick = () => {
  $("fragDetailDialog").close();
  fragDetailToken++;
};
$("fragFilter").onclick = () => {
  const g = fragmentGroups.find((g) => g.first === basicSelected?.recid);
  if (g) {
    $("basicDialog").close();
    analysisFilter("ip.reassembly.id == " + g.first);
  }
};
$("fragDatagram").onclick = async () => {
  const g = fragmentGroups.find((g) => g.first === basicSelected?.recid);
  if (g?.status !== "Complete") {
    return;
  }
  try {
    const r = await fragmentPayload(g, captures),
      q = await reconstructIP(g, captures, r.data);
    download("ipv" + g.version + "-datagram-" + g.first + ".bin", q.a, "application/octet-stream");
  } catch (e) {
    status(e.message);
  }
};

let basicGrid = null,
  basicRows = [],
  basicSelected = null,
  basicHits = [],
  fragmentGroups = [];
function basicOpen(mode = "expert") {
  if (busy) {
    return;
  }
  $("basicMode").value = mode;
  if (["ptpPairs", "redundancy", "mrpTrdp"].includes(mode)) {
    $("basicPairWindow").value = mode === "ptpPairs" ? 2000 : 100;
  }
  $("basicDialog").showModal();
  basicRender();
}
function basicData() {
  return $("basicScope").value === "view" ? view : packets;
}
function industrialObservation(p) {
  const f = p.f,
    parts = [],
    v = (k) => f[k] ?? "—";
  if (f.lldp) {
    parts.push("LLDP: " + v("lldp.system_name") + " / " + v("lldp.port_id"));
  }
  if (f.stp) {
    parts.push("STP root " + v("stp.root.hw") + " · cost " + v("stp.root.cost"));
  }
  if (f.lacp) {
    parts.push(
      "LACP " +
        v("lacp.actor.system") +
        " port " +
        v("lacp.actor.port") +
        " → " +
        v("lacp.partner.system") +
        " port " +
        v("lacp.partner.port")
    );
  }
  if (f.pn_mrp) {
    parts.push("MRP ring " + v("pn_mrp.ring_state") + " · domain " + v("pn_mrp.domain_uuid"));
  }
  if (f.pn_rt && !f.pn_dcp && !f["pn_rt.cyclic"]) {
    parts.push("PN-RT " + v("pn_rt.class") + " · FrameID " + v("pn_rt.frame_id"));
  }
  if (f.pn_rt && f["pn_rt.cyclic"]) {
    parts.push(
      "PN-RT FrameID " +
        v("pn_rt.frame_id") +
        " · cycle " +
        v("pn_rt.cycle_counter") +
        " · valid " +
        v("pn_rt.ds_valid")
    );
  }
  if (f.ecat) {
    parts.push("EtherCAT " + v("ecat.command_name") + " · WKC " + v("ecat.wkc"));
  }
  if (f.pn_dcp) {
    parts.push("DCP " + v("pn_dcp.name_of_station") + " · IP " + v("pn_dcp.ip"));
  }
  if (f.hsr) {
    parts.push("HSR path " + v("hsr.path") + " · seq " + v("hsr.sequence_nr"));
  }
  if (f.prp) {
    parts.push("PRP LAN " + v("prp.lan_id") + " · seq " + v("prp.sequence_nr"));
  }
  if (f.ptp) {
    parts.push(
      "PTP domain " +
        v("ptp.domain") +
        " · clock " +
        v("ptp.source_clock") +
        " · GM " +
        v("ptp.grandmaster_identity")
    );
  }
  return parts.join(" | ");
}
const rc20Modes = new Set(["redundancy", "ptpPairs", "mrpStates", "lldpTopology", "mrpTrdp"]);
const rc20Columns = {
  mrpTrdp: [
    ["recid", "PD after gap", 100],
    ["previous", "PD before gap", 100],
    ["peer", "MRP frame", 90],
    ["comid", "ComID", 80],
    ["src", "Source", 140],
    ["dst", "Destination", 140],
    ["nominal", "Nominal (ms)", 105],
    ["gap", "Arrival gap (ms)", 115],
    ["excess", "Excess (ms)", 105],
    ["step", "Sequence step", 100],
    ["eventOffset", "MRP from gap start (ms)", 155],
    ["ring", "Ring change", 100],
    ["domain", "Domain UUID", 240],
    ["state", "Observation", 180],
    ["scope", "Capture point", 220],
  ],
  redundancy: [
    ["recid", "First frame", 85],
    ["kind", "Protocol", 78],
    ["network", "Net ID", 70],
    ["src", "Source", 150],
    ["dst", "Destination", 150],
    ["seq", "Sequence", 85],
    ["a", "A frame", 80],
    ["b", "B frame", 80],
    ["skew", "First B − A (ms)", 105],
    ["copies", "A / B count", 90],
    ["gap", "Sequence hints", 160],
    ["state", "Observation", 240],
    ["scope", "First capture point", 220],
  ],
  ptpPairs: [
    ["recid", "First frame", 85],
    ["kind", "Exchange", 165],
    ["domain", "Domain", 70],
    ["clock", "Requester / source port", 200],
    ["seq", "Sequence", 85],
    ["a", "Request / Sync", 110],
    ["b", "Response / FUP", 115],
    ["elapsed", "Capture Δ (ms)", 125],
    ["stamp", "Protocol timestamp (s)", 190],
    ["correction", "Sync correction (ns)", 150],
    ["state", "Observation", 240],
    ["scope", "Capture point", 220],
  ],
  mrpStates: [
    ["recid", "Frame", 85],
    ["domain", "Domain UUID", 240],
    ["src", "Manager source", 155],
    ["previous", "Prior state", 90],
    ["ring", "Ring state", 90],
    ["elapsed", "Since last change (ms)", 160],
    ["transition", "Transition counter", 130],
    ["state", "Observation", 180],
    ["scope", "Capture point", 220],
  ],
  lldpTopology: [
    ["recid", "Latest frame", 90],
    ["first", "First frame", 85],
    ["name", "System name", 145],
    ["chassis", "Chassis ID", 150],
    ["port", "Advertised port", 120],
    ["src", "Source MAC", 145],
    ["address", "Management IP", 150],
    ["ttl", "TTL (s)", 80],
    ["count", "Advertisements", 110],
    ["state", "Observation", 160],
    ["scope", "Capture point", 220],
  ],
};
function rc20DrawTopology(rows) {
  const c = $("basicTopology"),
    shown = rows.slice(0, 20);
  c.hidden = false;
  c.width = Math.max(700, c.clientWidth || 900);
  c.height = 55 + shown.length * 43;
  const x = c.getContext("2d"),
    w = c.width;
  x.fillStyle = "#fff";
  x.fillRect(0, 0, w, c.height);
  x.font = "bold 13px system-ui";
  x.fillStyle = "#26364a";
  x.fillText("Observed capture point", 12, 20);
  x.fillText("Advertised LLDP chassis / port", w * 0.52, 20);
  x.font = "12px system-ui";
  for (let i = 0; i < shown.length; i++) {
    const r = shown[i],
      y = 30 + i * 43;
    x.fillStyle = "#e7eef6";
    x.fillRect(10, y, w * 0.39, 34);
    x.fillStyle = "#e2f1e9";
    x.fillRect(w * 0.52, y, w * 0.47, 34);
    x.strokeStyle = "#8092a7";
    x.setLineDash([4, 3]);
    x.beginPath();
    x.moveTo(w * 0.39 + 10, y + 17);
    x.lineTo(w * 0.52, y + 17);
    x.stroke();
    x.setLineDash([]);
    x.fillStyle = "#26364a";
    x.fillText(r.scope, 16, y + 20, w * 0.39 - 12);
    x.fillText(
      `${r.name === "—" ? r.chassis : r.name} / ${r.port}`,
      w * 0.52 + 7,
      y + 14,
      w * 0.46 - 12
    );
    x.fillText(`Frame ${r.recid} · ${r.state}`, w * 0.52 + 7, y + 29, w * 0.46 - 12);
  }
  if (rows.length > 20) {
    x.fillText(`Showing first 20 of ${rows.length}; full table below.`, 12, c.height - 4);
  }
}
async function rc20Basic(mode, ps, token) {
  const cont = async () => {
    await tick();
    return token === basicRequest && $("basicDialog").open;
  };
  const val = Number($("basicPairWindow").value);
  const window = Math.min(
    60000,
    Math.max(1, Number.isFinite(val) && val > 0 ? val : mode === "redundancy" ? 100 : 2000)
  );
  $("basicInfo").textContent = "Analyzing selected capture scope …";
  if (mode === "redundancy") {
    return rc20Redundancy(ps, window, cont);
  }
  if (mode === "ptpPairs") {
    return rc20Ptp(ps, window, cont);
  }
  if (mode === "mrpStates") {
    return rc20Mrp(ps, cont);
  }
  if (mode === "mrpTrdp") {
    return rc21MrpTrdp(
      packets,
      {
        windowMs: window,
        cycle: Number($("basicCycle").value) || trdpAnalysisSettings.cycle,
        tolerance: trdpAnalysisSettings.tolerance,
      },
      cont
    );
  }
  return rc20Lldp(ps, cont);
}

let basicRequest = 0;
async function basicRender() {
  const token = ++basicRequest,
    mode = $("basicMode").value,
    ps = mode === "mrpTrdp" ? packets : basicData(),
    q = $("basicSearch").value.toLowerCase(),
    chart = ["io", "flow"].includes(mode);
  $("basicGrid").hidden = chart;
  $("basicChart").hidden = !chart;
  $("basicPan").hidden = mode !== "io";
  if (mode !== "io") {
    syncTimePan("basicPan", null, null, null);
  }
  $("basicTime").hidden = mode !== "io";
  $("basicFlow").hidden = mode !== "flow";
  $("basicJump").disabled = true;
  $("basicPeer").disabled = true;
  $("basicPeer").hidden = !["redundancy", "ptpPairs", "mrpStates", "mrpTrdp"].includes(mode);
  $("basicPairControls").hidden = !["redundancy", "ptpPairs", "mrpTrdp"].includes(mode);
  $("basicCycleControls").hidden = mode !== "mrpTrdp";
  $("basicScope").disabled = mode === "mrpTrdp";
  if (mode === "mrpTrdp") {
    $("basicScope").value = "all";
  }
  $("basicTopology").hidden = true;
  basicSelected = null;
  for (const k of ["fragExport", "fragDetail", "fragFilter", "fragDatagram"]) {
    $(k).hidden = mode !== "fragments";
    $(k).disabled = true;
  }
  basicGrid?.destroy();
  basicGrid = null;
  if (chart) {
    basicDraw();
    return;
  }
  let cols,
    rc20Info = "";
  if (rc20Modes.has(mode)) {
    const result = await rc20Basic(mode, ps, token);
    if (!result || token !== basicRequest || !$("basicDialog").open) {
      return;
    }
    basicRows = result.rows;
    cols = rc20Columns[mode];
    rc20Info =
      ` · ${fmt(result.observations)} protocol frames · ${fmt(result.skipped)} skipped · ${fmt(result.omitted)} omitted (row cap) · ${fmt(result.omittedObservations)} omitted (observation cap)` +
      (mode === "redundancy"
        ? " · A/B are observed LAN/lane IDs; sequence/size-based pairs (payload not compared); gaps and missing counterparts are not proof of loss; timestamps must share a clock"
        : mode === "ptpPairs"
          ? " · capture deltas are not clock offset or path delay"
          : mode === "mrpStates"
            ? " · time between observed changes, not outage duration"
            : mode === "mrpTrdp"
              ? " · full loaded capture; same capture/interface; configured periodic PD only; excess is arrival gap minus nominal cycle, not proven outage or causation"
              : " · advertisements at capture points, not verified physical links");
  } else if (mode === "fragments") {
    if (!analysisOn("ip")) {
      $("basicInfo").textContent = "IP reassembly disabled in Settings → Performance & Storage";
      return;
    }
    const ids = new Set(ps.map((p) => p.id));
    try {
      const groups = ipGroups;
      if (token !== basicRequest || !$("basicDialog").open) {
        return;
      }
      fragmentGroups = groups.filter((g) => g.parts.some((p) => ids.has(p.id)));
    } catch (e) {
      $("basicInfo").textContent = e.message;
      return;
    }
    basicRows = fragmentGroups.map((g) => ({
      recid: g.first,
      src: g.src,
      dst: g.dst,
      ipid: g.ipid,
      proto: g.protocol || g.proto,
      version: g.version,
      parts: g.parts.length,
      overlap: g.overlap,
      bytes: g.bytes,
      missing: g.missing ?? "?",
      state: g.status,
      capture: captures[g.file].name,
    }));
    cols = [
      ["recid", "First packet", 95],
      ["src", "Source", 150],
      ["dst", "Destination", 150],
      ["version", "IP", 45],
      ["ipid", "IP ID", 95],
      ["proto", "Protocol", 90],
      ["overlap", "Overlap", 80],
      ["parts", "Fragments", 90],
      ["bytes", "Payload bytes", 100],
      ["missing", "Missing bytes", 100],
      ["state", "Status", 0],
    ];
  } else if (mode === "hierarchy") {
    basicRows = protocolCounts(ps).map((r, i) => ({
      ...r,
      recid: i + 1,
      percent: ps.length ? ((100 * r.packets) / ps.length).toFixed(2) : "0",
    }));
    cols = [
      ["path", "Protocol hierarchy", 300],
      ["packets", "Packets", 100],
      ["bytes", "Frame bytes", 130],
      ["percent", "% of packets", 0],
    ];
  } else if (mode === "industrial") {
    basicRows = [];
    let n = 0;
    for (const p of ps) {
      const f = p.f;
      if (
        f.lldp ||
        f.stp ||
        f.lacp ||
        f.pn_mrp ||
        f.pn_rt ||
        f.ecat ||
        f.pn_dcp ||
        f.hsr ||
        f.prp ||
        f.ptp
      ) {
        basicRows.push({
          recid: p.id,
          time: p.f["frame.time_relative"]?.toFixed(6),
          src: f["eth.src"] ?? p.src,
          dst: f["eth.dst"] ?? p.dst,
          info: industrialObservation(p),
          capture: captures[p.file].name,
        });
      }
      if ((++n & 16383) === 0) {
        await tick();
        if (token !== basicRequest) {
          return;
        }
      }
    }
    cols = [
      ["recid", "No.", 80],
      ["time", "Time (s)", 110],
      ["src", "Source MAC", 155],
      ["dst", "Destination MAC", 155],
      ["info", "Observed control / redundancy data", 0],
      ["capture", "Capture", 160],
    ];
  } else {
    const marks =
      mode === "expert"
        ? RC20_EXPERT_MARKS
        : ["frame.bookmarked", "frame.comment", "frame.plugin_comment"];
    basicRows = ps
      .filter((p) => marks.some((k) => p.f[k]))
      .map((p) => ({
        recid: p.id,
        time: p.f["frame.time_relative"]?.toFixed(6),
        src: p.src,
        dst: p.dst,
        info:
          mode === "expert"
            ? marks
                .filter((k) => p.f[k])
                .map((k) => k.split(".").pop())
                .join(", ")
            : p.f.comment || p.f["frame.comment"] || "",
        capture: captures[p.file].name,
      }));
    cols = [
      ["recid", "No.", 80],
      ["time", "Time (s)", 110],
      ["src", "Source", 155],
      ["dst", "Destination", 155],
      ["info", mode === "expert" ? "Expert hints" : "Comment", 0],
      ["capture", "Capture", 160],
    ];
  }
  const rows = basicRows.filter((r) => Object.values(r).join(" ").toLowerCase().includes(q));
  if (mode === "lldpTopology") {
    rc20DrawTopology(rows);
  }
  basicGrid = makeTable(
    "ps_basic",
    "basicGrid",
    cols,
    (e) => {
      basicSelected = basicRows.find((r) => r.recid === eventId(e));
      $("basicJump").disabled = !basicSelected;
      $("basicPeer").disabled = !basicSelected?.peer;
      const g = fragmentGroups.find((g) => g.first === basicSelected?.recid);
      $("fragExport").disabled = $("fragDatagram").disabled = g?.status !== "Complete";
      $("fragDetail").disabled = $("fragFilter").disabled = !g;
    },
    (e) => {
      basicSelected = basicRows.find((r) => r.recid === eventId(e));
      basicJump();
    }
  );
  tableRows(
    basicGrid,
    rows.map((r) =>
      Object.fromEntries(
        Object.entries(r).map(([k, v]) => [k, typeof v === "string" ? escapeHtml(v) : v])
      )
    )
  );
  $("basicInfo").textContent =
    fmt(rows.length) +
    " / " +
    fmt(basicRows.length) +
    " entries · " +
    fmt(ps.length) +
    " packets" +
    rc20Info +
    (mode === "expert"
      ? " · heuristic diagnostics and window events, not proof of packet loss"
      : mode === "industrial"
        ? " · observed frames only; not a physical topology map"
        : "");
}
async function basicJump() {
  if (!basicSelected) {
    return;
  }
  const mode = $("basicMode").value;
  $("basicDialog").close();
  if (mode === "hierarchy") {
    if (basicSelected.key === "frame") {
      await analysisFilter("");
    } else {
      await analysisFilter(basicSelected.key);
    }
    return;
  }
  const id = basicSelected.recid;
  if (mode === "expert") {
    jumpTimeline(id);
    return;
  }
  if (!view.some((p) => p.id === id)) {
    const standard = config.profiles.find((p) => !p.base);
    if (standard && profile().base) {
      await switchProfile(standard.id);
    }
    await analysisFilter("frame.number == " + id);
  }
  if (view.some((p) => p.id === id)) {
    jumpTimeline(id);
  } else {
    selectPacket(id);
  }
}
function basicDraw() {
  const mode = $("basicMode").value,
    ps = basicData(),
    q = $("basicSearch").value.toLowerCase(),
    c = $("basicChart"),
    w = Math.max(600, c.clientWidth || 900),
    h =
      mode === "flow"
        ? Math.max(300, Math.min(1000, Number($("basicLimit").value) * 25 + 60))
        : 380;
  c.width = w;
  c.height = h;
  const x = c.getContext("2d");
  x.fillStyle = "#fff";
  x.fillRect(0, 0, w, h);
  x.font = "12px system-ui";
  x.fillStyle = "#26364a";
  basicHits = [];
  if (mode === "flow") {
    syncTimePan("basicPan", null, null, null);
    const start = Math.max(0, Math.floor(Number($("basicStart").value) || 0)),
      limit = Math.min(35, Math.max(1, Number($("basicLimit").value) || 20));
    const candidates = ps.filter(
      (p) =>
        p.src &&
        p.dst &&
        [p.src, p.dst, p.proto, p.info, captures[p.file].name].join(" ").toLowerCase().includes(q)
    );
    const rows = candidates.slice(start, start + limit),
      ends = [...new Set(rows.flatMap((p) => [p.src, p.dst]))];
    if (!rows.length) {
      x.fillText("No packets", 20, 30);
      return;
    }
    if (ends.length > 12) {
      $("basicInfo").textContent =
        "Too many endpoints in this range – narrow the filter or select fewer rows.";
      return;
    }
    const pos = new Map(
      ends.map((e, i) => [e, 155 + (i * (w - 195)) / Math.max(1, ends.length - 1)])
    );
    for (const e of ends) {
      const xx = pos.get(e);
      x.fillStyle = "#26364a";
      x.textAlign = "center";
      x.fillText(e, xx, 20, Math.max(50, (w - 195) / ends.length));
      x.strokeStyle = "#c1cbd6";
      x.beginPath();
      x.moveTo(xx, 30);
      x.lineTo(xx, h - 10);
      x.stroke();
    }
    for (let i = 0; i < rows.length; i++) {
      const p = rows[i],
        y = 45 + i * 25,
        a = pos.get(p.src),
        b = pos.get(p.dst),
        dir = Math.sign(b - a) || 1;
      x.textAlign = "left";
      x.fillStyle = "#26364a";
      x.fillText("#" + p.id + " " + (p.f["frame.time_relative"]?.toFixed(4) ?? "—"), 5, y + 4, 145);
      x.strokeStyle = p.f.tcp ? "#2d70b3" : p.f.trdp ? "#008575" : "#7b679a";
      x.beginPath();
      x.moveTo(a, y);
      x.lineTo(b === a ? a + 12 : b, y);
      x.lineTo((b === a ? a + 12 : b) - dir * 7, y - 4);
      x.moveTo(b === a ? a + 12 : b, y);
      x.lineTo((b === a ? a + 12 : b) - dir * 7, y + 4);
      x.stroke();
      x.fillStyle = "#26364a";
      x.textAlign = "center";
      x.fillText(
        p.f.trdp ? "ComID " + p.f["trdp.comid"] : p.proto,
        (a + b) / 2,
        y - 3,
        Math.max(40, Math.abs(b - a) - 8)
      );
      basicHits.push({ y, id: p.id });
    }
    $("basicInfo").textContent =
      fmt(candidates.length) +
      " matching packets · rows " +
      (start + 1) +
      "–" +
      (start + rows.length) +
      " · Click: jump to packet";
    return;
  }
  const times = ps.map((p) => p.f["frame.time_relative"]).filter(Number.isFinite);
  if (!times.length) {
    syncTimePan("basicPan", null, null, null);
    $("basicInfo").textContent = "No timestamps";
    return;
  }
  let min = Infinity,
    max = -Infinity;
  for (const t of times) {
    min = Math.min(min, t);
    max = Math.max(max, t);
  }
  let start = $("basicFrom").value === "" ? min : Number($("basicFrom").value),
    step = Number($("basicBin").value),
    end =
      $("basicTo").value === ""
        ? start + Math.max(1, Math.floor((max - start) / step + 1e-9) + 1) * step
        : Number($("basicTo").value);
  if (
    !Number.isFinite(step) ||
    step <= 0 ||
    !Number.isFinite(start) ||
    !Number.isFinite(end) ||
    end <= start ||
    (end - start) / step > 10000
  ) {
    syncTimePan("basicPan", null, null, null);
    $("basicInfo").textContent = "Invalid range or >10,000 time bins – increase interval";
    return;
  }
  const fullEnd = min + Math.max(1, Math.floor((max - min) / step + 1e-9) + 1) * step;
  syncTimePan("basicPan", [Math.min(min, start), Math.max(fullEnd, end)], [start, end], (a, b) => {
    $("basicFrom").value = String(a);
    $("basicTo").value = String(b);
    basicDraw();
  });
  const rows = ioBuckets(ps, start, end, step),
    bits = $("basicUnit").value === "bits",
    values = rows.map((b) => (bits ? b.bytes * 8 : b.packets) / b.span),
    peak = Math.max(1, ...values),
    l = 85,
    r = w - 20,
    t = 20,
    b = h - 35;
  for (let i = 0; i <= 4; i++) {
    const y = b - ((b - t) * i) / 4;
    x.strokeStyle = "#dde5ed";
    x.beginPath();
    x.moveTo(l, y);
    x.lineTo(r, y);
    x.stroke();
    x.fillStyle = "#26364a";
    x.textAlign = "right";
    x.fillText(((peak * i) / 4).toPrecision(3), l - 8, y + 4);
  }
  x.fillStyle = "#2878be";
  for (let i = 0; i < rows.length; i++) {
    const a = l + ((r - l) * (rows[i].t - start)) / (end - start),
      z = l + ((r - l) * (rows[i].t + rows[i].span - start)) / (end - start),
      hh = ((b - t) * values[i]) / peak;
    x.fillRect(a, b - hh, Math.max(1, z - a - 1), hh);
  }
  x.fillStyle = "#26364a";
  x.textAlign = "center";
  for (let i = 0; i <= 5; i++) {
    x.fillText((start + ((end - start) * i) / 5).toFixed(3), l + ((r - l) * i) / 5, b + 20);
  }
  $("basicInfo").textContent =
    rows.length +
    " Intervalle · " +
    (bits ? "bit/s (Frame-Bytes)" : "packets/s") +
    " · " +
    step +
    " s · " +
    fmt(ps.length) +
    " packets in scope";
}
$("fragExport").onclick = async () => {
  const g = fragmentGroups.find((g) => g.first === basicSelected?.recid);
  if (g?.status === "Complete") {
    try {
      const r = await fragmentPayload(g, captures);
      download(
        "ipv" + g.version + "-fragments-" + g.first + "-payload.bin",
        r.data,
        "application/octet-stream"
      );
    } catch (e) {
      status(e.message);
    }
  }
};
$("basics").onclick = () => basicOpen();
$("basicClose").onclick = () => $("basicDialog").close();
$("basicDialog").onclose = () => {
  basicGrid?.destroy();
  basicGrid = null;
};
$("basicMode").onchange = () => {
  const mode = $("basicMode").value;
  if (mode === "ptpPairs" || mode === "redundancy") {
    $("basicPairWindow").value = mode === "ptpPairs" ? 2000 : 100;
  }
  basicRender();
};
$("basicScope").onchange = basicRender;
$("basicPairWindow").onchange = basicRender;
$("basicCycle").onchange = basicRender;
$("basicPeer").onclick = () => {
  if (basicSelected?.peer) {
    basicSelected = { recid: basicSelected.peer };
    basicJump();
  }
};
$("basicSearch").oninput = basicRender;
$("basicJump").onclick = basicJump;
$("basicDraw").onclick = basicDraw;
$("basicFlowDraw").onclick = basicDraw;
$("basicReset").onclick = () => {
  $("basicFrom").value = $("basicTo").value = "";
  basicDraw();
};
$("basicChart").onclick = (e) => {
  if ($("basicMode").value !== "flow") {
    return;
  }
  const y = (e.offsetY * e.target.height) / e.target.clientHeight,
    hit = basicHits.find((h) => Math.abs(h.y - y) < 12);
  if (hit) {
    basicSelected = { recid: hit.id };
    basicJump();
  }
};
$("basicChart").onwheel = (e) => {
  if ($("basicMode").value !== "io") {
    return;
  }
  e.preventDefault();
  let min = Infinity,
    max = -Infinity;
  for (const p of basicData()) {
    const t = p.f["frame.time_relative"];
    if (Number.isFinite(t)) {
      min = Math.min(min, t);
      max = Math.max(max, t);
    }
  }
  if (!Number.isFinite(min)) {
    return;
  }
  let a = $("basicFrom").value === "" ? min : Number($("basicFrom").value),
    b = $("basicTo").value === "" ? max + Number($("basicBin").value) : Number($("basicTo").value);
  const f = Math.max(0, Math.min(1, (e.offsetX - 85) / (e.target.clientWidth - 105))),
    center = a + (b - a) * f,
    scale = e.deltaY > 0 ? 1.5 : 0.67;
  $("basicFrom").value = center + (a - center) * scale;
  $("basicTo").value = center + (b - center) * scale;
  basicDraw();
};
$("exportPcap").onclick = openPacketExport;
async function closeCapture(id) {
  if (liveSocket || liveLoading || livePending()) {
    status("Stop live reception before closing captures");
    return;
  }
  if (
    busy ||
    !captures[id] ||
    !confirm(
      "Capture " +
        captures[id].name +
        " close? Packet/stream numbers will be reassigned. Saved annotations are retained."
    )
  ) {
    return;
  }
  const remaining = captures
    .filter((c) => c.id !== id)
    .map((c) => c.source || new File([c.buf], c.name));
  psResetCaptureViewReferences();
  $("frameContextBadge").hidden = true;
  syncModels.clear();
  syncRoot = null;
  syncInvalidate();
  navState = null;
  referenceFrame = null;
  referenceBadge();
  filterGeneration++;
  captures.length = packets.length = view.length = 0;
  transport.clear();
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
  resetUnified();
  packetStores = newPacketStores();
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
  if (remaining.length) {
    await addCaptures(remaining);
  } else {
    await applyFilter();
  }
}
