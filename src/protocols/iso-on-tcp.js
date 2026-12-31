// ISO-on-TCP (RFC 1006), COTP class 0 and classic S7comm (read-only dissection).
const S7_AREA = {
  128: "Peripheral",
  129: "Inputs",
  130: "Outputs",
  131: "Markers",
  132: "DB",
  133: "DI",
  28: "Counter",
  29: "Timer",
};
const S7_TYPES = {
  1: "BIT",
  2: "BYTE",
  3: "CHAR",
  4: "WORD",
  5: "INT",
  6: "DWORD",
  7: "DINT",
  8: "REAL",
  9: "DATE",
  10: "TOD",
  11: "TIME",
  12: "S5TIME",
  28: "COUNTER",
  29: "TIMER",
};
const S7_FN = { 4: "Read Var", 5: "Write Var", 240: "Setup Communication" };
const S7_FIELDS = {
  tpkt: "ISO-on-TCP",
  "tpkt.version": "TPKT version",
  "tpkt.length": "TPKT total length",
  cotp: "COTP",
  "cotp.length": "COTP header length indicator",
  "cotp.type": "COTP TPDU type",
  "cotp.type_name": "COTP TPDU name",
  "cotp.eot": "End of TSDU",
  "cotp.tpdu_number": "TPDU number",
  "cotp.dst_ref": "Destination reference",
  "cotp.src_ref": "Source reference",
  "cotp.class": "Transport class",
  "cotp.src_tsap": "Source TSAP (hex)",
  "cotp.dst_tsap": "Destination TSAP (hex)",
  "cotp.tpdu_size": "TPDU size exponent",
  "cotp.malformed": "Malformed COTP",
  "cotp.reassembled": "Reassembled COTP TSDU",
  "cotp.fragment_count": "Contributing TPDUs",
  s7comm: "Classic S7 communication",
  "s7comm.rosctr": "ROSCTR",
  "s7comm.role": "Request / response",
  "s7comm.pdu_ref": "PDU reference",
  "s7comm.redundancy_id": "Redundancy identification",
  "s7comm.param_len": "Parameter bytes",
  "s7comm.data_len": "Data bytes",
  "s7comm.error_class": "Header error class",
  "s7comm.error_code": "Header error code",
  "s7comm.function": "Function code",
  "s7comm.function_name": "Function name",
  "s7comm.item_count": "Item count",
  "s7comm.db": "DB number",
  "s7comm.area": "Memory area",
  "s7comm.byte_address": "Byte address",
  "s7comm.bit_address": "Bit index",
  "s7comm.address": "Bit address (24-bit wire address)",
  "s7comm.return_code": "Data item return code",
  "s7comm.max_amq_calling": "Maximum outstanding calling jobs",
  "s7comm.max_amq_called": "Maximum outstanding called jobs",
  "s7comm.pdu_length": "Negotiated S7 PDU bytes",
  "s7comm.malformed": "Malformed S7 message",
  "s7comm.decode_status": "Decode status",
  "s7comm.response_time": "Response time (seconds)",
  "s7comm.response_in": "Response frame",
  "s7comm.response_to": "Request frame",
};
Object.assign(BASE_FIELDS, S7_FIELDS);
const s7hex = (a) => Array.from(a, (x) => x.toString(16).padStart(2, "0")).join("");
function s7Decode(a, put, group, base = 0) {
  const n = a.length,
    d = new DataView(a.buffer, a.byteOffset, n),
    u16 = (o) => d.getUint16(o);
  if (n < 10 || a[0] !== 0x32 || ![1, 2, 3, 7].includes(a[1])) {
    return null;
  }
  const ros = a[1],
    h = ros === 2 || ros === 3 ? 12 : 10;
  if (n < h) {
    return null;
  }
  const plen = u16(6),
    dlen = u16(8),
    pe = h + plen,
    end = pe + dlen;
  if (end !== n) {
    return null;
  }
  // Canonical item fields retain their individual exact byte ranges. Filter aliases
  // are emitted only once, after all items have been visited (also on partial decode).
  const aliases = new Map(),
    aggregate = new Set(["db", "area", "address", "byte_address", "bit_address", "return_code"]);
  const p = (k, v, o = -1, l = 0) => {
    if (aggregate.has(k)) {
      let x = aliases.get(k);
      if (!x) {
        aliases.set(k, (x = { values: [], o, l }));
      }
      x.values.push(v);
      return;
    }
    put("s7comm." + k, v, o < 0 ? o : base + o, l);
  };
  try {
    group("S7comm");
    put("s7comm", true);
    p("rosctr", ros, 1, 1);
    p("redundancy_id", u16(2), 2, 2);
    p("pdu_ref", u16(4), 4, 2);
    p("param_len", plen, 6, 2);
    p("data_len", dlen, 8, 2);
    if (ros === 1 || ros === 2 || ros === 3) {
      p("role", ros === 1 ? "request" : "response");
    }
    const err = h === 12 && (a[10] || a[11]);
    if (h === 12) {
      p("error_class", a[10], 10, 1);
      p("error_code", a[11], 11, 1);
    }
    let fn = plen && ros !== 7 ? a[h] : null,
      info =
        (ros === 1 ? "Job" : ros === 2 ? "Ack" : ros === 3 ? "Ack Data" : "Userdata") +
        " · Ref " +
        u16(4);
    const fail = (msg) => {
      p("malformed", true);
      p("decode_status", msg);
      return ["S7COMM", info + " · " + msg];
    };
    if (fn !== null) {
      p("function", fn, h, 1);
      p("function_name", S7_FN[fn] ?? "Unknown");
      info += " · " + (S7_FN[fn] ?? "Function 0x" + fn.toString(16));
    }
    if (err) {
      p("decode_status", "Header error");
      return ["S7COMM", info + " · Header error"];
    }
    if (ros === 2) {
      p("decode_status", "Acknowledgement");
      return ["S7COMM", info];
    }
    if (ros === 7 || ![4, 5, 240].includes(fn)) {
      p("decode_status", "Header only (unsupported service)");
      return ["S7COMM", info];
    }
    if (fn === 240) {
      if (plen !== 8 || dlen) {
        return fail("Invalid setup length");
      }
      p("max_amq_calling", u16(h + 2), h + 2, 2);
      p("max_amq_called", u16(h + 4), h + 4, 2);
      p("pdu_length", u16(h + 6), h + 6, 2);
      p("decode_status", "Complete");
      return ["S7COMM", info + " · PDU " + u16(h + 6)];
    }
    if (plen < 2) {
      return fail("Missing item count");
    }
    const count = a[h + 1];
    p("item_count", count, h + 1, 1);
    let at = h + 2,
      unsupported = false;
    const items = (i, k, v, o, l) => p("items[" + i + "]." + k, v, o, l);
    if (ros === 1) {
      for (let i = 0; i < count; i++) {
        if (at + 2 > pe) {
          return fail("Truncated variable specification");
        }
        const size = 2 + a[at + 1];
        if (size < 3 || at + size > pe) {
          return fail("Invalid variable specification length");
        }
        if (a[at] === 0x12 && size === 12 && a[at + 2] === 0x10) {
          const type = a[at + 3],
            qty = u16(at + 4),
            db = u16(at + 6),
            area = a[at + 8],
            addr = a[at + 9] * 65536 + u16(at + 10);
          items(i, "transport_size", type, at + 3, 1);
          items(i, "type_name", S7_TYPES[type] ?? "Unknown", at + 3, 1);
          items(i, "count", qty, at + 4, 2);
          items(i, "db", db, at + 6, 2);
          items(i, "area", area, at + 8, 1);
          items(i, "area_name", S7_AREA[area] ?? "Unknown", at + 8, 1);
          items(i, "address", addr, at + 9, 3);
          p("db", db, at + 6, 2);
          p("area", area, at + 8, 1);
          p("address", addr, at + 9, 3);
          if (area !== 28 && area !== 29) {
            items(i, "byte_address", addr >>> 3, at + 9, 3);
            items(i, "bit_address", addr & 7, at + 9, 3);
            p("byte_address", addr >>> 3, at + 9, 3);
            p("bit_address", addr & 7, at + 9, 3);
          }
        } else {
          unsupported = true;
          items(i, "syntax", a[at + 2], at + 2, 1);
          items(i, "raw", s7hex(a.subarray(at, at + size)), at, size);
        }
        at += size;
      }
    }
    if (at !== pe) {
      return fail("Unexpected parameter bytes");
    }
    let q = pe;
    const item = (i, k, v, o, l) => p("data_items[" + i + "]." + k, v, o, l);
    if (fn === 5 && ros === 3) {
      if (dlen !== count) {
        return fail("Invalid write result length");
      }
      for (let i = 0; i < count; i++) {
        item(i, "return_code", a[q], q, 1);
        p("return_code", a[q], q, 1);
        q++;
      }
    } else if ((fn === 4 && ros === 3) || (fn === 5 && ros === 1)) {
      for (let i = 0; i < count; i++) {
        if (q + 4 > end) {
          return fail("Truncated data item");
        }
        const rc = a[q],
          ts = a[q + 1],
          units = u16(q + 2);
        item(i, "return_code", rc, q, 1);
        if (ros === 3) {
          p("return_code", rc, q, 1);
        }
        item(i, "transport_size", ts, q + 1, 1);
        item(i, "length", units, q + 2, 2);
        q += 4;
        // S7 data transport sizes 3/4/5 encode bit lengths; 6/7/9 byte lengths.
        if (![0, 3, 4, 5, 6, 7, 9].includes(ts)) {
          return fail("Unsupported data transport size");
        }
        if (ts === 0 && units !== 0) {
          return fail("Invalid null data item");
        }
        const bytes = [3, 4, 5].includes(ts) ? Math.ceil(units / 8) : units;
        if (q + bytes > end) {
          return fail("Truncated item payload");
        }
        if (bytes) {
          item(
            i,
            "hex",
            s7hex(a.subarray(q, q + Math.min(bytes, 4096))) + (bytes > 4096 ? " …" : ""),
            q,
            bytes
          );
          if (bytes === 1) {
            item(i, "uint8", a[q], q, 1);
          }
          if (bytes === 2) {
            item(i, "uint16", u16(q), q, 2);
            if (ts === 5) {
              item(i, "int16", d.getInt16(q), q, 2);
            }
          }
          if (bytes === 4) {
            item(i, "uint32", d.getUint32(q), q, 4);
            if (ts === 6) {
              item(i, "int32", d.getInt32(q), q, 4);
            }
            if (ts === 7) {
              const val = d.getFloat32(q);
              item(i, "real", Number.isFinite(val) ? val : String(val), q, 4);
            }
          }
        }
        q += bytes;
        if (i + 1 < count && bytes % 2) {
          q++;
        }
      }
    }
    if (q !== end) {
      return fail("Unexpected data bytes");
    }
    p("decode_status", unsupported ? "Partial (unsupported variable syntax)" : "Complete");
    return ["S7COMM", info];
  } finally {
    for (const [k, x] of aliases) {
      const single = x.values.length === 1;
      put(
        "s7comm." + k,
        single ? x.values[0] : x.values,
        single && x.o >= 0 ? base + x.o : -1,
        single ? x.l : 0
      );
    }
  }
}
// Common physical framing adapter: preserve individual detail groups and index
// repeated field values across complete, validated application PDU boundaries.
function psDecodeCompletePdus(a, d, kind, put, group, one) {
  const first = pduSize(a, 0, kind);
  if (first <= 0 || first === a.length) {
    return one(a, d, put, group, {});
  }
  let at = 0,
    count = 0,
    protocol = null,
    infos = [];
  const aggregate = new Map(),
    state = {};
  while (at < a.length) {
    const length = pduSize(a, at, kind);
    if (length <= 0) {
      break;
    }
    const bytes = a.subarray(at, at + length),
      unit = new Map(),
      events = [];
    const result = one(
      bytes,
      new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength),
      (k, v, o = -1, l = 0) => {
        unit.set(k, v);
        events.push([k, v, o < 0 ? o : at + o, l]);
      },
      (name) => events.push(name),
      state
    );
    if (!result) {
      break;
    }
    for (const event of events) {
      if (typeof event === "string") {
        group(event);
      } else {
        put(...event);
      }
    }
    count++;
    if (!protocol || result[0] === "S7COMM") {
      protocol = result[0];
    }
    if (infos.length < 8) {
      infos.push(result[1]);
    }
    for (const [k, v] of unit) {
      const list = aggregate.get(k);
      if (list) {
        list.push(v);
      } else {
        aggregate.set(k, [v]);
      }
    }
    at += length;
    if (unit.get("cotp.malformed")) {
      break;
    }
  }
  if (!count) {
    return null;
  }
  if (count > 1) {
    for (const [k, values] of aggregate) {
      if (values.length > 1) {
        put(k, !k.includes(".") && values.every((v) => v === true) ? true : values.flat(), -2, 0);
      }
    }
  }
  return [protocol, infos.join(" | ") + (count > 8 ? " | … (" + count + " PDUs)" : "")];
}
function nativeS7(a, d, put, group, decodePayload = true) {
  return psDecodeCompletePdus(a, d, "S7COMM", put, group, (bytes, view, emit, layer, state) => {
    const result = nativeS7One(bytes, view, emit, layer, decodePayload && !state.fragment);
    if (result) {
      state.fragment = bytes[4] === 2 && (bytes[5] & 240) === 240 && !(bytes[6] & 128);
    }
    return result;
  });
}
function nativeS7One(a, d, put, group, decodePayload = true) {
  if (a.length < 7 || a[0] !== 3 || a[1] !== 0) {
    return null;
  }
  const length = d.getUint16(2);
  if (length < 7 || length > a.length) {
    return null;
  }
  const li = a[4],
    end = 5 + li;
  if (li < 2 || end > length) {
    return null;
  }
  const type = a[5] & 240,
    names = {
      224: "Connect Request",
      208: "Connect Confirm",
      240: "Data",
      128: "Disconnect Request",
      192: "Disconnect Confirm",
      112: "Error",
      96: "Ack",
    };
  group("TPKT");
  put("tpkt", true);
  put("tpkt.version", 3, 0, 1);
  put("tpkt.length", length, 2, 2);
  group("COTP");
  put("cotp", true);
  put("cotp.length", li, 4, 1);
  put("cotp.type", type, 5, 1);
  put("cotp.type_name", names[type] ?? "Unknown");
  const malformed = () => {
    put("cotp.malformed", true);
    return ["COTP", "Invalid COTP header"];
  };
  if (type === 240) {
    if (li !== 2) {
      return malformed();
    }
    const eot = !!(a[6] & 128);
    put("cotp.eot", eot, 6, 1);
    put("cotp.tpdu_number", a[6] & 127, 6, 1);
    if (eot && decodePayload) {
      const r = s7Decode(a.subarray(end, length), put, group, end);
      if (r) {
        return r;
      }
    }
    return ["COTP", eot ? "Data · EOT" : "Data · fragmented"];
  }
  if (type === 224 || type === 208) {
    if (li < 6) {
      return malformed();
    }
    put("cotp.dst_ref", d.getUint16(6), 6, 2);
    put("cotp.src_ref", d.getUint16(8), 8, 2);
    put("cotp.class", a[10] >>> 4, 10, 1);
    let q = 11;
    while (q < end) {
      if (q + 2 > end) {
        return malformed();
      }
      const t = a[q],
        z = a[q + 1];
      q += 2;
      if (q + z > end) {
        return malformed();
      }
      if (t === 193 || t === 194) {
        put(t === 193 ? "cotp.src_tsap" : "cotp.dst_tsap", s7hex(a.subarray(q, q + z)), q, z);
      }
      if (t === 192 && z === 1) {
        put("cotp.tpdu_size", a[q], q, 1);
      }
      q += z;
    }
  }
  return ["COTP", names[type] ?? "Unknown TPDU"];
}
// Join class-0 TSDUs only across complete TPKTs in one gap-free TCP direction.
function s7CotpMessages(rows, cap = 1024 * 1024) {
  const out = [],
    notes = [];
  let parts = [],
    size = 0,
    ids = new Set(),
    discard = false;
  const clear = () => {
    parts = [];
    size = 0;
    ids = new Set();
    discard = false;
  };
  for (const r of rows) {
    const a = r.data,
      f = r.fields;
    if (f["cotp.type"] !== 240 || f["cotp.malformed"]) {
      if (parts.length || discard) {
        notes.push("Interrupted COTP TSDU");
      }
      clear();
      continue;
    }
    const eot = f["cotp.eot"];
    if (!parts.length && !discard && eot) {
      continue;
    }
    // Last TPDU is not an independent S7 message even if its first byte resembles 0x32.
    for (const k of Object.keys(f)) {
      if (k === "s7comm" || k.startsWith("s7comm.")) {
        delete f[k];
      }
    }
    r.info = eot ? "Data · EOT (continuation)" : "Data · fragmented";
    if (!discard) {
      const data = a.subarray(7);
      size += data.length;
      if (size > cap || parts.length >= 4096) {
        notes.push("COTP TSDU size/fragment limit");
        discard = true;
        parts = [];
      } else {
        parts.push(data);
        for (const id of r.ids) {
          ids.add(id);
        }
      }
    }
    if (eot) {
      if (!discard) {
        const data = new Uint8Array(size);
        let p = 0;
        for (const x of parts) {
          data.set(x, p);
          p += x.length;
        }
        const fields = Object.create(null),
          put = (k, v) => {
            fields[k] = v;
          };
        const decoded = s7Decode(data, put, () => {});
        if (decoded) {
          fields.cotp = true;
          fields["cotp.reassembled"] = true;
          fields["cotp.fragment_count"] = parts.length;
          out.push({ data, fields, ids: [...ids], info: decoded[1] });
        } else {
          notes.push("Complete COTP TSDU has no supported S7 PDU");
        }
      }
      clear();
    }
  }
  if (parts.length || discard) {
    notes.push("Incomplete COTP TSDU");
  }
  return { out, notes };
}

function nativeModbus(a, d, sp, dp, put, group) {
  const n = a.length;
  if (n < 8 || d.getUint16(2) !== 0) {
    return null;
  }
  const len = d.getUint16(4),
    end = 6 + len;
  if (len < 2 || len > 254 || end > n) {
    return null;
  }
  const u16 = (o) => d.getUint16(o),
    fc = a[7],
    role = sp === 502 && dp !== 502 ? "response" : dp === 502 && sp !== 502 ? "request" : "unknown";
  group("Modbus TCP");
  put("mbtcp", true);
  put("modbus", true);
  put("mbtcp.trans_id", u16(0), 0, 2);
  put("mbtcp.prot_id", 0, 2, 2);
  put("mbtcp.len", len, 4, 2);
  put("mbtcp.unit_id", a[6], 6, 1);
  put("modbus.func_code", fc & 127, 7, 1);
  put("modbus.role", role);
  put("modbus.data", infraHex(a.subarray(8, end)), 8, end - 8);
  const regs = (o, count) => {
    const vals = [];
    for (let i = 0; i < count; i++) {
      const v = u16(o + 2 * i);
      vals.push(v);
      put("modbus.registers[" + i + "].value", v, o + 2 * i, 2);
    }
    if (vals.length) {
      put("modbus.regval_uint16", vals.length === 1 ? vals[0] : vals, -2);
    }
  };
  if (fc & 128) {
    if (end === 9) {
      put("modbus.exception_code", a[8], 8, 1);
    } else {
      put("modbus.malformed", true);
    }
  } else if (
    (role === "request" && [1, 2, 3, 4, 5, 6, 15, 16].includes(fc)) ||
    (role === "response" && [5, 6, 15, 16].includes(fc))
  ) {
    if (end < 12) {
      put("modbus.malformed", true);
    } else {
      put("modbus.reference_num", u16(8), 8, 2);
      if (fc === 5 || fc === 6) {
        put(fc === 6 ? "modbus.regval_uint16" : "modbus.coil_value", u16(10), 10, 2);
      } else {
        put([1, 2, 15].includes(fc) ? "modbus.bit_cnt" : "modbus.word_cnt", u16(10), 10, 2);
      }
      if (role === "request" && [15, 16].includes(fc)) {
        if (
          end < 13 ||
          13 + a[12] !== end ||
          (fc === 16 && a[12] !== 2 * u16(10)) ||
          (fc === 15 && a[12] !== Math.ceil(u16(10) / 8))
        ) {
          put("modbus.malformed", true);
        } else {
          put("modbus.byte_cnt", a[12], 12, 1);
          if (fc === 16) {
            regs(13, a[12] / 2);
          }
        }
      }
    }
  } else if (role === "response" && [1, 2, 3, 4].includes(fc)) {
    if (end < 9 || 9 + a[8] !== end || ([3, 4].includes(fc) && a[8] % 2)) {
      put("modbus.malformed", true);
    } else {
      put("modbus.byte_cnt", a[8], 8, 1);
      if (fc === 3 || fc === 4) {
        regs(9, a[8] / 2);
      }
    }
  }
  return ["MODBUS", "Modbus " + role + " FC " + (fc & 127) + " · Transaction " + u16(0)];
}
function nativeSnmp(a, put, group) {
  if (a.length < 8 || a[0] !== 48) {
    return null;
  }
  let budget = 2048;
  function tlv(o, end) {
    if (--budget < 0 || o + 2 > end) {
      throw Error("BER bounds");
    }
    const tag = a[o++];
    if ((tag & 31) === 31) {
      throw Error("High-tag BER unsupported");
    }
    let l = a[o++];
    if (l & 128) {
      const c = l & 127;
      if (c < 1 || c > 4 || o + c > end) {
        throw Error("BER length");
      }
      l = 0;
      for (let i = 0; i < c; i++) {
        l = l * 256 + a[o++];
      }
    }
    if (o + l > end) {
      throw Error("BER truncated");
    }
    return { tag, o, end: o + l };
  }
  function int(t, signed = true) {
    if (t.end === t.o || t.end - t.o > 9) {
      throw Error("BER integer");
    }
    let v = signed && a[t.o] & 128 ? -1n : 0n;
    for (let i = t.o; i < t.end; i++) {
      v = (v << 8n) | BigInt(a[i]);
    }
    return v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : String(v);
  }
  function oid(t) {
    let parts = [],
      v = 0n,
      complete = true;
    for (let i = t.o; i < t.end; i++) {
      v = (v << 7n) | BigInt(a[i] & 127);
      complete = !(a[i] & 128);
      if (complete) {
        if (!parts.length) {
          const h = v < 40n ? 0n : v < 80n ? 1n : 2n;
          parts.push(String(h), String(v - h * 40n));
        } else {
          parts.push(String(v));
        }
        v = 0n;
      }
      if (parts.length > 128 || v > 0xffffffffffffffffn) {
        throw Error("OID limit");
      }
    }
    if (!complete || !parts.length) {
      throw Error("OID malformed");
    }
    return parts.join(".");
  }
  let top, version;
  try {
    top = tlv(0, a.length);
    const t = tlv(top.o, top.end);
    if (t.tag !== 2) {
      return null;
    }
    version = int(t);
    if (![0, 1, 3].includes(version)) {
      return null;
    }
    group("SNMP");
    put("snmp", true);
    put("snmp.version", version);
    if (version === 3) {
      put("snmp.decode_status", "SNMPv3 header only");
      return ["SNMP", "SNMPv3"];
    }
    const community = tlv(t.end, top.end);
    if (community.tag !== 4) {
      throw Error("Community type");
    }
    put("snmp.community", new TextDecoder().decode(a.subarray(community.o, community.end)));
    const pdu = tlv(community.end, top.end);
    put("snmp.pdu_type", pdu.tag);
    if (pdu.tag === 0xa4) {
      put("snmp.decode_status", "SNMPv1 Trap body not decoded");
      return ["SNMP", "SNMPv1 Trap"];
    }
    if (pdu.tag < 0xa0 || pdu.tag > 0xa8) {
      throw Error("PDU tag");
    }
    let o = pdu.o;
    for (const k of ["request_id", "error_status", "error_index"]) {
      const v = tlv(o, pdu.end);
      if (v.tag !== 2) {
        throw Error("PDU integer");
      }
      put("snmp." + k, int(v));
      o = v.end;
    }
    const list = tlv(o, pdu.end),
      multi = basicMulti(put);
    if (list.tag !== 48) {
      throw Error("VarBindList");
    }
    for (let i = 0, o = list.o; o < list.end && i < 256; i++) {
      const vb = tlv(o, list.end),
        id = tlv(vb.o, vb.end),
        v = tlv(id.end, vb.end);
      if (vb.tag !== 48 || id.tag !== 6 || v.end !== vb.end) {
        throw Error("VarBind");
      }
      const name = oid(id),
        b = "snmp.varbinds[" + i + "]";
      let value;
      if (v.tag === 2) {
        value = int(v);
      } else if ([65, 66, 67, 70].includes(v.tag)) {
        value = int(v, false);
      } else if (v.tag === 6) {
        value = oid(v);
      } else if (v.tag === 64 && v.end - v.o === 4) {
        value = basicIP4(a, v.o);
      } else if (v.tag === 4) {
        value = Array.from(a.subarray(v.o, v.end)).every((x) => x >= 32 && x < 127)
          ? new TextDecoder().decode(a.subarray(v.o, v.end))
          : infraHex(a.subarray(v.o, v.end));
      } else {
        value = infraHex(a.subarray(v.o, v.end));
      }
      put(b + ".oid", name);
      put(b + ".type", v.tag);
      put(b + ".value", value);
      multi.add("snmp.name", name);
      multi.add("snmp.value", value);
      o = vb.end;
    }
    multi.flush();
    return ["SNMP", "SNMP PDU 0x" + pdu.tag.toString(16)];
  } catch (e) {
    if (![0, 1, 3].includes(version)) {
      return null;
    }
    put("snmp.decode_error", e.message);
    return ["SNMP", "Malformed or unsupported SNMP"];
  }
}

function nativeApplication(a, d, sp, dp, kind, put, group) {
  if (kind === "TCP") {
    let framed = pduProtocol(sp, dp);
    if (
      framed !== "S7COMM" &&
      framed !== "OPC UA" &&
      [65, 67, 69, 72, 77, 79, 82].includes(a[0]) &&
      !(decodeAsRoutes && decodeAsRule(kind, sp, dp)) &&
      uaTcpHeader(a, 0)
    ) {
      framed = "OPC UA";
    }
    if (["MODBUS", "DNS", "OPC UA", "MQTT", "SOME/IP"].includes(framed)) {
      return psDecodeCompletePdus(a, d, framed, put, group, (bytes, view, emit, layer) =>
        nativeApplicationOne(bytes, view, sp, dp, kind, emit, layer)
      );
    }
  }
  return nativeApplicationOne(a, d, sp, dp, kind, put, group);
}
function nativeApplicationOne(a, d, sp, dp, kind, put, group) {
  const r = decodeAsRoutes ? decodeAsRule(kind, sp, dp) : null;
  if (!r) {
    return nativeApplicationDefault(a, d, sp, dp, kind, put, group);
  }
  const name = r.protocol,
    port = DECODE_AS_PROTOCOLS[r.transport][name];
  // Canonical ports are used only inside legacy direction-sensitive helpers, never for routing.
  const src = sp === r.port ? port : -1,
    dst = dp === r.port ? port : -1;
  switch (name) {
    case "Data":
    case "TRDP PD":
      return null;
    case "DNS":
    case "mDNS":
    case "LLMNR":
      return nativeDns(a, d, kind, src, dst, put, group, name);
    case "S7COMM":
      return nativeS7(a, d, put, group);
    case "MODBUS":
      return nativeModbus(a, d, src, dst, put, group);
    case "SNMP":
      return nativeSnmp(a, put, group);
    case "DHCP":
      return nativeDhcp(a, d, put, group);
    case "DHCPv6":
      return nativeDhcp6(a, d, put, group);
    case "PTP":
      return nativePtp(a, d, put, group);
    case "NTP":
      return nativeNtp(a, d, src, dst, kind, put, group);
    case "Syslog": {
      group("Syslog");
      return nativeSyslog(a, put, true) ? ["SYSLOG", "Syslog"] : null;
    }
    case "OPC UA":
    case "MQTT":
    case "SOME/IP":
    case "TRDP MD":
      return extendedApplication(a, d, src, dst, kind, put, group, name);
    case "HTTP2":
      return nativeApplicationDefault(a, d, src, dst, kind, put, group, name);
    case "HTTP":
    case "TLS":
      return nativeApplicationDefault(a, d, src, dst, kind, put, group, name);
    default:
      return null;
  }
}
function nativeApplicationDefault(a, d, sp, dp, kind, put, group, forced = null) {
  if (kind === "UDP" && (sp === 443 || dp === 443)) {
    const q = nativeQuic(a, d, put, group);
    if (q) {
      return q;
    }
  }
  if (kind === "TCP" && (sp === 102 || dp === 102)) {
    return nativeS7(a, d, put, group);
  }
  if (kind === "TCP" && (sp === 502 || dp === 502)) {
    return nativeModbus(a, d, sp, dp, put, group);
  }
  if (kind === "UDP" && (sp === 161 || dp === 161 || sp === 162 || dp === 162)) {
    return nativeSnmp(a, put, group);
  }
  if (kind === "UDP") {
    let v;
    if ([319, 320].includes(sp) || [319, 320].includes(dp)) {
      v = nativePtp(a, d, put, group);
    } else if ([67, 68].includes(sp) && [67, 68].includes(dp)) {
      v = nativeDhcp(a, d, put, group);
    } else if ((sp === 546 || sp === 547) && (dp === 546 || dp === 547)) {
      v = nativeDhcp6(a, d, put, group);
    }
    if (v) {
      return v;
    }
  }
  const ntp = nativeNtp(a, d, sp, dp, kind, put, group);
  if (ntp) {
    return ntp;
  }
  const extended = extendedApplication(a, d, sp, dp, kind, put, group, forced);
  if (extended) {
    return extended;
  }
  let n = a.length;
  const u16 = (i) => d.getUint16(i);
  if (sp === 53 || dp === 53 || sp === 5353 || dp === 5353 || sp === 5355 || dp === 5355) {
    return nativeDns(a, d, kind, sp, dp, put, group);
  }
  if (kind !== "TCP" || n < 5) {
    return null;
  }
  if ((!forced || forced === "HTTP" || forced === "HTTP2") && h2Preface(a)) {
    group("HTTP/2");
    put("http2", true);
    put("http2.preface", true, 0, 24);
    return ["HTTP/2", "Client connection preface"];
  }
  if (forced === "HTTP2") {
    return null;
  }
  const prefix =
      a[0] >= 65 && a[0] <= 90 ? new TextDecoder().decode(a.subarray(0, Math.min(n, 8192))) : "",
    line = prefix.split("\r\n", 1)[0],
    req = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) (\S+) HTTP\/1\.[01]$/.exec(line),
    resp = /^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(line);
  if ((!forced || forced === "HTTP") && (req || resp) && prefix.includes("\r\n")) {
    group("HTTP");
    put("http", true);
    if (req) {
      put("http.request.method", req[1]);
      put("http.request.uri", req[2]);
      const h = /\r\nHost:[ \t]*([^\r\n]+)/i.exec(prefix.split("\r\n\r\n")[0]);
      if (h) {
        put("http.host", h[1].trim());
      }
    } else {
      put("http.response.code", +resp[1]);
    }
    return ["HTTP", line];
  }
  if (!forced || forced === "TLS") {
    const tls = nativeTLS(a, d, put, group, forced === "TLS" || sp === 443 || dp === 443);
    if (tls) {
      return tls;
    }
  }
  return null;
}
function tcpExpert(s, p) {
  const f = p.f,
    dir = streamDirection(s, p),
    st = (s.expert ??= [{}, {}])[dir],
    flags = f["tcp.flags"],
    raw = f["tcp.seq"],
    len = f["tcp.len"] || 0,
    win = f["tcp.window_size_value"],
    ack = f["tcp.ack"];
  if (st.ref === undefined) {
    st.ref = raw;
    st.high = 0;
    st.ranges = [];
  }
  const base = (raw - st.ref) >>> 0,
    seq = base + Math.round((st.high - base) / 4294967296) * 4294967296,
    start = seq + (flags & 2 ? 1 : 0),
    end = start + len;
  if (len) {
    let ranges = st.ranges,
      i = 0;
    while (i < ranges.length && ranges[i][1] <= start) {
      i++;
    }
    if (i < ranges.length && ranges[i][0] < end) {
      fieldSet(f, "tcp.analysis.retransmission", true);
    } else if (start < st.high) {
      fieldSet(f, "tcp.analysis.out_of_order", true);
    }
    if (start > st.high) {
      fieldSet(f, "tcp.analysis.lost_segment", true);
    }
    let lo = start,
      hi = end;
    while (i > 0 && ranges[i - 1][1] >= lo) {
      i--;
    }
    let j = i;
    while (j < ranges.length && ranges[j][0] <= hi) {
      lo = Math.min(lo, ranges[j][0]);
      hi = Math.max(hi, ranges[j][1]);
      j++;
    }
    ranges.splice(i, j - i, [lo, hi]);
    if (ranges.length > 4096) {
      ranges.splice(0, ranges.length - 4096);
    }
  }
  if (
    flags & 16 &&
    !(flags & 7) &&
    !len &&
    win > 0 &&
    st.ack === ack &&
    st.win === win &&
    st.pure
  ) {
    fieldSet(f, "tcp.analysis.duplicate_ack", true);
  }
  if (win === 0 && !(flags & 7)) {
    fieldSet(f, "tcp.analysis.zero_window", true);
  }
  st.high = Math.max(st.high, end + (flags & 1 ? 1 : 0));
  st.ack = ack;
  st.win = win;
  st.pure = !!(flags & 16) && !(flags & 7) && !len;
}
