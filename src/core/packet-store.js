// Columnar packet store. Chunk allocation is lazy; absent values never become zero.
const CS_ROW = Symbol("column-row"),
  CS_STORE = Symbol("column-store"),
  CS_SHIFT = 14,
  CS_SIZE = 1 << CS_SHIFT,
  CS_MASK = CS_SIZE - 1;
const CS_UINT = new Set(
  "ip.version ip.hdr_len ip.flags ip.dsfield ip.dsfield.dscp ip.dsfield.ecn ip.checksum ip.checksum.status ipv6.version ipv6.hlim ipv6.plen ipv6.tclass udp.checksum udp.checksum.status tcp.hdr_len tcp.checksum tcp.checksum.status tcp.urgent_pointer tcp.flags.res vlan.priority vlan.etype frame.link_type eth.src.oui eth.dst.oui ipv6.flow tcp.seq_raw tcp.ack_raw tcp.nxtseq tcp.window_size tcp.stream.pnum udp.stream.pnum frame.interface_id frame.section_number frame.number frame.len frame.cap_len frame.capture_id eth.type ip.proto ip.ttl ip.len ip.id ip.frag_offset ipv6.nxt udp.srcport udp.dstport udp.length udp.stream tcp.srcport tcp.dstport tcp.seq tcp.ack tcp.flags tcp.len tcp.window_size_value tcp.stream trdp.comid trdp.sequence trdp.version trdp.msgtype trdp.dataset_length data.len arp.opcode icmp.type icmpv6.type dns.id dns.qry.type dns.count.answers http.response.code tls.record.version tls.handshake.type".split(
    " "
  )
);
const CS_SMALL = new Set(
  "ip.version ip.hdr_len ip.flags ip.dsfield ip.dsfield.dscp ip.dsfield.ecn ip.checksum ip.checksum.status ipv6.version ipv6.hlim ipv6.plen ipv6.tclass udp.checksum udp.checksum.status tcp.hdr_len tcp.checksum tcp.checksum.status tcp.urgent_pointer tcp.flags.res vlan.priority vlan.etype frame.link_type eth.type ip.proto ip.ttl ip.len ip.id ip.frag_offset ipv6.nxt udp.srcport udp.dstport udp.length tcp.srcport tcp.dstport tcp.flags tcp.window_size_value trdp.version trdp.msgtype arp.opcode icmp.type icmpv6.type dns.id dns.qry.type dns.count.answers http.response.code tls.record.version tls.handshake.type".split(
    " "
  )
);
class PacketColumn {
  constructor(kind) {
    this.kind = kind;
    this.chunks = [];
    this.extra = new Map();
    if (kind === "dict" || kind === "pair") {
      this.dict = new Map();
      this.values = [undefined];
    }
  }
  chunk(row, create) {
    const i = row >>> CS_SHIFT;
    let c = this.chunks[i];
    if (!c && create) {
      const T =
        this.kind === "bool"
          ? Uint8Array
          : this.kind === "u16"
            ? Uint16Array
            : this.kind === "u32" || this.kind === "dict" || this.kind === "pair"
              ? Uint32Array
              : Float64Array;
      c = {
        data: new T(CS_SIZE),
        valid:
          this.kind === "bool" || this.kind === "dict" || this.kind === "pair"
            ? null
            : new Uint8Array(CS_SIZE),
      };
      this.chunks[i] = c;
    }
    return c;
  }
  get(row) {
    if (this.extra.size && this.extra.has(row)) {
      return this.extra.get(row);
    }
    const c = this.chunk(row, false);
    if (!c) {
      return undefined;
    }
    const i = row & CS_MASK,
      v = c.data[i];
    switch (this.kind) {
      case "bool":
        return v === 3 ? null : v ? v === 2 : undefined;
      case "dict":
      case "pair":
        return v === 4294967295 ? null : this.values[v];
      default:
        return c.valid[i] === 2 ? null : c.valid[i] ? v : undefined;
    }
  }
  set(row, v) {
    if (v === undefined) {
      this.del(row);
      return;
    }
    if (v === null && this.kind !== "sparse") {
      if (this.extra.size) {
        this.extra.delete(row);
      }
      const c = this.chunk(row, true),
        i = row & CS_MASK;
      if (c.valid) {
        c.valid[i] = 2;
      } else {
        c.data[i] = this.kind === "bool" ? 3 : 4294967295;
      }
      return;
    }
    let code = v,
      ok = false;
    switch (this.kind) {
      case "bool":
        ok = typeof v === "boolean";
        code = v ? 2 : 1;
        break;
      case "dict":
      case "pair":
        ok =
          this.kind === "dict"
            ? typeof v === "string"
            : Array.isArray(v) && v.every((x) => typeof x === "string" || typeof x === "number");
        if (ok) {
          const key = this.kind === "pair" ? JSON.stringify(v) : v;
          code = this.dict.get(key);
          if (code === undefined) {
            code = this.values.length;
            this.values.push(this.kind === "pair" ? Object.freeze(v.slice()) : v);
            this.dict.set(key, code);
          }
        }
        break;
      case "u16":
        ok = Number.isInteger(v) && v >= 0 && v <= 65535;
        break;
      case "u32":
        ok = Number.isInteger(v) && v >= 0 && v <= 4294967295;
        break;
      case "f64":
        ok = typeof v === "number";
        break;
      default:
        break;
    }
    if (!ok) {
      this.del(row);
      this.extra.set(row, v);
      return;
    }
    if (this.extra.size) {
      this.extra.delete(row);
    }
    const c = this.chunk(row, true),
      i = row & CS_MASK;
    c.data[i] = code;
    if (c.valid) {
      c.valid[i] = 1;
    }
  }
  del(row) {
    if (this.extra.size) {
      this.extra.delete(row);
    }
    const c = this.chunk(row, false);
    if (c) {
      const i = row & CS_MASK;
      if (c.valid) {
        c.valid[i] = 0;
      } else {
        c.data[i] = 0;
      }
    }
  }
  reset() {
    this.chunks = [];
    this.extra.clear();
    if (this.dict) {
      this.dict.clear();
      this.values = [undefined];
    }
  }
  stats() {
    let bytes = 0;
    for (const c of this.chunks) {
      if (c) {
        bytes += c.data.byteLength + (c.valid?.byteLength || 0);
      }
    }
    return {
      typedBytes: bytes,
      exceptionValues: this.extra.size,
      dictionaryValues: this.values ? this.values.length - 1 : 0,
      dictionaryChars: this.values
        ? this.values.reduce((n, v) => n + (typeof v === "string" ? v.length : 0), 0)
        : 0,
    };
  }
}
class ColumnStore {
  constructor(schema = {}) {
    this.schema = schema;
    this.columns = new Map();
    this.proto = Object.create(null);
    Object.defineProperty(this.proto, CS_STORE, { value: this });
  }
  ensure(key, value, sourceKind) {
    let c = this.columns.get(key);
    if (c) {
      return c;
    }
    const kind =
      (Object.hasOwn(this.schema, key) ? this.schema[key] : null) ||
      sourceKind ||
      (isBasicIndexedPath(key)
        ? "sparse"
        : CS_UINT.has(key)
          ? CS_SMALL.has(key)
            ? "u16"
            : "u32"
          : typeof value === "number"
            ? "f64"
            : typeof value === "boolean"
              ? "bool"
              : typeof value === "string"
                ? "dict"
                : "sparse");
    c = new PacketColumn(kind);
    this.columns.set(key, c);
    Object.defineProperty(this.proto, key, {
      enumerable: false,
      configurable: false,
      get() {
        return c.get(this[CS_ROW]);
      },
      set(v) {
        c.set(this[CS_ROW], v);
      },
    });
    return c;
  }
  ref(index) {
    const r = Object.create(this.proto);
    Object.defineProperty(r, CS_ROW, { value: index });
    return r;
  }
  row(index, values) {
    const r = this.ref(index);
    for (const [k, v] of Object.entries(values)) {
      this.ensure(k, v).set(index, v);
    }
    return r;
  }
  set(r, key, v) {
    this.ensure(key, v).set(r[CS_ROW], v);
  }
  snapshot(r) {
    const out = Object.create(null);
    for (const [k, c] of this.columns) {
      const v = c.get(r[CS_ROW]);
      if (v !== undefined) {
        out[k] = v;
      }
    }
    return out;
  }
  stats() {
    const o = {
      columns: this.columns.size,
      typedBytes: 0,
      exceptionValues: 0,
      dictionaryValues: 0,
      dictionaryChars: 0,
    };
    for (const c of this.columns.values()) {
      for (const [k, v] of Object.entries(c.stats())) {
        o[k] += v;
      }
    }
    return o;
  }
}
// All writes and deletes to a column row go through these helpers, including newly registered plugin fields.
function fieldSet(f, k, v) {
  const s = f[CS_STORE];
  if (s) {
    s.set(f, k, v);
  } else {
    f[k] = v;
  }
}
function fieldDelete(f, k) {
  const s = f[CS_STORE];
  if (s) {
    s.columns.get(k)?.del(f[CS_ROW]);
  } else {
    delete f[k];
  }
}
function fieldHas(f, k) {
  return f[CS_STORE] ? f[k] !== undefined : Object.hasOwn(f, k);
}
function fieldSnapshot(f) {
  return f[CS_STORE] ? f[CS_STORE].snapshot(f) : { ...f };
}
const META_SCHEMA = Object.assign(Object.create(null), {
  off: "f64",
  cap: "u32",
  len: "u32",
  link: "u16",
  ts: "f64",
  tsSec: "f64",
  tsFrac: "u32",
  tsScale: "u32",
  tsResCode: "u16",
  tsOffset: "sparse",
  tsTicks: "sparse",
  interfaceKey: "dict",
  interfaceName: "dict",
  src: "dict",
  dst: "dict",
  proto: "dict",
  info: "dict",
  payload: "u32",
  payloadEnd: "u32",
  sp: "u16",
  dp: "u16",
  file: "u32",
});
function newPacketStores() {
  const meta = new ColumnStore(META_SCHEMA),
    fields = new ColumnStore(
      Object.assign(Object.create(null), {
        "frame.time_corrected_epoch": "f64",
        "frame.time_offset_ms": "f64",
        "frame.time_drift_ppm": "f64",
        "frame.time_epoch": "f64",
        "frame.time_relative": "f64",
        "frame.time_reference": "f64",
        "frame.time_reference_ms": "f64",
        "frame.comment": "dict",
        "frame.plugin_comment": "dict",
        "frame.plugin_comment.lua": "dict",
        "frame.plugin_comment.js": "dict",
        comment: "dict",
        "frame.time_delta": "f64",
        "frame.time_delta_displayed": "f64",
        "frame.time_displayed": "f64",
        "virtual.deltaDisplayedMs": "f64",
        "eth.addr": "pair",
        "ip.addr": "pair",
        "ipv6.addr": "pair",
        "udp.port": "pair",
        "tcp.port": "pair",
      })
    );
  Object.defineProperty(fields.proto, "frame.time_utc", {
    get() {
      const row = this[CS_ROW],
        read = (k) => meta.columns.get(k)?.get(row);
      return packetUtc({
        ts: read("ts"),
        tsSec: read("tsSec"),
        tsFrac: read("tsFrac"),
        tsScale: read("tsScale"),
        tsTicks: read("tsTicks"),
        tsResCode: read("tsResCode"),
        tsOffset: read("tsOffset"),
      });
    },
  });
  Object.defineProperty(fields.proto, "frame.time_corrected_utc", {
    get() {
      const t = this["frame.time_corrected_epoch"];
      return Number.isFinite(t) ? correctedIso(t) : undefined;
    },
  });
  return { meta, fields };
}
function packRow(stores, m, x, id, file) {
  const { f, groups, ...rest } = x;
  const row = stores.meta.row(id - 1, { ...m, ...rest, file });
  row.id = id;
  row.f = stores.fields.row(id - 1, f);
  return row;
}
function clonePacket(p) {
  return {
    ...(p[CS_STORE] ? p[CS_STORE].snapshot(p) : p),
    ...p,
    f: fieldSnapshot(p.f),
  };
}
function columnMemory(stores, n) {
  return {
    packets: n,
    metadata: stores.meta.stats(),
    fields: stores.fields.stats(),
    typedBytesPerPacket: n
      ? (stores.meta.stats().typedBytes + stores.fields.stats().typedBytes) / n
      : 0,
  };
}

const BASE_FIELDS = {
  "frame.virtual": "True for virtual PDU or SDU rows",
  "frame.type": "Display row type: physical, pdu or sdu",
  "frame.source_number": "Original frame number in source capture",
  frame: "Frame exists",
  "frame.number": "Packet number",
  "frame.len": "Original size",
  "frame.cap_len": "Captured size",
  "frame.time_epoch": "Unix time in seconds",
  "frame.time_relative": "Time since first packet",
  "frame.file": "Capture file name",
  eth: "Ethernet",
  "eth.src": "Source MAC",
  "eth.dst": "Destination MAC",
  "eth.type": "EtherType",
  vlan: "VLAN",
  "vlan.id": "VLAN ID",
  ip: "IPv4",
  "ip.src": "Source IP",
  "ip.dst": "Destination IP",
  "ip.addr": "Source or destination IP",
  "ip.proto": "IP protocol number",
  "ip.ttl": "Time to live",
  "ip.len": "IP total length",
  ipv6: "IPv6",
  "ipv6.src": "Source IP",
  "ipv6.dst": "Destination IP",
  "ipv6.addr": "Source or destination IP",
  "ipv6.nxt": "Next header",
  arp: "ARP",
  "arp.opcode": "ARP Operation",
  tcp: "TCP",
  "tcp.srcport": "Source port",
  "tcp.dstport": "Destination port",
  "tcp.port": "Source or destination port",
  "tcp.seq": "Sequence number",
  "tcp.ack": "Acknowledgement",
  "tcp.flags": "TCP Flags",
  "tcp.len": "TCP payload length",
  udp: "UDP",
  "udp.srcport": "Source port",
  "udp.dstport": "Destination port",
  "udp.port": "Source or destination port",
  "udp.length": "UDP length",
  icmp: "ICMP",
  "icmp.type": "ICMP type",
  icmpv6: "ICMPv6",
  "icmpv6.type": "ICMPv6 type",
  data: "Payload",
  "data.len": "Payload length",
};
Object.assign(BASE_FIELDS, {
  "frame.time_delta": "Time since previous captured packet (s)",
  "frame.time_delta_displayed": "Delta Displayed: time since previous displayed packet (s)",
  "frame.time_displayed": "Time Displayed: seconds from first displayed packet in this capture",
  "frame.time_utc": "UTC time (ISO 8601, nine fractional digits)",
  "virtual.deltaDisplayedMs": "Delta Displayed (ms; after filtering)",
});
Object.assign(BASE_FIELDS, {
  trdp: "TRDP PD",
  "trdp.comid": "Communication ID",
  "trdp.sequence": "Sequence Counter",
  "trdp.dataset_length": "Dataset length",
  "trdp.version": "Protocol version",
  "trdp.msgtype": "Message type",
});
for (const k of "frame.protocols frame.interface_id frame.interface_name frame.section_number frame.link_type eth.addr eth.src.oui eth.dst.oui eth.dst.ig eth.dst.lg vlan.priority vlan.dei vlan.etype ip.version ip.hdr_len ip.flags ip.flags.df ip.flags.rb ip.dsfield ip.dsfield.dscp ip.dsfield.ecn ip.checksum ip.checksum.status ipv6.version ipv6.hlim ipv6.plen ipv6.tclass ipv6.flow udp.checksum udp.checksum.status udp.length.bad tcp.flags.push tcp.flags.urg tcp.flags.ece tcp.flags.cwr tcp.flags.ae tcp.flags.res tcp.flags.str tcp.hdr_len tcp.checksum tcp.checksum.status tcp.seq_raw tcp.ack_raw tcp.nxtseq tcp.window_size tcp.urgent_pointer tcp.time_delta tcp.time_relative tcp.stream.pnum udp.time_delta udp.time_relative udp.stream.pnum".split(
  " "
)) {
  BASE_FIELDS[k] = k;
}
Object.assign(BASE_FIELDS, {
  "frame.link_type": "Capture LINKTYPE (not Wireshark WTAP encapsulation ID)",
  "tcp.seq_raw": "Raw TCP sequence number",
  "tcp.ack_raw": "Raw TCP acknowledgment number",
  "tcp.nxtseq": "Next raw sequence (includes SYN/FIN)",
  "tcp.window_size": "Calculated advertised window if scaling known; raw otherwise",
  "ip.checksum.status": "0 bad, 1 good, 2 unverified",
  "udp.checksum.status": "0 bad, 1 good, 2 unverified, 3 not present",
  "tcp.checksum.status": "0 bad, 1 good, 2 unverified",
});
const TRDP_LUA_COMPAT = new Set(["trdp.comid", "trdp.sequence", "trdp.dataset_length"]);
const DISPLAYED_BUILTINS = new Set([
  "frame.time_delta_displayed",
  "frame.time_displayed",
  "virtual.deltaDisplayedMs",
]);
const hex2 = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function* parseCapture(buf) {
  const d = new DataView(buf),
    n = d.byteLength;
  let p = 0;
  if (n < 4) {
    throw Error("File too short");
  }
  const magic = d.getUint32(0);
  if (magic !== 0x0a0d0d0a) {
    let le, nano;
    if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) {
      le = false;
      nano = magic === 0xa1b23c4d;
    } else if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) {
      le = true;
      nano = magic === 0x4d3cb2a1;
    } else {
      throw Error("Unknown capture format");
    }
    if (n < 24) {
      throw Error("Incomplete PCAP header");
    }
    if (d.getUint16(4, le) !== 2 || d.getUint16(6, le) !== 4) {
      throw Error("Unsupported PCAP version");
    }
    const link = d.getUint32(20, le) & 65535;
    for (p = 24; p < n; ) {
      if (n - p < 16) {
        throw Error("Incomplete packet header at " + p);
      }
      const sec = d.getUint32(p, le),
        frac = d.getUint32(p + 4, le),
        cap = d.getUint32(p + 8, le),
        len = d.getUint32(p + 12, le);
      if (cap > n - p - 16) {
        throw Error("Packet truncated at " + p);
      }
      if (cap > len || cap > 16777216) {
        throw Error("Invalid or oversized captured length at " + p);
      }
      if (frac >= (nano ? 1e9 : 1e6)) {
        throw Error("Invalid PCAP timestamp fraction at " + p);
      }
      yield {
        off: p + 16,
        cap,
        len,
        link,
        ts: sec + frac / (nano ? 1e9 : 1e6),
        tsSec: sec,
        tsFrac: frac,
        tsScale: nano ? 1e9 : 1e6,
      };
      p += 16 + cap;
    }
    return;
  }
  let le = true,
    interfaces = [],
    section = false,
    sectionIndex = -1;
  while (p < n) {
    if (n - p < 12) {
      throw Error("Truncated PCAPNG block");
    }
    if (d.getUint32(p) === 0x0a0d0d0a) {
      const bom = d.getUint32(p + 8);
      if (bom !== 0x1a2b3c4d && bom !== 0x4d3c2b1a) {
        throw Error("Invalid PCAPNG byte-order marker");
      }
      le = bom === 0x4d3c2b1a;
      interfaces = [];
      section = true;
      sectionIndex++;
    }
    if (!section) {
      throw Error("Missing PCAPNG section");
    }
    const type = d.getUint32(p, le),
      size = d.getUint32(p + 4, le);
    if (
      size < 12 ||
      (type === 0x0a0d0d0a && size < 28) ||
      size % 4 ||
      size > n - p ||
      d.getUint32(p + size - 4, le) !== size
    ) {
      throw Error("Invalid PCAPNG block size at " + p);
    }
    const end = p + size - 4;
    if (type === 1) {
      if (size < 20) {
        throw Error("IDB too short");
      }
      const it = {
        link: d.getUint16(p + 8, le),
        snap: d.getUint32(p + 12, le),
        res: 1e-6,
        offset: 0,
        resCode: 6,
        offsetRaw: 0n,
      };
      for (let q = p + 16; q + 4 <= end; ) {
        const k = d.getUint16(q, le),
          l = d.getUint16(q + 2, le);
        q += 4;
        if (!k) {
          break;
        }
        if (q + Math.ceil(l / 4) * 4 > end) {
          throw Error("Truncated IDB option");
        }
        if (k === 2 && l) {
          it.name = new TextDecoder().decode(new Uint8Array(buf, q, l));
        }
        if (k === 9 && l === 1) {
          const v = d.getUint8(q);
          it.resCode = v;
          it.res = v & 128 ? 2 ** -(v & 127) : 10 ** -v;
        }
        if (k === 14 && l === 8) {
          it.offsetRaw = d.getBigInt64(q, le);
          it.offset = Number(it.offsetRaw);
        }
        q += (l + 3) & ~3;
      }
      if (interfaces.length >= 65536) {
        throw Error("Too many interfaces in a PCAPNG section");
      }
      interfaces.push(it);
    } else if (type === 6 || type === 2) {
      if (size < 32) {
        throw Error("Packet block too short");
      }
      const id = type === 6 ? d.getUint32(p + 8, le) : d.getUint16(p + 8, le),
        it = interfaces[id];
      if (!it) {
        throw Error("Unknown interface " + id);
      }
      const hi = d.getUint32(p + 12, le),
        lo = d.getUint32(p + 16, le),
        cap = d.getUint32(p + 20, le),
        len = d.getUint32(p + 24, le);
      if (cap > end - p - 28 || Math.ceil(cap / 4) * 4 > end - p - 28) {
        throw Error("Truncated PCAPNG packet");
      }
      if (cap > len || cap > 16777216) {
        throw Error("Invalid or oversized captured length at " + p);
      }
      const comments = [];
      for (let q = p + 28 + Math.ceil(cap / 4) * 4; q + 4 <= end; ) {
        const k = d.getUint16(q, le),
          l = d.getUint16(q + 2, le);
        q += 4;
        if (!k || q + Math.ceil(l / 4) * 4 > end) {
          break;
        }
        if (k === 1 && l) {
          comments.push(new TextDecoder().decode(new Uint8Array(buf, q, l)));
        }
        q += Math.ceil(l / 4) * 4;
      }
      yield {
        off: p + 28,
        cap,
        len,
        link: it.link,
        interfaceKey: sectionIndex + ":" + id,
        interfaceName: it.name,
        tsResCode: it.resCode,
        tsOffset: it.offsetRaw,
        tsTicks: (BigInt(hi) << 32n) | BigInt(lo),
        ts: (hi * 4294967296 + lo) * it.res + it.offset,
        ...(comments.length ? { nativeComment: comments.join("\n") } : {}),
      };
    } else if (type === 3) {
      if (size < 16 || !interfaces[0]) {
        throw Error("Invalid Simple Packet Block");
      }
      const len = d.getUint32(p + 8, le),
        it = interfaces[0],
        cap = Math.min(len, it.snap || len);
      if (Math.ceil(cap / 4) * 4 > end - p - 12) {
        throw Error("Truncated simple packet block");
      }
      if (cap > 16777216) {
        throw Error("Oversized captured length at " + p);
      }
      yield {
        off: p + 12,
        cap,
        len,
        link: it.link,
        interfaceKey: sectionIndex + ":0",
        interfaceName: it.name,
        ts: null,
      };
    }
    p += size;
  }
}
