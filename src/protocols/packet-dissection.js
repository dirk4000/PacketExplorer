// Decode As routes only application decoders; real transport endpoints never change.
const DECODE_AS_PROTOCOLS = Object.freeze({
  tcp: Object.freeze({
    DNS: 53,
    LLMNR: 5355,
    "OPC UA": 4840,
    MODBUS: 502,
    S7COMM: 102,
    MQTT: 1883,
    "SOME/IP": 30500,
    HTTP: 80,
    HTTP2: 80,
    TLS: 443,
    "TRDP MD": 17225,
    Data: null,
  }),
  udp: Object.freeze({
    DNS: 53,
    mDNS: 5353,
    LLMNR: 5355,
    DHCP: 67,
    DHCPv6: 547,
    NTP: 123,
    SNMP: 161,
    PTP: 319,
    "SOME/IP": 30500,
    "TRDP PD": 17224,
    "TRDP MD": 17225,
    Syslog: 514,
    Data: null,
  }),
});
let decodeAsRoutes = null,
  decodeAsRules = [];
function validateDecodeAs(rules) {
  if (!Array.isArray(rules) || rules.length > 256) {
    throw Error("Decode As: at most 256 rules are allowed");
  }
  const keys = new Set();
  for (const r of rules) {
    if (
      !r ||
      !Object.hasOwn(DECODE_AS_PROTOCOLS, r.transport) ||
      !Number.isInteger(r.port) ||
      r.port < 0 ||
      r.port > 65535 ||
      !Object.hasOwn(DECODE_AS_PROTOCOLS[r.transport], r.protocol) ||
      typeof r.enabled !== "boolean"
    ) {
      throw Error("Decode As: invalid transport, port, protocol or enabled state");
    }
    const key = r.transport + ":" + r.port;
    if (r.enabled && keys.has(key)) {
      throw Error("Decode As: duplicate enabled port " + key);
    }
    if (r.enabled) {
      keys.add(key);
    }
  }
  return rules;
}
function setDecodeAs(rules = []) {
  validateDecodeAs(rules);
  decodeAsRules = rules.map((r) => ({ ...r }));
  const maps = { tcp: new Map(), udp: new Map() };
  UDP_NATIVE_PORTS.clear();
  for (const n of UDP_DEFAULT_NATIVE_PORTS) {
    UDP_NATIVE_PORTS.add(n);
  }
  for (const [i, r] of rules.entries()) {
    if (r.enabled) {
      maps[r.transport].set(r.port, { ...r, order: i });
      if (r.transport === "udp") {
        UDP_NATIVE_PORTS.add(r.port);
      }
    }
  }
  decodeAsRoutes = maps.tcp.size || maps.udp.size ? maps : null;
}
function decodeAsRule(kind, sp, dp) {
  if (!decodeAsRoutes) {
    return null;
  }
  const m = decodeAsRoutes[String(kind).toLowerCase()];
  if (!m) {
    return null;
  }
  const src = m.get(sp),
    dst = m.get(dp);
  return src && dst ? (src.order <= dst.order ? src : dst) : src || dst || null;
}
Object.assign(BASE_FIELDS, {
  decode_as: "Explicit Decode As rule matched",
  "decode_as.port": "Matched original TCP/UDP port",
  "decode_as.protocol": "Selected native protocol",
  "decode_as.side": "Matched source, destination or both endpoints",
  "decode_as.status":
    "Packet-level decoder: decoded / awaiting reassembly / rejected / no payload / disabled",
  "decode_as.reason": "Decoder reason or warning for explicit mapping",
  "syslog.msg.nonconformant": "Explicit Syslog text fallback: missing or invalid PRI",
});
function decode(buf, m, detail = false) {
  const a = new Uint8Array(buf, m.off, m.cap),
    d = new DataView(buf, m.off, m.cap),
    n = a.length,
    f = Object.create(null),
    groups = detail ? [] : null;
  let g = null,
    src = "",
    dst = "",
    proto = "DATA",
    info = "",
    payload = 0,
    payloadEnd = n,
    sp = null,
    dp = null;
  const group = (name) => {
    if (detail) {
      g = { name, fields: [] };
      groups.push(g);
    }
  };
  const put = (key, v, off = -1, len = 0) => {
    f[key] = v;
    if (detail && g && off !== -2) {
      g.fields.push({ key, v, off, len });
    }
  };
  const u16 = (i) => d.getUint16(i),
    u32 = (i) => d.getUint32(i),
    mac = (i) => Array.from(a.subarray(i, i + 6), (x) => hex2[x]).join(":"),
    ip4 = (i) => `${a[i]}.${a[i + 1]}.${a[i + 2]}.${a[i + 3]}`,
    ip6 = (i) => {
      let parts = [];
      for (let j = 0; j < 16; j += 2) {
        parts.push(u16(i + j).toString(16));
      }
      return parts
        .join(":")
        .replace(/(^|:)(0:){1,}0(?=:|$)/, (_, x) => (x === ":" ? "::" : "::"))
        .replace(/:::/g, "::");
    };
  let p = 0,
    type = 0,
    pr = -1,
    fragment = false,
    declaredEnd = n;
  group("Frame");
  put("frame", true);
  put("frame.len", m.len);
  put("frame.cap_len", m.cap);
  put("frame.time_epoch", m.ts);
  if (m.link === 1 && n >= 14) {
    group("Ethernet");
    put("eth", true);
    dst = mac(0);
    src = mac(6);
    put("eth.dst", dst, 0, 6);
    put("eth.src", src, 6, 6);
    f["eth.addr"] = [src, dst];
    put("eth.src.oui", u32(6) >>> 8, 6, 3);
    put("eth.dst.oui", u32(0) >>> 8, 0, 3);
    put("eth.dst.ig", !!(a[0] & 1), 0, 1);
    put("eth.dst.lg", !!(a[0] & 2), 0, 1);
    type = u16(12);
    put("eth.type", type, 12, 2);
    p = 14;
    let tags = [],
      priorities = [],
      deis = [],
      etypes = [];
    while ((type === 0x8100 || type === 0x88a8 || type === 0x9100) && p + 4 <= n) {
      group("802.1Q VLAN");
      put("vlan", true);
      tags.push(u16(p) & 4095);
      put("vlan.id", tags.length === 1 ? tags[0] : tags.slice(), p, 2);
      const tag = u16(p);
      priorities.push(tag >>> 13);
      deis.push(!!(tag & 4096));
      type = u16(p + 2);
      etypes.push(type);
      for (const [k, v] of [
        ["vlan.priority", priorities],
        ["vlan.dei", deis],
        ["vlan.etype", etypes],
      ]) {
        put(k, v.length === 1 ? v[0] : v.slice(), k === "vlan.etype" ? p + 2 : p, 2);
      }
      p += 4;
    }
    proto = "ETH";
  } else if (m.link === 113 && n >= 16) {
    type = u16(14);
    p = 16;
    proto = "SLL";
  } else if (m.link === 276 && n >= 20) {
    type = u16(0);
    p = 20;
    proto = "SLL2";
  } else if (m.link === 101 || m.link === 12 || m.link === 228 || m.link === 229) {
    type =
      m.link === 228
        ? 0x800
        : m.link === 229
          ? 0x86dd
          : a[0] >> 4 === 4
            ? 0x800
            : a[0] >> 4 === 6
              ? 0x86dd
              : 0;
  } else if ((m.link === 0 || m.link === 108) && n >= 5) {
    p = 4;
    type = a[p] >> 4 === 4 ? 0x800 : a[p] >> 4 === 6 ? 0x86dd : 0;
  } else {
    info = "Link type " + m.link;
  }
  if (m.link === 1 && type === 0x892f && p + 6 <= n) {
    group("HSR");
    put("hsr", true);
    put("hsr.path", u16(p) >>> 12, p, 2);
    put("hsr.lsdu_size", u16(p) & 4095, p, 2);
    put("hsr.seq_nr", u16(p + 2), p + 2, 2);
    put("hsr.sequence_nr", u16(p + 2), p + 2, 2);
    put("hsr.netid", (u16(p) >>> 13) & 7);
    put("hsr.laneid", (u16(p) >>> 12) & 1);
    type = u16(p + 4);
    put("hsr.encap_type", type, p + 4, 2);
    put("hsr.type", type, p + 4, 2);
    p += 6;
    proto = "HSR";
  }
  if (
    m.link === 1 &&
    m.cap === m.len &&
    n >= p + 6 &&
    u16(n - 2) === 0x88fb &&
    (u16(n - 4) & 4095) === n - p &&
    [10, 11].includes(u16(n - 4) >>> 12)
  ) {
    group("PRP");
    put("prp", true);
    put("prp.sequence_nr", u16(n - 6), n - 6, 2);
    put("prp.lan_id", u16(n - 4) >>> 12, n - 4, 2);
    put("prp.lsdu_size", u16(n - 4) & 4095, n - 4, 2);
    put("prp.trailer.prp_sequence_nr", u16(n - 6));
    put("prp.trailer.prp_lan", u16(n - 4) >>> 12);
    put("prp.trailer.prp_size", u16(n - 4) & 4095);
    put("prp.trailer.prp1_suffix", 0x88fb);
    payloadEnd = n - 6;
    declaredEnd = n - 6;
  }
  if (type === 0x88fb && m.link === 1 && dst.startsWith("01:15:4e:00:01:") && p + 6 <= payloadEnd) {
    const at = p,
      result = nativeSupervision(
        a.subarray(p, payloadEnd),
        new DataView(buf, m.off + p, payloadEnd - p),
        (k, v, o = -1, l = 0) => put(k, v, o < 0 ? o : o + at, l),
        group
      );
    if (result) {
      [proto, info] = result;
    }
  } else if (type === 0x800 && p + 20 <= n && a[p] >> 4 === 4) {
    const h = (a[p] & 15) * 4,
      total = u16(p + 2);
    if (h >= 20 && p + h <= n && total >= h) {
      group("IPv4");
      proto = "IPv4";
      put("ip", true);
      put("ip.version", 4, p, 1);
      put("ip.hdr_len", h, p, 1);
      put("ip.dsfield", a[p + 1], p + 1, 1);
      put("ip.dsfield.dscp", a[p + 1] >>> 2, p + 1, 1);
      put("ip.dsfield.ecn", a[p + 1] & 3, p + 1, 1);
      put("ip.flags", u16(p + 6) >>> 13, p + 6, 2);
      put("ip.flags.df", !!(u16(p + 6) & 0x4000), p + 6, 2);
      put("ip.flags.rb", !!(u16(p + 6) & 0x8000), p + 6, 2);
      put("ip.checksum", u16(p + 10), p + 10, 2);
      put("ip.checksum.status", 2);
      src = ip4(p + 12);
      dst = ip4(p + 16);
      put("ip.src", src, p + 12, 4);
      put("ip.dst", dst, p + 16, 4);
      f["ip.addr"] = [src, dst];
      pr = a[p + 9];
      put("ip.proto", pr, p + 9, 1);
      put("ip.ttl", a[p + 8], p + 8, 1);
      put("ip.len", total, p + 2, 2);
      put("ip.id", u16(p + 4), p + 4, 2);
      put("ip.flags.mf", !!(u16(p + 6) & 0x2000), p + 6, 2);
      put("ip.frag_offset", (u16(p + 6) & 0x1fff) * 8, p + 6, 2);
      fragment = !!(u16(p + 6) & 0x3fff);
      if (fragment) {
        put("ip.fragment.header_offset", p);
        put("ip.fragment.declared_bytes", total - h);
      }
      declaredEnd = p + total;
      payloadEnd = Math.min(payloadEnd, declaredEnd);
      p += h;
    }
  } else if (type === 0x86dd && p + 40 <= n && a[p] >> 4 === 6) {
    group("IPv6");
    proto = "IPv6";
    put("ipv6", true);
    put("ipv6.version", 6, p, 1);
    put("ipv6.tclass", (u32(p) >>> 20) & 255, p, 2);
    put("ipv6.flow", u32(p) & 0xfffff, p + 1, 3);
    put("ipv6.hlim", a[p + 7], p + 7, 1);
    put("ipv6.plen", u16(p + 4), p + 4, 2);
    src = ip6(p + 8);
    dst = ip6(p + 24);
    put("ipv6.src", src, p + 8, 16);
    put("ipv6.dst", dst, p + 24, 16);
    f["ipv6.addr"] = [src, dst];
    pr = a[p + 6];
    put("ipv6.nxt", pr, p + 6, 1);
    const ipStart = p,
      plen = u16(p + 4);
    let previousNext = p + 6;
    declaredEnd = plen ? p + 40 + plen : n;
    payloadEnd = Math.min(payloadEnd, declaredEnd);
    p += 40;
    for (let j = 0; j < 12; j++) {
      if ([0, 43, 60, 51, 44].includes(pr) && p + 2 <= payloadEnd) {
        const next = a[p],
          l = pr === 44 ? 8 : pr === 51 ? (a[p + 1] + 2) * 4 : (a[p + 1] + 1) * 8;
        if (p + l > payloadEnd) {
          fragment = true;
          break;
        }
        if (pr === 44) {
          const flags = u16(p + 2);
          fragment = !!(flags & 0xfff9);
          put("ipv6.fragment", true, p, 8);
          put("ipv6.fragment.id", u32(p + 4), p + 4, 4);
          put("ipv6.fragment.offset", flags & 0xfff8, p + 2, 2);
          put("ipv6.fragment.more", !!(flags & 1), p + 2, 2);
          put("ipv6.fragment.next", next, p, 1);
          put("ipv6.fragment.atomic", !fragment);
          if (fragment) {
            put("ip.fragment.header_offset", ipStart);
            put("ip.fragment.declared_bytes", plen - (p + 8 - ipStart - 40));
            put("ipv6.fragment.previous_next", previousNext);
            put("ipv6.fragment.header_offset", p);
          }
        }
        previousNext = p;
        p += l;
        pr = next;
        if (fragment) {
          break;
        }
      } else {
        break;
      }
    }
  } else if ((type === 0x88f7 || type === 0x88cc) && p < n) {
    const at = p,
      fn = type === 0x88f7 ? nativePtp : nativeLldp,
      result = fn(
        a.subarray(p),
        new DataView(buf, m.off + p, n - p),
        (k, v, o = -1, l = 0) => put(k, v, o < 0 ? o : o + at, l),
        group
      );
    if (result) {
      [proto, info] = result;
    }
    if (f.ptp) {
      payloadEnd = Math.min(n, p + f["ptp.length"]);
    }
  } else if ((type === 0x8892 || type === 0x88a4) && p <= payloadEnd) {
    const at = p,
      fn = type === 0x8892 ? nativePnRt : nativeEthercat;
    [proto, info] = fn(
      a.subarray(p, payloadEnd),
      new DataView(buf, m.off + p, payloadEnd - p),
      (k, v, o = -1, l = 0) => put(k, v, o < 0 ? o : o + at, l),
      group,
      m.cap === m.len
    );
  } else if (m.link === 1 && (type <= 1500 || type === 0x8809 || type === 0x88e3) && p < n) {
    const at = p,
      result = industrialL2(
        a.subarray(p, payloadEnd),
        new DataView(buf, m.off + p, payloadEnd - p),
        type,
        (k, v, o = -1, l = 0) => put(k, v, o < 0 ? o : o + at, l),
        group
      );
    if (result) {
      [proto, info] = result;
    }
  } else if (type === 0x806 && p + 8 <= n) {
    group("ARP");
    proto = "ARP";
    put("arp", true);
    put("arp.opcode", u16(p + 6), p + 6, 2);
    put("arp.hw.type", u16(p), p, 2);
    put("arp.proto.type", u16(p + 2), p + 2, 2);
    put("arp.hw.size", a[p + 4], p + 4, 1);
    put("arp.proto.size", a[p + 5], p + 5, 1);
    if (u16(p) === 1 && u16(p + 2) === 0x800 && a[p + 4] === 6 && a[p + 5] === 4 && p + 28 <= n) {
      src = ip4(p + 14);
      dst = ip4(p + 24);
      put("arp.src.proto_ipv4", src, p + 14, 4);
      put("arp.dst.proto_ipv4", dst, p + 24, 4);
      put("arp.src.hw_mac", mac(p + 8), p + 8, 6);
      put("arp.dst.hw_mac", mac(p + 18), p + 18, 6);
      const op = u16(p + 6);
      if (src === dst && src !== "0.0.0.0" && (op === 1 || op === 2)) {
        put("arp.isgratuitous", true);
      }
      if (op === 1 && src === "0.0.0.0" && dst !== "0.0.0.0") {
        put("arp.isprobe", true);
      }
      if (op === 1 && src === dst && src !== "0.0.0.0") {
        put("arp.isannouncement", true);
      }
    }
    info = `Operation ${f["arp.opcode"]}`;
    p = Math.min(n, p + 8 + 2 * a[p + 4] + 2 * a[p + 5]);
  }
  if (fragment) {
    info = "IP fragment (not reassembled)";
  } else if (pr === 17 && p + 8 <= payloadEnd) {
    group("UDP");
    proto = "UDP";
    put("udp", true);
    sp = u16(p);
    dp = u16(p + 2);
    put("udp.srcport", sp, p, 2);
    put("udp.dstport", dp, p + 2, 2);
    f["udp.port"] = [sp, dp];
    const l = u16(p + 4);
    put("udp.length", l, p + 4, 2);
    put("udp.checksum", u16(p + 6), p + 6, 2);
    put("udp.checksum.status", f.ip && u16(p + 6) === 0 ? 3 : 2);
    if (
      (l < 8 && !(l === 0 && f.ipv6 && f["ipv6.plen"] === 0)) ||
      (l > payloadEnd - p && m.cap === m.len)
    ) {
      put("udp.length.bad", true);
    }
    if (l >= 8) {
      payloadEnd = Math.min(payloadEnd, p + l);
    } else if (l !== 0) {
      payloadEnd = p + 8;
    }
    p += 8;
    info = `${sp} → ${dp}  Len=${payloadEnd - p}`;
  } else if (pr === 6 && p + 20 <= payloadEnd) {
    const h = (a[p + 12] >> 4) * 4;
    if (h >= 20 && p + h <= payloadEnd) {
      group("TCP");
      proto = "TCP";
      put("tcp", true);
      sp = u16(p);
      dp = u16(p + 2);
      put("tcp.srcport", sp, p, 2);
      put("tcp.dstport", dp, p + 2, 2);
      f["tcp.port"] = [sp, dp];
      put("tcp.seq", u32(p + 4), p + 4, 4);
      put("tcp.ack", u32(p + 8), p + 8, 4);
      const flags = a[p + 13];
      put("tcp.flags", ((a[p + 12] & 15) << 8) | flags, p + 12, 2);
      put("tcp.flags.ae", !!(a[p + 12] & 1), p + 12, 1);
      put("tcp.flags.res", (a[p + 12] >>> 1) & 7, p + 12, 1);
      put("tcp.flags.push", !!(flags & 8), p + 13, 1);
      put("tcp.flags.urg", !!(flags & 32), p + 13, 1);
      put("tcp.flags.ece", !!(flags & 64), p + 13, 1);
      put("tcp.flags.cwr", !!(flags & 128), p + 13, 1);
      put(
        "tcp.flags.str",
        ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
          .map((x, i) => (flags & (1 << i) ? x : ""))
          .filter(Boolean)
          .join(",")
      );
      put("tcp.hdr_len", h, p + 12, 1);
      put("tcp.checksum", u16(p + 16), p + 16, 2);
      put("tcp.checksum.status", 2);
      put("tcp.urgent_pointer", u16(p + 18), p + 18, 2);
      put("tcp.seq_raw", u32(p + 4), p + 4, 4);
      put("tcp.ack_raw", u32(p + 8), p + 8, 4);
      put(
        "tcp.nxtseq",
        (u32(p + 4) + Math.max(0, declaredEnd - p - h) + !!(flags & 2) + !!(flags & 1)) >>> 0
      );
      put("tcp.window_size", u16(p + 14));
      put("tcp.flags.syn", !!(flags & 2), p + 13, 1);
      put("tcp.flags.ack", !!(flags & 16), p + 13, 1);
      put("tcp.flags.fin", !!(flags & 1), p + 13, 1);
      put("tcp.flags.reset", !!(flags & 4), p + 13, 1);
      put("tcp.window_size_value", u16(p + 14), p + 14, 2);
      for (let o = p + 20; o < p + h; ) {
        const k = a[o];
        if (k === 0) {
          break;
        }
        if (k === 1) {
          o++;
          continue;
        }
        if (o + 2 > p + h) {
          break;
        }
        const l = a[o + 1];
        if (l < 2 || o + l > p + h) {
          break;
        }
        if (k === 3 && l === 3 && flags & 2 && a[o + 2] <= 14) {
          put("tcp.options.wscale.shift", a[o + 2], o + 2, 1);
        }
        if (k === 2 && l === 4) {
          put("tcp.options.mss", u16(o + 2), o + 2, 2);
        }
        if (k === 4 && l === 2) {
          put("tcp.options.sack_permitted", true, o, 2);
        }
        if (k === 5 && l >= 10 && (l - 2) % 8 === 0) {
          let left = [],
            right = [];
          for (let j = o + 2; j < o + l; j += 8) {
            left.push(u32(j));
            right.push(u32(j + 4));
          }
          put("tcp.options.sack.left", left, o, l);
          put("tcp.options.sack.right", right, o, l);
        }
        if (k === 8 && l === 10) {
          put("tcp.options.timestamp.tsval", u32(o + 2), o + 2, 4);
          put("tcp.options.timestamp.tsecr", u32(o + 6), o + 6, 4);
        }
        o += l;
      }
      p += h;
      put("tcp.len", payloadEnd - p);
      info = `${sp} → ${dp} [${["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"].filter((_, i) => flags & (1 << i)).join(",")}] Len=${payloadEnd - p}`;
    }
  } else if (pr === 2 && p + 8 <= payloadEnd) {
    group("IGMP");
    proto = "IGMP";
    put("igmp", true);
    put("igmp.type", a[p], p, 1);
    put("igmp.checksum", u16(p + 2), p + 2, 2);
    const it = a[p],
      il = payloadEnd - p;
    put(
      "igmp.version",
      it === 0x22 || (it === 0x11 && il >= 12)
        ? 3
        : it === 0x12 || (it === 0x11 && a[p + 1] === 0)
          ? 1
          : 2
    );
    if (it === 0x11) {
      put("igmp.max_resp", a[p + 1], p + 1, 1);
      put(
        "igmp.max_response_ms",
        (a[p + 1] < 128 ? a[p + 1] : ((a[p + 1] & 15) | 16) * 2 ** (((a[p + 1] >> 4) & 7) + 3)) *
          100
      );
      if (il >= 12) {
        const ns = u16(p + 10);
        put("igmp.qrv", a[p + 8] & 7);
        put("igmp.s", !!(a[p + 8] & 8));
        put("igmp.qqic", a[p + 9]);
        put("igmp.num_src", ns);
        if (12 + 4 * ns > il) {
          put("igmp.truncated", true);
        } else {
          const sources = [];
          for (let j = 0; j < Math.min(ns, 256); j++) {
            const v = ip4(p + 12 + 4 * j);
            sources.push(v);
            put("igmp.query.sources[" + j + "]", v);
          }
          put("igmp.source", sources);
        }
      }
    }
    if (a[p] === 0x22) {
      const groups = [],
        types = [],
        sources = [],
        records = [];
      let o = p + 8;
      const count = u16(p + 6);
      put("igmp.num_grp_recs", count);
      for (let i = 0; i < Math.min(count, 256); i++) {
        if (o + 8 > payloadEnd) {
          put("igmp.truncated", true);
          break;
        }
        const ns = u16(o + 2),
          len = 8 + 4 * ns + 4 * a[o + 1];
        if (o + len > payloadEnd) {
          put("igmp.truncated", true);
          break;
        }
        groups.push(ip4(o + 4));
        types.push(a[o]);
        const b = "igmp.group_records[" + i + "].";
        put(b + "group", ip4(o + 4), o + 4, 4);
        put(b + "type", a[o], o, 1);
        put(b + "num_sources", ns, o + 2, 2);
        const rs = [];
        for (let j = 0; j < ns; j++) {
          const v = ip4(o + 8 + 4 * j);
          sources.push(v);
          rs.push(v);
          if (j < 256) {
            put(b + "sources[" + j + "]", v, o + 8 + 4 * j, 4);
          }
        }
        records.push(JSON.stringify({ group: ip4(o + 4), type: a[o], sources: rs }));
        o += len;
      }
      if (count > 256) {
        put("igmp.decode_limited", true);
      }
      put("igmp.maddr", groups);
      put("igmp.group", groups);
      put("igmp.record_type", types);
      put("igmp.source", sources);
      put("igmp.records", records);
    } else {
      put("igmp.group", ip4(p + 4), p + 4, 4);
      put("igmp.maddr", ip4(p + 4), p + 4, 4);
    }
    info = "Type " + a[p];
    p += 8;
  } else if ((pr === 1 || pr === 58) && p + 4 <= payloadEnd) {
    proto = pr === 1 ? "ICMP" : "ICMPv6";
    const k = proto.toLowerCase();
    group(proto);
    put(k, true);
    put(k + ".type", a[p], p, 1);
    put(k + ".code", a[p + 1], p + 1, 1);
    basicIcmp(a, d, p, payloadEnd, pr, put, group);
    if (p + 8 <= payloadEnd && (pr === 1 ? [0, 8] : [128, 129]).includes(a[p])) {
      put(k + ".ident", u16(p + 4), p + 4, 2);
      put(k + ".seq", u16(p + 6), p + 6, 2);
    }
    info = "Type " + a[p];
    p += 4;
  }
  payload = Math.min(p, payloadEnd);
  // Minimal native TRDP PD header decoding; no FCS validation or dataset interpretation.
  const forcedRoute =
    decodeAsRoutes && (proto === "TCP" || proto === "UDP") ? decodeAsRule(proto, sp, dp) : null;
  if (
    proto === "UDP" &&
    (forcedRoute ? forcedRoute.protocol === "TRDP PD" : sp === 17224 || dp === 17224) &&
    payloadEnd - payload >= 40
  ) {
    const q = payload,
      v = u16(q + 4),
      mt = u16(q + 6),
      dl = u32(q + 20);
    if (v >> 8 === 1 && [0x5064, 0x5070, 0x5072, 0x5065].includes(mt) && dl <= 1432) {
      group("TRDP PD");
      put("trdp", true);
      put("trdp.sequence", u32(q), q, 4);
      put("trdp.version", v, q + 4, 2);
      put("trdp.msgtype", mt, q + 6, 2);
      put("trdp.comid", u32(q + 8), q + 8, 4);
      put("trdp.dataset_length", dl, q + 20, 4);
      if (detail && dl > 0 && q + 40 + dl <= payloadEnd) {
        g.fields.push({
          key: "trdp.dataset_bytes",
          v:
            Array.from(a.subarray(q + 40, q + 40 + Math.min(dl, 256)), (x) => hex2[x]).join(":") +
            (dl > 256 ? " …" : ""),
          off: q + 40,
          len: dl,
        });
      }
      proto = "TRDP";
      info = "PD ComID=" + f["trdp.comid"] + " Seq=" + f["trdp.sequence"];
    }
  }
  if (!fragment && (proto === "TCP" || proto === "UDP") && payloadEnd > payload) {
    const result = nativeApplication(
      a.subarray(payload, payloadEnd),
      new DataView(buf, m.off + payload, payloadEnd - payload),
      sp,
      dp,
      proto,
      (k, v, o = -1, l = 0) => put(k, v, o < 0 ? o : o + payload, l),
      group
    );
    if (result) {
      [proto, info] = result;
      if (detail && f["trdp.md"] && f["trdp.dataset_length"] > 0) {
        const dl = f["trdp.dataset_length"];
        g.fields.push({
          key: "trdp.dataset_bytes",
          v:
            Array.from(
              a.subarray(payload + 116, payload + 116 + Math.min(dl, 256)),
              (x) => hex2[x]
            ).join(":") + (dl > 256 ? " …" : ""),
          off: payload + 116,
          len: dl,
        });
      }
    }
  }
  if (forcedRoute) {
    group("Decode As");
    put("decode_as", true);
    put("decode_as.port", forcedRoute.port);
    put("decode_as.protocol", forcedRoute.protocol);
    put(
      "decode_as.side",
      sp === forcedRoute.port ? (dp === forcedRoute.port ? "both" : "source") : "destination"
    );
    const state =
      forcedRoute.protocol === "Data"
        ? "disabled"
        : payloadEnd <= payload
          ? "no payload"
          : proto !== "TCP" && proto !== "UDP"
            ? "decoded"
            : f.tcp && pduProtocol(sp, dp)
              ? "awaiting reassembly"
              : "rejected";
    put("decode_as.status", state);
    const reason =
      f["syslog.decode_error"] ||
      (state === "rejected"
        ? "Payload does not satisfy " + forcedRoute.protocol + " decoder header/length requirements"
        : state === "no payload"
          ? "No captured application bytes"
          : state === "awaiting reassembly"
            ? "No complete packet-level PDU; inspect reassembly"
            : state === "disabled"
              ? "Native application decoder disabled by Data mapping"
              : "");
    if (reason) {
      put("decode_as.reason", reason);
    }
  }
  if (payloadEnd > payload) {
    group("Payload");
    put("data", true);
    put("data.len", payloadEnd - payload, payload, payloadEnd - payload);
    if (detail && (f.udp || f.tcp)) {
      const k = f.udp ? "udp.payload" : "tcp.payload",
        n = payloadEnd - payload;
      g.fields.push({
        key: k,
        v:
          Array.from(a.subarray(payload, payload + Math.min(n, 4096)), (x) => hex2[x]).join(":") +
          (n > 4096 ? " …" : ""),
        off: payload,
        len: n,
      });
    }
  }
  const layers = [];
  if (m.link === 113) {
    layers.push("sll");
  }
  if (m.link === 276) {
    layers.push("sll2");
  }
  if (m.link === 0 || m.link === 108) {
    layers.push("null");
  }
  for (const k of [
    "eth",
    "vlan",
    "hsr",
    "prp",
    "hsr_prp_supervision",
    "stp",
    "lacp",
    "pn_mrp",
    "pn_rt",
    "pn_dcp",
    "ecat",
    "arp",
    "ip",
    "ipv6",
    "igmp",
    "icmp",
    "icmpv6",
    "tcp",
    "udp",
    "dns",
    "mdns",
    "llmnr",
    "dhcp",
    "dhcpv6",
    "ntp",
    "ptp",
    "lldp",
    "trdp",
    "opcua",
    "someip",
    "mqtt",
    "http",
    "http2",
    "quic",
    "http3",
    "tls",
    "websocket",
    "mbtcp",
    "modbus",
    "tpkt",
    "cotp",
    "s7comm",
    "snmp",
    "syslog",
  ]) {
    if (f[k]) {
      layers.push(k);
    }
  }
  if (f.data && layers.length && ["tcp", "udp", "ip", "ipv6", "eth"].includes(layers.at(-1))) {
    layers.push("data");
  }
  f["frame.protocols"] = layers.join(":") || "data";
  f["frame.link_type"] = m.link;
  return { f, groups, src, dst, proto, info, payload, payloadEnd, sp, dp };
}
