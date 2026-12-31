function nativeSupervision(a, d, put, group) {
  if (a.length < 6) {
    return null;
  }
  const tag = d.getUint16(0),
    version = tag & 15;
  if (version > 1 || ![20, 21, 22, 23].includes(a[4])) {
    return null;
  }
  group("HSR/PRP Supervision");
  put(SUP, true);
  put(SUP + ".path", tag >>> 12, 0, 2);
  put(SUP + ".version", version, 0, 2);
  put(SUP + ".sequence_nr", d.getUint16(2), 2, 2);
  let o = 4,
    i = 0;
  const types = [],
    lengths = [];
  while (o + 2 <= a.length && i < 64) {
    const type = a[o],
      len = a[o + 1],
      base = SUP + ".tlvs[" + i + "]";
    if (o + 2 + len > a.length || (type === 0 && len !== 0)) {
      put(SUP + ".truncated", true);
      break;
    }
    types.push(type);
    lengths.push(len);
    put(base + ".type", type, o, 1);
    put(base + ".length", len, o + 1, 1);
    if (len) {
      put(base + ".data", infraHex(a.subarray(o + 2, o + 2 + len)), o + 2, len);
      if (len === 6 && [20, 21, 22, 23, 30].includes(type)) {
        const mac = industrialMac(a, o + 2);
        put(base + ".mac", mac, o + 2, 6);
        put(SUP + (type === 30 ? ".redbox_mac" : ".node_mac"), mac, o + 2, 6);
      }
    }
    o += 2 + len;
    i++;
    if (type === 0) {
      break;
    }
  }
  if (i === 64 || (o < a.length && o + 2 > a.length)) {
    put(SUP + ".truncated", true);
  }
  put(SUP + ".tlv.type", types);
  put(SUP + ".tlv.length", lengths);
  return ["SUPERVISION", "PRP/HSR supervision · Sequence " + d.getUint16(2)];
}
function nativePtp(a, d, put, group) {
  if (a.length < 34 || (a[1] & 15) !== 2) {
    return null;
  }
  const length = d.getUint16(2),
    type = a[0] & 15;
  if (length < 34 || length > a.length) {
    return null;
  }
  group("Precision Time Protocol v2");
  put("ptp", true);
  put("ptp.version", 2, 1, 1);
  put("ptp.transport_specific", a[0] >>> 4, 0, 1);
  put("ptp.message_type", type, 0, 1);
  put("ptp.length", length, 2, 2);
  put("ptp.domain", a[4], 4, 1);
  put("ptp.flags", d.getUint16(6), 6, 2);
  put("ptp.correction_ns", Number(d.getBigInt64(8)) / 65536, 8, 8);
  put("ptp.source_clock", infraHex(a.subarray(20, 28)), 20, 8);
  put("ptp.source_port", d.getUint16(28), 28, 2);
  put("ptp.sequence_id", d.getUint16(30), 30, 2);
  put("ptp.log_interval", d.getInt8(33), 33, 1);
  if ([0, 1, 2, 3, 8, 9, 10, 11].includes(type) && length >= 44) {
    put("ptp.origin_timestamp.seconds", d.getUint16(34) * 4294967296 + d.getUint32(36), 34, 6);
    put("ptp.origin_timestamp.nanoseconds", d.getUint32(40), 40, 4);
  }
  if ([3, 9, 10].includes(type) && length >= 54) {
    put("ptp.requesting_clock", infraHex(a.subarray(44, 52)), 44, 8);
    put("ptp.requesting_port", d.getUint16(52), 52, 2);
  }
  if (type === 11 && length >= 64) {
    put("ptp.utc_offset", d.getInt16(44));
    put("ptp.grandmaster_priority1", a[47]);
    put("ptp.grandmaster_clock_class", a[48]);
    put("ptp.grandmaster_clock_accuracy", a[49]);
    put("ptp.grandmaster_clock_variance", d.getUint16(50));
    put("ptp.grandmaster_priority2", a[52]);
    put("ptp.grandmaster_identity", infraHex(a.subarray(53, 61)));
    put("ptp.steps_removed", d.getUint16(61));
    put("ptp.time_source", a[63]);
  }
  return [
    "PTP",
    ({
      0: "Sync",
      1: "Delay_Req",
      2: "Pdelay_Req",
      3: "Pdelay_Resp",
      8: "Follow_Up",
      9: "Delay_Resp",
      10: "Pdelay_Resp_Follow_Up",
      11: "Announce",
      12: "Signaling",
      13: "Management",
    }[type] || "Type " + type) +
      " · Sequence " +
      d.getUint16(30),
  ];
}
// RC16 infrastructure dissectors. Bounded by captured lengths, no changes to common UDP path.
function basicIP4(a, i) {
  return `${a[i]}.${a[i + 1]}.${a[i + 2]}.${a[i + 3]}`;
}
function basicIP6(a, i) {
  const parts = [];
  for (let j = 0; j < 16; j += 2) {
    parts.push((a[i + j] * 256 + a[i + j + 1]).toString(16));
  }
  let best = -1,
    n = 1;
  for (let j = 0; j < 8; ) {
    if (parts[j] !== "0") {
      j++;
      continue;
    }
    let k = j;
    while (k < 8 && parts[k] === "0") {
      k++;
    }
    if (k - j > n) {
      best = j;
      n = k - j;
    }
    j = k;
  }
  return best < 0
    ? parts.join(":")
    : parts.slice(0, best).join(":") + "::" + parts.slice(best + n).join(":");
}
function basicMulti(put) {
  const vals = new Map();
  return {
    add(k, v) {
      if (!vals.has(k)) {
        vals.set(k, []);
      }
      vals.get(k).push(v);
    },
    flush() {
      for (const [k, v] of vals) {
        put(k, v.length === 1 ? v[0] : v, -2);
      }
    },
  };
}
function nativeDns(a, d, kind, sp, dp, put, group, forced = null) {
  let start = 0,
    n = a.length;
  if (kind === "TCP") {
    if (n < 2) {
      return null;
    }
    n = d.getUint16(0) + 2;
    if (n > a.length) {
      return null;
    }
    start = 2;
  }
  if (n - start < 12) {
    return null;
  }
  const u16 = (i) => d.getUint16(i),
    u32 = (i) => d.getUint32(i),
    flags = u16(start + 2),
    counts = [u16(start + 4), u16(start + 6), u16(start + 8), u16(start + 10)];
  const protocol = forced
      ? forced.toUpperCase()
      : sp === 5353 || dp === 5353
        ? "MDNS"
        : sp === 5355 || dp === 5355
          ? "LLMNR"
          : "DNS",
    prefix = protocol.toLowerCase(),
    multi = basicMulti(put);
  let q = start + 12;
  const text = (i, l) => new TextDecoder().decode(a.subarray(i, i + l));
  function name(at, limit = n) {
    let i = at,
      end = null,
      parts = [],
      seen = new Set(),
      size = 0;
    while (i < (end === null ? limit : n)) {
      if (seen.has(i) || seen.size >= 128) {
        throw Error("name loop");
      }
      seen.add(i);
      const l = a[i++];
      if (!l) {
        return { name: parts.join("."), next: end ?? i };
      }
      if ((l & 192) === 192) {
        if (i >= (end === null ? limit : n)) {
          throw Error("pointer");
        }
        const ptr = ((l & 63) << 8) | a[i++],
          dest = start + ptr;
        if (dest >= i - 2 || dest < start + 12) {
          throw Error("pointer target");
        }
        end ??= i;
        i = dest;
        continue;
      }
      if (l > 63 || i + l > (end === null ? limit : n) || (size += l + 1) > 255) {
        throw Error("label");
      }
      parts.push(text(i, l));
      i += l;
    }
    throw Error("truncated name");
  }
  group(protocol);
  put("dns", true);
  if (prefix !== "dns") {
    put(prefix, true);
  }
  put("dns.id", u16(start), start, 2);
  put("dns.flags", flags, start + 2, 2);
  for (const [k, b] of Object.entries({
    response: 15,
    authoritative: 10,
    truncated: 9,
    recdesired: 8,
    recavail: 7,
    authenticated: 5,
    checkdisable: 4,
  })) {
    put("dns.flags." + k, !!(flags & (1 << b)), start + 2, 2);
  }
  put("dns.flags.opcode", (flags >> 11) & 15);
  put("dns.flags.rcode", flags & 15);
  for (const [i, k] of ["queries", "answers", "auth_rr", "add_rr"].entries()) {
    put("dns.count." + k, counts[i]);
  }
  const names = [];
  let total = 0;
  try {
    for (let sec = 0; sec < 4; sec++) {
      for (let i = 0; i < counts[sec]; i++) {
        if (++total > 256) {
          put("dns.decode_limited", true);
          throw Error("record limit");
        }
        const base =
            "dns." + ["questions", "answers", "authority", "additional"][sec] + "[" + i + "].",
          at = q,
          x = name(q);
        q = x.next;
        if (q + 4 > n) {
          throw Error("record header");
        }
        const typ = u16(q),
          cls = u16(q + 2);
        put(base + "name", x.name, at, q - at);
        put(base + "type", typ, q, 2);
        put(base + "class", protocol === "MDNS" ? cls & 32767 : cls, q + 2, 2);
        if (!sec) {
          names.push(x.name);
          multi.add("dns.qry.name", x.name);
          multi.add("dns.qry.type", typ);
          multi.add("dns.qry.class", protocol === "MDNS" ? cls & 32767 : cls);
          if (protocol === "MDNS") {
            put(base + "unicast_response", !!(cls & 32768));
          }
          q += 4;
          continue;
        }
        if (q + 10 > n) {
          throw Error("RR header");
        }
        const ttl = u32(q + 4),
          len = u16(q + 8);
        put(base + "ttl", ttl, q + 4, 4);
        put(base + "length", len, q + 8, 2);
        multi.add("dns.resp.name", x.name);
        multi.add("dns.resp.type", typ);
        multi.add("dns.resp.ttl", ttl);
        multi.add("dns.resp.class", protocol === "MDNS" && typ !== 41 ? cls & 32767 : cls);
        if (protocol === "MDNS" && typ !== 41) {
          put(base + "cache_flush", !!(cls & 32768));
        }
        q += 10;
        const end = q + len;
        if (end > n) {
          throw Error("RR data");
        }
        const emit = (k, v, alias) => {
          put(base + k, v, q, len);
          if (alias) {
            multi.add(alias, v);
          }
        };
        const exactName = (at) => {
          const z = name(at, end);
          if (z.next !== end) {
            throw Error("RR name length");
          }
          return z.name;
        };
        if (typ === 1 && len === 4) {
          emit("address", basicIP4(a, q), "dns.a");
        } else if (typ === 28 && len === 16) {
          emit("address", basicIP6(a, q), "dns.aaaa");
        } else if ([2, 5, 12, 39].includes(typ)) {
          const k = { 2: "ns", 5: "cname", 12: "ptr.domain_name", 39: "dname" }[typ];
          emit("target", exactName(q), "dns." + k);
        } else if (typ === 15 && len >= 3) {
          emit("preference", u16(q), "dns.mx.preference");
          emit("exchange", exactName(q + 2), "dns.mx.mail_exchange");
        } else if (typ === 33 && len >= 7) {
          for (const [j, k] of ["priority", "weight", "port"].entries()) {
            emit(k, u16(q + 2 * j), "dns.srv." + k);
          }
          emit("target", exactName(q + 6), "dns.srv.target");
        } else if (typ === 16) {
          let o = q,
            j = 0;
          while (o < end) {
            const l = a[o++];
            if (o + l > end) {
              throw Error("TXT length");
            }
            const v = text(o, l);
            put(base + "text[" + j++ + "]", v, o, l);
            multi.add("dns.txt", v);
            o += l;
          }
        } else if (typ === 6) {
          const m = name(q, end),
            r = name(m.next, end);
          if (r.next + 20 !== end) {
            throw Error("SOA length");
          }
          emit("mname", m.name, "dns.soa.mname");
          emit("rname", r.name, "dns.soa.rname");
          for (const [j, k] of ["serial", "refresh", "retry", "expire", "minimum"].entries()) {
            emit(k, u32(r.next + 4 * j), "dns.soa." + k);
          }
        } else if (typ === 41) {
          emit("udp_size", cls);
          emit("extended_rcode", ttl >>> 24);
          emit("version", (ttl >>> 16) & 255);
          emit("do", !!(ttl & 32768));
          emit("raw", infraHex(a.subarray(q, end)));
        } else {
          emit("raw", infraHex(a.subarray(q, Math.min(end, q + 4096))));
        }
        q = end;
      }
    }
  } catch (e) {
    put("dns.decode_error", e.message);
  }
  multi.flush();
  return [protocol, (flags & 32768 ? "Response " : "Query ") + names.join(", ")];
}
function nativeDhcp6(a, d, put, group) {
  if (a.length < 4 || a[0] < 1 || a[0] > 36) {
    return null;
  }
  group("DHCPv6");
  put("dhcpv6", true);
  const multi = basicMulti(put),
    type = a[0];
  put("dhcpv6.msgtype", type, 0, 1);
  let start = 4;
  if (type === 12 || type === 13) {
    if (a.length < 34) {
      put("dhcpv6.truncated", true);
      return ["DHCPv6", "Truncated relay"];
    }
    start = 34;
    put("dhcpv6.hopcount", a[1]);
    put("dhcpv6.linkaddr", basicIP6(a, 2));
    put("dhcpv6.peeraddr", basicIP6(a, 18));
  } else {
    put("dhcpv6.xid", a[1] * 65536 + a[2] * 256 + a[3], 1, 3);
  }
  let count = 0;
  function opts(q, end, base, depth) {
    if (depth > 4) {
      throw Error("option nesting limit");
    }
    for (let i = 0; q < end; i++) {
      if (++count > 256 || q + 4 > end) {
        throw Error("option header or limit");
      }
      const k = d.getUint16(q),
        n = d.getUint16(q + 2),
        b = base + "[" + i + "].",
        o = q + 4,
        e = o + n;
      if (e > end) {
        throw Error("option length");
      }
      put(b + "type", k, q, 2);
      put(b + "length", n, q + 2, 2);
      multi.add("dhcpv6.option.type", k);
      if (k === 1 || k === 2) {
        const v = infraHex(a.subarray(o, e));
        put(b + "duid", v, o, n);
        multi.add(k === 1 ? "dhcpv6.client_id" : "dhcpv6.server_id", v);
      } else if ((k === 3 || k === 25) && n >= 12) {
        put(b + "iaid", d.getUint32(o));
        put(b + "t1", d.getUint32(o + 4));
        put(b + "t2", d.getUint32(o + 8));
        opts(o + 12, e, b + "options", depth + 1);
      } else if (k === 5 && n >= 24) {
        const v = basicIP6(a, o);
        put(b + "address", v);
        multi.add("dhcpv6.iaaddr.ip", v);
        put(b + "preferred_lifetime", d.getUint32(o + 16));
        put(b + "valid_lifetime", d.getUint32(o + 20));
        opts(o + 24, e, b + "options", depth + 1);
      } else if (k === 26 && n >= 25) {
        put(b + "preferred_lifetime", d.getUint32(o));
        put(b + "valid_lifetime", d.getUint32(o + 4));
        put(b + "prefix_length", a[o + 8]);
        put(b + "prefix", basicIP6(a, o + 9));
        opts(o + 25, e, b + "options", depth + 1);
      } else if (k === 23 && n % 16 === 0) {
        for (let j = o; j < e; j += 16) {
          const v = basicIP6(a, j);
          put(b + "addresses[" + (j - o) / 16 + "]", v);
          multi.add("dhcpv6.dns_server", v);
        }
      } else if (k === 6 && n % 2 === 0) {
        for (let j = o; j < e; j += 2) {
          put(b + "requested[" + (j - o) / 2 + "]", d.getUint16(j));
        }
      } else if (k === 13 && n >= 2) {
        put(b + "status_code", d.getUint16(o));
        multi.add("dhcpv6.status_code", d.getUint16(o));
        put(b + "message", new TextDecoder().decode(a.subarray(o + 2, e)));
      } else {
        put(b + "raw", infraHex(a.subarray(o, Math.min(e, o + 4096))));
      }
      q = e;
    }
  }
  try {
    opts(start, a.length, "dhcpv6.options", 0);
  } catch (e) {
    put("dhcpv6.decode_error", e.message);
  }
  multi.flush();
  return [
    "DHCPv6",
    {
      1: "Solicit",
      2: "Advertise",
      3: "Request",
      5: "Renew",
      6: "Rebind",
      7: "Reply",
      8: "Release",
      11: "Information-request",
      12: "Relay-forward",
      13: "Relay-reply",
    }[type] || "Message " + type,
  ];
}
function basicIcmp(a, d, p, end, pr, put, group) {
  const k = pr === 1 ? "icmp" : "icmpv6",
    type = a[p],
    u16 = (i) => d.getUint16(i);
  put(k + ".checksum", u16(p + 2), p + 2, 2);
  if (p + 8 > end) {
    return;
  }
  const ip6 = (i) => basicIP6(a, i);
  if (pr === 1) {
    if (type === 3 && a[p + 1] === 4) {
      put("icmp.mtu", u16(p + 6), p + 6, 2);
    }
    if ([3, 4, 5, 11, 12].includes(type) && p + 28 <= end && a[p + 8] >> 4 === 4) {
      put("icmp.embedded.ip.src", basicIP4(a, p + 20));
      put("icmp.embedded.ip.dst", basicIP4(a, p + 24));
      put("icmp.embedded.ip.proto", a[p + 17]);
      if (type === 5) {
        put("icmp.redir_gw", basicIP4(a, p + 4));
      }
    }
    return;
  }
  if (type === 2) {
    put("icmpv6.mtu", d.getUint32(p + 4));
  }
  if ([1, 2, 3, 4].includes(type) && p + 48 <= end && a[p + 8] >> 4 === 6) {
    put("icmpv6.embedded.ipv6.src", ip6(p + 16));
    put("icmpv6.embedded.ipv6.dst", ip6(p + 32));
  }
  let start = 0;
  if (type === 133) {
    start = p + 8;
  } else if (type === 134 && p + 16 <= end) {
    put("icmpv6.nd.ra.cur_hop_limit", a[p + 4]);
    put("icmpv6.nd.ra.flag.m", !!(a[p + 5] & 128));
    put("icmpv6.nd.ra.flag.o", !!(a[p + 5] & 64));
    put("icmpv6.nd.ra.router_lifetime", u16(p + 6));
    put("icmpv6.nd.ra.reachable_time", d.getUint32(p + 8));
    put("icmpv6.nd.ra.retrans_timer", d.getUint32(p + 12));
    start = p + 16;
  } else if ([135, 136].includes(type) && p + 24 <= end) {
    put(type === 135 ? "icmpv6.nd.ns.target_address" : "icmpv6.nd.na.target_address", ip6(p + 8));
    if (type === 136) {
      put("icmpv6.nd.na.flag.r", !!(a[p + 4] & 128));
      put("icmpv6.nd.na.flag.s", !!(a[p + 4] & 64));
      put("icmpv6.nd.na.flag.o", !!(a[p + 4] & 32));
    }
    start = p + 24;
  } else if (type === 137 && p + 40 <= end) {
    put("icmpv6.nd.redirect.target_address", ip6(p + 8));
    put("icmpv6.nd.redirect.destination_address", ip6(p + 24));
    start = p + 40;
  }
  if (start) {
    const types = [];
    for (let i = start, j = 0; i < end && j < 128; j++) {
      if (i + 2 > end || !a[i + 1] || i + a[i + 1] * 8 > end) {
        put("icmpv6.nd.truncated", true);
        break;
      }
      const t = a[i],
        len = a[i + 1] * 8,
        b = "icmpv6.nd.options[" + j + "].";
      types.push(t);
      put(b + "type", t, i, 1);
      put(b + "length", len, i + 1, 1);
      if ([1, 2].includes(t) && len === 8) {
        put(
          b + "link_layer_address",
          Array.from(a.subarray(i + 2, i + 8), (x) => hex2[x]).join(":")
        );
      } else if (t === 3 && len === 32) {
        put(b + "prefix_length", a[i + 2]);
        put(b + "flags", a[i + 3]);
        put(b + "valid_lifetime", d.getUint32(i + 4));
        put(b + "preferred_lifetime", d.getUint32(i + 8));
        put(b + "prefix", ip6(i + 16));
      } else if (t === 5 && len === 8) {
        put(b + "mtu", d.getUint32(i + 4));
      } else if (t === 25 && len >= 24 && (len - 8) % 16 === 0) {
        put(b + "lifetime", d.getUint32(i + 4));
        for (let x = i + 8; x < i + len; x += 16) {
          put(b + "dns[" + (x - i - 8) / 16 + "]", ip6(x));
        }
      } else {
        put(b + "raw", infraHex(a.subarray(i + 2, i + len)));
      }
      i += len;
    }
    if (types.length) {
      put("icmpv6.opt.type", types);
    }
  }
  if ([130, 131, 132, 143].includes(type)) {
    put("mld", true);
    if (type === 143) {
      put("mld.version", 2);
      const count = u16(p + 6),
        groups = [];
      put("mld.num_records", count);
      let o = p + 8;
      for (let i = 0; i < count && i < 256; i++) {
        if (o + 20 > end) {
          put("mld.truncated", true);
          break;
        }
        const ns = u16(o + 2),
          l = 20 + 16 * ns + 4 * a[o + 1];
        if (o + l > end) {
          put("mld.truncated", true);
          break;
        }
        const b = "mld.records[" + i + "].",
          v = ip6(o + 4);
        groups.push(v);
        put(b + "type", a[o]);
        put(b + "group", v);
        put(b + "num_sources", ns);
        for (let j = 0; j < Math.min(ns, 256); j++) {
          put(b + "sources[" + j + "]", ip6(o + 20 + 16 * j));
        }
        o += l;
      }
      put("mld.group", groups);
    } else if (p + 24 <= end) {
      put("mld.version", type === 130 && end - p >= 28 ? 2 : 1);
      put("mld.group", ip6(p + 8));
      put("mld.max_response_code", u16(p + 4));
      if (type === 130 && end - p >= 28) {
        const ns = u16(p + 26);
        put("mld.qrv", a[p + 24] & 7);
        put("mld.qqic", a[p + 25]);
        put("mld.num_sources", ns);
        if (p + 28 + 16 * ns > end) {
          put("mld.truncated", true);
        } else {
          for (let j = 0; j < Math.min(ns, 256); j++) {
            put("mld.sources[" + j + "]", ip6(p + 28 + 16 * j));
          }
        }
      }
    } else {
      put("mld.truncated", true);
    }
  }
}
Object.assign(BASE_FIELDS, {
  "syslog.sd.count": "RFC 5424 structured data element count",
  "syslog.sd.id": "Structured data ID",
  "syslog.sd.param.name": "Structured data parameter name",
  "syslog.sd.param.value": "Structured data parameter value (string)",
  "syslog.msg.utf8_bom": "UTF-8 BOM present in RFC 5424 message",
});
function nativeSyslog(a, put, forced = false) {
  const cap = Math.min(a.length, 16384),
    s = new TextDecoder().decode(a.subarray(0, cap)),
    pri = /^<([0-9]{1,3})>/.exec(s);
  if (!pri || +pri[1] > 191) {
    if (!forced) {
      return false;
    }
    const reason = pri
      ? "Syslog PRI outside 0..191"
      : s.startsWith("<")
        ? "Malformed Syslog PRI header"
        : "Missing Syslog PRI header";
    const text = s.replace(/\x00+$/, "");
    if (!text.trim() || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]/.test(text)) {
      put("syslog.decode_error", reason + "; payload is empty or not readable UTF-8 text");
      return false;
    }
    put("syslog", true);
    put("syslog.msg", text);
    put("syslog.msg.nonconformant", true);
    put("syslog.decode_error", reason + "; decoded as plain log text");
    if (a.length > cap) {
      put("syslog.truncated", true);
    }
    return true;
  }
  const v = +pri[1],
    body = s.slice(pri[0].length);
  put("syslog", true);
  put("syslog.facility", v >> 3);
  put("syslog.level", v & 7);
  put("syslog.priority", v);
  if (a.length > cap) {
    put("syslog.truncated", true);
  }
  const r = /^([1-9]\d{0,2}) (\S+) (\S+) (\S+) (\S+) (\S+) /.exec(body);
  if (r) {
    put("syslog.version", +r[1]);
    for (const [i, k] of ["timestamp", "hostname", "appname", "procid", "msgid"].entries()) {
      if (r[i + 2] !== "-") {
        put("syslog." + k, r[i + 2]);
      }
    }
    let i = r[0].length,
      start = i;
    const elements = [],
      warnings = [],
      seen = new Set();
    let params = 0;
    const name = () => {
      const at = i;
      while (i < body.length && /^[\x21-\x7e]$/.test(body[i]) && !/[=\]" ]/.test(body[i])) {
        i++;
      }
      const v = body.slice(at, i);
      if (!v || v.length > 32) {
        throw Error("Invalid SD-NAME");
      }
      return v;
    };
    try {
      if (body[i] === "-") {
        i++;
      } else if (body[i] === "[") {
        while (body[i] === "[") {
          if (elements.length >= 256) {
            throw Error("Structured data element limit");
          }
          i++;
          const id = name(),
            ps = [];
          if (seen.has(id)) {
            warnings.push("Duplicate SD-ID " + id);
          }
          seen.add(id);
          while (body[i] === " ") {
            i++;
            if (++params > 512) {
              throw Error("Structured data parameter limit");
            }
            const key = name();
            if (body.slice(i, i + 2) !== '="') {
              throw Error("Expected quoted SD-PARAM value");
            }
            i += 2;
            let value = "",
              closed = false;
            while (i < body.length) {
              const c = body[i++];
              if (c === '"') {
                closed = true;
                break;
              }
              if (c === "\\") {
                const next = body[i];
                if (next === '"' || next === "\\" || next === "]") {
                  value += next;
                  i++;
                } else {
                  value += "\\";
                  warnings.push("Invalid SD-PARAM escape");
                }
              } else {
                if (c === "]") {
                  throw Error("Unescaped ] in SD-PARAM");
                }
                value += c;
              }
            }
            if (!closed) {
              throw Error("Incomplete SD-PARAM value");
            }
            ps.push({ name: key, value });
          }
          if (body[i] !== "]") {
            throw Error("Incomplete or invalid SD-ELEMENT");
          }
          i++;
          elements.push({ id, params: ps });
        }
      } else {
        throw Error("Invalid structured data");
      }
      if (i < body.length && body[i] !== " ") {
        throw Error("Missing separator after structured data");
      }
    } catch (e) {
      put("syslog.decode_error", e.message);
      put("syslog.msg", body.slice(start));
      return true;
    }
    put("syslog.sd.count", elements.length);
    if (body[start] !== "-") {
      put("syslog.structured_data", body.slice(start, i));
    }
    const multi = basicMulti(put);
    for (const [j, el] of elements.entries()) {
      const base = "syslog.sd.elements[" + j + "].";
      put(base + "id", el.id);
      put(base + "param_count", el.params.length);
      multi.add("syslog.sd.id", el.id);
      for (const [k, param] of el.params.entries()) {
        const p = base + "params[" + k + "].";
        put(p + "name", param.name);
        put(p + "value", param.value);
        multi.add("syslog.sd.param.name", param.name);
        multi.add("syslog.sd.param.value", param.value);
      }
    }
    multi.flush();
    if (warnings.length) {
      put("syslog.decode_error", [...new Set(warnings)].join("; "));
    }
    let msg = body[i] === " " ? body.slice(i + 1) : body.slice(i);
    if (msg.charCodeAt(0) === 0xfeff) {
      put("syslog.msg.utf8_bom", true);
      msg = msg.slice(1);
    }
    put("syslog.msg", msg);
    return true;
  }
  const old = /^([A-Z][a-z]{2} [ 0-9][0-9] \d\d:\d\d:\d\d) (\S+) (.*)$/s.exec(body);
  if (old) {
    put("syslog.timestamp", old[1]);
    put("syslog.hostname", old[2]);
    put("syslog.msg", old[3]);
    const tag = /^([^:\s\[]+)(?:\[(\d+)\])?:\s*/.exec(old[3]);
    if (tag) {
      put("syslog.appname", tag[1]);
      if (tag[2]) {
        put("syslog.procid", tag[2]);
      }
    }
  } else {
    put("syslog.msg", body);
  }
  return true;
}
function nativeDhcp(a, d, put, group) {
  if (a.length < 240 || d.getUint32(236) !== 0x63825363 || ![1, 2].includes(a[0])) {
    return null;
  }
  const ip = (i) => basicIP4(a, i),
    multi = basicMulti(put);
  group("DHCPv4");
  put("dhcp", true);
  put("dhcp.type.bootp", a[0]);
  put("dhcp.hw.type", a[1]);
  put("dhcp.hw.len", a[2]);
  put("dhcp.hops", a[3]);
  put("dhcp.xid", d.getUint32(4), 4, 4);
  put("dhcp.id", d.getUint32(4), 4, 4);
  put("dhcp.secs", d.getUint16(8));
  put("dhcp.flags", d.getUint16(10));
  for (const [j, k] of ["client", "your", "server", "relay"].entries()) {
    const o = 12 + j * 4,
      v = ip(o);
    put("dhcp." + k + "_ip", v, o, 4);
    put("dhcp.ip." + k, v, o, 4);
  }
  if (a[1] === 1 && a[2] === 6) {
    put(
      "dhcp.client_mac",
      Array.from(a.subarray(28, 34), (x) => x.toString(16).padStart(2, "0")).join(":"),
      28,
      6
    );
  }
  let t = 0,
    overload = 0,
    index = 0;
  const aliases = {
    1: "subnet_mask",
    3: "router",
    6: "domain_name_server",
    12: "hostname",
    15: "domain_name",
    28: "broadcast_address",
    42: "ntp_server",
    50: "requested_ip_address",
    51: "ip_address_lease_time",
    53: "dhcp",
    54: "dhcp_server_id",
    55: "parameter_request_list",
    58: "renewal_time_value",
    59: "rebinding_time_value",
    60: "vendor_class_id",
    61: "client_id",
    66: "tftp_server_name",
    67: "bootfile_name",
  };
  function options(start, end, main) {
    for (let i = start; i < end; ) {
      const k = a[i++];
      if (k === 255) {
        break;
      }
      if (k === 0) {
        continue;
      }
      if (i >= end || index >= 256) {
        put("dhcp.options_truncated", true);
        break;
      }
      const n = a[i++];
      if (i + n > end) {
        put("dhcp.options_truncated", true);
        break;
      }
      const b = "dhcp.options[" + index++ + "].",
        key = aliases[k] ? "dhcp.option." + aliases[k] : null;
      put(b + "type", k, i - 2, 1);
      put(b + "length", n, i - 1, 1);
      multi.add("dhcp.option.type", k);
      let v;
      if ([1, 28, 50, 54].includes(k) && n === 4) {
        v = ip(i);
      } else if ([3, 6, 42].includes(k) && n > 0 && n % 4 === 0) {
        v = [];
        for (let j = 0; j < n; j += 4) {
          v.push(ip(i + j));
        }
      } else if ([51, 58, 59].includes(k) && n === 4) {
        v = d.getUint32(i);
      } else if (k === 53 && n === 1) {
        v = t = a[i];
      } else if ([12, 15, 60, 66, 67].includes(k)) {
        v = new TextDecoder().decode(a.subarray(i, i + n));
      } else if (k === 55) {
        v = Array.from(a.subarray(i, i + n));
      } else if (k === 52 && n === 1) {
        if (main) {
          overload = a[i];
        }
        v = a[i];
      } else {
        v = infraHex(a.subarray(i, i + n));
      }
      put(b + "value", v, i, n);
      if (
        key &&
        (![1, 3, 6, 28, 42, 50, 51, 53, 54, 58, 59].includes(k) ||
          !(
            ([1, 28, 50, 54, 51, 58, 59].includes(k) && n !== 4) ||
            ([3, 6, 42].includes(k) && (n === 0 || n % 4 !== 0)) ||
            (k === 53 && n !== 1)
          ))
      ) {
        for (const x of Array.isArray(v) ? v : [v]) {
          multi.add(key, x);
        }
      }
      if (k === 53 && n === 1) {
        put("dhcp.type", t, i, 1);
      }
      if (k === 54 && n === 4) {
        put("dhcp.server_id", v, i, n);
      }
      if (k === 50 && n === 4) {
        put("dhcp.requested_ip", v, i, n);
      }
      if (k === 51 && n === 4) {
        put("dhcp.lease_seconds", v, i, n);
      }
      i += n;
    }
  }
  options(240, a.length, true);
  if (overload & 1) {
    options(108, 236, false);
  }
  if (overload & 2) {
    options(44, 108, false);
  }
  multi.flush();
  return [
    "DHCP",
    ({
      1: "Discover",
      2: "Offer",
      3: "Request",
      4: "Decline",
      5: "ACK",
      6: "NAK",
      7: "Release",
      8: "Inform",
    }[t] || "Message") +
      " · XID " +
      d.getUint32(4).toString(16),
  ];
}
function nativeLldp(a, d, put, group) {
  group("LLDP");
  put("lldp", true);
  let end = false;
  for (let i = 0; i + 2 <= a.length; ) {
    const h = d.getUint16(i),
      k = h >> 9,
      n = h & 511;
    i += 2;
    if (i + n > a.length) {
      put("lldp.truncated", true);
      break;
    }
    if (k === 0) {
      end = n === 0;
      break;
    }
    if (k === 1 || k === 2) {
      if (n >= 1) {
        const b = k === 1 ? "lldp.chassis" : "lldp.port";
        put(b + ".subtype", a[i], i, 1);
        put(k === 1 ? "lldp.chassis_id" : "lldp.port_id", infraHex(a.subarray(i, i + n)), i, n);
        put(
          b + ".id",
          ((k === 1 && a[i] === 4) || (k === 2 && a[i] === 3)) && n === 7
            ? Array.from(a.subarray(i + 1, i + n), (x) => hex2[x]).join(":")
            : new TextDecoder().decode(a.subarray(i + 1, i + n)),
          i + 1,
          n - 1
        );
      }
    }
    if (k === 3 && n === 2) {
      put("lldp.ttl", d.getUint16(i), i, 2);
    }
    if (k >= 4 && k <= 6) {
      put(
        ["lldp.port_description", "lldp.system_name", "lldp.system_description"][k - 4],
        new TextDecoder().decode(a.subarray(i, i + n)),
        i,
        n
      );
    }
    if (k === 7 && n === 4) {
      put("lldp.system_capabilities", d.getUint16(i), i, 2);
      put("lldp.enabled_capabilities", d.getUint16(i + 2), i + 2, 2);
    }
    if (k === 8 && n >= 2) {
      const l = a[i],
        family = a[i + 1];
      if (l >= 1 && l + 1 <= n) {
        if (family === 1 && l === 5) {
          put("lldp.management_address.ipv4", basicIP4(a, i + 2));
        } else if (family === 2 && l === 17) {
          put("lldp.management_address.ipv6", basicIP6(a, i + 2));
        } else {
          put("lldp.management_address.raw", infraHex(a.subarray(i + 2, i + 1 + l)));
        }
      }
    }
    i += n;
  }
  if (!end) {
    put("lldp.truncated", true);
  }
  return ["LLDP", "Link layer discovery"];
}
// RC19: bounded industrial dissectors. Unknown fields remain raw; no MIB dependency.
for (const k of `stp stp.protocol stp.version stp.type stp.flags stp.flags.tc stp.flags.tca stp.root.hw stp.root.prio stp.root.cost stp.bridge.hw stp.bridge.prio stp.port stp.msg_age stp.max_age stp.hello stp.forward stp.mst.name stp.mst.revision stp.mst.digest stp.mst.cist_cost stp.truncated lacp lacp.version lacp.actor.system lacp.actor.key lacp.actor.port lacp.actor.state lacp.partner.system lacp.partner.key lacp.partner.port lacp.partner.state lacp.collector.max_delay lacp.truncated hsr hsr.path hsr.lsdu_size hsr.seq_nr hsr.encap_type prp prp.sequence_nr prp.lan_id prp.lsdu_size pn_mrp pn_mrp.version pn_mrp.tlv_type pn_mrp.sequence_id pn_mrp.domain_uuid pn_mrp.priority pn_mrp.ring_state pn_mrp.port_role pn_mrp.transition pn_mrp.timestamp pn_mrp.truncated pn_dcp pn_dcp.frame_id pn_dcp.service_id pn_dcp.service_type pn_dcp.xid pn_dcp.response_delay pn_dcp.data_length pn_dcp.option pn_dcp.suboption pn_dcp.name_of_station pn_dcp.ip pn_dcp.subnetmask pn_dcp.standard_gateway pn_dcp.truncated mbtcp mbtcp.trans_id mbtcp.prot_id mbtcp.len mbtcp.unit_id modbus modbus.func_code modbus.exception_code modbus.reference_num modbus.word_cnt modbus.bit_cnt modbus.byte_cnt modbus.regval_uint16 modbus.data modbus.role modbus.malformed snmp snmp.version snmp.community snmp.pdu_type snmp.request_id snmp.error_status snmp.error_index snmp.name snmp.value snmp.decode_error ptp.origin_timestamp.seconds ptp.origin_timestamp.nanoseconds ptp.requesting_clock ptp.requesting_port ptp.grandmaster_identity ptp.grandmaster_priority1 ptp.grandmaster_priority2 ptp.grandmaster_clock_class ptp.grandmaster_clock_accuracy ptp.grandmaster_clock_variance ptp.steps_removed ptp.time_source ptp.utc_offset`.split(
  " "
)) {
  BASE_FIELDS[k] ??= k;
}
for (const k of "hsr.sequence_nr hsr.netid hsr.laneid hsr.type prp.trailer.prp_sequence_nr prp.trailer.prp_lan prp.trailer.prp_size prp.trailer.prp1_suffix pn_mrp.prio pn_mrp.sa pn_mrp.type pn_mrp.length lacp.actor.system_priority lacp.actor.port_priority lacp.partner.system_priority lacp.partner.port_priority pn_mrp.source pn_mrp.interval pn_mrp.blocked modbus.coil_value snmp.decode_status".split(
  " "
)) {
  BASE_FIELDS[k] ??= k;
}
for (const role of ["actor", "partner"]) {
  for (const state of [
    "activity",
    "timeout",
    "aggregation",
    "synchronization",
    "collecting",
    "distributing",
    "defaulted",
    "expired",
  ]) {
    BASE_FIELDS["lacp." + role + ".state." + state] = "LACP " + role + " " + state;
  }
}
// RC67: passive Ethernet industrial protocol decoding. Never infer mapped I/O values.
const ECAT_COMMANDS = [
  "NOP",
  "APRD",
  "APWR",
  "APRW",
  "FPRD",
  "FPWR",
  "FPRW",
  "BRD",
  "BWR",
  "BRW",
  "LRD",
  "LWR",
  "LRW",
  "ARMW",
  "FRMW",
];
const PN_DCP_SERVICES = { 3: "Get", 4: "Set", 5: "Identify", 6: "Hello" };
const PN_DCP_TYPES = { 0: "Request", 1: "Response", 5: "Unsupported" };
const PN_RT_FIELDS = {
  pn_rt: "PROFINET real-time Ethernet",
  "pn_rt.frame_id": "Frame ID",
  "pn_rt.class": "Frame ID class",
  "pn_rt.cyclic": "Cyclic RT class 1/2",
  "pn_rt.cycle_counter": "Cycle counter (31.25 µs ticks, modulo 65536)",
  "pn_rt.data_status": "APDU DataStatus",
  "pn_rt.transfer_status": "APDU TransferStatus",
  "pn_rt.ds_primary": "Primary state bit",
  "pn_rt.ds_valid": "Process data valid",
  "pn_rt.ds_run": "Provider running",
  "pn_rt.ds_ok": "No problem indicated",
  "pn_rt.payload_length": "Raw cyclic data length including padding",
  "pn_rt.payload": "Raw cyclic data (hex)",
  "pn_rt.truncated": "Incomplete captured RT frame",
  "pn_rt.unsupported": "Frame class not decoded",
  "pn_rt.alarm": "Alarm FrameID (body not decoded)",
};
const ECAT_FIELDS = {
  ecat: "EtherCAT Ethernet frame",
  ethercat: "EtherCAT Ethernet frame (alias)",
  "ecat.length": "Declared EtherCAT datagram bytes",
  "ecat.type": "EtherCAT protocol type",
  "ecat.reserved": "Reserved header bit",
  "ecat.datagram_count": "Complete datagrams",
  "ecat.command": "Command code(s)",
  "ecat.command_name": "Command name(s)",
  "ecat.index": "Datagram index(es)",
  "ecat.address": "Raw 32-bit address(es)",
  "ecat.adp": "Address/position (unsigned wire value)",
  "ecat.ado": "Register offset(s)",
  "ecat.logical_address": "Logical address(es)",
  "ecat.wkc": "Working counter(s) (not expected WKC)",
  "ecat.wkc_zero": "At least one non-NOP datagram has zero WKC; may be outbound",
  "ecat.more": "More datagrams bit(s)",
  "ecat.circulating": "Circulating bit(s)",
  "ecat.irq": "IRQ value(s)",
  "ecat.data_length": "Datagram data length(s)",
  "ecat.truncated": "Declared bytes missing",
  "ecat.malformed": "Invalid length or chaining",
  "ecat.unsupported": "Unsupported protocol type",
  "ecat.decode_limited": "Datagram limit reached",
};
Object.assign(BASE_FIELDS, PN_RT_FIELDS, ECAT_FIELDS, {
  "pn_dcp.service_name": "DCP service",
  "pn_dcp.service_type_name": "DCP operation type",
  "pn_dcp.vendor_id": "Vendor ID",
  "pn_dcp.device_id": "Device ID",
  "pn_dcp.device_role": "Device role bitmask",
  "pn_dcp.type_of_station": "Device type string",
  "pn_dcp.mac": "Advertised MAC",
  "pn_dcp.block_error": "Set response block error",
  "pn_dcp.block_qualifier": "Set block qualifier",
  "pn_dcp.block_info": "Response block information",
  "pn_dcp.block_count": "Number of complete options/blocks",
  "pn_dcp.malformed": "Invalid DCP block structure",
  "pn_dcp.decode_limited": "DCP block limit reached",
});
for (const k of [
  "command",
  "command_name",
  "index",
  "address",
  "adp",
  "ado",
  "logical_address",
  "data_length",
  "data",
  "wkc",
  "more",
  "circulating",
  "irq",
  "reserved",
  "position_signed",
]) {
  BASE_FIELDS["ecat.datagrams[0]." + k] = "EtherCAT datagram " + k;
}
for (const k of [
  "option",
  "suboption",
  "length",
  "data",
  "block_info",
  "block_qualifier",
  "name_of_station",
  "type_of_station",
  "mac",
  "ip",
  "subnetmask",
  "standard_gateway",
  "vendor_id",
  "device_id",
  "device_role",
  "response_option",
  "response_suboption",
  "block_error",
]) {
  BASE_FIELDS["pn_dcp.blocks[0]." + k] = "DCP block " + k;
}
function nativeEthercat(a, d, put, group) {
  group("EtherCAT");
  put("ecat", true);
  put("ethercat", true);
  if (a.length < 2) {
    put("ecat.truncated", true);
    return ["EtherCAT", "Truncated header"];
  }
  const h = d.getUint16(0, true),
    len = h & 2047,
    type = h >>> 12,
    end = Math.min(a.length, 2 + len);
  put("ecat.length", len, 0, 2);
  put("ecat.type", type, 0, 2);
  put("ecat.reserved", !!(h & 2048), 0, 2);
  if (2 + len > a.length) {
    put("ecat.truncated", true);
  }
  if (type !== 1) {
    put("ecat.unsupported", true);
    return ["EtherCAT", "Protocol type " + type];
  }
  const multi = basicMulti(put),
    names = [];
  let o = 2,
    count = 0,
    zero = false,
    malformed = false,
    limited = false,
    more = true;
  while (o < end && more) {
    if (count >= 170) {
      limited = true;
      break;
    }
    if (o + 12 > end) {
      if (2 + len <= a.length) {
        malformed = true;
      }
      break;
    }
    const cmd = a[o],
      idx = a[o + 1],
      addr = d.getUint32(o + 2, true),
      flags = d.getUint16(o + 6, true),
      size = flags & 2047,
      next = o + 12 + size;
    if (next > end) {
      if (next > 2 + len) {
        malformed = true;
      }
      break;
    }
    const wkc = d.getUint16(o + 10 + size, true),
      name = ECAT_COMMANDS[cmd] || "Unknown " + cmd,
      b = "ecat.datagrams[" + count + "].";
    group("EtherCAT datagram " + (count + 1) + " · " + name);
    const add = (k, v, at, l, alias = true) => {
      put(b + k, v, at, l);
      if (alias) {
        multi.add("ecat." + k, v);
      }
    };
    add("command", cmd, o, 1);
    add("command_name", name, o, 1);
    add("index", idx, o + 1, 1);
    add("address", addr, o + 2, 4);
    if ([10, 11, 12].includes(cmd)) {
      add("logical_address", addr, o + 2, 4);
    } else if ((cmd >= 1 && cmd <= 9) || cmd === 13 || cmd === 14) {
      add("adp", d.getUint16(o + 2, true), o + 2, 2);
      add("ado", d.getUint16(o + 4, true), o + 4, 2);
      if ([1, 2, 3, 13].includes(cmd)) {
        add("position_signed", d.getInt16(o + 2, true), o + 2, 2, false);
      }
    }
    add("data_length", size, o + 6, 2);
    add("reserved", (flags >>> 11) & 7, o + 6, 2, false);
    add("circulating", !!(flags & 0x4000), o + 6, 2);
    more = !!(flags & 0x8000);
    add("more", more, o + 6, 2);
    add("irq", d.getUint16(o + 8, true), o + 8, 2);
    if (size) {
      add("data", infraHex(a.subarray(o + 10, o + 10 + size)), o + 10, size, false);
    }
    add("wkc", wkc, o + 10 + size, 2);
    if (cmd !== 0 && wkc === 0) {
      zero = true;
    }
    if (names.length < 4) {
      names.push(name + " WKC=" + wkc);
    }
    o = next;
    count++;
  }
  group("EtherCAT summary");
  put("ecat.datagram_count", count);
  if (count) {
    put("ecat.wkc_zero", zero);
  }
  if (limited) {
    put("ecat.decode_limited", true);
  }
  if (malformed || (!limited && 2 + len <= a.length && (o !== end || more))) {
    put("ecat.malformed", true);
  }
  multi.flush();
  return [
    "EtherCAT",
    count +
      " datagram" +
      (count === 1 ? "" : "s") +
      (names.length ? " · " + names.join(", ") + (count > 4 ? " …" : "") : ""),
  ];
}
function nativePnDcp(a, d, put, group) {
  const n = a.length;
  group("PROFINET DCP");
  put("pn_dcp", true);
  put("pn_dcp.frame_id", d.getUint16(0), 0, 2);
  if (n < 12) {
    put("pn_dcp.truncated", true);
    return ["PN-DCP", "Truncated DCP header"];
  }
  const service = a[2],
    type = a[3],
    declared = 12 + d.getUint16(10),
    end = Math.min(n, declared),
    multi = basicMulti(put),
    response = type === 1,
    set = service === 4 && type === 0,
    hello = service === 6 && type === 0,
    serviceName = PN_DCP_SERVICES[service] || "Service " + service,
    typeName = PN_DCP_TYPES[type] || "Type " + type;
  put("pn_dcp.service_id", service, 2, 1);
  put("pn_dcp.service_name", serviceName, 2, 1);
  put("pn_dcp.service_type", type, 3, 1);
  put("pn_dcp.service_type_name", typeName, 3, 1);
  put("pn_dcp.xid", d.getUint32(4), 4, 4);
  put("pn_dcp.response_delay", d.getUint16(8), 8, 2);
  put("pn_dcp.data_length", declared - 12, 10, 2);
  if (n < declared) {
    put("pn_dcp.truncated", true);
  }
  let o = 12,
    count = 0,
    bad = false;
  while (o < end && count < 256) {
    const get = service === 3 && type === 0,
      b = "pn_dcp.blocks[" + count + "].";
    if (o + (get ? 2 : 4) > end) {
      bad = true;
      break;
    }
    const opt = a[o],
      sub = a[o + 1],
      add = (k, v, at, l, alias = true) => {
        put(b + k, v, at, l);
        if (alias) {
          multi.add("pn_dcp." + k, v);
        }
      };
    if (get) {
      group("DCP option " + (count + 1));
      add("option", opt, o, 1);
      add("suboption", sub, o + 1, 1);
      o += 2;
      count++;
      continue;
    }
    const l = d.getUint16(o + 2),
      v = o + 4,
      stop = v + l,
      next = stop + (l & 1);
    if (next > end) {
      bad = true;
      break;
    }
    group("DCP block " + (count + 1) + " · " + opt + "/" + sub);
    add("option", opt, o, 1);
    add("suboption", sub, o + 1, 1);
    add("length", l, o + 2, 2, false);
    if (l) {
      add("data", infraHex(a.subarray(v, stop)), v, l, false);
    }
    // Control response has an option, suboption and one-byte result, not BlockInfo.
    if (response && opt === 5 && sub === 4) {
      if (l === 3) {
        add("response_option", a[v], v, 1, false);
        add("response_suboption", a[v + 1], v + 1, 1, false);
        add("block_error", a[v + 2], v + 2, 1);
      } else {
        bad = true;
      }
    } else {
      const hasInfo = (response || hello) && opt !== 5,
        hasQualifier = set,
        skip = hasInfo || hasQualifier ? 2 : 0,
        x = v + skip,
        sz = l - skip;
      if (sz < 0) {
        bad = true;
      } else {
        if (hasInfo) {
          add("block_info", d.getUint16(v), v, 2);
        }
        if (hasQualifier) {
          add("block_qualifier", d.getUint16(v), v, 2);
        }
        if (opt === 2 && sub === 2 && (hasInfo || hasQualifier || (service === 5 && type === 0))) {
          add("name_of_station", new TextDecoder().decode(a.subarray(x, stop)), x, sz);
        }
        if (opt === 2 && sub === 1 && hasInfo) {
          add("type_of_station", new TextDecoder().decode(a.subarray(x, stop)), x, sz);
        }
        if (opt === 1 && sub === 1 && hasInfo && sz === 6) {
          add("mac", industrialMac(a, x), x, 6);
        }
        if (opt === 1 && sub === 2 && (hasInfo || hasQualifier) && sz === 12) {
          for (const [j, k] of ["ip", "subnetmask", "standard_gateway"].entries()) {
            add(k, basicIP4(a, x + j * 4), x + j * 4, 4);
          }
        }
        if (opt === 2 && sub === 3 && hasInfo && sz === 4) {
          add("vendor_id", d.getUint16(x), x, 2);
          add("device_id", d.getUint16(x + 2), x + 2, 2);
        }
        if (opt === 2 && sub === 4 && hasInfo && sz >= 1) {
          add("device_role", a[x], x, 1);
        }
      }
    }
    count++;
    o = next;
  }
  group("DCP summary");
  put("pn_dcp.block_count", count);
  if (count === 256 && o < end) {
    put("pn_dcp.decode_limited", true);
  }
  if (bad && declared <= n) {
    put("pn_dcp.malformed", true);
  }
  multi.flush();
  return [
    "PN-DCP",
    "DCP " + serviceName + " " + typeName + " · XID 0x" + d.getUint32(4).toString(16),
  ];
}
function nativePnRt(a, d, put, group, complete) {
  group("PROFINET RT");
  put("pn_rt", true);
  if (a.length < 2) {
    put("pn_rt.truncated", true);
    return ["PN-RT", "Truncated FrameID"];
  }
  const id = d.getUint16(0),
    cyclic = id >= 0x8000 && id <= 0xfbff,
    kind =
      id >= 0xfefc && id <= 0xfeff
        ? "DCP"
        : cyclic
          ? id < 0xc000
            ? "RT class 2"
            : "RT class 1"
          : id === 0xfc01 || id === 0xfe01
            ? "Alarm"
            : "Other";
  put("pn_rt.frame_id", id, 0, 2);
  put("pn_rt.class", kind, 0, 2);
  if (kind === "DCP") {
    return nativePnDcp(a, d, put, group);
  }
  if (!cyclic) {
    if (kind === "Alarm") {
      put("pn_rt.alarm", true);
    }
    put("pn_rt.unsupported", true);
    return ["PN-RT", kind + " · FrameID 0x" + id.toString(16)];
  }
  put("pn_rt.cyclic", true);
  if (!complete || a.length < 6) {
    put("pn_rt.truncated", true);
    return ["PN-RT", "Truncated cyclic frame · 0x" + id.toString(16)];
  }
  // Capture assumed without FCS or external trailer; padding is part of the raw region.
  const o = a.length - 4,
    c = d.getUint16(o),
    s = a[o + 2],
    t = a[o + 3];
  put("pn_rt.payload_length", o - 2);
  if (o > 2 && o - 2 <= 2048) {
    put("pn_rt.payload", infraHex(a.subarray(2, o)), 2, o - 2);
  }
  group("PROFINET APDU status");
  put("pn_rt.cycle_counter", c, o, 2);
  put("pn_rt.data_status", s, o + 2, 1);
  put("pn_rt.transfer_status", t, o + 3, 1);
  for (const [k, b] of [
    ["ds_primary", 1],
    ["ds_valid", 4],
    ["ds_run", 16],
    ["ds_ok", 32],
  ]) {
    put("pn_rt." + k, !!(s & b), o + 2, 1);
  }
  return [
    "PN-RT",
    "FrameID 0x" +
      id.toString(16) +
      " · Cycle " +
      c +
      " · " +
      (s & 4 ? "Valid" : "Invalid") +
      (t ? " · Transfer " + t : ""),
  ];
}

function industrialMac(a, o) {
  return Array.from(a.subarray(o, o + 6), (x) => hex2[x]).join(":");
}
function industrialL2(a, d, type, put, group) {
  const n = a.length,
    u16 = (o) => d.getUint16(o),
    u32 = (o) => d.getUint32(o),
    mac = (o) => industrialMac(a, o),
    hex = (o, l) => infraHex(a.subarray(o, o + l));
  if (
    type >= 7 &&
    type <= 1500 &&
    n >= 7 &&
    a[0] === 0x42 &&
    a[1] === 0x42 &&
    a[2] === 3 &&
    u16(3) === 0
  ) {
    const end = Math.min(n, type),
      p = 3;
    if (end < 7) {
      return null;
    }
    group("Spanning Tree");
    put("stp", true);
    put("stp.protocol", 0, p, 2);
    put("stp.version", a[p + 2], p + 2, 1);
    const t = a[p + 3];
    put("stp.type", t, p + 3, 1);
    if (t !== 128) {
      if (end < p + 35) {
        put("stp.truncated", true);
      } else {
        const flags = a[p + 4];
        put("stp.flags", flags, p + 4, 1);
        put("stp.flags.tc", !!(flags & 1));
        put("stp.flags.tca", !!(flags & 128));
        put("stp.root.prio", u16(p + 5), p + 5, 2);
        put("stp.root.hw", mac(p + 7), p + 7, 6);
        put("stp.root.cost", u32(p + 13), p + 13, 4);
        put("stp.bridge.prio", u16(p + 17), p + 17, 2);
        put("stp.bridge.hw", mac(p + 19), p + 19, 6);
        put("stp.port", u16(p + 25), p + 25, 2);
        for (const [k, o] of [
          ["msg_age", 27],
          ["max_age", 29],
          ["hello", 31],
          ["forward", 33],
        ]) {
          put("stp." + k, u16(p + o) / 256, p + o, 2);
        }
        if (a[p + 2] === 3) {
          if (end < p + 102 || u16(p + 36) < 64 || p + 38 + u16(p + 36) > end) {
            put("stp.truncated", true);
          } else {
            put(
              "stp.mst.name",
              new TextDecoder().decode(a.subarray(p + 39, p + 71)).replace(/\0.*$/s, "")
            );
            put("stp.mst.revision", u16(p + 71));
            put("stp.mst.digest", hex(p + 73, 16));
            put("stp.mst.cist_cost", u32(p + 89));
            for (let o = p + 102, i = 0; o + 16 <= p + 38 + u16(p + 36) && i < 64; o += 16, i++) {
              const b = "stp.mst.instances[" + i + "]";
              put(b + ".flags", a[o]);
              put(b + ".regional_root_priority", u16(o + 1));
              put(b + ".regional_root_mac", mac(o + 3));
              put(b + ".internal_cost", u32(o + 9));
              put(b + ".bridge_priority", a[o + 13]);
              put(b + ".port_priority", a[o + 14]);
              put(b + ".remaining_hops", a[o + 15]);
            }
          }
        }
      }
    }
    return ["STP", ({ 0: "STP", 2: "RSTP", 3: "MSTP" }[a[p + 2]] || "STP") + " BPDU " + t];
  }
  if (type === 0x8809 && n >= 2 && a[0] === 1) {
    group("LACP");
    put("lacp", true);
    put("lacp.version", a[1], 1, 1);
    for (let o = 2; o + 2 <= n; ) {
      const t = a[o],
        l = a[o + 1];
      if (t === 0) {
        break;
      }
      if (l < 2 || o + l > n) {
        put("lacp.truncated", true);
        break;
      }
      if ((t === 1 || t === 2) && l === 20) {
        const k = "lacp." + (t === 1 ? "actor" : "partner");
        put(k + ".system_priority", u16(o + 2));
        put(k + ".system", mac(o + 4));
        put(k + ".key", u16(o + 10));
        put(k + ".port_priority", u16(o + 12));
        put(k + ".port", u16(o + 14));
        put(k + ".state", a[o + 16]);
        for (const [i, s] of [
          "activity",
          "timeout",
          "aggregation",
          "synchronization",
          "collecting",
          "distributing",
          "defaulted",
          "expired",
        ].entries()) {
          put(k + ".state." + s, !!(a[o + 16] & (1 << i)));
        }
      } else if (t === 3 && l === 16) {
        put("lacp.collector.max_delay", u16(o + 2));
      }
      o += l;
    }
    return ["LACP", "Link aggregation control"];
  }
  if (type === 0x88e3 && n >= 2) {
    group("Media Redundancy Protocol");
    put("pn_mrp", true);
    put("pn_mrp.version", u16(0), 0, 2);
    const multi = basicMulti(put);
    for (let o = 2, i = 0; o + 2 <= n && i < 256; i++) {
      const t = a[o],
        l = a[o + 1],
        b = "pn_mrp.tlvs[" + i + "]",
        v = o + 2;
      if (t === 0) {
        break;
      }
      if (v + l > n) {
        put("pn_mrp.truncated", true);
        break;
      }
      put(b + ".type", t);
      put(b + ".length", l);
      multi.add("pn_mrp.tlv_type", t);
      multi.add("pn_mrp.type", t);
      multi.add("pn_mrp.length", l);
      put(b + ".data", hex(v, l));
      if (t === 1 && l >= 18) {
        put("pn_mrp.sequence_id", u16(v));
        put("pn_mrp.domain_uuid", hex(v + 2, 16));
      }
      if (t === 2 && l >= 18) {
        put("pn_mrp.priority", u16(v));
        put("pn_mrp.prio", u16(v));
        put("pn_mrp.source", mac(v + 2));
        put("pn_mrp.sa", mac(v + 2));
        put("pn_mrp.port_role", u16(v + 8));
        put("pn_mrp.ring_state", u16(v + 10));
        put("pn_mrp.transition", u16(v + 12));
        put("pn_mrp.timestamp", u32(v + 14));
      }
      if (t === 3 && l >= 10) {
        put("pn_mrp.priority", u16(v));
        put("pn_mrp.prio", u16(v));
        put("pn_mrp.source", mac(v + 2));
        put("pn_mrp.sa", mac(v + 2));
        put("pn_mrp.interval", u16(v + 8));
      }
      if ((t === 4 || t === 5) && l >= 10) {
        put("pn_mrp.source", mac(v));
        put("pn_mrp.sa", mac(v));
        put("pn_mrp.port_role", u16(v + 6));
        put("pn_mrp.interval", u16(v + 8));
        if (l >= 12) {
          put("pn_mrp.blocked", u16(v + 10));
        }
      }
      o = v + l; /* TLV length includes any padding; skip no extra bytes */
    }
    multi.flush();
    return ["MRP", "Media redundancy control"];
  }
  return null;
}
