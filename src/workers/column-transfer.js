// Transfer column blocks rather than one decoded object per packet across the worker boundary.
function exportColumns(store, transfer) {
  return [...store.columns].map(([key, c]) => {
    for (const x of c.chunks) {
      if (x) {
        transfer.push(x.data.buffer);
        if (x.valid) {
          transfer.push(x.valid.buffer);
        }
      }
    }
    return {
      key,
      kind: c.kind,
      chunks: c.chunks,
      extra: c.extra,
      values: c.values,
    };
  });
}
function importColumns(blocks) {
  return blocks.map((b) => {
    const c = new PacketColumn(b.kind);
    c.chunks = b.chunks;
    c.extra = b.extra;
    if (b.values) {
      c.values = b.values;
    }
    return [b.key, c];
  });
}
// Bulk append worker columns, remapping dictionary codes once per distinct value.
function appendColumnBlocks(store, blocks, start, count) {
  for (const [key, src] of blocks) {
    const dst = store.ensure(key, undefined, src.kind);
    if (dst.kind !== src.kind) {
      for (let i = 0; i < count; i++) {
        const v = src.get(i);
        if (v !== undefined) {
          dst.set(start + i, v);
        }
      }
      continue;
    }
    let remap = null;
    if (src.values) {
      remap = new Uint32Array(src.values.length);
      for (let i = 1; i < src.values.length; i++) {
        const v = src.values[i],
          k = src.kind === "pair" ? JSON.stringify(v) : v;
        let code = dst.dict.get(k);
        if (code === undefined) {
          code = dst.values.length;
          dst.values.push(src.kind === "pair" ? Object.freeze(v.slice()) : v);
          dst.dict.set(k, code);
        }
        remap[i] = code;
      }
    }
    for (let i = 0; i < count; ) {
      const source = src.chunk(i, false),
        offset = i & CS_MASK,
        target = (start + i) & CS_MASK,
        n = Math.min(count - i, CS_SIZE - offset, CS_SIZE - target);
      if (source) {
        const dest = dst.chunk(start + i, true),
          data = source.data.subarray(offset, offset + n);
        if (remap) {
          for (let j = 0; j < n; j++) {
            const v = data[j];
            dest.data[target + j] = v === 4294967295 ? v : remap[v];
          }
        } else {
          dest.data.set(data, target);
        }
        if (source.valid) {
          dest.valid.set(source.valid.subarray(offset, offset + n), target);
        }
      }
      i += n;
    }
    for (const [i, v] of src.extra) {
      if (i < count) {
        dst.extra.set(start + i, v);
      }
    }
  }
}
const UDP_DEFAULT_NATIVE_PORTS = [
  443, 53, 67, 68, 123, 161, 162, 319, 320, 546, 547, 5353, 5355, 17224, 17225, 30490, 30500, 30501,
];
const UDP_NATIVE_PORTS = new Set(UDP_DEFAULT_NATIVE_PORTS);
function decodeColumnBatch(buf, meta, pluginDecode = null) {
  const stores = newPacketStores(),
    fields = stores.fields,
    headers = stores.meta,
    d = new DataView(buf),
    bytes = new Uint8Array(buf);
  let fast = null;
  const ips = new Map(),
    macs = new Map(),
    infos = new Map();
  const intern = (map, k, make) => {
    let v = map.get(k);
    if (v === undefined) {
      v = make();
      if (map.size < 8192) {
        map.set(k, v);
      }
    }
    return v;
  };
  const ip = (o) =>
    intern(
      ips,
      d.getUint32(o),
      () => `${bytes[o]}.${bytes[o + 1]}.${bytes[o + 2]}.${bytes[o + 3]}`
    );
  const mac = (o) =>
    intern(macs, d.getUint32(o) * 65536 + d.getUint16(o + 4), () =>
      Array.from(bytes.subarray(o, o + 6), (x) => hex2[x]).join(":")
    );
  for (let i = 0; i < meta.length; i++) {
    const m = meta[i],
      o = m.off,
      n = m.cap;
    if (
      m.link === 1 &&
      n >= 42 &&
      o >= 0 &&
      o + n <= buf.byteLength &&
      d.getUint16(o + 12) === 2048 &&
      bytes[o + 14] === 69 &&
      bytes[o + 23] === 17 &&
      !(d.getUint16(o + 20) & 0x3fff)
    ) {
      const total = d.getUint16(o + 16),
        sp = d.getUint16(o + 34),
        dp = d.getUint16(o + 36),
        ul = d.getUint16(o + 38);
      if (
        total >= 28 &&
        !(
          m.cap === m.len &&
          d.getUint16(o + n - 2) === 0x88fb &&
          (d.getUint16(o + n - 4) & 4095) === n - 14 &&
          [10, 11].includes(d.getUint16(o + n - 4) >>> 12)
        ) &&
        !UDP_NATIVE_PORTS.has(sp) &&
        !UDP_NATIVE_PORTS.has(dp)
      ) {
        const src = ip(o + 26),
          dst = ip(o + 30);
        let end = Math.min(n, 14 + total);
        if (ul >= 8) {
          end = Math.min(end, 34 + ul);
        } else if (ul !== 0) {
          end = 42;
        }
        const len = end - 42,
          info = intern(infos, sp + ":" + dp + ":" + len, () => `${sp} → ${dp}  Len=${len}`);
        fast ??= [
          fields.ensure("frame", true),
          fields.ensure("frame.len", 0),
          fields.ensure("frame.cap_len", 0),
          fields.ensure("frame.time_epoch", 0),
          fields.ensure("eth", true),
          fields.ensure("eth.dst", ""),
          fields.ensure("eth.src", ""),
          fields.ensure("eth.type", 0),
          fields.ensure("ip", true),
          fields.ensure("ip.src", ""),
          fields.ensure("ip.dst", ""),
          fields.ensure("ip.addr", []),
          fields.ensure("ip.proto", 0),
          fields.ensure("ip.ttl", 0),
          fields.ensure("ip.len", 0),
          fields.ensure("ip.id", 0),
          fields.ensure("ip.flags.mf", true),
          fields.ensure("ip.frag_offset", 0),
          fields.ensure("udp", true),
          fields.ensure("udp.srcport", 0),
          fields.ensure("udp.dstport", 0),
          fields.ensure("udp.port", []),
          fields.ensure("udp.length", 0),
          fields.ensure("data", true),
          fields.ensure("data.len", 0),
          headers.ensure("src", ""),
          headers.ensure("dst", ""),
          headers.ensure("proto", ""),
          headers.ensure("info", ""),
          headers.ensure("payload", 0),
          headers.ensure("payloadEnd", 0),
          headers.ensure("sp", 0),
          headers.ensure("dp", 0),
          fields.ensure("eth.addr", []),
          fields.ensure("eth.src.oui", 0),
          fields.ensure("eth.dst.oui", 0),
          fields.ensure("eth.dst.ig", true),
          fields.ensure("eth.dst.lg", true),
          fields.ensure("ip.version", 0),
          fields.ensure("ip.hdr_len", 0),
          fields.ensure("ip.dsfield", 0),
          fields.ensure("ip.dsfield.dscp", 0),
          fields.ensure("ip.dsfield.ecn", 0),
          fields.ensure("ip.flags", 0),
          fields.ensure("ip.flags.df", true),
          fields.ensure("ip.flags.rb", true),
          fields.ensure("ip.checksum", 0),
          fields.ensure("ip.checksum.status", 0),
          fields.ensure("udp.checksum", 0),
          fields.ensure("udp.checksum.status", 0),
          fields.ensure("udp.length.bad", true),
          fields.ensure("frame.protocols", ""),
          fields.ensure("frame.link_type", 0),
        ];
        fast[0].set(i, true);
        fast[1].set(i, m.len);
        fast[2].set(i, n);
        fast[3].set(i, m.ts);
        fast[4].set(i, true);
        const dstMac = mac(o),
          srcMac = mac(o + 6);
        fast[5].set(i, dstMac);
        fast[6].set(i, srcMac);
        fast[7].set(i, 2048);
        fast[8].set(i, true);
        fast[9].set(i, src);
        fast[10].set(i, dst);
        fast[11].set(i, [src, dst]);
        fast[12].set(i, 17);
        fast[13].set(i, bytes[o + 22]);
        fast[14].set(i, total);
        fast[15].set(i, d.getUint16(o + 18));
        fast[16].set(i, false);
        fast[17].set(i, 0);
        fast[18].set(i, true);
        fast[19].set(i, sp);
        fast[20].set(i, dp);
        fast[21].set(i, [sp, dp]);
        fast[22].set(i, ul);
        if (len > 0) {
          fast[23].set(i, true);
        }
        if (len > 0) {
          fast[24].set(i, len);
        }
        fast[25].set(i, src);
        fast[26].set(i, dst);
        fast[27].set(i, "UDP");
        fast[28].set(i, info);
        fast[29].set(i, 42);
        fast[30].set(i, end);
        fast[31].set(i, sp);
        fast[32].set(i, dp);
        fast[33].set(i, [srcMac, dstMac]);
        fast[34].set(i, d.getUint32(o + 6) >>> 8);
        fast[35].set(i, d.getUint32(o) >>> 8);
        fast[36].set(i, !!(bytes[o] & 1));
        fast[37].set(i, !!(bytes[o] & 2));
        fast[38].set(i, 4);
        fast[39].set(i, 20);
        fast[40].set(i, bytes[o + 15]);
        fast[41].set(i, bytes[o + 15] >>> 2);
        fast[42].set(i, bytes[o + 15] & 3);
        fast[43].set(i, d.getUint16(o + 20) >>> 13);
        fast[44].set(i, !!(bytes[o + 20] & 0x40));
        fast[45].set(i, !!(bytes[o + 20] & 0x80));
        fast[46].set(i, d.getUint16(o + 24));
        fast[47].set(i, 2);
        fast[48].set(i, d.getUint16(o + 40));
        fast[49].set(i, d.getUint16(o + 40) === 0 ? 3 : 2);
        if (ul < 8 || (ul > Math.min(n, 14 + total) - 34 && m.cap === m.len)) {
          fast[50].set(i, true);
        }
        fast[51].set(i, len > 0 ? "eth:ip:udp:data" : "eth:ip:udp");
        fast[52].set(i, 1);
        if (pluginDecode) {
          pluginDecode(fields, i, m, sp, dp, src, dst, o + 42, Math.max(0, len));
        }
        continue;
      }
    }
    const { f, groups, ...rest } = decode(buf, m);
    for (const [k, v] of Object.entries(f)) {
      fields.ensure(k, v).set(i, v);
    }
    for (const [k, v] of Object.entries(rest)) {
      headers.ensure(k, v).set(i, v);
    }
    if (pluginDecode && f.udp && !ipFragmentMeta({ f, ...rest })) {
      pluginDecode(
        fields,
        i,
        m,
        rest.sp,
        rest.dp,
        rest.src,
        rest.dst,
        m.off + rest.payload,
        Math.max(0, rest.payloadEnd - rest.payload)
      );
    }
  }
  const transfer = [],
    result = {
      fields: exportColumns(fields, transfer),
      headers: exportColumns(headers, transfer),
    };
  return { result, transfer };
}

function* decodeBatches(iter) {
  let a = [],
    start = 0;
  try {
    for (const m of iter) {
      if (a.length && (a.length >= 4096 || m.off + m.cap - start > 8 * 1024 * 1024)) {
        yield a;
        a = [];
      }
      if (!a.length) {
        start = m.off;
      }
      a.push(m);
    }
  } catch (e) {
    if (a.length) {
      yield a;
    }
    throw e;
  }
  if (a.length) {
    yield a;
  }
}

Object.assign(BASE_FIELDS, {
  "udp.reassembly.status": "UDP application fragment reconstruction status",
  "udp.reassembly.message_id": "UDP application fragment message identifier",
  "udp.reassembly.reassembled_in": "UDP application message completion frame",
});
Object.assign(BASE_FIELDS, {
  "reassembly.message": "Reconstructed message ID (all source frames)",
  "reassembly.protocol": "Reconstructed message protocol",
  "reassembly.complete": "Message completed on this frame",
  "reassembly.tcp.stream": "Unified TCP stream ID",
  "reassembly.udp.stream": "Unified UDP stream ID",
  "reassembly.tcp.status": "TCP reconstruction warning",
  "tcp.reassembled.count": "Completed TCP PDUs",
  "tcp.reassembled.length": "PDU length",
  "tcp.reassembled.segments": "PDU TCP segments",
  "tcp.reassembled.frames": "PDU contributing original frames",
  "pdu.reassembly.lua_error": "Lua PDU decoder error",
  "reassembled.reassembly.lua_error": "Lua datagram decoder error",
});
for (const [k, v] of Object.entries(BASE_FIELDS)) {
  if (
    /^(tcp|udp|dns|opcua|someip|mqtt|http|tls|trdp|mbtcp|modbus|tpkt|cotp|s7comm|http2|data)(\.|$)/.test(
      k
    ) &&
    !k.startsWith("tcp.reassembled.")
  ) {
    BASE_FIELDS["pdu." + k] =
      (k === "trdp" || k.startsWith("trdp.") ? "Application PDU: " : "TCP PDU: ") + v;
  }
}
