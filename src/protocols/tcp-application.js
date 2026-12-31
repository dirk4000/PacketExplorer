// Reassembled TCP application messages. Never bridge missing bytes.
function pduProtocol(sp, dp) {
  const r = decodeAsRoutes ? decodeAsRule("tcp", sp, dp) : null;
  if (r) {
    return r.protocol === "LLMNR"
      ? "DNS"
      : ["DNS", "OPC UA", "MODBUS", "S7COMM", "MQTT", "SOME/IP", "HTTP", "HTTP2", "TLS"].includes(
            r.protocol
          )
        ? r.protocol
        : "";
  }
  const ports = [sp, dp];
  for (const [port, name] of [
    [102, "S7COMM"],
    [502, "MODBUS"],
    [53, "DNS"],
    [5355, "DNS"],
    [4840, "OPC UA"],
    [1883, "MQTT"],
    [30490, "SOME/IP"],
    [30500, "SOME/IP"],
    [30501, "SOME/IP"],
    [443, "TLS"],
    [80, "HTTP"],
    [8080, "HTTP"],
  ]) {
    if (ports.includes(port)) {
      return name;
    }
  }
  return "";
}
function httpChunkEnd(a, at, start) {
  let p = start,
    lines = 0;
  const max = 32 * 1024 * 1024;
  function line() {
    let e = p;
    while (e + 1 < a.length && e - p <= 8192) {
      if (a[e] === 13 && a[e + 1] === 10) {
        const s = new TextDecoder().decode(a.subarray(p, e));
        p = e + 2;
        return s;
      }
      e++;
    }
    return e - p > 8192 ? false : null;
  }
  while (++lines <= 100000) {
    const s = line();
    if (s === null) {
      return 0;
    }
    if (s === false || !/^\s*[0-9a-fA-F]+(?:;[^\r\n]*)?\s*$/.test(s)) {
      return -1;
    }
    const n = Number.parseInt(s, 16);
    if (!Number.isSafeInteger(n) || n > max || p - at + n > max) {
      return -2;
    }
    if (!n) {
      while (++lines <= 100000) {
        const t = line();
        if (t === null) {
          return 0;
        }
        if (t === false) {
          return -1;
        }
        if (t === "") {
          return p - at;
        }
        if (!/^[^:\s]+:/.test(t)) {
          return -1;
        }
      }
      return -2;
    }
    if (p + n + 2 > a.length) {
      return 0;
    }
    if (a[p + n] !== 13 || a[p + n + 1] !== 10) {
      return -1;
    }
    p += n + 2;
  }
  return -2;
}

function assembleSomeipTp(parts, limit = 4 * 1024 * 1024) {
  if (!parts.length) {
    return { status: "Incomplete" };
  }
  const sorted = parts.slice().sort((a, b) => a.offset - b.offset);
  let end = 0,
    final = 0,
    head = null;
  for (const p of sorted) {
    if (p.reserved || p.offset % 16 || p.data.length === 0 || (p.more && p.data.length % 16)) {
      return { status: "Invalid segment" };
    }
    if (p.offset < end) {
      return { status: "Overlap / reused identity" };
    }
    if (p.offset > end) {
      return { status: "Incomplete" };
    }
    if (!p.offset) {
      head = p.header;
    }
    if (end + p.data.length > limit) {
      return { status: "Size limit" };
    }
    end += p.data.length;
    if (!p.more) {
      final++;
      if (p !== sorted.at(-1)) {
        return { status: "Multiple messages / conflicting end" };
      }
    }
  }
  if (final !== 1 || !head) {
    return { status: "Incomplete" };
  }
  const a = new Uint8Array(16 + end);
  a.set(head);
  a[14] &= ~32;
  new DataView(a.buffer).setUint32(4, end + 8);
  for (const p of sorted) {
    a.set(p.data, 16 + p.offset);
  }
  return { status: "Complete", data: a };
}

Object.assign(BASE_FIELDS, {
  "tls.handshake.reassembled": "Complete plaintext TLS handshake",
  "tls.handshake.length": "TLS handshake body bytes",
  "tls.handshake.record_count": "Number of contributing TLS records",
  "tls.handshake.legacy_version": "Hello legacy version",
  "tls.handshake.selected_cipher": "Server selected cipher suite",
  "opcua.message.reassembled": "Complete OPC UA message (plaintext)",
  "opcua.message.request_id": "RequestId (assumed unencrypted)",
  "opcua.message.sequence_first": "First chunk SequenceNumber",
  "opcua.message.sequence_last": "Last chunk SequenceNumber",
  "opcua.message.chunks": "Number of contributing chunks",
  "opcua.message.service_id": "Numeric namespace-zero binary encoding NodeId",
  "opcua.message.security_assumption": "Observed SecurityPolicy or manual assumption",
});
const TLS_NAMES = {
  0: "Hello Request",
  1: "Client Hello",
  2: "Server Hello",
  4: "New Session Ticket",
  5: "End of Early Data",
  8: "Encrypted Extensions",
  11: "Certificate",
  12: "Server Key Exchange",
  13: "Certificate Request",
  14: "Server Hello Done",
  15: "Certificate Verify",
  16: "Client Key Exchange",
  20: "Finished",
  24: "Key Update",
};
const TLS_RECORD_NAMES = {
  20: "Change Cipher Spec",
  21: "Alert",
  22: "Handshake",
  23: "Application Data",
  24: "Heartbeat",
};
const TLS_CIPHERS = {
  0x1301: "TLS_AES_128_GCM_SHA256",
  0x1302: "TLS_AES_256_GCM_SHA384",
  0x1303: "TLS_CHACHA20_POLY1305_SHA256",
  0x1304: "TLS_AES_128_CCM_SHA256",
  0x1305: "TLS_AES_128_CCM_8_SHA256",
  0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
  0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
  0x009e: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
  0x009f: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
};
const TLS_HRR = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
const TLS_ALERTS = {
  0: "close_notify",
  10: "unexpected_message",
  20: "bad_record_mac",
  22: "record_overflow",
  40: "handshake_failure",
  42: "bad_certificate",
  43: "unsupported_certificate",
  44: "certificate_revoked",
  45: "certificate_expired",
  46: "certificate_unknown",
  47: "illegal_parameter",
  48: "unknown_ca",
  49: "access_denied",
  50: "decode_error",
  51: "decrypt_error",
  70: "protocol_version",
  71: "insufficient_security",
  80: "internal_error",
  86: "inappropriate_fallback",
  90: "user_canceled",
  109: "missing_extension",
  110: "unsupported_extension",
  112: "unrecognized_name",
  116: "certificate_required",
  120: "no_application_protocol",
};
const TLS_FIELDS = {
  "tls.record.content_type": "Record content type",
  "tls.record.content_name": "Record type name",
  "tls.record.length": "Record payload length",
  "tls.record.complete": "Complete record captured",
  "tls.record.version": "Record legacy version",
  "tls.alert.level": "Alert level (plaintext)",
  "tls.alert.description": "Alert description (plaintext)",
  "tls.alert.name": "Alert name (plaintext)",
  "tls.handshake.name": "Handshake message name",
  "tls.handshake.random": "Hello random (hex)",
  "tls.handshake.session_id": "Legacy session ID (hex)",
  "tls.handshake.cipher_suites": "Offered cipher suites",
  "tls.handshake.cipher_names": "Offered cipher names",
  "tls.handshake.selected_cipher": "Server cipher suite",
  "tls.handshake.selected_cipher_name": "Server cipher suite name",
  "tls.handshake.supported_versions": "Offered / selected versions",
  "tls.handshake.negotiated_version": "Server selected version",
  "tls.handshake.extensions_server_name": "Server name indication",
  "tls.handshake.alpn": "ALPN protocols",
  "tls.handshake.extensions": "Extension type IDs",
  "tls.handshake.supported_groups": "Named groups",
  "tls.handshake.signature_algorithms": "Signature schemes",
  "tls.handshake.key_share_group": "Key share group",
  "tls.handshake.hello_retry_request": "TLS 1.3 HelloRetryRequest",
  "tls.handshake.early_data": "Early data extension present",
  "tls.handshake.decode_error": "Handshake decode error",
  "tls.handshake.response_time": "Hello response time (seconds)",
  "tls.handshake.response_in": "Server Hello completion frame",
  "tls.handshake.response_to": "Client Hello completion frame",
  "tls.certificate.count": "Number of certificates",
  "tls.certificate.subject": "Certificate subject",
  "tls.certificate.issuer": "Certificate issuer",
  "tls.certificate.not_before": "Certificate notBefore (UTC text)",
  "tls.certificate.not_after": "Certificate notAfter (UTC text)",
  "tls.certificate.serial": "Certificate serial number (hex)",
  "tls.certificate.dns_name": "Certificate DNS SAN",
  "tls.certificate.decode_error": "Certificate DER parse warning",
  "tls.decrypted": "AEAD-authenticated decrypted TLS record or message",
  "tls.decrypted.content_type": "Inner content type",
  "tls.decrypted.length": "Plaintext bytes (without inner type/padding)",
  "tls.decrypted.epoch": "TLS key epoch",
  "tls.decrypted.sequence": "Record sequence in current key epoch",
  "tls.decryption.status": "TLS key log decryption status",
};
Object.assign(BASE_FIELDS, TLS_FIELDS);
const tlsHex = (a) => Array.from(a, (x) => x.toString(16).padStart(2, "0")).join("");
function tlsNameCipher(v) {
  return TLS_CIPHERS[v] ?? "0x" + v.toString(16).padStart(4, "0");
}
function tlsDerCertificate(a, put, base = 0) {
  const n = a.length;
  let nodes = 0;
  function tlv(p, end) {
    if (++nodes > 2048 || p + 2 > end) {
      throw Error("DER bounds/complexity");
    }
    const tag = a[p++];
    if ((tag & 31) === 31) {
      throw Error("High-tag DER unsupported");
    }
    let len = a[p++];
    if (len & 128) {
      const k = len & 127;
      if (k < 1 || k > 4 || p + k > end || a[p] === 0) {
        throw Error("Invalid DER length");
      }
      len = 0;
      for (let i = 0; i < k; i++) {
        len = len * 256 + a[p++];
      }
      if (len < 128) {
        throw Error("Noncanonical DER length");
      }
    }
    if (p + len > end) {
      throw Error("Truncated DER");
    }
    return { tag, p, e: p + len };
  }
  function children(x) {
    let p = x.p,
      arr = [];
    while (p < x.e) {
      const y = tlv(p, x.e);
      arr.push(y);
      p = y.e;
    }
    return arr;
  }
  const text = (x) => new TextDecoder().decode(a.subarray(x.p, x.e)).slice(0, 512);
  function oid(x) {
    return tlsHex(a.subarray(x.p, x.e));
  }
  function name(x) {
    const out = [];
    for (const set of children(x)) {
      for (const seq of children(set)) {
        const [o, v] = children(seq);
        if (o?.tag !== 6 || !v) {
          continue;
        }
        const k =
          {
            550403: "CN",
            550406: "C",
            550407: "L",
            550408: "ST",
            "55040a": "O",
            "55040b": "OU",
            "2a864886f70d010901": "email",
          }[oid(o)] ?? "OID " + oid(o);
        out.push(k + "=" + text(v));
      }
    }
    return out.join(", ").slice(0, 2048);
  }
  const emit = (k, v, x) => put(k, v, base + x.p, x.e - x.p);
  try {
    const root = tlv(0, n);
    if (root.tag !== 48 || root.e !== n) {
      throw Error("Invalid certificate sequence");
    }
    const t = children(root)[0];
    if (t?.tag !== 48) {
      throw Error("Missing TBSCertificate");
    }
    const c = children(t);
    let i = c[0]?.tag === 160 ? 1 : 0;
    const serial = c[i++];
    if (serial?.tag !== 2) {
      throw Error("Missing serial");
    }
    emit("serial", tlsHex(a.subarray(serial.p, Math.min(serial.e, serial.p + 64))), serial);
    i++;
    const issuer = c[i++],
      validity = c[i++],
      subject = c[i++];
    if (issuer?.tag !== 48 || validity?.tag !== 48 || subject?.tag !== 48) {
      throw Error("Invalid certificate fields");
    }
    emit("issuer", name(issuer), issuer);
    emit("subject", name(subject), subject);
    const [lo, hi] = children(validity);
    if (lo && hi) {
      emit("not_before", text(lo), lo);
      emit("not_after", text(hi), hi);
    }
    for (const ext of c.slice(i + 1).filter((x) => x.tag === 163)) {
      const seq = children(ext)[0];
      if (!seq) {
        continue;
      }
      for (const item of children(seq)) {
        const x = children(item);
        if (x[0]?.tag !== 6 || oid(x[0]) !== "551d11") {
          continue;
        }
        const val = x.at(-1);
        if (val.tag !== 4) {
          continue;
        }
        const gn = tlv(val.p, val.e);
        if (gn.tag !== 48 || gn.e !== val.e) {
          continue;
        }
        for (const g of children(gn)) {
          if (g.tag === 130) {
            emit("dns_name", text(g), g);
          }
        }
      }
    }
  } catch (e) {
    put("decode_error", e.message, -1, 0);
  }
}
function tlsHandshakeDecode(a, put = () => {}, group = () => {}, tls13 = false, base = 0) {
  const n = a.length;
  if (n < 4) {
    return null;
  }
  const t = a[0],
    d = new DataView(a.buffer, a.byteOffset, n),
    u16 = (o) => d.getUint16(o),
    u24 = (o) => a[o] * 65536 + u16(o + 1);
  if (u24(1) !== n - 4) {
    return null;
  }
  const fields = Object.create(null),
    events = [];
  const p = (k, v, o = -1, l = 0) => {
    fields[k] = v;
    events.push([k, v, o < 0 ? o : o + base, l]);
  };
  const hs = (k, v, o = -1, l = 0) => p("tls.handshake." + k, v, o, l);
  const ensure = (ok, msg = "Invalid TLS handshake bounds") => {
    if (!ok) {
      throw Error(msg);
    }
  };
  function extensions(start, end) {
    let q = start;
    ensure(q + 2 <= end);
    const stop = q + 2 + u16(q);
    q += 2;
    ensure(stop === end);
    const ext = [],
      names = [],
      alpn = [],
      vers = [],
      groups = [],
      sig = [],
      shares = [];
    while (q < stop) {
      ensure(q + 4 <= stop);
      const type = u16(q),
        l = u16(q + 2),
        e = q + 4 + l;
      q += 4;
      ensure(e <= stop);
      ensure(!ext.includes(type), "Duplicate TLS extension");
      ensure(ext.length < 256, "TLS extension limit");
      ext.push(type);
      if (type === 0 && l) {
        ensure(q + 2 <= e);
        let j = q + 2;
        ensure(j + u16(q) === e);
        while (j < e) {
          ensure(j + 3 <= e);
          const k = a[j],
            z = u16(j + 1);
          j += 3;
          ensure(j + z <= e && z > 0);
          if (k === 0) {
            const v = new TextDecoder().decode(a.subarray(j, j + z));
            names.push(v);
            hs("extensions_server_name", names.length === 1 ? v : names.slice(), j, z);
          }
          j += z;
        }
      }
      if (type === 16) {
        ensure(q + 2 <= e);
        let j = q + 2;
        ensure(j + u16(q) === e);
        while (j < e) {
          const z = a[j++];
          ensure(z > 0 && j + z <= e);
          alpn.push(new TextDecoder().decode(a.subarray(j, j + z)));
          j += z;
        }
        ensure(alpn.length > 0);
        hs("alpn", alpn.length === 1 ? alpn[0] : alpn, q, l);
      }
      if (type === 43) {
        if (t === 1) {
          ensure(l >= 3 && a[q] === l - 1 && a[q] % 2 === 0);
          for (let j = q + 1; j < e; j += 2) {
            vers.push(u16(j));
          }
        } else {
          ensure(l === 2);
          vers.push(u16(q));
          hs("negotiated_version", vers[0], q, 2);
        }
        hs("supported_versions", vers.length === 1 ? vers[0] : vers, q, l);
      }
      if (type === 10 || type === 13) {
        ensure(l >= 4 && u16(q) === l - 2 && l % 2 === 0);
        const list = type === 10 ? groups : sig;
        for (let j = q + 2; j < e; j += 2) {
          list.push(u16(j));
        }
        hs(type === 10 ? "supported_groups" : "signature_algorithms", list, q, l);
      }
      if (type === 51) {
        if (t === 2) {
          ensure(l >= 2);
          shares.push(u16(q));
          if (l !== 2) {
            ensure(l >= 4 && u16(q + 2) === l - 4);
          }
        } else if (t === 1) {
          ensure(l >= 2 && u16(q) === l - 2);
          let j = q + 2;
          while (j < e) {
            ensure(j + 4 <= e);
            shares.push(u16(j));
            const z = u16(j + 2);
            j += 4;
            ensure(z > 0 && j + z <= e);
            j += z;
          }
        }
        if (shares.length) {
          hs("key_share_group", shares.length === 1 ? shares[0] : shares, q, l);
        }
      }
      if (type === 42) {
        hs("early_data", true, q, l);
      }
      q = e;
    }
    hs("extensions", ext, start, end - start);
  }
  p("tls", true);
  hs("type", t, 0, 1);
  hs("name", TLS_NAMES[t] ?? "Unknown handshake");
  hs("length", n - 4, 1, 3);
  try {
    if (t === 1 || t === 2) {
      ensure(n >= 39);
      const legacy = u16(4);
      ensure(legacy >>> 8 === 3, "Invalid hello legacy version");
      hs("legacy_version", legacy, 4, 2);
      const random = tlsHex(a.subarray(6, 38));
      hs("random", random, 6, 32);
      if (t === 2 && random === TLS_HRR) {
        hs("hello_retry_request", true, 6, 32);
      }
      let q = 38;
      const sid = a[q++];
      ensure(sid <= 32 && q + sid <= n);
      hs("session_id", tlsHex(a.subarray(q, q + sid)), q, sid);
      q += sid;
      if (t === 1) {
        ensure(q + 2 <= n);
        const k = u16(q);
        q += 2;
        ensure(k >= 2 && k % 2 === 0 && q + k <= n);
        const suites = [];
        for (let j = q; j < q + k; j += 2) {
          suites.push(u16(j));
        }
        hs("cipher_suites", suites, q, k);
        hs("cipher_names", suites.map(tlsNameCipher), q, k);
        q += k;
        ensure(q < n);
        const c = a[q++];
        ensure(c > 0 && q + c <= n);
        q += c;
      } else {
        ensure(q + 3 <= n);
        const c = u16(q);
        hs("selected_cipher", c, q, 2);
        hs("selected_cipher_name", tlsNameCipher(c), q, 2);
        q += 3;
      }
      if (q < n) {
        extensions(q, n);
      }
      if (t === 2 && fields["tls.handshake.negotiated_version"] === undefined) {
        hs("negotiated_version", legacy, 4, 2);
      }
    } else if (t === 8 && tls13) {
      extensions(4, n);
    } else if (t === 11) {
      let q = 4;
      if (tls13) {
        ensure(q < n);
        const ctx = a[q++];
        ensure(q + ctx <= n);
        q += ctx;
      }
      ensure(q + 3 <= n);
      const list = u24(q);
      q += 3;
      ensure(q + list === n);
      let count = 0;
      const agg = {};
      while (q < n) {
        ensure(count < 32 && q + 3 <= n, "Certificate chain limit or malformed");
        const z = u24(q);
        q += 3;
        ensure(z > 0 && q + z <= n);
        const i = count++;
        tlsDerCertificate(
          a.subarray(q, q + z),
          (k, v, o, l) => {
            p("tls.certificates[" + i + "]." + k, v, o, l);
            if (k === "decode_error") {
              p("tls.certificate.decode_error", v);
              return;
            }
            const old = agg[k];
            agg[k] = old === undefined ? v : Array.isArray(old) ? [...old, v] : [old, v];
            p(
              "tls.certificate." + k,
              agg[k],
              old === undefined ? o : -1,
              old === undefined ? l : 0
            );
          },
          q
        );
        q += z;
        if (tls13) {
          ensure(q + 2 <= n);
          const x = u16(q);
          q += 2;
          ensure(q + x <= n);
          q += x;
        }
      }
      p("tls.certificate.count", count);
    }
  } catch (e) {
    hs("decode_error", e.message);
  }
  group("TLS " + (TLS_NAMES[t] ?? "Handshake"));
  for (const [k, v, o, l] of events) {
    put(k, v, o, l);
  }
  return fields;
}
function tlsHelloFields(a) {
  const f = tlsHandshakeDecode(a);
  if (!f || f["tls.handshake.decode_error"]) {
    return null;
  }
  return f;
}
function tlsHandshakeMessages(rows, cap = 4 * 1024 * 1024) {
  const out = [],
    notes = [];
  let pending = new Uint8Array(0),
    pieces = [],
    established = false,
    total = 0;
  for (const r of rows) {
    const a = r.data;
    if (a.length < 5 || a[0] !== 22) {
      if (pending.length) {
        notes.push("Incomplete TLS handshake before non-handshake record");
      }
      if (established && !pending.length && a[0] === 21 && a.length === 7) {
        const data = a.slice(5);
        out.push({
          kind: "TLS Alert",
          data,
          ids: r.ids,
          fields: {
            tls: true,
            "tls.alert.level": data[0],
            "tls.alert.description": data[1],
            "tls.alert.name": TLS_ALERTS[data[1]] ?? "Unknown alert",
          },
          info: "Plaintext " + (TLS_ALERTS[data[1]] ?? "alert"),
        });
      }
      break;
    }
    const data = a.subarray(5);
    if (!data.length) {
      continue;
    }
    if (pending.length + data.length > cap) {
      notes.push("TLS handshake size limit");
      break;
    }
    const joined = new Uint8Array(pending.length + data.length);
    joined.set(pending);
    joined.set(data, pending.length);
    pieces.push({ len: data.length, ids: r.ids });
    pending = joined;
    while (pending.length >= 4) {
      const type = pending[0],
        len = pending[1] * 65536 + pending[2] * 256 + pending[3] + 4;
      if (len > cap) {
        notes.push("TLS handshake size limit");
        return { out, notes };
      }
      if (!established && ![1, 2].includes(type)) {
        notes.push("No initial plaintext Hello in this direction");
        return { out, notes };
      }
      if (pending.length < len) {
        break;
      }
      const bytes = pending.slice(0, len),
        f = tlsHandshakeDecode(bytes);
      if (!established && (!f || f["tls.handshake.decode_error"])) {
        notes.push("Invalid plaintext Hello");
        return { out, notes };
      }
      established = true;
      const ids = new Set();
      let left = len,
        count = 0;
      while (left > 0 && pieces.length) {
        const q = pieces[0];
        for (const id of q.ids) {
          ids.add(id);
        }
        count++;
        const take = Math.min(left, q.len);
        q.len -= take;
        left -= take;
        if (!q.len) {
          pieces.shift();
        }
      }
      total += bytes.length;
      if (total > 16 * 1024 * 1024 || out.length >= 4096) {
        notes.push("TLS handshake output limit");
        return { out, notes };
      }
      out.push({
        data: bytes,
        ids: [...ids],
        fields: {
          ...f,
          tls: true,
          "tls.handshake.reassembled": true,
          "tls.handshake.record_count": count,
        },
      });
      pending = pending.slice(len);
    }
  }
  if (pending.length) {
    notes.push("Incomplete TLS handshake");
  }
  return { out, notes };
}
function nativeTLS(a, d, put, group, known = false) {
  if (a.length < 5 || a[0] < 20 || a[0] > 24 || a[1] !== 3 || a[2] > 4 || d.getUint16(3) > 18432) {
    return null;
  }
  const t = a[0],
    len = d.getUint16(3),
    end = 5 + len;
  if (!known && t !== 22) {
    return null;
  }
  group("TLS Record");
  put("tls", true);
  put("tls.record.content_type", t, 0, 1);
  put("tls.record.content_name", TLS_RECORD_NAMES[t]);
  put("tls.record.version", d.getUint16(1), 1, 2);
  put("tls.record.length", len, 3, 2);
  put("tls.record.complete", end <= a.length);
  // Only a fully validated Hello is exposed at packet level; arbitrary encrypted
  // handshake bytes and second fragments must not be interpreted as plaintext.
  let info = TLS_RECORD_NAMES[t];
  if (t === 22 && end <= a.length && len >= 4 && [1, 2].includes(a[5])) {
    const size = 4 + a[6] * 65536 + a[7] * 256 + a[8];
    if (size <= len) {
      const msg = a.subarray(5, 5 + size),
        f = tlsHelloFields(msg);
      if (f) {
        tlsHandshakeDecode(msg, put, group, false, 5);
        info = f["tls.handshake.name"];
      }
    }
  }
  return ["TLS", info];
}
// SSLKEYLOGFILE: accept TLS 1.2 master and TLS 1.3 traffic secrets. Do not retain source text.
function tlsSessionInfo(rows) {
  const out = new Map();
  for (const r of rows) {
    if (r.protocol !== "TLS" || !r.stream) {
      continue;
    }
    const key = "tcp:" + r.stream.id;
    let x = out.get(key);
    if (!x) {
      out.set(
        key,
        (x = {
          recordCount: 0,
          outerApplicationRecords: 0,
          authenticatedRecords: 0,
          plaintextBytes: 0,
          finishedDirections: new Set(),
          alerts: [],
          certificateSubject: null,
          certificateIssuer: null,
          selectedALPN: null,
        })
      );
    }
    const f = r.fields ?? {};
    if (r.kind === "TCP PDU") {
      x.recordCount++;
      if (f["tls.record.content_type"] === 23) {
        x.outerApplicationRecords++;
      }
    }
    if (r.kind === "TLS Plaintext") {
      x.authenticatedRecords++;
      x.plaintextBytes += r.length;
    }
    if (r.kind === "TLS Handshake") {
      if (f["tls.handshake.type"] === 20 && f["tls.decrypted"]) {
        x.finishedDirections.add(r.dir);
      }
      if (f["tls.handshake.type"] === 8 || f["tls.handshake.type"] === 2) {
        x.selectedALPN = f["tls.handshake.alpn"] ?? x.selectedALPN;
      }
      if (f["tls.certificate.subject"] && x.certificateSubject === null) {
        x.certificateSubject = f["tls.certificate.subject"];
        x.certificateIssuer = f["tls.certificate.issuer"] ?? null;
      }
    }
    if (f["tls.alert.name"] && x.alerts.length < 64) {
      x.alerts.push(f["tls.alert.name"]);
    }
  }
  for (const x of out.values()) {
    x.finishedDirections = x.finishedDirections.size;
  }
  return out;
}
function tlsKeyLogParse(text) {
  const keys = new Map();
  let skipped = 0;
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith("#")) {
      continue;
    }
    const m =
      /^(CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0)\s+([0-9a-f]{64})\s+([0-9a-f]{64}|[0-9a-f]{96})$/i.exec(
        s
      );
    if (!m || (m[1].toUpperCase() === "CLIENT_RANDOM" && m[3].length !== 96)) {
      skipped++;
      continue;
    }
    const id = m[1].toUpperCase() + ":" + m[2].toLowerCase(),
      secret = Uint8Array.from(m[3].match(/../g), (x) => parseInt(x, 16));
    const old = keys.get(id);
    if (old && tlsHex(old) !== tlsHex(secret)) {
      throw Error("Conflicting TLS secrets for one session");
    }
    if (keys.size >= 40000) {
      throw Error("TLS key log entry limit");
    }
    keys.set(id, secret);
  }
  return { keys, skipped };
}
async function tls13Keys(secret, cipher, subtle = globalThis.crypto?.subtle) {
  const size = cipher === 0x1301 ? 16 : cipher === 0x1302 ? 32 : 0,
    hash = cipher === 0x1301 ? "SHA-256" : "SHA-384",
    hashLen = cipher === 0x1301 ? 32 : 48;
  if (!size || secret.length !== hashLen || !subtle) {
    throw Error("Unsupported TLS 1.3 cipher, secret or Web Crypto context");
  }
  // HKDF-Expand-Label uses the supplied traffic secret directly as the PRK.
  const hmac = await subtle.importKey("raw", secret, { name: "HMAC", hash }, false, ["sign"]);
  async function expand(label, len) {
    const name = new TextEncoder().encode("tls13 " + label),
      info = new Uint8Array(5 + name.length);
    info[0] = len >>> 8;
    info[1] = len & 255;
    info[2] = name.length;
    info.set(name, 3);
    info[3 + name.length] = 0;
    info[4 + name.length] = 1;
    return new Uint8Array(await subtle.sign("HMAC", hmac, info)).slice(0, len);
  }
  const keyBytes = await expand("key", size),
    iv = await expand("iv", 12),
    key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  keyBytes.fill(0);
  return { key, iv };
}
function tls13Nonce(iv, seq) {
  const n = iv.slice();
  let v = BigInt(seq);
  for (let i = n.length - 1; i >= n.length - 8; i--) {
    n[i] ^= Number(v & 255n);
    v >>= 8n;
  }
  return n;
}
async function tls13DecryptDirection(
  rows,
  keys,
  random,
  cipher,
  role,
  cap = 16 * 1024 * 1024,
  subtle = globalThis.crypto?.subtle
) {
  const out = [],
    notes = [];
  let epoch = "handshake",
    seq = 0,
    ctx = null,
    total = 0,
    started = false,
    pending = new Uint8Array(0),
    pieces = [];
  const get = async (e) => {
    const label = role + (e === "handshake" ? "_HANDSHAKE_TRAFFIC_SECRET" : "_TRAFFIC_SECRET_0"),
      secret = keys.get(label + ":" + random);
    return secret ? tls13Keys(secret, cipher, subtle) : null;
  };
  try {
    ctx = await get(epoch);
    if (!ctx) {
      return { out, notes: ["No " + role + " handshake secret"] };
    }
    for (const r of rows) {
      const a = r.data;
      if (a[0] !== 23) {
        if (started && a[0] !== 20) {
          notes.push("Unexpected plaintext record after encryption");
          break;
        }
        continue;
      }
      started = true;
      if (out.length >= 20000 || seq >= 20000) {
        notes.push("TLS decryption record limit");
        break;
      }
      if (a.length < 22 || a[1] !== 3 || a[2] !== 3) {
        notes.push("Invalid TLS 1.3 ciphertext header");
        break;
      }
      let clear;
      try {
        clear = new Uint8Array(
          await subtle.decrypt(
            {
              name: "AES-GCM",
              iv: tls13Nonce(ctx.iv, seq),
              additionalData: a.subarray(0, 5),
              tagLength: 128,
            },
            ctx.key,
            a.subarray(5)
          )
        );
      } catch {
        notes.push(
          "TLS " +
            role +
            " " +
            epoch +
            " record " +
            seq +
            " authentication failed (wrong key, missing data or unsupported epoch)"
        );
        break;
      }
      let i = clear.length - 1;
      while (i >= 0 && clear[i] === 0) {
        i--;
      }
      if (i < 0 || ![21, 22, 23].includes(clear[i])) {
        notes.push("Invalid TLS inner content type");
        break;
      }
      const type = clear[i],
        data = clear.slice(0, i);
      total += data.length;
      if (total > cap) {
        notes.push("TLS plaintext storage limit");
        break;
      }
      const fields = {
        tls: true,
        "tls.decrypted": true,
        "tls.decrypted.content_type": type,
        "tls.decrypted.length": data.length,
        "tls.decrypted.epoch": epoch,
        "tls.decrypted.sequence": seq++,
      };
      if (type === 21 && data.length === 2) {
        fields["tls.alert.level"] = data[0];
        fields["tls.alert.description"] = data[1];
        fields["tls.alert.name"] = TLS_ALERTS[data[1]] ?? "Unknown alert";
      }
      out.push({
        kind: "TLS Plaintext",
        data,
        ids: r.ids,
        fields,
        info: "Authenticated " + TLS_RECORD_NAMES[type] + " · " + epoch,
      });
      if (type !== 22) {
        if (pending.length) {
          notes.push("Fragmented handshake interrupted");
          break;
        }
        continue;
      }
      if (pending.length + data.length > 4 * 1024 * 1024) {
        notes.push("TLS decrypted handshake size limit");
        break;
      }
      if (data.length) {
        const all = new Uint8Array(pending.length + data.length);
        all.set(pending);
        all.set(data, pending.length);
        pending = all;
        pieces.push({ len: data.length, ids: r.ids });
      }
      let transition = false,
        update = false;
      while (pending.length >= 4) {
        const len = 4 + pending[1] * 65536 + pending[2] * 256 + pending[3];
        if (len > 4 * 1024 * 1024) {
          notes.push("TLS handshake size limit");
          return { out, notes };
        }
        if (pending.length < len) {
          break;
        }
        const bytes = pending.slice(0, len),
          f = tlsHandshakeDecode(
            bytes,
            () => {},
            () => {},
            true
          );
        let left = len,
          count = 0;
        const ids = new Set();
        while (left > 0 && pieces.length) {
          const x = pieces[0],
            take = Math.min(left, x.len);
          left -= take;
          x.len -= take;
          count++;
          for (const id of x.ids) {
            ids.add(id);
          }
          if (x.len === 0) {
            pieces.shift();
          }
        }
        out.push({
          kind: "TLS Handshake",
          data: bytes,
          ids: [...ids],
          fields: {
            ...f,
            tls: true,
            "tls.decrypted": true,
            "tls.handshake.reassembled": true,
            "tls.handshake.record_count": count,
            "tls.decrypted.epoch": epoch,
          },
          info: "Authenticated " + (f?.["tls.handshake.name"] ?? "Handshake"),
        });
        pending = pending.slice(len);
        if (bytes[0] === 20 && epoch === "handshake") {
          transition = true;
        }
        if (bytes[0] === 24) {
          update = true;
        }
      }
      if (update) {
        notes.push("TLS KeyUpdate epoch unsupported; stopped");
        break;
      }
      if (transition) {
        if (pending.length) {
          notes.push("Incomplete handshake at epoch transition");
          break;
        }
        epoch = "application";
        seq = 0;
        ctx = await get(epoch);
        if (!ctx) {
          notes.push("No " + role + " application traffic secret");
          break;
        }
      }
    }
    if (pending.length) {
      notes.push("Incomplete decrypted TLS handshake");
    }
  } catch (e) {
    notes.push(e.message);
  }
  return { out, notes };
}

const TLS12_GCM = {
  0x009c: 16,
  0x009d: 32,
  0x009e: 16,
  0x009f: 32,
  0xc02b: 16,
  0xc02c: 32,
  0xc02f: 16,
  0xc030: 32,
};
async function tls12Keys(
  master,
  clientRandom,
  serverRandom,
  cipher,
  subtle = globalThis.crypto?.subtle
) {
  const size = TLS12_GCM[cipher];
  if (!size || master.length !== 48 || !subtle) {
    throw Error("Unsupported TLS 1.2 cipher, secret or Web Crypto context");
  }
  const hash = size === 16 ? "SHA-256" : "SHA-384",
    hmac = await subtle.importKey("raw", master, { name: "HMAC", hash }, false, ["sign"]);
  const bytes = (x) => Uint8Array.from(x.match(/../g), (v) => parseInt(v, 16)),
    cat = (...parts) => {
      const a = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
      let p = 0;
      for (const x of parts) {
        a.set(x, p);
        p += x.length;
      }
      return a;
    },
    sign = async (a) => new Uint8Array(await subtle.sign("HMAC", hmac, a));
  const seed = cat(
    new TextEncoder().encode("key expansion"),
    bytes(serverRandom),
    bytes(clientRandom)
  );
  let a = seed,
    block = new Uint8Array(0);
  while (block.length < 2 * size + 8) {
    a = await sign(a);
    block = cat(block, await sign(cat(a, seed)));
  }
  const c = await subtle.importKey("raw", block.subarray(0, size), "AES-GCM", false, ["decrypt"]),
    s = await subtle.importKey("raw", block.subarray(size, 2 * size), "AES-GCM", false, [
      "decrypt",
    ]),
    civ = block.slice(2 * size, 2 * size + 4),
    siv = block.slice(2 * size + 4, 2 * size + 8);
  block.fill(0);
  return { CLIENT: { key: c, iv: civ }, SERVER: { key: s, iv: siv } };
}
async function tls12DecryptDirection(
  rows,
  ctx,
  cap = 16 * 1024 * 1024,
  subtle = globalThis.crypto?.subtle
) {
  const out = [],
    notes = [];
  let active = false,
    seq = 0,
    total = 0,
    pending = new Uint8Array(0),
    pieces = [];
  for (const r of rows) {
    const a = r.data,
      type = a[0];
    if (!active) {
      if (type === 20 && a.length === 6 && a[5] === 1) {
        active = true;
      }
      continue;
    }
    if (type === 20) {
      notes.push("TLS 1.2 renegotiation/key change unsupported");
      break;
    }
    if (a.length < 29 || a[1] !== 3 || a[2] !== 3 || seq >= 20000 || out.length >= 20000) {
      notes.push("Invalid TLS 1.2 ciphertext or record limit");
      break;
    }
    const iv = new Uint8Array(12);
    iv.set(ctx.iv);
    iv.set(a.subarray(5, 13), 4);
    const aad = new Uint8Array(13),
      d = new DataView(aad.buffer);
    d.setBigUint64(0, BigInt(seq));
    aad.set(a.subarray(0, 3), 8);
    d.setUint16(11, a.length - 29);
    let data;
    try {
      data = new Uint8Array(
        await subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
          ctx.key,
          a.subarray(13)
        )
      );
    } catch {
      notes.push("TLS 1.2 record " + seq + " authentication failed (wrong key or missing data)");
      break;
    }
    total += data.length;
    if (total > cap) {
      notes.push("TLS plaintext storage limit");
      break;
    }
    const fields = {
      tls: true,
      "tls.decrypted": true,
      "tls.decrypted.content_type": type,
      "tls.decrypted.length": data.length,
      "tls.decrypted.epoch": "TLS 1.2 protected",
      "tls.decrypted.sequence": seq++,
    };
    if (type === 21 && data.length === 2) {
      fields["tls.alert.level"] = data[0];
      fields["tls.alert.description"] = data[1];
      fields["tls.alert.name"] = TLS_ALERTS[data[1]] ?? "Unknown alert";
    }
    out.push({
      kind: "TLS Plaintext",
      data,
      ids: r.ids,
      fields,
      info: "Authenticated " + (TLS_RECORD_NAMES[type] ?? "record") + " · TLS 1.2",
    });
    if (type !== 22) {
      if (pending.length) {
        notes.push("Fragmented handshake interrupted");
        break;
      }
      continue;
    }
    if (pending.length + data.length > 4 * 1024 * 1024) {
      notes.push("TLS decrypted handshake size limit");
      break;
    }
    if (data.length) {
      const all = new Uint8Array(pending.length + data.length);
      all.set(pending);
      all.set(data, pending.length);
      pending = all;
      pieces.push({ len: data.length, ids: r.ids });
    }
    while (pending.length >= 4) {
      const len = 4 + pending[1] * 65536 + pending[2] * 256 + pending[3];
      if (len > 4 * 1024 * 1024) {
        notes.push("TLS handshake size limit");
        return { out, notes };
      }
      if (pending.length < len) {
        break;
      }
      const bytes = pending.slice(0, len),
        f = tlsHandshakeDecode(bytes);
      let left = len,
        count = 0;
      const ids = new Set();
      while (left > 0 && pieces.length) {
        const x = pieces[0],
          take = Math.min(left, x.len);
        left -= take;
        x.len -= take;
        count++;
        for (const id of x.ids) {
          ids.add(id);
        }
        if (!x.len) {
          pieces.shift();
        }
      }
      out.push({
        kind: "TLS Handshake",
        data: bytes,
        ids: [...ids],
        fields: {
          ...f,
          tls: true,
          "tls.decrypted": true,
          "tls.handshake.reassembled": true,
          "tls.handshake.record_count": count,
          "tls.decrypted.epoch": "TLS 1.2 protected",
        },
        info: "Authenticated " + (f?.["tls.handshake.name"] ?? "Handshake"),
      });
      pending = pending.slice(len);
      if ([0, 1, 2].includes(bytes[0])) {
        notes.push("TLS 1.2 renegotiation unsupported; stopped");
        return { out, notes };
      }
    }
  }
  if (!active) {
    notes.push("No plaintext Change Cipher Spec in TLS 1.2 direction");
  }
  if (pending.length) {
    notes.push("Incomplete decrypted TLS handshake");
  }
  return { out, notes };
}
