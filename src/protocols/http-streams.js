// HTTP/1.1 duplex framing and cleartext WebSocket. No TLS decryption or extensions.
Object.assign(BASE_FIELDS, {
  "http.body.length": "Transfer-decoded HTTP body length",
  "http.body.chunked": "Chunked transfer coding removed",
  "http.body.content_encoding": "Remaining content encoding",
  "http.body.transfer_encoding": "Remaining transfer encoding",
  websocket: "Validated cleartext WebSocket message",
  "websocket.opcode": "WebSocket opcode",
  "websocket.length": "Unmasked message payload bytes",
  "websocket.fragments": "Contributing WebSocket frames",
  "websocket.masked": "Client mask present",
  "websocket.text": "UTF-8 message text (up to 4096 characters)",
  "igmp.records": "IGMPv3 group records with associated source lists",
});
function httpHeader(a, at) {
  let end = -1;
  for (let i = at; i < Math.min(a.length - 3, at + 65536); i++) {
    if (a[i] === 13 && a[i + 1] === 10 && a[i + 2] === 13 && a[i + 3] === 10) {
      end = i + 4;
      break;
    }
  }
  if (end < 0) {
    return null;
  }
  const lines = new TextDecoder().decode(a.subarray(at, end - 2)).split("\r\n"),
    line = lines.shift(),
    headers = Object.create(null);
  for (const l of lines) {
    if (!l) {
      continue;
    }
    const m = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)$/.exec(l);
    if (!m) {
      throw Error("Invalid HTTP header");
    }
    const k = m[1].toLowerCase();
    (headers[k] ??= []).push(m[2].trim());
  }
  const req = /^([A-Z]+) (\S+) HTTP\/1\.[01]$/.exec(line),
    res = /^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(line);
  if (!req && !res) {
    throw Error("Invalid HTTP start line");
  }
  return {
    end,
    line,
    headers,
    method: req?.[1],
    uri: req?.[2],
    status: res ? +res[1] : null,
  };
}
function httpTokens(h, k) {
  return (h.headers[k] || []).flatMap((v) => v.split(",").map((x) => x.trim().toLowerCase()));
}
function httpBody(a, at, h, method) {
  const noBody =
    h.status !== null &&
    (method === "HEAD" ||
      h.status < 200 ||
      h.status === 204 ||
      h.status === 304 ||
      (method === "CONNECT" && h.status >= 200 && h.status < 300));
  if (noBody) {
    return { end: h.end, body: new Uint8Array(0), chunked: false };
  }
  const te = httpTokens(h, "transfer-encoding"),
    cl = (h.headers["content-length"] || []).flatMap((v) => v.split(",").map((x) => x.trim()));
  if (te.length && cl.length) {
    throw Error("Conflicting HTTP length headers");
  }
  if (te.length) {
    if (te.at(-1) !== "chunked" || te.filter((x) => x === "chunked").length !== 1) {
      throw Error("Unsupported transfer encoding");
    }
    const n = httpChunkEnd(a, at, h.end);
    if (n <= 0) {
      throw Error(n === 0 ? "Incomplete chunked body" : "Invalid chunked body");
    }
    let p = h.end,
      parts = [],
      size = 0;
    while (true) {
      let e = p;
      while (!(a[e] === 13 && a[e + 1] === 10)) {
        e++;
      }
      const z = parseInt(new TextDecoder().decode(a.subarray(p, e)), 16);
      p = e + 2;
      if (!z) {
        break;
      }
      parts.push(a.subarray(p, p + z));
      size += z;
      p += z + 2;
    }
    const body = new Uint8Array(size);
    let o = 0;
    for (const part of parts) {
      body.set(part, o);
      o += part.length;
    }
    return { end: at + n, body, chunked: true };
  }
  if (cl.some((v) => !/^\d+$/.test(v) || !Number.isSafeInteger(+v) || +v !== +cl[0])) {
    throw Error("Invalid Content-Length");
  }
  if (!cl.length && h.status !== null) {
    throw Error("Close-delimited body unsupported");
  }
  const n = cl.length ? +cl[0] : 0;
  if (n > 32 * 1024 * 1024) {
    throw Error("HTTP body limit");
  }
  if (h.end + n > a.length) {
    throw Error("Incomplete HTTP body");
  }
  return { end: h.end + n, body: a.subarray(h.end, h.end + n), chunked: false };
}
function httpDirection(a, requests = null) {
  const rows = [],
    notes = [];
  let at = 0,
    q = 0;
  while (at < a.length && rows.length < 20000) {
    try {
      const h = httpHeader(a, at);
      if (!h) {
        throw Error("Incomplete HTTP header");
      }
      if ((requests === null) !== !!h.method) {
        throw Error("Unexpected HTTP direction");
      }
      const request = requests?.[q];
      if (requests !== null && !request) {
        throw Error("Response without observed request");
      }
      const b = httpBody(a, at, h, request?.method);
      rows.push({ ...h, ...b, at, request });
      at = b.end;
      const upgrade =
        h.method === "GET" &&
        httpTokens(h, "upgrade").includes("websocket") &&
        httpTokens(h, "connection").includes("upgrade");
      if (
        upgrade ||
        h.status === 101 ||
        (request?.method === "CONNECT" && h.status >= 200 && h.status < 300)
      ) {
        break;
      }
      if (h.status !== null && h.status >= 200) {
        q++;
      }
    } catch (e) {
      notes.push(e.message + " at " + at);
      break;
    }
  }
  if (rows.length === 20000 && at < a.length) {
    notes.push("HTTP message limit");
  }
  return { rows, at, notes };
}
// SHA-1 is required by RFC 6455 for the handshake token, not used as a security primitive.
function wsAccept(key) {
  const a = new TextEncoder().encode(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"),
    b = new Uint8Array(Math.ceil((a.length + 9) / 64) * 64);
  b.set(a);
  b[a.length] = 128;
  const d = new DataView(b.buffer);
  d.setUint32(b.length - 4, a.length * 8);
  const w = new Uint32Array(80),
    rot = (v, n) => (v << n) | (v >>> (32 - n));
  let h0 = 0x67452301,
    h1 = 0xefcdab89,
    h2 = 0x98badcfe,
    h3 = 0x10325476,
    h4 = 0xc3d2e1f0;
  for (let off = 0; off < b.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = d.getUint32(off + i * 4);
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rot(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    let x = h0,
      y = h1,
      z = h2,
      u = h3,
      v = h4;
    for (let i = 0; i < 80; i++) {
      const f =
          i < 20
            ? (y & z) | (~y & u)
            : i < 40
              ? y ^ z ^ u
              : i < 60
                ? (y & z) | (y & u) | (z & u)
                : y ^ z ^ u,
        k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6,
        t = (rot(x, 5) + f + v + k + w[i]) >>> 0;
      v = u;
      u = z;
      z = rot(y, 30);
      y = x;
      x = t;
    }
    h0 = (h0 + x) >>> 0;
    h1 = (h1 + y) >>> 0;
    h2 = (h2 + z) >>> 0;
    h3 = (h3 + u) >>> 0;
    h4 = (h4 + v) >>> 0;
  }
  const out = new Uint8Array(20),
    dv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((v, i) => dv.setUint32(i * 4, v));
  return btoa(String.fromCharCode(...out));
}
async function wsHandshake(req, res) {
  if (!req || !res || req.method !== "GET" || res.status !== 101) {
    return false;
  }
  const both = (h) =>
    httpTokens(h, "upgrade").includes("websocket") &&
    httpTokens(h, "connection").includes("upgrade");
  if (
    !both(req) ||
    !both(res) ||
    res.headers["sec-websocket-extensions"]?.length ||
    req.headers["sec-websocket-version"]?.join() !== "13"
  ) {
    return false;
  }
  const key = req.headers["sec-websocket-key"];
  if (key?.length !== 1 || res.headers["sec-websocket-accept"]?.length !== 1) {
    return false;
  }
  try {
    if (
      !/^[A-Za-z0-9+/]{22}==$/.test(key[0]) ||
      atob(key[0]).length !== 16 ||
      btoa(atob(key[0])) !== key[0]
    ) {
      return false;
    }
    return wsAccept(key[0]) === res.headers["sec-websocket-accept"][0];
  } catch {
    return false;
  }
}
function wsMessages(a, at, client, cap = 4 * 1024 * 1024) {
  const out = [],
    notes = [];
  let pending = null,
    total = 0;
  const fail = (t) => {
    notes.push(t + " at " + at);
    return { out, notes };
  };
  while (at < a.length) {
    const start = at;
    if (a.length - at < 2) {
      return fail("Incomplete WebSocket frame");
    }
    const b = a[at++],
      c = a[at++],
      fin = !!(b & 128),
      op = b & 15,
      masked = !!(c & 128);
    let n = c & 127;
    if (b & 112 || ![0, 1, 2, 8, 9, 10].includes(op) || masked !== client) {
      return fail("Invalid WebSocket flags / mask or unsupported extension");
    }
    if (n === 126 || n === 127) {
      const w = n === 126 ? 2 : 8;
      if (a.length - at < w) {
        return fail("Incomplete WebSocket length");
      }
      const d = new DataView(a.buffer, a.byteOffset + at, w),
        v = w === 2 ? BigInt(d.getUint16(0)) : d.getBigUint64(0);
      if (v > BigInt(cap) || v < BigInt(w === 2 ? 126 : 65536)) {
        return fail("Invalid WebSocket length / limit");
      }
      n = Number(v);
      at += w;
    }
    if (n > cap || (op >= 8 && (!fin || n > 125)) || (op === 8 && n === 1)) {
      return fail("Invalid WebSocket control frame / limit");
    }
    const key = at;
    at += masked ? 4 : 0;
    if (at + n > a.length) {
      return fail("Incomplete WebSocket payload");
    }
    const data = a.slice(at, at + n);
    if (masked) {
      for (let i = 0; i < n; i++) {
        data[i] ^= a[key + (i & 3)];
      }
    }
    at += n;
    const range = [start, at];
    let msg;
    if (op >= 8) {
      msg = { op, parts: [data], ranges: [range], size: n };
    } else if (op === 0) {
      if (!pending) {
        return fail("Unexpected continuation");
      }
      pending.parts.push(data);
      pending.ranges.push(range);
      pending.size += n;
      if (pending.size > cap || pending.parts.length > 4096) {
        return fail("WebSocket message limit");
      }
      if (fin) {
        msg = pending;
        pending = null;
      }
    } else {
      if (pending) {
        return fail("Interleaved data messages");
      }
      const x = { op, parts: [data], ranges: [range], size: n };
      if (fin) {
        msg = x;
      } else {
        pending = x;
      }
    }
    if (msg) {
      total += msg.size;
      if (total > 16 * 1024 * 1024 || out.length >= 20000) {
        return fail("WebSocket output limit");
      }
      const payload = new Uint8Array(msg.size);
      let o = 0;
      for (const p of msg.parts) {
        payload.set(p, o);
        o += p.length;
      }
      const fields = {
        websocket: true,
        "websocket.opcode": msg.op,
        "websocket.length": msg.size,
        "websocket.fragments": msg.parts.length,
        "websocket.masked": masked,
      };
      if (msg.op === 1) {
        try {
          fields["websocket.text"] = new TextDecoder("utf-8", { fatal: true })
            .decode(payload)
            .slice(0, 4096);
        } catch {
          return fail("Invalid UTF-8 WebSocket text");
        }
      }
      out.push({ data: payload, ranges: msg.ranges, fields });
      if (op === 8) {
        break;
      }
    }
  }
  if (pending) {
    notes.push("Incomplete fragmented WebSocket message");
  }
  return { out, notes };
}
// HTTP/2 RFC 9113 and HPACK RFC 7541 static protocol constants, independent implementation.
const H2_PREFACE = Uint8Array.from([
  80, 82, 73, 32, 42, 32, 72, 84, 84, 80, 47, 50, 46, 48, 13, 10, 13, 10, 83, 77, 13, 10, 13, 10,
]);
const H2_TYPES = [
  "DATA",
  "HEADERS",
  "PRIORITY",
  "RST_STREAM",
  "SETTINGS",
  "PUSH_PROMISE",
  "PING",
  "GOAWAY",
  "WINDOW_UPDATE",
  "CONTINUATION",
];
const H2_ERRORS = [
  "NO_ERROR",
  "PROTOCOL_ERROR",
  "INTERNAL_ERROR",
  "FLOW_CONTROL_ERROR",
  "SETTINGS_TIMEOUT",
  "STREAM_CLOSED",
  "FRAME_SIZE_ERROR",
  "REFUSED_STREAM",
  "CANCEL",
  "COMPRESSION_ERROR",
  "CONNECT_ERROR",
  "ENHANCE_YOUR_CALM",
  "INADEQUATE_SECURITY",
  "HTTP_1_1_REQUIRED",
];
const H2_SETTINGS = {
  1: "HEADER_TABLE_SIZE",
  2: "ENABLE_PUSH",
  3: "MAX_CONCURRENT_STREAMS",
  4: "INITIAL_WINDOW_SIZE",
  5: "MAX_FRAME_SIZE",
  6: "MAX_HEADER_LIST_SIZE",
  8: "ENABLE_CONNECT_PROTOCOL",
  9: "NO_RFC7540_PRIORITIES",
};
const H2_FIELDS = {
  http2: "HTTP/2",
  "http2.preface": "Client connection preface",
  "http2.type": "HTTP/2 frame type",
  "http2.type_name": "Frame type name",
  "http2.length": "Frame payload length",
  "http2.flags": "Frame flags",
  "http2.flags.end_stream": "END_STREAM",
  "http2.flags.end_headers": "END_HEADERS",
  "http2.flags.padded": "PADDED",
  "http2.flags.priority": "PRIORITY",
  "http2.flags.ack": "ACK",
  "http2.streamid": "Stream identifier",
  "http2.stream_id": "Stream identifier alias",
  "http2.reserved": "Reserved stream bit",
  "http2.padding": "Padding bytes",
  "http2.priority.stream_dependency": "Stream dependency",
  "http2.priority.weight": "Priority weight",
  "http2.priority.exclusive": "Exclusive dependency",
  "http2.promised_stream_id": "Promised stream identifier",
  "http2.error_code": "HTTP/2 error code",
  "http2.error_name": "HTTP/2 error name",
  "http2.goaway.last_stream_id": "Last stream ID",
  "http2.window_size_increment": "Window increment",
  "http2.ping.data": "Ping opaque bytes",
  "http2.settings.id": "Setting ID",
  "http2.settings.value": "Setting value",
  "http2.data.len": "DATA octets excluding padding",
  "http2.header_block": "Reassembled HPACK header block",
  "http2.header_block.length": "Compressed HPACK bytes",
  "http2.header_block.fragments": "Header fragments",
  "http2.header.count": "Header count",
  "http2.header.name": "Header names",
  "http2.header.value": "Header values",
  "http2.headers.method": "Request method",
  "http2.headers.path": "Request target",
  "http2.headers.scheme": "Scheme",
  "http2.headers.authority": "Authority",
  "http2.headers.status": "Response status",
  "http2.headers.content_type": "Content-Type",
  "http2.headers.content_encoding": "Content-Encoding",
  "http2.headers.content_length": "Content-Length",
  "http2.role": "Request / response / trailer / push",
  "http2.hpack.status": "HPACK decode status",
  "http2.hpack.table_size": "Dynamic table size (bytes)",
  "http2.hpack.table_limit": "Dynamic table capacity",
  "http2.body": "Reassembled DATA body",
  "http2.body.length": "Body octets",
  "http2.body.frames": "DATA frame count",
  "http2.body.complete": "Observed complete stream direction",
  "http2.body.content_length_match": "Observed body length matches Content-Length",
  "http2.over_tls": "From authenticated TLS application bytes",
  "http2.malformed": "HTTP/2 decode warning",
  "http2.response_time": "Request to final response header time (seconds)",
  "http2.response_in": "Response header completion frame",
  "http2.response_to": "Request header completion frame",
};
Object.assign(BASE_FIELDS, H2_FIELDS);
const HPACK_STATIC = [
  null,
  [":authority", ""],
  [":method", "GET"],
  [":method", "POST"],
  [":path", "/"],
  [":path", "/index.html"],
  [":scheme", "http"],
  [":scheme", "https"],
  [":status", "200"],
  [":status", "204"],
  [":status", "206"],
  [":status", "304"],
  [":status", "400"],
  [":status", "404"],
  [":status", "500"],
  ..."accept-charset|accept-encoding|accept-language|accept-ranges|accept|access-control-allow-origin|age|allow|authorization|cache-control|content-disposition|content-encoding|content-language|content-length|content-location|content-range|content-type|cookie|date|etag|expect|expires|from|host|if-match|if-modified-since|if-none-match|if-range|if-unmodified-since|last-modified|link|location|max-forwards|proxy-authenticate|proxy-authorization|range|referer|refresh|retry-after|server|set-cookie|strict-transport-security|transfer-encoding|user-agent|vary|via|www-authenticate"
    .split("|")
    .map((k) => [k, k === "accept-encoding" ? "gzip, deflate" : ""]),
];
const HPACK_HUFFMAN = [
  [8184, 13],
  [8388568, 23],
  [268435426, 28],
  [268435427, 28],
  [268435428, 28],
  [268435429, 28],
  [268435430, 28],
  [268435431, 28],
  [268435432, 28],
  [16777194, 24],
  [1073741820, 30],
  [268435433, 28],
  [268435434, 28],
  [1073741821, 30],
  [268435435, 28],
  [268435436, 28],
  [268435437, 28],
  [268435438, 28],
  [268435439, 28],
  [268435440, 28],
  [268435441, 28],
  [268435442, 28],
  [1073741822, 30],
  [268435443, 28],
  [268435444, 28],
  [268435445, 28],
  [268435446, 28],
  [268435447, 28],
  [268435448, 28],
  [268435449, 28],
  [268435450, 28],
  [268435451, 28],
  [20, 6],
  [1016, 10],
  [1017, 10],
  [4090, 12],
  [8185, 13],
  [21, 6],
  [248, 8],
  [2042, 11],
  [1018, 10],
  [1019, 10],
  [249, 8],
  [2043, 11],
  [250, 8],
  [22, 6],
  [23, 6],
  [24, 6],
  [0, 5],
  [1, 5],
  [2, 5],
  [25, 6],
  [26, 6],
  [27, 6],
  [28, 6],
  [29, 6],
  [30, 6],
  [31, 6],
  [92, 7],
  [251, 8],
  [32764, 15],
  [32, 6],
  [4091, 12],
  [1020, 10],
  [8186, 13],
  [33, 6],
  [93, 7],
  [94, 7],
  [95, 7],
  [96, 7],
  [97, 7],
  [98, 7],
  [99, 7],
  [100, 7],
  [101, 7],
  [102, 7],
  [103, 7],
  [104, 7],
  [105, 7],
  [106, 7],
  [107, 7],
  [108, 7],
  [109, 7],
  [110, 7],
  [111, 7],
  [112, 7],
  [113, 7],
  [114, 7],
  [252, 8],
  [115, 7],
  [253, 8],
  [8187, 13],
  [524272, 19],
  [8188, 13],
  [16380, 14],
  [34, 6],
  [32765, 15],
  [3, 5],
  [35, 6],
  [4, 5],
  [36, 6],
  [5, 5],
  [37, 6],
  [38, 6],
  [39, 6],
  [6, 5],
  [116, 7],
  [117, 7],
  [40, 6],
  [41, 6],
  [42, 6],
  [7, 5],
  [43, 6],
  [118, 7],
  [44, 6],
  [8, 5],
  [9, 5],
  [45, 6],
  [119, 7],
  [120, 7],
  [121, 7],
  [122, 7],
  [123, 7],
  [32766, 15],
  [2044, 11],
  [16381, 14],
  [8189, 13],
  [268435452, 28],
  [1048550, 20],
  [4194258, 22],
  [1048551, 20],
  [1048552, 20],
  [4194259, 22],
  [4194260, 22],
  [4194261, 22],
  [8388569, 23],
  [4194262, 22],
  [8388570, 23],
  [8388571, 23],
  [8388572, 23],
  [8388573, 23],
  [8388574, 23],
  [16777195, 24],
  [8388575, 23],
  [16777196, 24],
  [16777197, 24],
  [4194263, 22],
  [8388576, 23],
  [16777198, 24],
  [8388577, 23],
  [8388578, 23],
  [8388579, 23],
  [8388580, 23],
  [2097116, 21],
  [4194264, 22],
  [8388581, 23],
  [4194265, 22],
  [8388582, 23],
  [8388583, 23],
  [16777199, 24],
  [4194266, 22],
  [2097117, 21],
  [1048553, 20],
  [4194267, 22],
  [4194268, 22],
  [8388584, 23],
  [8388585, 23],
  [2097118, 21],
  [8388586, 23],
  [4194269, 22],
  [4194270, 22],
  [16777200, 24],
  [2097119, 21],
  [4194271, 22],
  [8388587, 23],
  [8388588, 23],
  [2097120, 21],
  [2097121, 21],
  [4194272, 22],
  [2097122, 21],
  [8388589, 23],
  [4194273, 22],
  [8388590, 23],
  [8388591, 23],
  [1048554, 20],
  [4194274, 22],
  [4194275, 22],
  [4194276, 22],
  [8388592, 23],
  [4194277, 22],
  [4194278, 22],
  [8388593, 23],
  [67108832, 26],
  [67108833, 26],
  [1048555, 20],
  [524273, 19],
  [4194279, 22],
  [8388594, 23],
  [4194280, 22],
  [33554412, 25],
  [67108834, 26],
  [67108835, 26],
  [67108836, 26],
  [134217694, 27],
  [134217695, 27],
  [67108837, 26],
  [16777201, 24],
  [33554413, 25],
  [524274, 19],
  [2097123, 21],
  [67108838, 26],
  [134217696, 27],
  [134217697, 27],
  [67108839, 26],
  [134217698, 27],
  [16777202, 24],
  [2097124, 21],
  [2097125, 21],
  [67108840, 26],
  [67108841, 26],
  [268435453, 28],
  [134217699, 27],
  [134217700, 27],
  [134217701, 27],
  [1048556, 20],
  [16777203, 24],
  [1048557, 20],
  [2097126, 21],
  [4194281, 22],
  [2097127, 21],
  [2097128, 21],
  [8388595, 23],
  [4194282, 22],
  [4194283, 22],
  [33554414, 25],
  [33554415, 25],
  [16777204, 24],
  [16777205, 24],
  [67108842, 26],
  [8388596, 23],
  [67108843, 26],
  [134217702, 27],
  [67108844, 26],
  [67108845, 26],
  [134217703, 27],
  [134217704, 27],
  [134217705, 27],
  [134217706, 27],
  [134217707, 27],
  [268435454, 28],
  [134217708, 27],
  [134217709, 27],
  [134217710, 27],
  [134217711, 27],
  [134217712, 27],
  [67108846, 26],
  [1073741823, 30],
];
let hpackTree = null;
function hpackHuffman(a, limit = 131072) {
  if (!hpackTree) {
    hpackTree = [[-1, -1, -1]];
    for (let sym = 0; sym < HPACK_HUFFMAN.length; sym++) {
      const [code, bits] = HPACK_HUFFMAN[sym];
      let node = 0;
      for (let bit = bits - 1; bit >= 0; bit--) {
        const b = (code >>> bit) & 1;
        let next = hpackTree[node][b];
        if (next < 0) {
          next = hpackTree.length;
          hpackTree[node][b] = next;
          hpackTree.push([-1, -1, -1]);
        }
        node = next;
      }
      hpackTree[node][2] = sym;
    }
  }
  let node = 0,
    tail = 0,
    ones = true;
  const out = [];
  for (const byte of a) {
    for (let bit = 7; bit >= 0; bit--) {
      const b = (byte >>> bit) & 1;
      tail++;
      ones &&= b === 1;
      node = hpackTree[node][b];
      if (node < 0) {
        throw Error("Invalid HPACK Huffman code");
      }
      const sym = hpackTree[node][2];
      if (sym >= 0) {
        if (sym === 256) {
          throw Error("HPACK EOS symbol in string");
        }
        if (out.length >= limit) {
          throw Error("HPACK decoded string limit");
        }
        out.push(sym);
        node = 0;
        tail = 0;
        ones = true;
      }
    }
  }
  if (node !== 0 && (tail > 7 || !ones)) {
    throw Error("Invalid HPACK Huffman padding");
  }
  return hpackByteString(out);
}
function hpackByteString(a) {
  let s = "";
  for (let i = 0; i < a.length; i += 4096) {
    s += String.fromCharCode(...a.slice(i, i + 4096));
  }
  return s;
}
const QPACK_STATIC = [
  [":authority", ""],
  [":path", "/"],
  ["age", "0"],
  ["content-disposition", ""],
  ["content-length", "0"],
  ["cookie", ""],
  ["date", ""],
  ["etag", ""],
  ["if-modified-since", ""],
  ["if-none-match", ""],
  ["last-modified", ""],
  ["link", ""],
  ["location", ""],
  ["referer", ""],
  ["set-cookie", ""],
  [":method", "CONNECT"],
  [":method", "DELETE"],
  [":method", "GET"],
  [":method", "HEAD"],
  [":method", "OPTIONS"],
  [":method", "POST"],
  [":method", "PUT"],
  [":scheme", "http"],
  [":scheme", "https"],
  [":status", "103"],
  [":status", "200"],
  [":status", "304"],
  [":status", "404"],
  [":status", "503"],
  ["accept", "*/*"],
  ["accept", "application/dns-message"],
  ["accept-encoding", "gzip, deflate, br"],
  ["accept-ranges", "bytes"],
  ["access-control-allow-headers", "cache-control"],
  ["access-control-allow-headers", "content-type"],
  ["access-control-allow-origin", "*"],
  ["cache-control", "max-age=0"],
  ["cache-control", "max-age=2592000"],
  ["cache-control", "max-age=604800"],
  ["cache-control", "no-cache"],
  ["cache-control", "no-store"],
  ["cache-control", "public, max-age=31536000"],
  ["content-encoding", "br"],
  ["content-encoding", "gzip"],
  ["content-type", "application/dns-message"],
  ["content-type", "application/javascript"],
  ["content-type", "application/json"],
  ["content-type", "application/x-www-form-urlencoded"],
  ["content-type", "image/gif"],
  ["content-type", "image/jpeg"],
  ["content-type", "image/png"],
  ["content-type", "text/css"],
  ["content-type", "text/html; charset=utf-8"],
  ["content-type", "text/plain"],
  ["content-type", "text/plain;charset=utf-8"],
  ["range", "bytes=0-"],
  ["strict-transport-security", "max-age=31536000"],
  ["strict-transport-security", "max-age=31536000; includesubdomains"],
  ["strict-transport-security", "max-age=31536000; includesubdomains; preload"],
  ["vary", "accept-encoding"],
  ["vary", "origin"],
  ["x-content-type-options", "nosniff"],
  ["x-xss-protection", "1; mode=block"],
  [":status", "100"],
  [":status", "204"],
  [":status", "206"],
  [":status", "302"],
  [":status", "400"],
  [":status", "403"],
  [":status", "421"],
  [":status", "425"],
  [":status", "500"],
  ["accept-language", ""],
  ["access-control-allow-credentials", "FALSE"],
  ["access-control-allow-credentials", "TRUE"],
  ["access-control-allow-headers", "*"],
  ["access-control-allow-methods", "get"],
  ["access-control-allow-methods", "get, post, options"],
  ["access-control-allow-methods", "options"],
  ["access-control-expose-headers", "content-length"],
  ["access-control-request-headers", "content-type"],
  ["access-control-request-method", "get"],
  ["access-control-request-method", "post"],
  ["alt-svc", "clear"],
  ["authorization", ""],
  ["content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"],
  ["early-data", "1"],
  ["expect-ct", ""],
  ["forwarded", ""],
  ["if-range", ""],
  ["origin", ""],
  ["purpose", "prefetch"],
  ["server", ""],
  ["timing-allow-origin", "*"],
  ["upgrade-insecure-requests", "1"],
  ["user-agent", ""],
  ["x-forwarded-for", ""],
  ["x-frame-options", "deny"],
  ["x-frame-options", "sameorigin"],
];
// RC68 QUIC v1 and HTTP/3; passive authenticated reconstruction.
const QUIC_FIELDS = {
  quic: "QUIC packet",
  "quic.version": "QUIC version",
  "quic.long_header": "Long header",
  "quic.packet_type": "Packet type",
  "quic.dcid": "Destination connection ID",
  "quic.scid": "Source connection ID",
  "quic.length": "Protected packet length field",
  "quic.token_length": "Initial token length",
  "quic.packet_number": "Reconstructed packet number",
  "quic.authenticated": "Packet protection verified",
  "quic.epoch": "Initial / Handshake / 1-RTT",
  "quic.role": "Client or server sender",
  "quic.frame_type": "QUIC frame type(s)",
  "quic.frame_name": "QUIC frame names",
  "quic.stream_id": "STREAM ID(s)",
  "quic.stream_offset": "STREAM offset(s)",
  "quic.stream_length": "STREAM length(s)",
  "quic.stream_fin": "STREAM FIN flag(s)",
  "quic.crypto_offset": "CRYPTO offset(s)",
  "quic.crypto_length": "CRYPTO fragment length(s)",
  "quic.ack_largest": "Largest acknowledged packet number",
  "quic.decode_error": "QUIC decode diagnostic",
  "quic.decryption_status": "QUIC authenticated decryption status",
  "quic.alpn": "Negotiated application protocol",
  "quic.connection": "Capture-local UDP flow connection ID",
};
const H3_FIELDS = {
  http3: "HTTP/3 frame",
  "http3.streamid": "QUIC stream ID",
  "http3.stream_type": "HTTP/3 unidirectional stream type",
  "http3.frame_type": "HTTP/3 frame type",
  "http3.frame_name": "HTTP/3 frame name",
  "http3.length": "Frame payload length",
  "http3.header_block": "Decoded QPACK field section",
  "http3.headers.name": "Header name(s)",
  "http3.headers.value": "Header value(s)",
  "http3.headers.method": "Request method",
  "http3.headers.path": "Request target",
  "http3.headers.authority": "Authority",
  "http3.headers.status": "Response status",
  "http3.role": "request / response / trailer",
  "http3.qpack_error": "QPACK decode error",
  "http3.body": "Reassembled DATA body",
  "http3.body.length": "Body bytes",
  "http3.body.complete": "FIN and contiguous byte stream",
  "http3.settings.id": "Setting ID(s)",
  "http3.settings.value": "Setting value(s)",
  "http3.decode_error": "HTTP/3 decode diagnostic",
  "http3.response_in": "Response completion frame",
  "http3.response_to": "Request completion frame",
  "http3.response_time": "Response time (s)",
};
Object.assign(BASE_FIELDS, QUIC_FIELDS, H3_FIELDS);
for (const k of [
  "type",
  "name",
  "stream_id",
  "offset",
  "length",
  "fin",
  "data",
  "largest_ack",
  "ack_delay",
  "error_code",
  "final_size",
  "reason",
  "value",
]) {
  BASE_FIELDS["quic.frames[0]." + k] = "QUIC frame " + k;
}
for (const k of ["name", "value", "representation"]) {
  BASE_FIELDS["http3.headers[0]." + k] = "QPACK header " + k;
}
for (const k of ["id", "value"]) {
  BASE_FIELDS["http3.settings[0]." + k] = "HTTP/3 setting " + k;
}
const QUIC_PACKET_TYPES = ["Initial", "0-RTT", "Handshake", "Retry"];
const QUIC_SALT = Uint8Array.from("38762cf7f55934b34d179ae6a4c80cadccbb7f0a".match(/../g), (x) =>
  parseInt(x, 16)
);
function quicVar(a, p, end = a.length) {
  if (p >= end) {
    throw Error("Truncated QUIC variable integer");
  }
  const n = 1 << (a[p] >>> 6);
  if (p + n > end) {
    throw Error("Truncated QUIC variable integer");
  }
  let v = a[p] & 63;
  for (let i = 1; i < n; i++) {
    v = v * 256 + a[p + i];
  }
  if (!Number.isSafeInteger(v)) {
    throw Error("QUIC integer exceeds safe analysis range");
  }
  return { v, p: p + n, n };
}
function quicLong(a, at = 0) {
  if (at + 7 > a.length || !(a[at] & 128)) {
    return null;
  }
  const version = new DataView(a.buffer, a.byteOffset, a.length).getUint32(at + 1),
    dlen = a[at + 5];
  if (dlen > 20 || at + 7 + dlen > a.length) {
    return null;
  }
  const so = at + 6 + dlen,
    slen = a[so];
  if (slen > 20 || so + 1 + slen > a.length) {
    return null;
  }
  let p = so + 1 + slen;
  const dcid = tlsHex(a.subarray(at + 6, so)),
    scid = tlsHex(a.subarray(so + 1, p)),
    h = { at, version, dcid, scid, dlen, slen, so, end: a.length };
  if (version === 0) {
    if (p === a.length || (a.length - p) % 4) {
      return null;
    }
    return { ...h, type: "Version Negotiation" };
  }
  if (!(a[at] & 64) || ![1, 0x6b3343cf].includes(version)) {
    return null;
  }
  if (version !== 1) {
    return { ...h, type: "QUIC v2 (protected analysis unsupported)" };
  }
  const type = QUIC_PACKET_TYPES[(a[at] >>> 4) & 3];
  h.type = type;
  if (type === "Retry") {
    return a.length - p >= 16 ? h : null;
  }
  try {
    if (type === "Initial") {
      const token = quicVar(a, p);
      h.tokenOff = p;
      h.tokenLength = token.v;
      h.tokenSize = token.n;
      p = token.p + token.v;
      if (p > a.length) {
        return null;
      }
    }
    const l = quicVar(a, p);
    if (l.v < 17 || l.p + l.v > a.length) {
      return null;
    }
    return {
      ...h,
      len: l.v,
      lenOff: p,
      lenSize: l.n,
      pnOff: l.p,
      end: l.p + l.v,
    };
  } catch {
    return null;
  }
}
function nativeQuic(a, d, put, group) {
  const h = quicLong(a);
  if (!h) {
    return null;
  }
  group("QUIC protected header");
  put("quic", true);
  put("quic.long_header", true, 0, 1);
  put("quic.version", h.version, 1, 4);
  put("quic.packet_type", h.type, 0, 1);
  put("quic.dcid", h.dcid, 6, h.dlen);
  put("quic.scid", h.scid, h.so + 1, h.slen);
  if (h.len !== undefined) {
    put("quic.length", h.len, h.lenOff, h.lenSize);
  }
  if (h.tokenLength !== undefined) {
    put("quic.token_length", h.tokenLength, h.tokenOff, h.tokenSize);
  }
  return ["QUIC", h.type + " · DCID " + h.dcid];
}
async function quicExpand(
  secret,
  label,
  size,
  hash = "SHA-256",
  subtle = globalThis.crypto?.subtle
) {
  const k = await subtle.importKey("raw", secret, { name: "HMAC", hash }, false, ["sign"]),
    name = new TextEncoder().encode("tls13 " + label),
    info = new Uint8Array(name.length + 5);
  info[0] = size >>> 8;
  info[1] = size;
  info[2] = name.length;
  info.set(name, 3);
  info[3 + name.length] = 0;
  info[4 + name.length] = 1;
  return new Uint8Array(await subtle.sign("HMAC", k, info)).slice(0, size);
}
async function quicKeys(secret, cipher = 0x1301, subtle = globalThis.crypto?.subtle) {
  const size = cipher === 0x1301 ? 16 : cipher === 0x1302 ? 32 : 0,
    hash = cipher === 0x1301 ? "SHA-256" : "SHA-384";
  if (!subtle || !size || secret.length !== (size === 16 ? 32 : 48)) {
    throw Error("Unsupported QUIC cipher or secret");
  }
  const [kb, iv, hpb] = await Promise.all([
    quicExpand(secret, "quic key", size, hash, subtle),
    quicExpand(secret, "quic iv", 12, hash, subtle),
    quicExpand(secret, "quic hp", size, hash, subtle),
  ]);
  // WebCrypto has no AES-ECB; first CBC block with zero IV is the exact ECB transform.
  const key = await subtle.importKey("raw", kb, "AES-GCM", false, ["decrypt"]),
    hp = await subtle.importKey("raw", hpb, "AES-CBC", false, ["encrypt"]);
  kb.fill(0);
  hpb.fill(0);
  return { key, iv, hp };
}
async function quicInitialSecret(dcid, role, subtle = globalThis.crypto?.subtle) {
  const k = await subtle.importKey("raw", QUIC_SALT, { name: "HMAC", hash: "SHA-256" }, false, [
      "sign",
    ]),
    prk = new Uint8Array(await subtle.sign("HMAC", k, dcid));
  return quicExpand(prk, role === "CLIENT" ? "client in" : "server in", 32, "SHA-256", subtle);
}
function quicPN(truncated, bits, largest) {
  const expected = largest + 1,
    window = 2 ** bits,
    half = window / 2;
  let pn = Math.floor(expected / window) * window + truncated;
  if (pn <= expected - half && pn + window <= Number.MAX_SAFE_INTEGER) {
    pn += window;
  } else if (pn > expected + half && pn >= window) {
    pn -= window;
  }
  return pn;
}
async function quicOpen(a, h, ctx, largest = -1, subtle = globalThis.crypto?.subtle) {
  if (!ctx || h.pnOff === undefined || h.pnOff + 20 > h.end) {
    return null;
  }
  const sample = a.subarray(h.pnOff + 4, h.pnOff + 20),
    mask = new Uint8Array(
      await subtle.encrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, ctx.hp, sample)
    ),
    long = !!(a[h.at] & 128),
    first = a[h.at] ^ (mask[0] & (long ? 15 : 31)),
    n = (first & 3) + 1;
  if (
    !(first & 64) ||
    first & (long ? 12 : 24) ||
    (!long && first & 4) ||
    h.pnOff + n + 16 > h.end
  ) {
    return null;
  }
  const aad = a.slice(h.at, h.pnOff + n);
  aad[0] = first;
  let trunc = 0;
  for (let i = 0; i < n; i++) {
    const b = a[h.pnOff + i] ^ mask[i + 1];
    aad[h.pnOff - h.at + i] = b;
    trunc = trunc * 256 + b;
  }
  const pn = quicPN(trunc, n * 8, largest);
  if (!Number.isSafeInteger(pn) || pn < 0) {
    return null;
  }
  try {
    const data = new Uint8Array(
      await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: tls13Nonce(ctx.iv, pn),
          additionalData: aad,
          tagLength: 128,
        },
        ctx.key,
        a.subarray(h.pnOff + n, h.end)
      )
    );
    return { data, pn };
  } catch {
    return null;
  }
}
function quicFrames(a, put = () => {}, group = () => {}) {
  let p = 0;
  const frames = [],
    fields = {},
    agg = new Map();
  let error = "";
  const scalar = (k, v, at = -1, len = 0) => {
      fields[k] = v;
      put(k, v, at, len);
    },
    many = (k, v) => {
      if (!agg.has(k)) {
        agg.set(k, []);
      }
      agg.get(k).push(v);
    };
  const names = {
    0: "PADDING",
    1: "PING",
    2: "ACK",
    3: "ACK_ECN",
    4: "RESET_STREAM",
    5: "STOP_SENDING",
    6: "CRYPTO",
    7: "NEW_TOKEN",
    16: "MAX_DATA",
    17: "MAX_STREAM_DATA",
    18: "MAX_STREAMS_BIDI",
    19: "MAX_STREAMS_UNI",
    20: "DATA_BLOCKED",
    21: "STREAM_DATA_BLOCKED",
    22: "STREAMS_BLOCKED_BIDI",
    23: "STREAMS_BLOCKED_UNI",
    24: "NEW_CONNECTION_ID",
    25: "RETIRE_CONNECTION_ID",
    26: "PATH_CHALLENGE",
    27: "PATH_RESPONSE",
    28: "CONNECTION_CLOSE",
    29: "APPLICATION_CLOSE",
    30: "HANDSHAKE_DONE",
    48: "DATAGRAM",
    49: "DATAGRAM",
  };
  try {
    while (p < a.length) {
      if (frames.length >= 2048) {
        throw Error("QUIC frame count limit");
      }
      const start = p,
        x = quicVar(a, p),
        t = x.v;
      p = x.p;
      const b = "quic.frames[" + frames.length + "].",
        stream = t >= 8 && t <= 15,
        name = stream ? "STREAM" : names[t] || "Unknown " + t,
        f = { type: t, name, off: start };
      group("QUIC " + name);
      scalar(b + "type", t, start, x.n);
      scalar(b + "name", name, start, x.n);
      many("quic.frame_type", t);
      many("quic.frame_name", name);
      const v = (k, alias) => {
          const at = p,
            y = quicVar(a, p);
          p = y.p;
          f[k] = y.v;
          scalar(b + k, y.v, at, y.n);
          if (alias) {
            many(alias, y.v);
          }
          return y.v;
        },
        bytes = (n, k, show = false) => {
          if (n > a.length - p) {
            throw Error("Truncated QUIC frame");
          }
          const at = p;
          p += n;
          f[k] = a.subarray(at, p);
          if (show && n <= 4096) {
            scalar(b + k, tlsHex(f[k]), at, n);
          }
          return f[k];
        };
      if (t === 0) {
        while (p < a.length && a[p] === 0) {
          p++;
        }
        scalar(b + "length", p - start, start, p - start);
      } else if (t === 1 || t === 30) {
      } else if (t === 2 || t === 3) {
        const largest = v("largest_ack", "quic.ack_largest");
        v("ack_delay");
        const count = v("range_count"),
          first = v("first_range");
        if (count > 4096 || first > largest) {
          throw Error("Invalid ACK ranges");
        }
        let low = largest - first;
        for (let i = 0; i < count; i++) {
          const gap = v("gap_" + i),
            len = v("range_" + i);
          if (low < gap + 2 + len) {
            throw Error("Invalid ACK range");
          }
          low -= gap + 2 + len;
        }
        if (t === 3) {
          v("ect0");
          v("ect1");
          v("ce");
        }
      } else if (t === 4) {
        v("stream_id", "quic.stream_id");
        v("error_code");
        v("final_size");
      } else if (t === 5) {
        v("stream_id", "quic.stream_id");
        v("error_code");
      } else if (t === 6) {
        v("offset", "quic.crypto_offset");
        bytes(v("length", "quic.crypto_length"), "data", true);
      } else if (t === 7) {
        bytes(v("length"), "data", true);
      } else if (stream) {
        v("stream_id", "quic.stream_id");
        if (t & 4) {
          v("offset", "quic.stream_offset");
        } else {
          f.offset = 0;
          scalar(b + "offset", 0);
          many("quic.stream_offset", 0);
        }
        const len = t & 2 ? v("length", "quic.stream_length") : a.length - p;
        if (!(t & 2)) {
          f.length = len;
          scalar(b + "length", len);
          many("quic.stream_length", len);
        }
        f.fin = !!(t & 1);
        scalar(b + "fin", f.fin, start, x.n);
        many("quic.stream_fin", f.fin);
        bytes(len, "data", true);
      } else if ([16, 18, 19, 20, 22, 23, 25].includes(t)) {
        v("value");
      } else if (t === 17 || t === 21) {
        v("stream_id", "quic.stream_id");
        v("value");
      } else if (t === 24) {
        v("sequence");
        v("retire_prior_to");
        if (p >= a.length) {
          throw Error("Truncated connection ID");
        }
        const n = a[p++];
        if (n < 1 || n > 20) {
          throw Error("Invalid connection ID length");
        }
        bytes(n, "connection_id", true);
        bytes(16, "reset_token", true);
      } else if (t === 26 || t === 27) {
        bytes(8, "data", true);
      } else if (t === 28 || t === 29) {
        v("error_code");
        if (t === 28) {
          v("trigger_frame");
        }
        const why = bytes(v("length"), "reason_bytes");
        scalar(
          b + "reason",
          new TextDecoder().decode(why.subarray(0, 512)),
          p - why.length,
          why.length
        );
      } else if (t === 48 || t === 49) {
        bytes(t === 49 ? v("length") : a.length - p, "data", true);
      } else {
        throw Error("Unsupported QUIC frame type " + t);
      }
      f.end = p;
      frames.push(f);
    }
  } catch (e) {
    error = e.message;
    scalar("quic.decode_error", error);
  }
  for (const [k, v] of agg) {
    scalar(k, v.length === 1 ? v[0] : v);
  }
  return { frames, fields, error };
}
// Join only a verified contiguous prefix, detect conflicting overlaps and FIN.
function quicAssemble(parts, limit = 8 * 1024 * 1024) {
  if (parts.length > 20000) {
    return { error: "QUIC segment limit" };
  }
  let end = 0,
    fin = null;
  for (const p of parts) {
    if (!Number.isSafeInteger(p.offset) || p.offset < 0 || p.offset + p.data.length > limit) {
      return { error: "QUIC stream size limit" };
    }
    const n = p.offset + p.data.length;
    if (p.fin) {
      if (fin !== null && fin !== n) {
        return { error: "Conflicting QUIC final size" };
      }
      fin = n;
    }
    end = Math.max(end, n);
  }
  if (fin !== null && end > fin) {
    return { error: "QUIC data beyond FIN" };
  }
  const sorted = parts.slice().sort((a, b) => a.offset - b.offset || a.id - b.id),
    data = new Uint8Array(end),
    ranges = [];
  let high = 0;
  for (const x of sorted) {
    if (x.offset > high) {
      break;
    }
    const stop = x.offset + x.data.length,
      overlap = Math.min(high, stop) - x.offset;
    for (let i = 0; i < overlap; i++) {
      if (data[x.offset + i] !== x.data[i]) {
        return { error: "Conflicting QUIC stream overlap" };
      }
    }
    if (stop > high) {
      data.set(x.data.subarray(Math.max(0, high - x.offset)), Math.max(high, x.offset));
      high = stop;
    }
    if (x.data.length) {
      ranges.push({ start: x.offset, end: stop, id: x.id });
    } else if (x.fin) {
      ranges.push({ start: x.offset, end: x.offset, id: x.id });
    }
  }
  return {
    data: data.subarray(0, high),
    ranges,
    complete: fin !== null && high === fin,
    gap: high < end,
    fin,
  };
}
function quicIds(s, start, end, fin = false) {
  return [
    ...new Set(
      s.ranges
        .filter((r) => (r.start < end && r.end > start) || (fin && r.end === end))
        .map((r) => r.id)
    ),
  ].sort((a, b) => a - b);
}
function qpackDecode(a) {
  let p = 0,
    bytes = 0;
  const out = [];
  const integer = (n) => {
    if (p >= a.length) {
      throw Error("Truncated QPACK integer");
    }
    const mask = (1 << n) - 1;
    let x = a[p++] & mask;
    if (x !== mask) {
      return x;
    }
    for (let shift = 0, i = 0; i < 5; i++, shift += 7) {
      if (p >= a.length) {
        throw Error("Truncated QPACK integer");
      }
      const b = a[p++];
      x += (b & 127) * 2 ** shift;
      if (x > 0x7fffffff) {
        throw Error("QPACK integer limit");
      }
      if (!(b & 128)) {
        return x;
      }
    }
    throw Error("QPACK integer continuation limit");
  };
  const str = (n = 7, hmask = 128) => {
    if (p >= a.length) {
      throw Error("Truncated QPACK string");
    }
    const h = !!(a[p] & hmask),
      len = integer(n);
    if (len > 131072 || p + len > a.length) {
      throw Error("QPACK string length limit/truncation");
    }
    const chunk = a.subarray(p, p + len);
    p += len;
    return h ? hpackHuffman(chunk) : hpackByteString(chunk);
  };
  const lookup = (i) => {
    const x = QPACK_STATIC[i];
    if (!x) {
      throw Error("Invalid QPACK static index");
    }
    return x;
  };
  if (a.length > 1024 * 1024) {
    throw Error("QPACK block size limit");
  }
  const ric = integer(8);
  if (p >= a.length) {
    throw Error("Truncated QPACK prefix");
  }
  const sign = !!(a[p] & 128),
    base = integer(7);
  if (ric || sign || base) {
    throw Error("Dynamic QPACK context not supported");
  }
  while (p < a.length) {
    const start = p,
      b = a[p];
    let name, value, mode;
    if (b & 128) {
      if (!(b & 64)) {
        throw Error("Dynamic QPACK indexed field unsupported");
      }
      [name, value] = lookup(integer(6));
      mode = "Static indexed";
    } else if (b & 64) {
      if (!(b & 16)) {
        throw Error("Dynamic QPACK name reference unsupported");
      }
      name = lookup(integer(4))[0];
      value = str();
      mode = b & 32 ? "Static name, never indexed" : "Static name reference";
    } else if (b & 32) {
      name = str(3, 8);
      value = str();
      mode = b & 16 ? "Literal never indexed" : "Literal name";
    } else {
      throw Error("Dynamic QPACK post-base field unsupported");
    }
    bytes += 32 + name.length + value.length;
    if (bytes > 256 * 1024 || out.length >= 512) {
      throw Error("QPACK header list limit");
    }
    out.push({ name, value, mode, off: start, len: p - start });
  }
  return out;
}
function h3Rows(s, sid, role) {
  const a = s.data,
    rows = [];
  let p = 0,
    streamType = null,
    body = [],
    bodyBytes = 0,
    initial = false,
    bodyValid = true,
    bodyIds = [],
    blockCount = 0,
    bodyContext = null;
  const common = {
    http3: true,
    "http3.streamid": sid,
    quic: true,
    "quic.authenticated": true,
    "quic.role": role,
  };
  try {
    if (sid % 4 >= 2) {
      const z = quicVar(a, p);
      p = z.p;
      streamType = z.v;
      common["http3.stream_type"] = streamType;
      if (streamType !== 0) {
        return [
          {
            kind: "HTTP/3 Stream",
            data: a,
            ids: quicIds(s, 0, a.length, true),
            fields: common,
            info:
              "Stream " +
              sid +
              " · " +
              ({
                1: "Push (unsupported)",
                2: "QPACK encoder",
                3: "QPACK decoder",
              }[streamType] || "Unknown unidirectional type"),
          },
        ];
      }
    } else if (sid % 4 !== 0) {
      return [];
    }
    while (p < a.length && rows.length < 20000) {
      const start = p,
        t = quicVar(a, p),
        l = quicVar(a, t.p),
        end = l.p + l.v;
      if (end > a.length) {
        break;
      }
      p = end;
      const type = t.v,
        chunk = a.subarray(l.p, end),
        name =
          {
            0: "DATA",
            1: "HEADERS",
            3: "CANCEL_PUSH",
            4: "SETTINGS",
            5: "PUSH_PROMISE",
            7: "GOAWAY",
            13: "MAX_PUSH_ID",
          }[type] || "Unknown " + type,
        fields = {
          ...common,
          "http3.frame_type": type,
          "http3.frame_name": name,
          "http3.length": l.v,
        },
        ids = quicIds(s, start, end),
        row = {
          kind: "HTTP/3 Frame",
          data: a.subarray(start, end),
          fields,
          ids,
          info: "Stream " + sid + " · " + name,
          positions: [
            ["http3.frame_type", type, 0, t.n],
            ["http3.length", l.v, t.n, l.n],
          ],
        };
      if (type === 1) {
        row.kind = "HTTP/3 Headers";
        row.data = chunk;
        row.positions = [];
        try {
          const hs = qpackDecode(chunk);
          row.headers = hs;
          fields["http3.header_block"] = true;
          fields["http3.headers.name"] = hs.map((h) => h.name);
          fields["http3.headers.value"] = hs.map((h) => h.value);
          for (const [i, h] of hs.entries()) {
            fields["http3.headers[" + i + "].name"] = h.name;
            fields["http3.headers[" + i + "].value"] = h.value;
            fields["http3.headers[" + i + "].representation"] = h.mode;
            if ([":method", ":path", ":authority", ":status"].includes(h.name)) {
              const k = "http3.headers." + h.name.slice(1);
              fields[k] =
                h.name === ":status" && /^\d{3}$/.test(h.value) ? Number(h.value) : h.value;
            }
          }
          const method = fields["http3.headers.method"],
            status = fields["http3.headers.status"];
          if (streamType === null && !initial && role === "CLIENT" && method) {
            fields["http3.role"] = "request";
            initial = true;
            bodyContext = { ...fields };
          } else if (
            streamType === null &&
            !initial &&
            role === "SERVER" &&
            Number.isInteger(status) &&
            status >= 100
          ) {
            fields["http3.role"] = "response";
            if (status >= 200) {
              initial = true;
              bodyContext = { ...fields };
            }
          } else {
            fields["http3.role"] = "trailer";
          }
          row.info +=
            " · " + (method || status || "trailers") + " " + (fields["http3.headers.path"] || "");
        } catch (e) {
          fields["http3.qpack_error"] = e.message;
          bodyValid = false;
        }
        if (++blockCount > 512) {
          break;
        }
      } else if (type === 0) {
        if (!initial || streamType !== null) {
          bodyValid = false;
        }
        if (bodyBytes + chunk.length > 8 * 1024 * 1024 || body.length >= 20000) {
          bodyValid = false;
        } else {
          body.push(chunk);
          bodyBytes += chunk.length;
          bodyIds.push(...ids);
        }
      } else if (type === 4) {
        if (streamType !== 0) {
          fields["http3.decode_error"] = "SETTINGS outside control stream";
        }
        let q = 0,
          seen = new Set(),
          keys = [],
          vs = [];
        try {
          while (q < chunk.length) {
            if (seen.size >= 256) {
              throw Error("SETTINGS limit");
            }
            const id = quicVar(chunk, q),
              v = quicVar(chunk, id.p);
            if (seen.has(id.v)) {
              throw Error("Duplicate HTTP/3 setting");
            }
            const i = keys.length;
            seen.add(id.v);
            keys.push(id.v);
            vs.push(v.v);
            fields["http3.settings[" + i + "].id"] = id.v;
            fields["http3.settings[" + i + "].value"] = v.v;
            row.positions.push(
              ["http3.settings[" + i + "].id", id.v, l.p - start + q, id.n],
              ["http3.settings[" + i + "].value", v.v, l.p - start + id.p, v.n]
            );
            q = v.p;
          }
          fields["http3.settings.id"] = keys;
          fields["http3.settings.value"] = vs;
        } catch (e) {
          fields["http3.decode_error"] = e.message;
        }
      }
      rows.push(row);
    }
    if (bodyValid && initial && bodyBytes && s.complete && p === a.length && rows.length < 20000) {
      const data = new Uint8Array(bodyBytes);
      let o = 0;
      for (const b of body) {
        data.set(b, o);
        o += b.length;
      }
      rows.push({
        kind: "HTTP/3 Body",
        data,
        ids: [...new Set([...bodyIds, ...quicIds(s, a.length, a.length, true)])].sort(
          (a, b) => a - b
        ),
        fields: {
          ...common,
          ...Object.fromEntries(
            ["http3.role", "http3.headers.method", "http3.headers.path", "http3.headers.status"]
              .filter((k) => bodyContext?.[k] !== undefined)
              .map((k) => [k, bodyContext[k]])
          ),
          "http3.body": true,
          "http3.body.length": bodyBytes,
          "http3.body.complete": true,
        },
        info: "Stream " + sid + " · body " + bodyBytes + " bytes",
      });
    }
  } catch (e) {
    rows.push({
      kind: "HTTP/3 Stream",
      data: a,
      ids: quicIds(s, 0, a.length, true),
      fields: { ...common, "http3.decode_error": e.message },
      info: "Stream " + sid + " · " + e.message,
    });
  }
  return rows;
}
async function quicAnalyze(
  datagrams,
  keylog = new Map(),
  budget = 32 * 1024 * 1024,
  subtle = globalThis.crypto?.subtle
) {
  const rows = [],
    notes = [];
  let retained = 0,
    stopped = false,
    clientDir = null,
    clientCID = null,
    serverCID = null,
    odcid = null,
    ctxInit = null;
  const note = (x) => {
      if (notes.length < 32 && !notes.includes(x)) {
        notes.push(x);
      }
    },
    add = (r) => {
      if (rows.length >= 20000 || retained + r.data.length > budget) {
        stopped = true;
        note("QUIC output limit");
        return false;
      }
      retained += r.data.length;
      rows.push(r);
      return true;
    };
  if (!subtle) {
    return { rows, notes: ["QUIC requires Web Crypto"], retained };
  }
  const packets = [];
  let input = 0;
  for (const d of datagrams) {
    input += d.data.length;
    if (input > 32 * 1024 * 1024 || packets.length >= 20000) {
      note("QUIC input limit");
      break;
    }
    const a = d.data;
    for (let p = 0; p < a.length; ) {
      if (packets.length >= 20000) {
        break;
      }
      if (a[p] & 128) {
        const h = quicLong(a, p);
        if (!h) {
          break;
        }
        packets.push({ ...d, h });
        p = h.end;
      } else {
        if (a[p] & 64) {
          packets.push({ ...d, h: { at: p, end: a.length, type: "1-RTT" } });
        }
        break;
      }
    }
  }
  const initPieces = [[], []],
    hsPieces = [[], []],
    streams = new Map(),
    largest = { Initial: [-1, -1], Handshake: [-1, -1], "1-RTT": [-1, -1] },
    seen = new Map();
  let totalPlain = 0,
    segmentCount = 0;
  async function open(d, h, ctx, epoch, pieces) {
    if (stopped) {
      return null;
    }
    const dir = d.dir,
      role = dir === clientDir ? "CLIENT" : "SERVER",
      result = await quicOpen(d.data, h, ctx, largest[epoch][dir], subtle);
    if (!result) {
      note(epoch + " packet protection could not be verified");
      return null;
    }
    largest[epoch][dir] = Math.max(largest[epoch][dir], result.pn);
    const key = epoch + ":" + dir + ":" + result.pn;
    // Duplicate packet numbers must have identical authenticated plaintext.
    if (seen.has(key)) {
      const old = seen.get(key);
      if (old.length !== result.data.length || old.some((v, i) => v !== result.data[i])) {
        note("Conflicting authenticated QUIC packet number");
        stopped = true;
      }
      return result;
    }
    totalPlain += result.data.length;
    if (totalPlain > 32 * 1024 * 1024) {
      note("QUIC plaintext limit");
      stopped = true;
      return null;
    }
    seen.set(key, result.data);
    const x = quicFrames(result.data),
      fields = {
        quic: true,
        "quic.version": 1,
        "quic.authenticated": true,
        "quic.epoch": epoch,
        "quic.packet_type": epoch,
        "quic.packet_number": result.pn,
        "quic.dcid": h.dcid,
        "quic.role": role,
        ...x.fields,
      };
    if (h.scid !== undefined) {
      fields["quic.scid"] = h.scid;
    }
    add({
      kind: "QUIC Packet",
      data: result.data,
      ids: [d.id],
      dir,
      fields,
      info:
        epoch +
        " PN=" +
        result.pn +
        " · " +
        x.frames
          .slice(0, 4)
          .map((f) => f.name)
          .join(", "),
    });
    if (x.error) {
      note(x.error);
    }
    for (const f of x.frames) {
      if (++segmentCount > 40000) {
        stopped = true;
        note("QUIC segment limit");
        break;
      }
      if (f.type === 6 && pieces) {
        pieces[dir].push({ offset: f.offset, data: f.data, id: d.id });
      }
      if (epoch === "1-RTT" && f.type >= 8 && f.type <= 15) {
        const sk = dir + ":" + f.stream_id;
        let s = streams.get(sk);
        if (!s) {
          if (streams.size >= 1024) {
            note("QUIC stream count limit");
            continue;
          }
          s = { dir, id: f.stream_id, parts: [], reset: false };
          streams.set(sk, s);
        }
        s.parts.push({ offset: f.offset, data: f.data, fin: f.fin, id: d.id });
      }
      if (epoch === "1-RTT" && f.type === 4) {
        const sk = dir + ":" + f.stream_id;
        let s = streams.get(sk);
        if (!s && streams.size < 1024) {
          s = { dir, id: f.stream_id, parts: [], reset: true };
          streams.set(sk, s);
        }
        if (s) {
          s.reset = true;
        }
      }
    }
    return result;
  }
  function handshake(pieces, epoch) {
    const messages = [];
    for (let dir = 0; dir < 2; dir++) {
      const s = quicAssemble(pieces[dir], 4 * 1024 * 1024);
      if (s.error) {
        note(s.error);
        continue;
      }
      if (s.gap) {
        note("QUIC CRYPTO gap");
      }
      const a = s.data;
      let p = 0;
      while (p + 4 <= a.length) {
        const end = p + 4 + a[p + 1] * 65536 + a[p + 2] * 256 + a[p + 3];
        if (end > a.length) {
          break;
        }
        const bytes = a.subarray(p, end),
          f = tlsHandshakeDecode(
            bytes,
            () => {},
            () => {},
            true
          );
        if (f) {
          const row = {
            kind: "QUIC TLS Handshake",
            data: bytes,
            ids: quicIds(s, p, end),
            dir,
            fields: {
              ...f,
              quic: true,
              "quic.authenticated": true,
              "quic.epoch": epoch,
              "quic.role": dir === clientDir ? "CLIENT" : "SERVER",
            },
            info: epoch + " · " + f["tls.handshake.name"],
          };
          if (add(row)) {
            messages.push(row);
          }
        }
        p = end;
      }
    }
    return messages;
  }
  try {
    let firstIndex = -1,
      attempts = 0;
    for (let i = 0; i < packets.length; i++) {
      const d = packets[i],
        h = d.h;
      if (h.version !== 1 || h.type !== "Initial" || h.dlen < 8 || d.data.length < 1200) {
        continue;
      }
      if (++attempts > 64) {
        note("QUIC Initial candidate limit");
        break;
      }
      const cid = Uint8Array.from(h.dcid.match(/../g) || [], (x) => parseInt(x, 16)),
        secret = await quicInitialSecret(cid, "CLIENT", subtle),
        ctx = await quicKeys(secret, 0x1301, subtle),
        r = await quicOpen(d.data, h, ctx, -1, subtle);
      if (!r) {
        continue;
      }
      clientDir = d.dir;
      clientCID = h.scid;
      odcid = h.dcid;
      ctxInit = [null, null];
      ctxInit[clientDir] = ctx;
      ctxInit[1 - clientDir] = await quicKeys(
        await quicInitialSecret(cid, "SERVER", subtle),
        0x1301,
        subtle
      );
      firstIndex = i;
      break;
    }
    if (firstIndex < 0) {
      return {
        rows,
        notes: ["No authenticated client QUIC v1 Initial (capture may start mid-connection)"],
        retained,
      };
    }
    // One connection per UDP flow. Retry, new connection IDs and migration are not guessed.
    let lastIndex = packets.length;
    for (let i = firstIndex; i < packets.length && !stopped; i++) {
      const d = packets[i],
        h = d.h;
      if (h.type === "Retry" || h.type === "Version Negotiation") {
        note("Retry / version negotiation context unsupported");
        lastIndex = i;
        break;
      }
      if (h.type !== "Initial" || h.version !== 1) {
        continue;
      }
      if (d.dir === clientDir) {
        if (h.scid !== clientCID || (h.dcid !== odcid && h.dcid !== serverCID)) {
          note("Additional connection in UDP flow unsupported");
          lastIndex = i;
          break;
        }
      } else if (h.dcid !== clientCID || (serverCID !== null && h.scid !== serverCID)) {
        continue;
      }
      const r = await open(d, h, ctxInit[d.dir], "Initial", initPieces);
      if (r && d.dir !== clientDir) {
        serverCID = h.scid;
      }
    }
    const initial = handshake(initPieces, "Initial"),
      ch = initial.find(
        (r) =>
          r.dir === clientDir &&
          r.fields["tls.handshake.type"] === 1 &&
          !r.fields["tls.handshake.decode_error"]
      ),
      sh = initial.find(
        (r) =>
          r.dir !== clientDir &&
          r.fields["tls.handshake.type"] === 2 &&
          !r.fields["tls.handshake.decode_error"]
      );
    if (!ch || !sh || serverCID === null || sh.fields["tls.handshake.hello_retry_request"]) {
      return { rows, notes, retained };
    }
    const random = ch.fields["tls.handshake.random"],
      cipher = sh.fields["tls.handshake.selected_cipher"];
    if (
      sh.fields["tls.handshake.negotiated_version"] !== 0x0304 ||
      ![0x1301, 0x1302].includes(cipher)
    ) {
      note("Unsupported QUIC TLS cipher/version");
      return { rows, notes, retained };
    }
    const derive = async (epoch) => {
      const cs = keylog.get("CLIENT_" + epoch + ":" + random),
        ss = keylog.get("SERVER_" + epoch + ":" + random),
        k = [null, null];
      if (cs) {
        k[clientDir] = await quicKeys(cs, cipher, subtle);
      }
      if (ss) {
        k[1 - clientDir] = await quicKeys(ss, cipher, subtle);
      }
      return k;
    };
    if (!keylog.size) {
      return { rows, notes, retained };
    }
    const hs = await derive("HANDSHAKE_TRAFFIC_SECRET");
    for (let i = firstIndex; i < lastIndex && !stopped; i++) {
      const d = packets[i],
        h = d.h,
        dest = d.dir === clientDir ? serverCID : clientCID;
      if (h.type === "Handshake" && h.version === 1 && h.dcid === dest && hs[d.dir]) {
        await open(d, h, hs[d.dir], "Handshake", hsPieces);
      }
    }
    const handshakeRows = handshake(hsPieces, "Handshake"),
      ee = handshakeRows.find(
        (r) =>
          r.dir !== clientDir &&
          r.fields["tls.handshake.type"] === 8 &&
          !r.fields["tls.handshake.decode_error"]
      ),
      alpn = ee?.fields["tls.handshake.alpn"];
    if (alpn) {
      for (const r of rows) {
        r.fields["quic.alpn"] = alpn;
      }
    }
    const app = await derive("TRAFFIC_SECRET_0");
    for (let i = firstIndex; i < lastIndex && !stopped; i++) {
      const d = packets[i],
        h = d.h;
      if (h.type !== "1-RTT" || !app[d.dir]) {
        continue;
      }
      const dest = d.dir === clientDir ? serverCID : clientCID,
        n = dest.length / 2,
        at = h.at + 1;
      if (at + n > d.data.length || tlsHex(d.data.subarray(at, at + n)) !== dest) {
        continue;
      }
      await open(d, { ...h, dcid: dest, pnOff: at + n }, app[d.dir], "1-RTT", null);
    }
    if (alpn) {
      for (const r of rows) {
        r.fields["quic.alpn"] = alpn;
      }
    }
    if (alpn === "h3" && !stopped) {
      for (const s of streams.values()) {
        const a = quicAssemble(s.parts);
        if (a.error) {
          note(a.error);
          continue;
        }
        if (a.gap) {
          note("QUIC STREAM gap");
        }
        if (s.reset) {
          a.complete = false;
        }
        for (const r of h3Rows(a, s.id, s.dir === clientDir ? "CLIENT" : "SERVER")) {
          if (
            !add({
              ...r,
              dir: s.dir,
              fields: { ...r.fields, "quic.alpn": alpn },
            })
          ) {
            break;
          }
        }
        if (stopped) {
          break;
        }
      }
    }
  } catch (e) {
    note(e.message);
  }
  return { rows, notes, retained };
}

class HpackDecoder {
  constructor(maxAllowed = 4096) {
    this.entries = [];
    this.size = 0;
    this.limit = 4096;
    this.maxAllowed = Math.min(65536, Math.max(0, maxAllowed));
    this.valid = true;
  }
  evict() {
    while (this.size > this.limit && this.entries.length) {
      this.size -= this.entries.pop().size;
    }
  }
  lookup(i) {
    if (i > 0 && i < HPACK_STATIC.length) {
      return HPACK_STATIC[i];
    }
    const e = this.entries[i - HPACK_STATIC.length];
    if (!e) {
      throw Error("Invalid HPACK index " + i);
    }
    return e.pair;
  }
  insert(name, value) {
    const size = 32 + name.length + value.length;
    if (size > this.limit) {
      this.entries = [];
      this.size = 0;
      return;
    }
    this.entries.unshift({ pair: [name, value], size });
    this.size += size;
    this.evict();
  }
  decode(a) {
    if (!this.valid) {
      throw Error("HPACK context unavailable after decode error");
    }
    let p = 0,
      bytes = 0,
      updated = 0;
    const out = [];
    const integer = (n) => {
      if (p >= a.length) {
        throw Error("Truncated HPACK integer");
      }
      const mask = (1 << n) - 1;
      let x = a[p++] & mask;
      if (x !== mask) {
        return x;
      }
      for (let shift = 0, i = 0; i < 5; i++, shift += 7) {
        if (p >= a.length) {
          throw Error("Truncated HPACK integer");
        }
        const b = a[p++];
        x += (b & 127) * 2 ** shift;
        if (x > 0x7fffffff) {
          throw Error("HPACK integer limit");
        }
        if (!(b & 128)) {
          return x;
        }
      }
      throw Error("HPACK integer continuation limit");
    };
    const str = () => {
      if (p >= a.length) {
        throw Error("Truncated HPACK string");
      }
      const h = !!(a[p] & 128),
        n = integer(7);
      if (n > 131072 || p + n > a.length) {
        throw Error("HPACK string length limit/truncation");
      }
      const chunk = a.subarray(p, p + n);
      p += n;
      return h ? hpackHuffman(chunk) : hpackByteString(chunk);
    };
    try {
      if (a.length > 1024 * 1024) {
        throw Error("HPACK block size limit");
      }
      while (p < a.length) {
        const start = p,
          b = a[p];
        let name, value, mode;
        if (b & 128) {
          const i = integer(7);
          [name, value] = this.lookup(i);
          mode = "Indexed";
        } else if (b & 64) {
          const i = integer(6);
          name = i ? this.lookup(i)[0] : str();
          value = str();
          this.insert(name, value);
          mode = "Incremental indexing";
        } else if (b & 32) {
          if (out.length || ++updated > 2) {
            throw Error("Misplaced HPACK table update");
          }
          const n = integer(5);
          if (n > this.maxAllowed) {
            throw Error("HPACK table size exceeds peer/implementation limit");
          }
          this.limit = n;
          this.evict();
          continue;
        } else {
          const i = integer(4);
          name = i ? this.lookup(i)[0] : str();
          value = str();
          mode = b & 16 ? "Never indexed" : "Without indexing";
        }
        bytes += 32 + name.length + value.length;
        if (bytes > 256 * 1024 || out.length >= 512) {
          throw Error("HPACK header list limit");
        }
        out.push({ name, value, mode, off: start, len: p - start });
      }
      return out;
    } catch (e) {
      this.valid = false;
      throw e;
    }
  }
}
function h2Preface(a) {
  return a.length >= H2_PREFACE.length && H2_PREFACE.every((x, i) => a[i] === x);
}
function h2FrameFields(a, put = () => {}, group = () => {}) {
  if (a.length < 9) {
    return null;
  }
  const d = new DataView(a.buffer, a.byteOffset, a.byteLength),
    n = a[0] * 65536 + d.getUint16(1),
    type = a[3],
    flags = a[4],
    raw = d.getUint32(5),
    sid = raw & 0x7fffffff;
  if (a.length !== 9 + n) {
    return null;
  }
  const f = {},
    p = (k, v, o = -1, l = 0) => {
      f["http2." + k] = v;
      put("http2." + k, v, o, l);
    },
    bad = (msg) => {
      p("malformed", msg);
      return { fields: f, type, sid, flags };
    };
  group("HTTP/2 " + (H2_TYPES[type] ?? "Extension"));
  f.http2 = true;
  put("http2", true);
  p("length", n, 0, 3);
  p("type", type, 3, 1);
  p("type_name", H2_TYPES[type] ?? "Unknown extension");
  p("flags", flags, 4, 1);
  p("streamid", sid, 5, 4);
  p("stream_id", sid, 5, 4);
  p("reserved", !!(raw >>> 31), 5, 4);
  if (([0, 1, 2, 3, 5, 9].includes(type) && sid === 0) || ([4, 6, 7].includes(type) && sid !== 0)) {
    return bad("Invalid stream identifier for frame type");
  }
  if ([0, 1].includes(type)) {
    p("flags.end_stream", !!(flags & 1), 4, 1);
  }
  if ([1, 5, 9].includes(type)) {
    p("flags.end_headers", !!(flags & 4), 4, 1);
  }
  if ([0, 1, 5].includes(type)) {
    p("flags.padded", !!(flags & 8), 4, 1);
  }
  if (type === 1) {
    p("flags.priority", !!(flags & 32), 4, 1);
  }
  if ([4, 6].includes(type)) {
    p("flags.ack", !!(flags & 1), 4, 1);
  }
  let at = 9,
    end = a.length,
    promised;
  if ([0, 1, 5].includes(type) && flags & 8) {
    if (at >= end) {
      return bad("Missing pad length");
    }
    const pad = a[at++];
    p("padding", pad, 9, 1);
    if (pad > end - at) {
      return bad("Invalid padding");
    }
    end -= pad;
  }
  if (type === 2 || (type === 1 && flags & 32)) {
    if (at + 5 > end || (type === 2 && n !== 5)) {
      return bad("Invalid priority length");
    }
    const dep = d.getUint32(at);
    p("priority.stream_dependency", dep & 0x7fffffff, at, 4);
    p("priority.exclusive", !!(dep >>> 31), at, 4);
    p("priority.weight", a[at + 4] + 1, at + 4, 1);
    at += 5;
    if ((dep & 0x7fffffff) === sid) {
      return bad("Self dependency");
    }
  }
  if (type === 5) {
    if (at + 4 > end) {
      return bad("Missing promised stream");
    }
    promised = d.getUint32(at) & 0x7fffffff;
    p("promised_stream_id", promised, at, 4);
    at += 4;
    if (!promised) {
      return bad("Invalid promised stream");
    }
  }
  if (type === 0) {
    p("data.len", end - at, at, end - at);
  }
  if (type === 4) {
    if (n % 6 || (flags & 1 && n) || n > 1536) {
      return bad("Invalid SETTINGS length / item limit");
    }
    const ids = [],
      values = [];
    for (let q = 9; q < a.length; q += 6) {
      const i = d.getUint16(q),
        v = d.getUint32(q + 2);
      ids.push(i);
      values.push(v);
      const k = "settings[" + (ids.length - 1) + "].";
      p(k + "id", i, q, 2);
      p(k + "name", H2_SETTINGS[i] ?? "Unknown");
      p(k + "value", v, q + 2, 4);
      if (
        (i === 2 && v > 1) ||
        (i === 4 && v > 0x7fffffff) ||
        (i === 5 && (v < 16384 || v > 16777215))
      ) {
        return bad("Invalid SETTINGS value");
      }
    }
    if (ids.length) {
      p("settings.id", ids);
      p("settings.value", values);
    }
  }
  if (type === 3 || type === 7) {
    if ((type === 3 && n !== 4) || (type === 7 && n < 8)) {
      return bad("Invalid error frame length");
    }
    if (type === 7) {
      p("goaway.last_stream_id", d.getUint32(9) & 0x7fffffff, 9, 4);
      at = 13;
    }
    const code = d.getUint32(at);
    p("error_code", code, at, 4);
    p("error_name", H2_ERRORS[code] ?? "Unknown error");
  }
  if (type === 6) {
    if (n !== 8) {
      return bad("Invalid PING length");
    }
    p("ping.data", tlsHex(a.subarray(9)), 9, 8);
  }
  if (type === 8) {
    if (n !== 4) {
      return bad("Invalid WINDOW_UPDATE length");
    }
    const x = d.getUint32(9) & 0x7fffffff;
    p("window_size_increment", x, 9, 4);
    if (!x) {
      return bad("Zero window increment");
    }
  }
  return { fields: f, type, sid, flags, from: at, to: end, promised };
}
function h2Frames(a, client = false) {
  const rows = [],
    notes = [];
  let at = client ? 24 : 0;
  if (client && !h2Preface(a)) {
    return { rows, notes: ["Missing HTTP/2 preface"] };
  }
  if (client) {
    rows.push({
      at: 0,
      end: 24,
      preface: true,
      fields: { http2: true, "http2.preface": true },
      info: "Client connection preface",
    });
  }
  let first = true;
  while (at < a.length && rows.length < 20000) {
    if (a.length - at < 9) {
      notes.push("Incomplete HTTP/2 frame header at " + at);
      break;
    }
    const n = a[at] * 65536 + a[at + 1] * 256 + a[at + 2],
      end = at + 9 + n;
    if (end > a.length) {
      notes.push("Incomplete HTTP/2 frame at " + at);
      break;
    }
    const f = h2FrameFields(a.subarray(at, end));
    if (first && (f.type !== 4 || f.flags & 1 || f.sid || f.fields["http2.malformed"])) {
      notes.push("Expected initial non-ACK SETTINGS");
      break;
    }
    first = false;
    rows.push({
      ...f,
      at,
      end,
      info: (H2_TYPES[f.type] ?? "Extension") + " · Stream " + f.sid,
    });
    at = end;
  }
  if (at < a.length && rows.length >= 20000) {
    notes.push("HTTP/2 frame count limit");
  }
  return { rows, notes };
}
function h2HeaderFields(headers, sid, roleHint) {
  const f = {
      http2: true,
      "http2.header_block": true,
      "http2.streamid": sid,
      "http2.stream_id": sid,
      "http2.header.count": headers.length,
    },
    names = [],
    values = [];
  let regular = false,
    warn = "",
    pseudo = new Set();
  const fields = {
    ":method": "method",
    ":path": "path",
    ":scheme": "scheme",
    ":authority": "authority",
    ":status": "status",
    "content-type": "content_type",
    "content-encoding": "content_encoding",
    "content-length": "content_length",
  };
  for (const [i, h] of headers.entries()) {
    const { name, value } = h;
    names.push(name);
    values.push(value);
    f["http2.headers[" + i + "].name"] = name;
    f["http2.headers[" + i + "].value"] = value;
    f["http2.headers[" + i + "].representation"] = h.mode;
    if (
      !name ||
      name !== name.toLowerCase() ||
      /[\x00-\x20\x7f]/.test(name) ||
      /[\x00\r\n]/.test(value)
    ) {
      warn ||= "Invalid header name/value";
    }
    if (name.startsWith(":")) {
      if (regular || pseudo.has(name)) {
        warn ||= "Invalid pseudo-header ordering/duplication";
      }
      pseudo.add(name);
    } else {
      regular = true;
    }
    const k = Object.hasOwn(fields, name) ? fields[name] : null;
    if (k) {
      const v = k === "status" ? (/^[1-5]\d{2}$/.test(value) ? Number(value) : null) : value;
      if (v === null) {
        warn ||= "Invalid status";
      } else {
        f["http2.headers." + k] = v;
      }
    }
  }
  f["http2.header.name"] = names;
  f["http2.header.value"] = values;
  if (pseudo.has(":method") && pseudo.has(":status")) {
    warn ||= "Mixed request and response pseudo-headers";
  }
  f["http2.role"] =
    roleHint === "push"
      ? "push"
      : pseudo.has(":method")
        ? "request"
        : pseudo.has(":status")
          ? "response"
          : "trailer";
  if (warn) {
    f["http2.malformed"] = warn;
  }
  return f;
}
function h2Join(parts, limit = 32 * 1024 * 1024) {
  let n = 0;
  for (const x of parts) {
    n += x.length;
    if (n > limit) {
      throw Error("HTTP/2 assembly limit");
    }
  }
  const a = new Uint8Array(n);
  let p = 0;
  for (const x of parts) {
    a.set(x, p);
    p += x.length;
  }
  return a;
}
function h2AnalyzeDirection(a, parsed, client, peerMax = 4096) {
  const messages = [],
    notes = [],
    hpack = new HpackDecoder(peerMax),
    streams = new Map();
  let pending = null,
    retained = 0,
    bodyBuffered = 0,
    bodyParts = 0;
  const note = (s) => {
    if (notes.length < 64) {
      notes.push(s);
    }
  };
  function add(row) {
    if (messages.length >= 30000 || retained + row.data.length > 32 * 1024 * 1024) {
      note("HTTP/2 output limit");
      return false;
    }
    retained += row.data.length;
    messages.push(row);
    return true;
  }
  const discard = (sid) => {
    const st = streams.get(sid);
    if (st) {
      bodyBuffered -= st.bytes;
      bodyParts -= st.parts.length;
      streams.delete(sid);
    }
  };
  const finish = (sid, range) => {
    const st = streams.get(sid);
    if (!st) {
      return;
    }
    discard(sid);
    if (st.bad || !st.parts.length) {
      return;
    }
    const data = h2Join(st.parts, 8 * 1024 * 1024),
      fields = {
        http2: true,
        "http2.streamid": sid,
        "http2.stream_id": sid,
        "http2.body": true,
        "http2.body.complete": true,
        "http2.body.length": data.length,
        "http2.body.frames": st.parts.length,
        "http2.role": st.role,
      };
    for (const k of [
      "method",
      "path",
      "status",
      "authority",
      "content_type",
      "content_encoding",
      "content_length",
    ]) {
      const v = st.headers["http2.headers." + k];
      if (v !== undefined) {
        fields["http2.headers." + k] = v;
      }
    }
    const len = fields["http2.headers.content_length"];
    if (typeof len === "string" && /^\d+$/.test(len) && Number.isSafeInteger(Number(len))) {
      fields["http2.body.content_length_match"] = Number(len) === data.length;
    }
    add({
      kind: "HTTP/2 Body",
      data,
      ranges: [...st.ranges, range],
      fields,
      info: "Stream " + sid + " · " + st.role + " body (" + data.length + " bytes)",
    });
  };
  function headerDone(block) {
    const sid = block.sid,
      compressed = h2Join(block.parts, 1024 * 1024);
    let headers = [],
      fields;
    try {
      headers = hpack.decode(compressed);
      fields = h2HeaderFields(headers, sid, block.push ? "push" : null);
      fields["http2.hpack.status"] = "Decoded";
      fields["http2.hpack.table_size"] = hpack.size;
      fields["http2.hpack.table_limit"] = hpack.limit;
    } catch (e) {
      fields = {
        http2: true,
        "http2.header_block": true,
        "http2.streamid": sid,
        "http2.stream_id": sid,
        "http2.hpack.status": e.message,
        "http2.malformed": "HPACK context unavailable",
      };
      note(e.message);
      discard(sid);
    }
    fields["http2.header_block.length"] = compressed.length;
    fields["http2.header_block.fragments"] = block.parts.length;
    fields["http2.flags.end_stream"] = block.endStream;
    if (block.push) {
      fields["http2.promised_stream_id"] = block.promised;
    }
    const role = fields["http2.role"],
      label =
        fields["http2.headers.method"] ?? fields["http2.headers.status"] ?? role ?? "header block";
    add({
      kind: "HTTP/2 Headers",
      data: compressed,
      ranges: block.ranges,
      fields,
      headers,
      info:
        "Stream " +
        sid +
        " · " +
        label +
        (fields["http2.headers.path"] ? " " + fields["http2.headers.path"] : ""),
    });
    if (!fields["http2.malformed"] && !block.push) {
      if (role === "request" || (role === "response" && fields["http2.headers.status"] >= 200)) {
        discard(sid);
        if (streams.size < 4096) {
          streams.set(sid, {
            role,
            headers: fields,
            parts: [],
            ranges: [],
            bytes: 0,
            bad: false,
          });
        } else {
          note("HTTP/2 stream limit");
        }
      }
      if (block.endStream) {
        finish(sid, block.ranges.at(-1));
      }
    }
  }
  for (const r of parsed.rows) {
    const bytes = a.subarray(r.at, r.end);
    if (
      !add({
        kind: r.preface ? "HTTP/2 Preface" : "HTTP/2 Frame",
        data: bytes,
        ranges: [[r.at, r.end]],
        fields: r.fields,
        info: r.info,
      })
    ) {
      break;
    }
    if (r.preface) {
      continue;
    }
    const sid = r.sid,
      range = [r.at, r.end];
    if (r.fields["http2.malformed"]) {
      note(r.fields["http2.malformed"] + " at " + r.at);
      if ([1, 5, 9].includes(r.type) || pending) {
        hpack.valid = false;
        pending = null;
      }
      discard(sid);
      continue;
    }
    if (pending && (r.type !== 9 || sid !== pending.sid)) {
      note("Interleaved frame in CONTINUATION sequence");
      hpack.valid = false;
      pending = null;
    }
    if (r.type === 1 || r.type === 5) {
      pending = {
        sid,
        parts: [],
        ranges: [],
        size: 0,
        endStream: r.type === 1 && !!(r.flags & 1),
        push: r.type === 5,
        promised: r.promised,
      };
    }
    if ([1, 5, 9].includes(r.type)) {
      if (!pending) {
        hpack.valid = false;
        note("Unexpected CONTINUATION");
        continue;
      }
      const part = bytes.subarray(r.from, r.to);
      pending.size += part.length;
      if (pending.size > 1024 * 1024 || pending.parts.length >= 4096) {
        note("HPACK block limit");
        pending = null;
        hpack.valid = false;
        continue;
      }
      pending.parts.push(part);
      pending.ranges.push(range);
      if (r.flags & 4) {
        headerDone(pending);
        pending = null;
      }
      continue;
    }
    if (r.type === 3) {
      discard(sid);
      continue;
    }
    if (r.type === 0) {
      const st = streams.get(sid);
      if (!st) {
        continue;
      }
      const data = bytes.subarray(r.from, r.to);
      if (data.length && !st.bad) {
        if (
          st.bytes + data.length > 8 * 1024 * 1024 ||
          bodyBuffered + data.length > 32 * 1024 * 1024 ||
          bodyParts >= 20000
        ) {
          discard(sid);
          note("HTTP/2 body buffer limit");
          continue;
        }
        st.parts.push(data);
        st.ranges.push(range);
        st.bytes += data.length;
        bodyBuffered += data.length;
        bodyParts++;
      }
      if (r.flags & 1) {
        finish(sid, range);
      }
    }
  }
  if (pending) {
    note("Incomplete header block");
  }
  return { messages, notes, openStreams: streams.size };
}
function h2Duplex(dirs) {
  const client = dirs.find((d) => h2Preface(d.data));
  if (!client || dirs.length !== 2) {
    return null;
  }
  const server = dirs.find((d) => d !== client),
    c = h2Frames(client.data, true),
    s = h2Frames(server.data, false);
  if (!c.rows.some((r) => r.type === 4) || !s.rows.some((r) => r.type === 4)) {
    return {
      dirs: [],
      notes: ["HTTP/2 initial SETTINGS missing; no header decode"],
    };
  }
  // Limit to peer-advertised capacity observed anywhere in this connection.
  // Sender ACK / resize ordering and negotiated max frame size are not verified.
  const max = (p) => {
    let m = 4096;
    for (const r of p.rows) {
      if (r.type === 4 && !r.fields["http2.malformed"]) {
        for (const [i, id] of (r.fields["http2.settings.id"] ?? []).entries()) {
          if (id === 1) {
            m = Math.max(m, r.fields["http2.settings.value"][i]);
          }
        }
      }
    }
    return m;
  };
  return {
    dirs: [
      {
        ...client,
        ...h2AnalyzeDirection(client.data, c, true, max(s)),
        frameNotes: c.notes,
      },
      {
        ...server,
        ...h2AnalyzeDirection(server.data, s, false, max(c)),
        frameNotes: s.notes,
      },
    ],
    notes: [],
  };
}

function httpStreamBytes(stream) {
  const parts = [],
    ranges = [];
  let total = 0;
  for (const p of stream.parts) {
    if (p.gap) {
      break;
    }
    if (p.data?.length) {
      ranges.push({ start: total, end: total + p.data.length, id: p.id });
      parts.push(p.data);
      total += p.data.length;
    }
  }
  if (total > 32 * 1024 * 1024) {
    throw Error("HTTP stream limit");
  }
  const data = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    data.set(p, at);
    at += p.length;
  }
  return { data, ranges };
}
