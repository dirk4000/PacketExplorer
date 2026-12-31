// TCNOpen-style XML project: compile dataset layout once, decode only matching PD packets.
const XML_TYPES = [
  "",
  "BOOL8",
  "CHAR8",
  "UTF16",
  "INT8",
  "INT16",
  "INT32",
  "INT64",
  "UINT8",
  "UINT16",
  "UINT32",
  "UINT64",
  "REAL32",
  "REAL64",
  "TIMEDATE32",
  "TIMEDATE48",
  "TIMEDATE64",
];
const XML_SIZE = [0, 1, 1, 2, 1, 2, 4, 8, 1, 2, 4, 8, 4, 8, 4, 6, 8];
const xmlKey = (s) => String(s).replace(/[^A-Za-z0-9_]/g, "_") || "unnamed";
function compileXmlProjects(projects) {
  const datasets = new Map(),
    names = new Map(),
    telegrams = new Map(),
    catalog = new Map();
  const all = (d, n) => [...d.getElementsByTagNameNS("*", n)];
  const int = (v, what) => {
    if (v == null || !/^\d+$/.test(v) || !Number.isSafeInteger(+v)) {
      throw Error("XML: invalid " + what);
    }
    return +v;
  };
  for (const project of projects) {
    if (/<!DOCTYPE|<!ENTITY/i.test(project.code)) {
      throw Error("XML: DTD/entities not allowed");
    }
    const doc = new DOMParser().parseFromString(project.code, "application/xml");
    if (doc.querySelector("parsererror")) {
      throw Error(project.name + ": Invalid XML");
    }
    for (const ds of all(doc, "data-set")) {
      const id = int(ds.getAttribute("id"), "Dataset-ID"),
        name = ds.getAttribute("name") || String(id);
      const elements = [...ds.children]
        .filter((e) => e.localName === "element")
        .map((e, i) => {
          const type = (e.getAttribute("type") || "").trim(),
            key = xmlKey(e.getAttribute("name") || "element" + i),
            count = int(e.getAttribute("array-size") ?? "1", "array-size"),
            scale = Number(e.getAttribute("scale") ?? 1),
            offset = Number(e.getAttribute("offset") ?? 0);
          if (!type || !Number.isFinite(scale) || !Number.isFinite(offset) || count > 100000) {
            throw Error("XML: invalid element " + key);
          }
          return {
            type,
            key,
            count,
            scale,
            offset,
            unit: e.getAttribute("unit") || "",
          };
        });
      if (!elements.length) {
        throw Error("Empty dataset " + id);
      }
      if (new Set(elements.map((e) => e.key)).size !== elements.length) {
        throw Error("Duplicate element names in dataset " + id);
      }
      const sig = JSON.stringify(elements);
      if (datasets.has(id) && datasets.get(id).sig !== sig) {
        throw Error("Conflicting dataset ID " + id);
      }
      const dsDef = { id, name, elements, sig };
      datasets.set(id, dsDef);
      if (names.has(name) && names.get(name) !== id) {
        throw Error("Ambiguous dataset name " + name);
      }
      names.set(name, id);
    }
    for (const t of all(doc, "telegram")) {
      if (!t.hasAttribute("data-set-id")) {
        continue;
      }
      const com = int(t.getAttribute("com-id"), "ComID"),
        id = int(t.getAttribute("data-set-id"), "Dataset-ID");
      const pd = [...t.children].find((e) => e.localName === "pd-parameter"),
        iface = t.parentElement,
        defaultPd = [...iface.children].find((e) => e.localName === "pd-com-parameter");
      const cycle = pd?.getAttribute("cycle"),
        marshall = pd?.getAttribute("marshall") ?? defaultPd?.getAttribute("marshall");
      const timeout = pd?.getAttribute("timeout") ?? defaultPd?.getAttribute("timeout-value");
      const param = t.getAttribute("com-parameter-id");
      const def = {
        id,
        name: t.getAttribute("name") || "",
        cycle: cycle != null ? Number(cycle) : undefined,
        timeout: timeout != null ? Number(timeout) : undefined,
        param: param != null ? Number(param) : undefined,
        marshall,
        off: marshall === "off",
      };
      if (telegrams.has(com) && telegrams.get(com).id !== id) {
        throw Error("Ambiguous ComID " + com);
      }
      if (!telegrams.has(com)) {
        telegrams.set(com, def);
      } else {
        const prior = telegrams.get(com);
        if (def.off) {
          prior.off = true;
        }
        if (def.cycle !== prior.cycle || def.timeout !== prior.timeout) {
          prior.timingAmbiguous = true;
        }
      }
    }
  }
  const resolve = (e) => {
    const type = e.type.toUpperCase().replace(/^TRDP_/, "");
    const n = /^\d+$/.test(type) ? +type : XML_TYPES.indexOf(type);
    if (n >= 1 && n <= 16) {
      return { n };
    }
    const id = /^\d+$/.test(type) ? +type : names.get(e.type);
    const ds = datasets.get(id);
    if (!ds) {
      throw Error("Unknown dataset type " + e.type);
    }
    return { ds };
  };
  const layout = (ds, prefix, stack = []) => {
    if (stack.includes(ds.id) || stack.length > 32) {
      throw Error("Recursive dataset " + ds.id);
    }
    return ds.elements.map((e) => {
      const r = resolve(e),
        key = prefix + "." + e.key;
      if (r.ds) {
        if (e.count === 0 || e.count > 1024) {
          throw Error("Dynamic or oversized nested dataset array: " + key);
        }
        return {
          ...e,
          key,
          children:
            e.count === 1
              ? layout(r.ds, key, [...stack, ds.id])
              : Array.from({ length: e.count }, (_, i) =>
                  layout(r.ds, key + ".i" + i, [...stack, ds.id])
                ).flat(),
        };
      }
      const desc = "TRDP " + XML_TYPES[r.n] + (e.unit ? " [" + e.unit + "]" : "");
      catalog.set(key, desc);
      if (e.scale !== 1 || e.offset !== 0) {
        catalog.set(key + ".raw", desc + " (raw)");
      }
      return { ...e, key, n: r.n };
    });
  };
  for (const [com, t] of telegrams) {
    const ds = datasets.get(t.id);
    if (!ds) {
      throw Error("ComID " + com + ": Dataset " + t.id + " missing");
    }
    t.layout = layout(ds, "trdp.data.c" + com);
    t.dataset = ds.name;
  }
  return { telegrams, catalog };
}
function decodeXmlData(project, p, buf, detail = false) {
  const t = project.telegrams.get(p.f["trdp.comid"]);
  if (!t || !p.f.trdp || p.f["trdp.md"]) {
    return [];
  }
  const out = [];
  const add = (key, v, off = -1, len = 0) => out.push({ key, v, off, len });
  add("trdp.xml.dataset_id", t.id);
  add("trdp.xml.dataset", t.dataset);
  add("trdp.xml.telegram", t.name);
  if (Number.isFinite(t.cycle)) {
    add("trdp.xml.cycle_us", t.cycle);
  }
  if (Number.isFinite(t.timeout)) {
    add("trdp.xml.timeout_us", t.timeout);
  }
  if (Number.isFinite(t.param)) {
    add("trdp.xml.com_parameter_id", t.param);
  }
  if (t.marshall != null) {
    add("trdp.xml.marshall", t.marshall);
  }
  try {
    if (t.off) {
      throw Error("Configuration: marshall=off; memory layout unknown");
    }
    const start = p.payload + 40,
      len = p.f["trdp.dataset_length"];
    if (start + len > p.payloadEnd) {
      throw Error("Dataset abgeschnitten");
    }
    const d = new DataView(buf, p.off + start, len);
    let pos = 0,
      previous;
    const read = (n) => {
      const size = XML_SIZE[n];
      if (pos + size > len) {
        throw Error("Dataset too short");
      }
      const at = pos;
      pos += size;
      switch (n) {
        case 1:
          return d.getUint8(at) !== 0;
        case 2:
        case 8:
          return d.getUint8(at);
        case 3:
        case 9:
          return d.getUint16(at);
        case 4:
          return d.getInt8(at);
        case 5:
          return d.getInt16(at);
        case 6:
          return d.getInt32(at);
        case 7:
        case 11: {
          const v = n === 7 ? d.getBigInt64(at) : d.getBigUint64(at);
          return v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= BigInt(Number.MIN_SAFE_INTEGER)
            ? Number(v)
            : v.toString();
        }
        case 10:
        case 14:
          return d.getUint32(at);
        case 12:
          return d.getFloat32(at);
        case 13:
          return d.getFloat64(at);
        case 15:
          return d.getUint32(at) + d.getUint16(at + 4) / 65536;
        case 16:
          return d.getUint32(at) + d.getInt32(at + 4) / 1e6;
      }
    };
    const walk = (entries) => {
      let previous;
      for (const e of entries) {
        if (e.children) {
          walk(e.children);
          previous = undefined;
          continue;
        }
        const at = pos;
        let count = e.count;
        if (count === 0) {
          if (!Number.isSafeInteger(previous) || previous < 0) {
            throw Error("Dynamic array without preceding length field: " + e.key);
          }
          count = previous;
        }
        if (count * XML_SIZE[e.n] > len - pos) {
          throw Error("Array exceeds dataset: " + e.key);
        }
        const a = [];
        for (let i = 0; i < count; i++) {
          a.push(read(e.n));
        }
        previous = e.count === 1 ? a[0] : undefined;
        let v = e.count === 1 ? a[0] : a;
        if (e.n === 2 && e.count !== 1) {
          v = new TextDecoder().decode(Uint8Array.from(a)).replace(/\0.*$/s, "");
        }
        if (e.n === 3 && e.count !== 1) {
          v = String.fromCharCode(...a).replace(/\0.*$/s, "");
        }
        if (e.scale !== 1 || e.offset !== 0) {
          add(e.key + ".raw", v, start + at, pos - at);
          const scale = (x) => (typeof x === "number" ? x * e.scale + e.offset : x);
          v = Array.isArray(v) ? v.map(scale) : scale(v);
        }
        add(e.key, v, start + at, pos - at);
        if (detail && Array.isArray(v)) {
          for (let i = 0; i < Math.min(v.length, 256); i++) {
            const pos = start + at + i * XML_SIZE[e.n];
            add(e.key + "[" + i + "]", v[i], pos, XML_SIZE[e.n]);
            if (e.scale !== 1 || e.offset !== 0) {
              add(e.key + ".raw[" + i + "]", a[i], pos, XML_SIZE[e.n]);
            }
          }
        }
      }
    };
    walk(t.layout);
    if (pos !== len) {
      add("trdp.xml.warning", "Nicht dekodierte Bytes: " + (len - pos));
    }
  } catch (e) {
    return out
      .filter((x) => x.key.startsWith("trdp.xml."))
      .concat({ key: "trdp.xml.error", v: e.message, off: -1, len: 0 });
  }
  return out;
}
Object.assign(BASE_FIELDS, {
  "trdp.xml.dataset_id": "Projektierte Dataset-ID",
  "trdp.xml.dataset": "Dataset name",
  "trdp.xml.telegram": "Telegram name",
  "trdp.xml.cycle_us": "Nominal cycle (µs)",
  "trdp.xml.timeout_us": "Configured timeout (µs)",
  "trdp.xml.com_parameter_id": "Communication parameter ID",
  "trdp.xml.marshall": "Marshalling setting",
  "trdp.xml.error": "XML-Decode error",
  "trdp.xml.warning": "XML decode warning",
});

const PAYLOAD_FILTER_KEYS = new Set(["udp.payload", "tcp.payload", "frame.bytes"]);
Object.assign(BASE_FIELDS, {
  "frame.bytes":
    "Complete captured packet bytes, including headers (hex contains and hex regex matches)",
  "udp.payload": "Captured UDP payload bytes (display filter: quoted text or hex bytes)",
  "tcp.payload": "Captured TCP segment payload bytes (display filter: quoted text or hex bytes)",
});
