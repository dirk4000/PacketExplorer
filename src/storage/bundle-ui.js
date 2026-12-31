// PacketExplorer Bundle v1: standard ZIP, stored export and stored/deflate import.
const zipLimit = 256 * 1024 * 1024,
  zipEncoder = new TextEncoder(),
  zipDecoder = new TextDecoder("utf-8", { fatal: true });
const zipCRCtable = Uint32Array.from({ length: 256 }, (_, i) => {
  let c = i;
  for (let j = 0; j < 8; j++) {
    c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return c >>> 0;
});
function zipCRC(a) {
  let c = 0xffffffff;
  for (const b of a) {
    c = (c >>> 8) ^ zipCRCtable[(c ^ b) & 255];
  }
  return (c ^ 0xffffffff) >>> 0;
}
function zipPath(p) {
  if (
    typeof p !== "string" ||
    !p ||
    p.length > 512 ||
    p.includes("\\") ||
    p.includes(":") ||
    p.includes("\0") ||
    p.split("/").some((x) => !x || x === "." || x === "..")
  ) {
    throw Error("Invalid ZIP path: " + p);
  }
  return p;
}
async function zipRead(file) {
  if (file.size > zipLimit || file.size < 22) {
    throw Error("ZIP: size outside 22 B–256 MiB");
  }
  const a = new Uint8Array(await file.arrayBuffer()),
    d = new DataView(a.buffer);
  let e = -1;
  for (let i = a.length - 22; i >= Math.max(0, a.length - 65557); i--) {
    if (d.getUint32(i, true) === 0x06054b50 && i + 22 + d.getUint16(i + 20, true) === a.length) {
      e = i;
      break;
    }
  }
  if (e < 0) {
    throw Error("Missing ZIP directory");
  }
  const n = d.getUint16(e + 10, true),
    start = d.getUint32(e + 16, true),
    size = d.getUint32(e + 12, true);
  if (
    d.getUint16(e + 4, true) ||
    d.getUint16(e + 6, true) ||
    n !== d.getUint16(e + 8, true) ||
    n > 1000 ||
    start + size !== e
  ) {
    throw Error("ZIP64 / multi-disk / more than 1000 entries not supported");
  }
  let off = start,
    total = 0;
  const out = new Map(),
    entries = [],
    names = new Set();
  // First validate the complete directory and all referenced local records, before allocating decompressed data.
  for (let i = 0; i < n; i++) {
    if (off + 46 > e || d.getUint32(off, true) !== 0x02014b50) {
      throw Error("Corrupt ZIP central directory");
    }
    const flag = d.getUint16(off + 8, true),
      method = d.getUint16(off + 10, true),
      crc = d.getUint32(off + 16, true),
      packed = d.getUint32(off + 20, true),
      len = d.getUint32(off + 24, true),
      nl = d.getUint16(off + 28, true),
      el = d.getUint16(off + 30, true),
      cl = d.getUint16(off + 32, true),
      local = d.getUint32(off + 42, true);
    if (
      off + 46 + nl + el + cl > e ||
      flag & ~0x080e ||
      ![0, 8].includes(method) ||
      d.getUint16(off + 34, true) !== 0 ||
      [packed, len, local].includes(0xffffffff) ||
      (method === 0 && packed !== len)
    ) {
      throw Error("Unsupported ZIP entry");
    }
    const raw = zipDecoder.decode(a.subarray(off + 46, off + 46 + nl)),
      directory = raw.endsWith("/"),
      name = zipPath(directory ? raw.slice(0, -1) : raw);
    off += 46 + nl + el + cl;
    if (names.has(name) || local + 30 > start || d.getUint32(local, true) !== 0x04034b50) {
      throw Error("Duplicate or invalid ZIP entry");
    }
    names.add(name);
    const ln = d.getUint16(local + 26, true),
      le = d.getUint16(local + 28, true),
      pos = local + 30 + ln + le;
    let end = pos + packed;
    if (
      end > start ||
      zipDecoder.decode(a.subarray(local + 30, local + 30 + ln)) !== raw ||
      d.getUint16(local + 8, true) !== method ||
      d.getUint16(local + 6, true) !== flag
    ) {
      throw Error("Invalid ZIP local header");
    }
    const lc = d.getUint32(local + 14, true),
      lp = d.getUint32(local + 18, true),
      ll = d.getUint32(local + 22, true);
    if (flag & 8) {
      if ((lc !== 0 && lc !== crc) || (lp !== 0 && lp !== packed) || (ll !== 0 && ll !== len)) {
        throw Error("Conflicting ZIP local sizes");
      }
      const valid = (p) =>
        p + 12 <= start &&
        d.getUint32(p, true) === crc &&
        d.getUint32(p + 4, true) === packed &&
        d.getUint32(p + 8, true) === len;
      if (end + 16 <= start && d.getUint32(end, true) === 0x08074b50 && valid(end + 4)) {
        end += 16;
      } else if (valid(end)) {
        end += 12;
      } else {
        throw Error("Invalid ZIP data descriptor");
      }
    } else if (lc !== crc || lp !== packed || ll !== len) {
      throw Error("Conflicting ZIP local sizes or CRC");
    }
    if (directory && len !== 0) {
      throw Error("Nonempty ZIP directory entry");
    }
    total += len;
    if (total > zipLimit) {
      throw Error("Decompression limit of 256 MiB exceeded");
    }
    entries.push({
      name,
      directory,
      method,
      crc,
      packed,
      len,
      pos,
      local,
      end,
    });
  }
  if (off !== e) {
    throw Error("ZIP directory length mismatch");
  }
  const ranges = entries.slice().sort((x, y) => x.local - y.local);
  for (let i = 1; i < ranges.length; i++) {
    if (ranges[i].local < ranges[i - 1].end) {
      throw Error("Overlapping ZIP entries");
    }
  }
  for (const { name, directory, method, crc, packed, len, pos } of entries) {
    let data;
    if (method === 0) {
      data = a.slice(pos, pos + packed);
    } else {
      const reader = new Blob([a.subarray(pos, pos + packed)])
        .stream()
        .pipeThrough(new DecompressionStream("deflate-raw"))
        .getReader();
      data = new Uint8Array(len);
      let got = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          if (got + value.length > len) {
            throw Error("ZIP: declared size exceeded");
          }
          data.set(value, got);
          got += value.length;
        }
        if (got !== len) {
          throw Error("ZIP: declared size mismatch");
        }
      } finally {
        await reader.cancel().catch(() => {});
      }
    }
    if (data.length !== len || zipCRC(data) !== crc) {
      throw Error("ZIP CRC/size mismatch: " + name);
    }
    if (!directory) {
      out.set(name, data);
    }
  }
  return out;
}
async function zipWrite(entries) {
  let offset = 0,
    centralSize = 0;
  const blocks = [],
    directory = [],
    names = new Set();
  for (const [path, value] of entries) {
    const name = zipEncoder.encode(zipPath(path));
    if (names.has(path)) {
      throw Error("Duplicate ZIP path");
    }
    names.add(path);
    if (value instanceof Blob && offset + value.size > zipLimit) {
      throw Error("Bundle limit: 256 MiB");
    }
    const data =
      typeof value === "string"
        ? zipEncoder.encode(value)
        : value instanceof Uint8Array
          ? value
          : new Uint8Array(await value.arrayBuffer());
    if (offset + data.length > zipLimit) {
      throw Error("Bundle limit: 256 MiB");
    }
    const crc = zipCRC(data),
      h = new Uint8Array(30 + name.length),
      v = new DataView(h.buffer);
    v.setUint32(0, 0x04034b50, true);
    v.setUint16(4, 20, true);
    v.setUint16(6, 0x800, true);
    v.setUint32(14, crc, true);
    v.setUint32(18, data.length, true);
    v.setUint32(22, data.length, true);
    v.setUint16(26, name.length, true);
    h.set(name, 30);
    const c = new Uint8Array(46 + name.length),
      w = new DataView(c.buffer);
    w.setUint32(0, 0x02014b50, true);
    w.setUint16(4, 20, true);
    w.setUint16(6, 20, true);
    w.setUint16(8, 0x800, true);
    w.setUint32(16, crc, true);
    w.setUint32(20, data.length, true);
    w.setUint32(24, data.length, true);
    w.setUint16(28, name.length, true);
    w.setUint32(42, offset, true);
    c.set(name, 46);
    blocks.push(h, data);
    directory.push(c);
    offset += h.length + data.length;
    centralSize += c.length;
  }
  if (entries.length > 1000 || offset + centralSize + 22 > zipLimit) {
    throw Error("Bundle too large");
  }
  const end = new Uint8Array(22),
    v = new DataView(end.buffer);
  v.setUint32(0, 0x06054b50, true);
  v.setUint16(8, entries.length, true);
  v.setUint16(10, entries.length, true);
  v.setUint32(12, centralSize, true);
  v.setUint32(16, offset, true);
  return new Blob([...blocks, ...directory, end], { type: "application/zip" });
}
let bundlePending = null,
  bundleBusy = false;
function bundleMessage(s) {
  $("bundleStatus").textContent = s;
  status(s);
}
async function inspectBundle(file, { append = false } = {}) {
  if (busy || bundleBusy) {
    return;
  }
  bundleBusy = true;
  try {
    const zip = await zipRead(file),
      manifestData = zip.get("manifest.json");
    if (!manifestData || manifestData.length > 16777216) {
      throw Error("Missing or oversized bundle manifest (16 MiB limit)");
    }
    const manifest = JSON.parse(zipDecoder.decode(manifestData));
    if (
      manifest.format !== "packetscope.bundle" ||
      manifest.version !== 1 ||
      !Array.isArray(manifest.entries) ||
      manifest.entries.length > 999
    ) {
      throw Error("Unknown bundle format");
    }
    const seen = new Set(),
      ps = [],
      defs = [],
      cs = [];
    for (const e of manifest.entries) {
      const path = zipPath(e.path);
      if (seen.has(path) || !zip.has(path)) {
        throw Error("Missing or duplicate manifest entry: " + path);
      }
      seen.add(path);
      const name = e.name || path.split("/").at(-1);
      if (typeof name !== "string" || /[\\/\x00]/.test(name) || !name) {
        throw Error("Invalid file name");
      }
      const data = zip.get(path);
      if (e.kind === "capture") {
        if (!/\.(pcap(?:ng)?|cap)$/i.test(name)) {
          throw Error("Invalid capture extension");
        }
        cs.push(new File([data], name));
      } else if (e.kind === "protocols") {
        const arr = JSON.parse(zipDecoder.decode(data));
        compileCustom(arr);
        defs.push(...arr);
      } else if (["lua", "xml", "js"].includes(e.kind)) {
        if (data.length > 2 * 1024 * 1024) {
          throw Error("Plugin exceeds 2 MiB");
        }
        ps.push({
          id: newId(),
          name,
          kind: e.kind,
          code: zipDecoder.decode(data),
          enabled: e.enabled !== false,
          module: e.kind === "lua" && e.module === true,
        });
      } else {
        throw Error("Unknown entry type: " + e.kind);
      }
    }
    compileCustom(defs);
    validatePluginLimits(ps);
    const keys = ps.map((p) => p.kind + "\0" + p.name);
    if (new Set(keys).size !== keys.length) {
      throw Error("Duplicate plugin names");
    }
    const workspace = manifest.workspace === undefined ? null : wsValidate(manifest.workspace, cs);
    bundlePending = { ps, defs, cs, workspace, append };
    $("bundleName").textContent = String(manifest.name || file.name);
    $("bundleEntries").replaceChildren(
      ...manifest.entries.map((e) => {
        if (e.kind !== "capture") {
          return node("div", { text: e.kind + " · " + e.path });
        }
        const ch = node("input", {
          type: "checkbox",
          checked: true,
          class: "bundleCaptureChoice",
        });
        return node("div", {}, node("label", {}, ch, " capture · " + e.path));
      })
    );
    $("bundleCaptures").checked = true;
    $("bundleSchemas").checked = true;
    $("bundlePlugins").checked = true;
    $("bundleEnableLua").checked = false;
    $("bundleStatus").textContent = workspace
      ? "Analysis workspace: replaces current captures after confirmation. Restore all entries; Lua remains opt-in, JavaScript always imports disabled."
      : "ZIP and manifest validated. JavaScript imports disabled; enable only reviewed code in Settings.";
    $("bundleDialog").showModal();
  } catch (e) {
    bundleMessage("Bundle: " + e.message);
    alert("Bundle: " + e.message);
  } finally {
    bundleBusy = false;
  }
}
async function importBundle() {
  if (!bundlePending || bundleBusy || !pluginChangeAllowed()) {
    return;
  }
  bundleBusy = true;
  $("bundleApply").disabled = true;
  try {
    const b = bundlePending;
    if (b.workspace) {
      await wsRestore(b);
      return;
    }
    const allowImportedWasmoon =
      $("luaEngine").value !== "wasm" ||
      !$("bundlePlugins").checked ||
      !$("bundleEnableLua").checked ||
      !b.ps.some((p) => p.kind === "lua" && p.enabled) ||
      psRuntimeConsent("wasmoon", "Trust the enabled Lua sources in this bundle?");
    const ps = $("bundlePlugins").checked
        ? b.ps.map((p) => ({
            ...p,
            enabled:
              p.kind !== "js" &&
              p.enabled &&
              (p.kind !== "lua" ||
                ($("bundleEnableLua").checked &&
                  ($("luaEngine").value !== "wasm" || allowImportedWasmoon))),
          }))
        : [],
      defs = $("bundleSchemas").checked ? b.defs : [],
      cs = $("bundleCaptures").checked
        ? b.cs.filter((_, i) => document.querySelectorAll(".bundleCaptureChoice")[i].checked)
        : [];
    const conflict =
      ps.some((p) => plugins.some((x) => x.kind === p.kind && x.name === p.name)) ||
      defs.some((p) => customDefs.some((x) => x.id === p.id));
    if (
      conflict &&
      !confirm(
        "Replace plugins with matching names or protocol IDs? Other entries remain unchanged."
      )
    ) {
      return;
    }
    const nextP = [
        ...plugins.filter((x) => !ps.some((p) => p.kind === x.kind && p.name === x.name)),
        ...ps,
      ],
      nextD = [...customDefs.filter((x) => !defs.some((p) => p.id === x.id)), ...defs];
    compileXmlProjects(nextP.filter((p) => p.kind === "xml" && p.enabled));
    validatePluginLimits(nextP);
    const project = compileCustom(nextD);
    const prevP = localStorage.getItem(pluginKey),
      prevD = localStorage.getItem(customKey);
    try {
      localStorage.setItem(pluginKey, JSON.stringify(nextP));
      localStorage.setItem(customKey, JSON.stringify(nextD));
    } catch (e) {
      for (const [k, v] of [
        [pluginKey, prevP],
        [customKey, prevD],
      ]) {
        try {
          v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v);
        } catch {}
      }
      throw e;
    }
    plugins = nextP;
    customDefs = nextD;
    customProject = project;
    for (const [k, v] of project.catalog) {
      config.knownLua[k] = v;
    }
    setBusy(true);
    try {
      await indexCustom();
    } finally {
      setBusy(false);
    }
    await reloadPlugins();
    if (draft) {
      draft.knownLua = { ...draft.knownLua, ...config.knownLua };
    }
    $("bundleDialog").close();
    bundlePending = null;
    if (cs.length) {
      await prepareCaptureImport(cs, { replace: !b.append });
    }
    bundleMessage(
      "Bundle imported: " +
        ps.length +
        " Plugins · " +
        defs.length +
        " protocols · " +
        cs.length +
        " captures requested"
    );
  } catch (e) {
    bundleMessage("Bundle-Import: " + e.message);
  } finally {
    bundleBusy = false;
    $("bundleApply").disabled = false;
    renderPlugins();
  }
}
async function exportBundle(withCaptures = false) {
  if (busy || bundleBusy) {
    return;
  }
  if (
    withCaptures &&
    captures.some((c) => c.scope) &&
    !confirm(
      "Workspace export includes complete original captures, not only the loaded model scope. Continue?"
    )
  ) {
    return;
  }
  bundleBusy = true;
  if (withCaptures) {
    setBusy(true);
  }
  try {
    const entries = [],
      manifest = {
        format: "packetscope.bundle",
        version: 1,
        name: "PacketExplorer Workspace",
        entries: [],
      };
    const add = (path, kind, name, value, extra = {}) => {
      entries.push([path, value]);
      manifest.entries.push({ path, kind, name, ...extra });
    };
    const safe = (n) => String(n).replace(/[^a-zA-Z0-9._-]/g, "_") || "file";
    plugins.forEach((p, i) =>
      add("plugins/" + (i + 1) + "-" + safe(p.name), p.kind, p.name, p.code, {
        enabled: !!p.enabled,
        ...(p.kind === "lua" && p.module ? { module: true } : {}),
      })
    );
    if (customDefs.length) {
      add(
        "protocols/definitions.json",
        "protocols",
        "definitions.json",
        JSON.stringify(customDefs, null, 2)
      );
    }
    if (withCaptures) {
      captures.forEach((c, i) =>
        add("captures/" + (i + 1) + "-" + safe(c.name), "capture", c.name, c.source)
      );
    }
    if (withCaptures) {
      manifest.workspace = await wsSnapshot();
    }
    entries.unshift(["manifest.json", JSON.stringify(manifest, null, 2)]);
    const zip = await zipWrite(entries);
    download(withCaptures ? "workspace.zip" : "plugins.zip", zip, "application/zip");
    bundleMessage("Bundle exported · " + manifest.entries.length + " entries");
  } catch (e) {
    bundleMessage("Bundle-Export: " + e.message);
    alert(e.message);
  } finally {
    bundleBusy = false;
    if (withCaptures) {
      setBusy(false);
    }
  }
}
