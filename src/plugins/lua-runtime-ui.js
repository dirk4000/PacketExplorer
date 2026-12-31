function terminateLua() {
  const hadReplay = !!(luaIR?.replay || (typeof wasmoonReplay !== "undefined" && wasmoonReplay));
  luaIR?.replay?.clear();
  luaIR = null;
  if (typeof wasmoonReplay !== "undefined") {
    wasmoonReplay?.clear();
    wasmoonReplay = null;
  }
  if (
    hadReplay &&
    typeof replayBudgetMiB !== "undefined" &&
    typeof psReplayResources === "function"
  ) {
    psReplayBudgetApply(Object.values(psReplayResources()), replayBudgetMiB);
  }
  wasmoonTcpRoutes.clear();
  wasmoonExtractors = [];
  wasmoonActiveFiles.clear();
  wasmoonDependencies = [];
  if ($("luaInspect")) {
    $("luaInspect").disabled = true;
  }
  if (worker) {
    worker.terminate();
  }
  worker = null;
  for (const p of pending.values()) {
    clearTimeout(p.timer);
    p.reject(Error("Lua worker stopped"));
  }
  pending.clear();
}
function rpc(kind, args) {
  return new Promise((resolve, reject) => {
    if (!worker) {
      reject(Error("Lua worker inactive"));
      return;
    }
    const id = ++workerSeq,
      timer = setTimeout(() => {
        pending.delete(id);
        terminateLua();
        reject(Error("Lua-Timeout (30 s)"));
      }, 30000);
    pending.set(id, { resolve, reject, timer });
    worker.postMessage({
      kind,
      id,
      ...args,
      printEnabled: pluginPrintLog.accepts("info"),
    });
  });
}
function psLuaSduEnabled() {
  return (
    typeof plugins !== "undefined" &&
    plugins.some((p) => p.kind === "lua" && p.enabled && /SDU\s*:/i.test(p.code ?? ""))
  );
}
function clearLuaData() {
  if (typeof psScopeJsonCache !== "undefined") {
    psScopeJsonCache.clear();
  }
  packetStores.fields.columns.get(PS_SDU_LUA)?.reset();
  invalidatePluginDebug();
  virtualDirty = true;
  for (const p of packets) {
    for (const k of luaFields.keys()) {
      if (!TRDP_LUA_COMPAT.has(k) || !p.f.trdp) {
        fieldDelete(p.f, k);
      }
    }
    if (p.f["frame.plugin_comment.lua"]) {
      psSetPluginComment(p.f, "lua", null);
    }
    if (p.f["expert.plugin.raw.lua"]) {
      psSetLuaExpert(p.f, null);
    }
    delete p.lua;
    delete p.luaError;
  }
  luaFields.clear();
  luaPorts = {};
}
const psLuaProfileRoutes = new WeakMap();
function profiledLuaDecode(m) {
  m.protocolPresence = true;
  if (!dissectorProfile.enabled) {
    return luaIR.replay
      ? luaIR.replay.decode(
          luaIR,
          m,
          typeof liveLoading !== "undefined" && liveLoading,
          typeof pluginPrintLog !== "undefined" && pluginPrintLog.enabled
        )
      : luaIR.decode(m);
  }
  let maps = psLuaProfileRoutes.get(luaIR);
  if (!maps) {
    maps = { udp: new Map(), tcp: new Map() };
    for (const r of luaIR.routeInfo) {
      maps[r.transport].set(r.port, {
        ...r,
        engine:
          luaIR.nativeInfo.find((n) => n.protocol === r.protocol)?.engine || "Generic/optimized IR",
      });
    }
    psLuaProfileRoutes.set(luaIR, maps);
  }
  const route = maps[m.proto]?.get(m.dp) || maps[m.proto]?.get(m.sp);
  if (!route) {
    return luaIR.decode(m);
  }
  const t = performance.now(),
    result = luaIR.decode(m),
    ms = performance.now() - t;
  psProfileRecord(
    dissectorProfile,
    "Lua / " + route.engine,
    route.file,
    route.protocol,
    m.stage || "packet",
    ms,
    result.error
      ? "errors"
      : Object.keys(result.values || {}).some((k) => luaFields.has(k))
        ? "decoded"
        : "noFields",
    result.error
  );
  return result;
}
async function profiledWasmoonBatch(batch) {
  if (!dissectorProfile.enabled) {
    const cache = typeof wasmoonReplay !== "undefined" ? wasmoonReplay : null,
      m = batch[0];
    if (
      cache &&
      batch.length === 1 &&
      typeof liveLoading !== "undefined" &&
      liveLoading &&
      m?.stage === "datagram" &&
      m.reconstructed === true &&
      !m.probe &&
      typeof m.hex === "string" &&
      m.hex.length <= cache.maxInput * 2 &&
      m.hex.length % 2 === 0 &&
      /^[0-9a-f]*$/i.test(m.hex) &&
      !(typeof pluginPrintLog !== "undefined" && pluginPrintLog.enabled)
    ) {
      const { hex, ...meta } = m,
        bytes = Uint8Array.from(hex.match(/../g) || [], (x) => parseInt(x, 16));
      const result = await cache.decodeAsync(
        async () => {
          const response = await rpc("batch", { packets: batch });
          return response.result[0];
        },
        { ...meta, bytes },
        true
      );
      return { result: [result] };
    }
    return rpc("batch", { packets: batch });
  }
  const start = performance.now();
  let response;
  try {
    response = await rpc("batch", { packets: batch });
    return response;
  } finally {
    const ms = performance.now() - start,
      results = response?.result || [],
      row = {
        engine: "Wasmoon / RPC aggregate",
        file: "All active Lua plugins",
        protocol: "Aggregate",
        stage: batch[0]?.stage || "packet",
        calls: batch.length,
        decoded: 0,
        noFields: 0,
        rejected: 0,
        errors: 0,
        budgetErrors: 0,
        totalMs: ms,
        maxMs: 0,
      };
    for (const item of results) {
      if (item.error) {
        row.errors++;
        if (/budget/i.test(item.error)) {
          row.budgetErrors++;
        }
      } else if (Object.keys(item.values || {}).some((k) => luaFields.has(k))) {
        row.decoded++;
      } else {
        row.noFields++;
      }
    }
    row.errors += Math.max(0, batch.length - results.length);
    psProfileMerge(dissectorProfile, [row]);
  }
}
async function irDecodeBatch(batch) {
  const result = [];
  let last = performance.now();
  for (const m of batch) {
    result.push(profiledLuaDecode(m));
    if (performance.now() - last > 20) {
      await tick();
      last = performance.now();
    }
  }
  return result;
}
async function indexLua(from = 0) {
  if (!worker && !luaIR) {
    return;
  }
  invalidatePluginDebug();
  virtualDirty = true;
  const start = performance.now(),
    collectSdus = typeof psLuaSduEnabled === "function" && psLuaSduEnabled();
  let batch = [],
    matched = 0,
    errors = 0,
    framedMatches = 0;
  const flush = async () => {
    if (!batch.length) {
      return;
    }
    const { result } = luaIR
      ? { result: await irDecodeBatch(batch) }
      : await profiledWasmoonBatch(batch);
    for (const item of result) {
      const p = packets[item.id - 1];
      if (item.error) {
        p.luaError = item.error;
        errors++;
        continue;
      }
      p.lua = item.values;
      if (collectSdus && item.details) {
        const encoded = psEncodeSdus(item.details);
        if (encoded) {
          fieldSet(p.f, PS_SDU_LUA, encoded);
        }
      }
      if (item.experts?.length) {
        psSetLuaExpert(p.f, item.experts);
      }
      if (typeof item.values["frame.plugin_comment.lua"] === "string") {
        psSetPluginComment(p.f, "lua", item.values["frame.plugin_comment.lua"]);
      }
      for (const [k, v] of Object.entries(item.values)) {
        if (luaFields.has(k) && (!TRDP_LUA_COMPAT.has(k) || !fieldHas(p.f, k))) {
          fieldSet(p.f, k, v);
        }
      }
    }
    batch = [];
  };
  for (let i = from; i < packets.length; i++) {
    const p = packets[i],
      pr = p.f.udp ? "udp" : p.f.tcp ? "tcp" : p.proto.toLowerCase(),
      ports = luaPorts[pr];
    const routeMatch = ports && (ports.includes(p.sp) || ports.includes(p.dp));
    const framed =
      routeMatch &&
      (pr === "tcp"
        ? luaIR?.framing?.(p.sp, p.dp) ||
          (typeof wasmoonFraming === "function" ? wasmoonFraming(p.sp, p.dp) : null)
        : pr === "udp"
          ? luaIR?.udpFragment?.(p.sp, p.dp)
          : null);
    if (framed) {
      framedMatches++;
    }
    if (routeMatch && !framed) {
      const a = await rawBytes(captures[p.file], p.off + p.payload, p.payloadEnd - p.payload);
      let payload;
      if (luaIR) {
        payload = { bytes: a };
      } else {
        let hex = "";
        for (let j = 0; j < a.length; j++) {
          hex += hex2[a[j]];
        }
        payload = { hex };
      }
      batch.push({
        id: p.id,
        proto: pr,
        sp: p.sp,
        dp: p.dp,
        ...payload,
        src: p.src,
        dst: p.dst,
        dlSrc: p.f?.["eth.src"],
        dlDst: p.f?.["eth.dst"],
        ts: p.ts,
        stage: "packet",
        detail: collectSdus,
        nativeFields: luaIR
          ? luaIR.extractors?.length
            ? psLuaFieldInputs(luaIR.extractors, p)
            : undefined
          : wasmoonExtractors.length
            ? psLuaFieldInputs(wasmoonExtractors, p)
            : undefined,
      });
      matched++;
      if (batch.length >= 256) {
        await flush();
      }
    }
    if (i % 10000 === 9999) {
      status("Lua indexed " + fmt(i + 1) + " / " + fmt(packets.length));
      await tick();
    }
  }
  await flush();
  $("luaStatus").textContent =
    `${fmt(matched)} ${framedMatches ? "packet-level matches" : "matching packets"} · ${fmt(matched - errors)} decoded via ${luaIR ? "Compiled IR" : "Wasmoon"} · ${errors} ${errors === 1 ? "error" : "errors"} · ${luaFields.size} registered fields · ${(performance.now() - start).toFixed(0)} ms` +
    (luaIR ? " · IR budget " + fmt(luaIR.packetBudget) : "") +
    (luaCompileIssues.size ? " · " + luaCompileIssues.size + " plugin(s) rejected" : "") +
    (framedMatches
      ? " · " +
        fmt(framedMatches) +
        " frames routed to application reassembly" +
        (!analysisOn("application")
          ? " (disabled — enable Application Reassembly in Performance & Storage)"
          : " (inspect Unified Reassembly and pdu.* / reassembled.* fields)")
      : "");
  showLuaDiagnostics(
    errors
      ? "First packet error: frame " +
          (packets.find((p) => p.luaError)?.id ?? "?") +
          " · " +
          (packets.find((p) => p.luaError)?.luaError || "Unknown")
      : ""
  );
  if (selected) {
    selectPacket(selected);
  }
}
// The exact upstream runtime is embedded, avoiding cross-origin CDN requests by default.
let wasmoonFiles = null,
  wasmoonSource = "bundled";
const WASMOON_TEST_LUA = `local p=Proto('pswasmtest','Runtime self-test')
local f=ProtoField.uint16('pswasmtest.value','Value',base.DEC)
local v=ProtoField.string('pswasmtest.version','Lua version')
local g=ProtoField.bool('pswasmtest.bit','Bit test')
p.fields={f,v,g}
function p.dissector(buf,pinfo,tree)
 if buf:len()<2 then return 0 end
 local t=tree:add(p,buf())
 t:add(f,buf(0,2))
 t:add(v,_VERSION)
 t:add(g,(buf(0,2):uint() & 2)==2)
 pinfo.cols.info='WASM self-test'
 return 2
end
DissectorTable.get('udp.port'):add(32001,p)`;
function wasmoonAssets(urls) {
  if (wasmoonSource === "cdn") {
    return undefined;
  }
  const blobURL = (data, type) => {
    const u = URL.createObjectURL(new Blob([data], { type }));
    urls.push(u);
    return u;
  };
  const bytes = (id) => {
    const el = $(id);
    if (!el?.textContent.trim()) {
      throw Error("Bundled Wasmoon asset missing: " + id);
    }
    return Uint8Array.from(atob(el.textContent.trim()), (c) => c.charCodeAt(0));
  };
  const a =
    wasmoonSource === "local"
      ? wasmoonFiles
      : { js: bytes("wasmoonEmbeddedJS"), wasm: bytes("wasmoonEmbeddedWASM") };
  return {
    js: blobURL(a.js, "text/javascript"),
    wasm: blobURL(a.wasm, "application/wasm"),
  };
}
function verifyWasmoonProbe(init, batch) {
  const r = batch?.result?.[0],
    none = batch?.result?.[1],
    v = r?.values;
  if (
    !init?.ports?.udp?.includes(32001) ||
    !Object.hasOwn(init.fields || {}, "pswasmtest.value") ||
    !v ||
    r.error ||
    v["pswasmtest.value"] !== 4662 ||
    v["pswasmtest.version"] !== "Lua 5.4" ||
    v["pswasmtest.bit"] !== true ||
    v.pswasmtest !== true ||
    v.info !== "WASM self-test" ||
    !r.details?.some(
      (x) => x.key === "pswasmtest.value" && x.off === 0 && x.len === 2 && x.value === 4662
    ) ||
    !none ||
    none.error ||
    Object.keys(none.values || {}).length
  ) {
    throw Error(
      "Lua 5.4 test dissector returned unexpected fields, route or byte ranges" +
        (r?.error ? ": " + r.error : "")
    );
  }
  return v["pswasmtest.version"];
}
async function runWasmoonSelfTest() {
  const el = $("wasmoonTestStatus"),
    source = wasmoonSource;
  let w = null,
    timer = null,
    seq = 0;
  const urls = [];
  el.textContent =
    "Testing " + source + " Wasmoon: loading WebAssembly and decoding a synthetic UDP payload …";
  el.dataset.state = "testing";
  try {
    if (typeof WebAssembly !== "object" || typeof Worker !== "function") {
      throw Error("This browser does not support WebAssembly or Web Workers");
    }
    const assets = wasmoonAssets(urls),
      u = URL.createObjectURL(new Blob([$("luaWorker").textContent], { type: "text/javascript" }));
    urls.push(u);
    w = new Worker(u);
    const call = (kind, args) =>
      new Promise((resolve, reject) => {
        const id = ++seq;
        const fail = (e) => {
          clearTimeout(timer);
          reject(Error(e));
        };
        timer = setTimeout(() => fail("Wasmoon " + kind + " timed out (30 s)"), 30000);
        w.onerror = (e) =>
          fail("Wasmoon worker error: " + (e.message || "Worker blocked or failed to start"));
        w.onmessageerror = () => fail("Wasmoon worker message could not be decoded");
        w.onmessage = (e) => {
          if (e.data.id !== id) {
            return;
          }
          clearTimeout(timer);
          e.data.error ? reject(Error(e.data.error)) : resolve(e.data);
        };
        try {
          w.postMessage({ kind, id, ...args });
        } catch (e) {
          fail(e.message);
        }
      });
    const init = await call("init", { code: WASMOON_TEST_LUA, assets }),
      batch = await call("batch", {
        packets: [
          {
            id: 1,
            proto: "udp",
            sp: 1000,
            dp: 32001,
            hex: "1236",
            detail: true,
          },
          { id: 2, proto: "udp", sp: 1000, dp: 32002, hex: "1236" },
        ],
      });
    const version = verifyWasmoonProbe(init, batch);
    el.textContent =
      "PASS · " +
      version +
      " / WebAssembly · " +
      source +
      " · UDP decode, bit operation, JS bridge and byte range verified.";
    el.dataset.state = "pass";
    return true;
  } catch (e) {
    el.textContent =
      "FAIL · " +
      source +
      " Wasmoon · " +
      (e.message || String(e)) +
      " — Try bundled runtime or authentic local assets; check browser/CSP permissions.";
    el.dataset.state = "fail";
    return false;
  } finally {
    clearTimeout(timer);
    if (w) {
      w.terminate();
    }
    for (const u of urls) {
      URL.revokeObjectURL(u);
    }
  }
}
function resetWasmoonTest() {
  const el = $("wasmoonTestStatus");
  el.textContent = "WebAssembly Lua has not been tested with these assets.";
  el.dataset.state = "untested";
}

$("activateLua").onclick = async (entries = null) => {
  if (busy) {
    return;
  }
  if (PS_OFFLINE_BUILD) {
    $("luaStatus").textContent = "Legacy Wasmoon is unavailable in the offline edition.";
    return;
  }
  setBusy(true);
  terminateLua();
  clearLuaData();
  $("luaStatus").textContent = "Loading Wasmoon / WASM (" + wasmoonSource + ") …";
  const assetURLs = [];
  try {
    const u = URL.createObjectURL(
      new Blob([$("luaWorker").textContent], { type: "text/javascript" })
    );
    assetURLs.push(u);
    worker = new Worker(u);
    worker.onmessage = (e) => {
      const p = pending.get(e.data.id);
      if (!p) {
        return;
      }
      for (const x of e.data.prints || []) {
        pluginPrintLog.append({ engine: x.engine, file: x.file, frame: x.frame, stage: x.stage }, [
          x.text,
        ]);
      }
      pluginPrintLog.addDropped(e.data.printDropped || 0);
      pending.delete(e.data.id);
      clearTimeout(p.timer);
      e.data.error ? p.reject(Error(e.data.error)) : p.resolve(e.data);
    };
    worker.onerror = (e) => {
      const message = "Wasmoon worker error: " + (e.message || "Worker initialization failed");
      for (const p of pending.values()) {
        clearTimeout(p.timer);
        p.reject(Error(message));
      }
      pending.clear();
      terminateLua();
    };
    luaSource = $("luaCode").value;
    const assets = wasmoonAssets(assetURLs);
    const projectEntries = Array.isArray(entries)
      ? entries.map((p) => ({ name: p.name, code: p.code, module: !!p.module }))
      : null;
    const r = await rpc("init", {
      ...(projectEntries ? { projectEntries } : { code: luaSource }),
      assets,
    });
    wasmoonExtractors = r.extractors || [];
    wasmoonTcpRoutes = new Map((r.tcpFraming || []).map((x) => [x.port, x.protocol]));
    wasmoonActiveFiles = new Set(r.activeFiles || []);
    wasmoonDependencies = r.dependencies || [];
    for (const [k, v] of Object.entries(r.fields)) {
      validateLuaFieldName(k);
      luaFields.set(k, v);
      config.knownLua[k] = v;
    }
    for (const [k, v] of Object.entries(r.protocols || {})) {
      if (psLuaProtocolName(k) && !luaFields.has(k)) {
        luaFields.set(k, v);
        config.knownLua[k] = v;
      }
    }
    refreshRegistry();
    persist();
    luaPorts = r.ports;
    if (typeof luaReplayEnabled !== "undefined" && luaReplayEnabled) {
      wasmoonReplay = psWasmoonReplayConfigure(luaPorts, true);
      if (wasmoonReplay) {
        psReplayBudgetApply(Object.values(psReplayResources()), replayBudgetMiB);
      }
    }
    await indexLua();
    await indexUnified();
    await applyFilter();
    status(
      "Lua active · " +
        luaFields.size +
        " additional filter fields · " +
        wasmoonActiveFiles.size +
        " source files · " +
        (r.loadedModules || []).length +
        " loaded modules"
    );
  } catch (e) {
    terminateLua();
    clearLuaData();
    $("luaStatus").textContent = "Lua error: " + e.message;
    showLuaDiagnostics(
      e.message +
        " — The runtime self-test checks the engine only. Check this plugin, browser permissions or runtime assets."
    );
    status("Lua error: " + e.message);
    await indexUnified();
    if (!(await applyFilter())) {
      $("filter").value = "";
      await applyFilter();
    }
  } finally {
    for (const u of assetURLs) {
      URL.revokeObjectURL(u);
    }
    setBusy(false);
  }
};
$("stopLua").onclick = async () => {
  setBusy(true);
  try {
    terminateLua();
    clearLuaData();
    await indexUnified();
    $("luaStatus").textContent = "Lua disabled";
    if (selected) {
      selectPacket(selected);
    }
    if (!(await applyFilter())) {
      $("filter").value = "";
      await applyFilter();
    }
  } finally {
    setBusy(false);
  }
};
// 4,000 ten-ms cycles, three independent TRDP streams, two background packets.
// Losses are actual absent packets; the publisher sequence keeps increasing.
