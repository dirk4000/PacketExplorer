// Keep plugin controls in sync with the active runtime while packet analysis is busy.
$("pluginPrintEnabled").onchange = () => {
  if (busy) {
    $("pluginPrintEnabled").checked = pluginPrintLog.enabled;
    return;
  }
  pluginPrintLog.enabled = $("pluginPrintEnabled").checked;
  if (pluginPrintLog.enabled) {
    renderPluginPrintLog();
  }
};
$("pluginLogLevel").onchange = () => {
  pluginPrintLog.minLevel = $("pluginLogLevel").value;
};
$("pluginLogSearch").oninput = renderPluginPrintLog;
$("pluginPrintClear").onclick = () => pluginPrintLog.clear();
$("pluginPrintSelected").onclick = async () => {
  if (busy) {
    return;
  }
  if (!pluginPrintLog.enabled) {
    pluginPrintLog.enabled = true;
    $("pluginPrintEnabled").checked = true;
  }
  if (!selected && !selectedMessage) {
    status("Select a packet or reconstructed message first.");
    return;
  }
  try {
    if (selectedMessage) {
      const r = selectedMessage,
        data = psMessageBytes(r, await unifiedBinary(r));
      await unifiedDetailItems(r, data);
      return;
    }
    const p = packets[selected - 1];
    if (!p) {
      return;
    }
    const pr = p.f.tcp ? "tcp" : p.f.udp ? "udp" : null;
    if (!pr) {
      return;
    }
    const bytes = await rawBytes(captures[p.file], p.off + p.payload, p.payloadEnd - p.payload),
      m = {
        id: p.id,
        proto: pr,
        sp: p.sp,
        dp: p.dp,
        bytes,
        src: p.src,
        dst: p.dst,
        dlSrc: p.f?.["eth.src"],
        dlDst: p.f?.["eth.dst"],
        ts: p.ts,
        stage: "packet",
        detail: true,
        nativeFields: luaIR
          ? luaIR.extractors?.length
            ? psLuaFieldInputs(luaIR.extractors, p)
            : undefined
          : wasmoonExtractors.length
            ? psLuaFieldInputs(wasmoonExtractors, p)
            : undefined,
      };
    if (luaIR) {
      const r = luaIR.decode(m);
      if (r.error) {
        pluginPrintLog.append({ level: "error", engine: "Lua IR", frame: p.id, stage: "error" }, [
          r.error,
        ]);
      }
    } else if (worker && luaPorts[pr]?.some((port) => port === p.sp || port === p.dp)) {
      const { result } = await rpc("batch", {
        packets: [
          {
            ...m,
            bytes: undefined,
            hex: Array.from(bytes, (b) => hex2[b]).join(""),
          },
        ],
      });
      if (result[0]?.error) {
        pluginPrintLog.append({ level: "error", engine: "Wasmoon", frame: p.id, stage: "error" }, [
          result[0].error,
        ]);
      }
    }
    const route = psJsRoute(jsProject, pr, p.sp, p.dp);
    if (route && !route.framing && !ipFragmentMeta(p)) {
      route.run(
        new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength),
        m,
        "packet",
        (k, v) => {
          if (k.endsWith(".error")) {
            return;
          }
        },
        true
      );
    }
  } catch (e) {
    pluginPrintLog.append({ level: "error", engine: "PacketExplorer", stage: "debug error" }, [
      e.message,
    ]);
  } finally {
    renderPluginPrintLog();
  }
};

$("pluginDebug").addEventListener("toggle", () => {
  if ($("pluginDebug").open && !busy) {
    refreshPluginDebug();
  }
});
$("pluginDebugExport").onclick = () => {
  if (!busy) {
    refreshPluginDebug();
    if (pluginDebugReport) {
      download(
        "packetexplorer-plugin-diagnostics.json",
        JSON.stringify(pluginDebugReport, null, 2),
        "application/json"
      );
    }
  }
};
function showLuaDiagnostics(extra = "") {
  const lines = [...luaCompileIssues].map(([n, e]) => n + ": " + e);
  if (extra) {
    lines.push(extra);
  }
  const el = $("luaDiagnostics");
  el.textContent = lines.join("\n");
  el.hidden = !lines.length;
}
async function activateCompiled(active) {
  setBusy(true);
  terminateLua();
  clearLuaData();
  $("luaInspect").disabled = true;
  $("luaStatus").textContent = "Parsing Lua and resolving modules …";
  let phase = "Lua compilation";
  try {
    const ir = compilePluginSet(active);
    for (const [k, v] of Object.entries(ir.fields)) {
      validateLuaFieldName(k);
    }
    luaIR = ir;
    if (typeof luaReplayEnabled !== "undefined" && luaReplayEnabled) {
      psLuaReplayConfigure(ir, true);
    }
    if (luaIR.replay) {
      psReplayBudgetApply(Object.values(psReplayResources()), replayBudgetMiB);
    }
    for (const [k, v] of Object.entries(ir.fields)) {
      luaFields.set(k, v);
      config.knownLua[k] = v;
    }
    for (const protocol of ir.protocols || []) {
      if (psLuaProtocolName(protocol) && !luaFields.has(protocol)) {
        luaFields.set(protocol, "Protocol: " + protocol);
        config.knownLua[protocol] = "Protocol: " + protocol;
      }
    }
    luaPorts = ir.ports;
    phase = "Lua registration";
    refreshRegistry();
    persist();
    phase = "Lua packet indexing";
    await indexLua();
    phase = "Unified reassembly indexing";
    await indexUnified();
    phase = "Display filter";
    await applyFilter();
    $("luaInspect").disabled = false;
    showLuaDiagnostics(packets.find((p) => p.luaError)?.luaError || "");
    status(
      (luaCompileIssues.size ? "Lua: " + luaCompileIssues.size + " plugin(s) rejected · " : "") +
        "Compiled IR active · " +
        luaFields.size +
        " additional filter fields · " +
        (ir.optimization.rangeFieldSites + ir.optimization.rangeReadSites) +
        " fixed-range sites · " +
        ir.nativeInfo.filter((p) => p.engine === "Native fixed layout").length +
        " native protocols"
    );
  } catch (e) {
    terminateLua();
    clearLuaData();
    refreshRegistry();
    const message = psPluginErrorText(e, phase);
    $("luaStatus").textContent =
      (phase === "Lua compilation" ? "Compiler error: " : "Plugin activation error: ") + message;
    showLuaDiagnostics();
    status($("luaStatus").textContent);
    await indexUnified();
    if (!(await applyFilter())) {
      $("filter").value = "";
      await applyFilter();
    }
  } finally {
    setBusy(false);
  }
}
try {
  const saved = localStorage.getItem("PacketScope.luaBudget");
  if (["4096", "32768", "131072", "262144"].includes(saved)) {
    $("luaBudget").value = saved;
  }
} catch {}
committedLuaBudget = $("luaBudget").value;
let luaReplayEnabled = false;
try {
  luaReplayEnabled = localStorage.getItem("PacketExplorer.luaReplayEnabled") === "true";
} catch {}
$("luaReplayEnabled").checked = luaReplayEnabled;
$("luaReplayEnabled").onchange = async () => {
  if (!pluginChangeAllowed()) {
    $("luaReplayEnabled").checked = luaReplayEnabled;
    return;
  }
  luaReplayEnabled = $("luaReplayEnabled").checked;
  try {
    localStorage.setItem("PacketExplorer.luaReplayEnabled", String(luaReplayEnabled));
  } catch {}
  await reloadPlugins();
};
$("luaBudget").onchange = async () => {
  if (!pluginChangeAllowed()) {
    $("luaBudget").value = committedLuaBudget;
    return;
  }
  committedLuaBudget = $("luaBudget").value;
  try {
    localStorage.setItem("PacketScope.luaBudget", $("luaBudget").value);
  } catch {}
  if ($("luaEngine").value === "ir") {
    await reloadPlugins();
  }
};
$("wasmoonLocal").onclick = () => {
  if (!PS_OFFLINE_BUILD && pluginChangeAllowed()) {
    $("wasmoonInput").click();
  }
};
$("wasmoonInput").onchange = async () => {
  const files = [...$("wasmoonInput").files];
  $("wasmoonInput").value = "";
  if (PS_OFFLINE_BUILD || !pluginChangeAllowed()) {
    return;
  }
  const js = files.find((f) => f.name === "index.js"),
    wasm = files.find((f) => f.name === "glue.wasm");
  if (
    files.length !== 2 ||
    !js ||
    !wasm ||
    !js.size ||
    !wasm.size ||
    js.size > 4194304 ||
    wasm.size > 4194304
  ) {
    $("wasmoonAssetStatus").textContent =
      "Select upstream index.js and glue.wasm together (max 4 MiB each).";
    return;
  }
  if (
    !confirm("Load trusted local Wasmoon JavaScript and WASM? Use only authentic upstream assets.")
  ) {
    return;
  }
  wasmoonFiles = { js, wasm };
  wasmoonSource = "local";
  resetWasmoonTest();
  $("wasmoonAssetStatus").textContent = "Local files selected (current session)";
  if ($("luaEngine").value === "wasm") {
    await reloadPlugins();
  }
};
$("wasmoonCDN").onclick = async () => {
  if (PS_OFFLINE_BUILD || !pluginChangeAllowed()) {
    return;
  }
  wasmoonFiles = null;
  wasmoonSource = "cdn";
  resetWasmoonTest();
  $("wasmoonAssetStatus").textContent = "CDN (network required)";
  if ($("luaEngine").value === "wasm") {
    await reloadPlugins();
  }
};
$("wasmoonBundled").onclick = async () => {
  if (PS_OFFLINE_BUILD || !pluginChangeAllowed()) {
    return;
  }
  wasmoonFiles = null;
  wasmoonSource = "bundled";
  resetWasmoonTest();
  $("wasmoonAssetStatus").textContent = "Bundled Wasmoon 1.16.0 (no runtime download)";
  if ($("luaEngine").value === "wasm") {
    await reloadPlugins();
  }
};
$("wasmoonTest").onclick = async () => {
  if (
    busy ||
    PS_OFFLINE_BUILD ||
    !psRuntimeConsent(
      "wasmoon",
      "Test trusted Wasmoon in an isolated worker with a built-in Lua script? No installed plugins or capture data are used."
    )
  ) {
    return;
  }
  setBusy(true);
  try {
    await runWasmoonSelfTest();
  } finally {
    setBusy(false);
  }
};
if (PS_OFFLINE_BUILD) {
  $("wasmoonAssets").hidden = true;
  $("wasmoonTest").hidden = true;
  $("wasmoonTestStatus").hidden = true;
  $("luaEngine").value = "ir";
  const o = $("luaEngine").querySelector("option[value=wasm]");
  if (o) {
    o.disabled = true;
    o.textContent = "Trusted Wasmoon (online edition only)";
  }
}
$("luaReload").onclick = async () => {
  if (!busy) {
    await reloadPlugins();
  }
};
$("luaEngine").onchange = async () => {
  if (!pluginChangeAllowed()) {
    $("luaEngine").value = committedLuaEngine;
    return;
  }
  if (PS_OFFLINE_BUILD) {
    $("luaEngine").value = "ir";
  }
  if (
    $("luaEngine").value === "wasm" &&
    !psRuntimeConsent(
      "wasmoon",
      "Enable trusted legacy Lua (Wasmoon)? It is not a hardened sandbox. Only use scripts you trust."
    )
  ) {
    $("luaEngine").value = committedLuaEngine;
    return;
  }
  committedLuaEngine = $("luaEngine").value;
  await reloadPlugins();
};
$("luaInspect").onclick = () => {
  if (luaIR) {
    download(
      "lua-ir.json",
      JSON.stringify(
        {
          format: "packetscope.lua.ir",
          version: 1,
          fields: luaIR.fields,
          ports: luaIR.ports,
          dependencies: luaIR.dependencies,
          builtinModules: luaIR.builtinModules,
          optimization: luaIR.optimization,
          nativeInfo: luaIR.nativeInfo,
          packetBudget: luaIR.packetBudget,
          pluginInfo: luaIR.pluginInfo,
          ast: luaIR.ir,
        },
        (_, v) => (typeof v === "bigint" ? { int64: String(v) } : v),
        2
      ),
      "application/json"
    );
  }
};
$("activateLua").onclick = () => {
  if (!pluginChangeAllowed()) {
    return;
  }
  if (
    $("luaEngine").value === "wasm" &&
    !psRuntimeConsent("wasmoon", "Trust this Wasmoon Lua source? It is not a hardened sandbox.")
  ) {
    return;
  }
  return changePlugins(() => {
    const name = $("pluginName").value.trim() || "custom.lua";
    const module = plugins.find((p) => p.kind === "lua" && p.name === name)?.module === true;
    plugins = plugins.filter((p) => p.kind !== "lua" || p.name !== name);
    plugins.push({
      id: newId(),
      kind: "lua",
      name,
      code: $("luaCode").value,
      enabled: true,
      module,
    });
  });
};
$("stopLua").onclick = () =>
  changePlugins(() => {
    for (const p of plugins) {
      if (p.kind === "lua") {
        p.enabled = false;
      }
    }
  });
$("loadJs").onclick = () => $("jsInput").click();
$("jsInput").onchange = async (e) => {
  const f = [...e.target.files];
  e.target.value = "";
  await importPlugins(f, "js");
};
$("luaInput").onchange = async (e) => {
  const f = [...e.target.files];
  e.target.value = "";
  await importPlugins(f, "lua");
};
$("xmlInput").onchange = async (e) => {
  const f = [...e.target.files];
  e.target.value = "";
  await importPlugins(f, "xml");
};
$("loadXml").onclick = () => $("xmlInput").click();
$("loadLuaModules").onclick = () => $("luaModuleInput").click();
$("luaModuleInput").onchange = async (e) => {
  const f = [...e.target.files];
  e.target.value = "";
  await importPlugins(f, "lua", true);
};
$("loadLuaFolder").onclick = () => $("luaFolderInput").click();
$("luaFolderInput").onchange = async (e) => {
  const f = [...e.target.files];
  e.target.value = "";
  await importPlugins(f, "lua", false, true);
};
