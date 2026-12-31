// Workspace metadata travels inside the validated archive. Frame identities use
// embedded capture order and original source number, not transient global IDs.
function wsFrame(p) {
  return p ? { capture: p.file, source: p.f["frame.source_number"] } : null;
}
function wsFind(r) {
  return r
    ? packets.find((p) => p.file === r.capture && p.f["frame.source_number"] === r.source) || null
    : null;
}
async function wsSnapshot() {
  await annotationQueue;
  const cs = captures.map((c) => ({
    name: c.name,
    size: c.source.size,
    count: c.count,
    scope: c.scope
      ? {
          start: c.scope.start ?? null,
          end: c.scope.end ?? null,
          expr: c.scope.expr || "",
          untimed: !!c.scope.untimed,
        }
      : null,
    annotations: [],
  }));
  for (let i = 0; i < packets.length; i++) {
    const p = packets[i],
      comment = p.f["frame.comment"] || "",
      bookmark = !!p.f["frame.bookmarked"];
    if (comment || bookmark) {
      cs[p.file].annotations.push({
        source: p.f["frame.source_number"],
        comment,
        bookmark,
      });
    }
    if (i && !(i % 32768)) {
      await tick();
    }
  }
  return {
    version: 1,
    config: copyConfig(config),
    captures: cs,
    root: syncRoot,
    models: structuredClone([...syncModels]),
    reference: wsFrame(referenceFrame),
    selected: wsFrame(selected == null ? null : packets[selected - 1]),
    filter: $("filter").value,
    fileFilter: $("fileFilter").value,
    rules: structuredClone(ctRules),
    navigation: navState ? structuredClone(navState) : null,
    analysis: structuredClone({
      trdp: trdpAnalysisSettings,
      transactions: txSettings,
      anomalies: anSettings,
      correlation: { ...coSettings, cross: !!coSettings.cross },
    }),
  };
}
function wsValidate(w, cs) {
  const bad = (m) => {
      throw Error("Workspace: " + m);
    },
    finiteNull = (x) => x === null || Number.isFinite(x),
    idx = (x) => Number.isInteger(x) && x >= 0 && x < cs.length,
    frame = (r) =>
      r === null || (r && idx(r.capture) && Number.isSafeInteger(r.source) && r.source > 0);
  if (!w || w.version !== 1 || !Array.isArray(w.captures) || w.captures.length !== cs.length) {
    bad("invalid capture manifest");
  }
  w.config = migrateConfig(w.config);
  validateConfig(w.config);
  const reg = compileRegistry(w.config, new Map());
  if (typeof w.filter !== "string" || w.filter.length > 10000) {
    bad("invalid filter");
  }
  reg.compileView(w.filter);
  if (w.fileFilter !== "" && !cs.some((_, i) => String(i) === w.fileFilter)) {
    bad("invalid capture filter");
  }
  if (!frame(w.reference) || !frame(w.selected)) {
    bad("invalid frame reference");
  }
  for (let i = 0; i < cs.length; i++) {
    const c = w.captures[i];
    if (
      c.name !== cs[i].name ||
      c.size !== cs[i].size ||
      !Number.isSafeInteger(c.count) ||
      c.count < 0 ||
      !Array.isArray(c.annotations) ||
      c.annotations.length > c.count
    ) {
      bad("capture metadata mismatch");
    }
    const seen = new Set();
    for (const a of c.annotations) {
      if (
        !Number.isSafeInteger(a.source) ||
        a.source < 1 ||
        seen.has(a.source) ||
        typeof a.comment !== "string" ||
        new TextEncoder().encode(a.comment).length > 65535 ||
        typeof a.bookmark !== "boolean"
      ) {
        bad("invalid annotation");
      }
      seen.add(a.source);
    }
    if (c.scope !== null) {
      const x = c.scope;
      if (
        !x ||
        !finiteNull(x.start) ||
        !finiteNull(x.end) ||
        (x.start != null && x.end != null && x.start > x.end) ||
        typeof x.expr !== "string" ||
        typeof x.untimed !== "boolean"
      ) {
        bad("invalid model scope");
      }
      if (x.expr) {
        compileFilter(x.expr, modelKeys);
      }
    }
  }
  if (
    !Array.isArray(w.models) ||
    w.models.length > cs.length ||
    !(w.root === null || idx(w.root))
  ) {
    bad("invalid clock models");
  }
  const ids = new Set();
  for (const pair of w.models) {
    if (!Array.isArray(pair) || pair.length !== 2) {
      bad("invalid clock entry");
    }
    const [id, m] = pair;
    if (
      !idx(id) ||
      ids.has(id) ||
      !m ||
      ![m.origin, m.offset, m.ppm].every(Number.isFinite) ||
      Math.abs(m.ppm) > 10000 ||
      Math.abs(m.offset) > 315576000000
    ) {
      bad("invalid clock model");
    }
    ids.add(id);
    if (id === w.root && (m.offset !== 0 || m.ppm !== 0)) {
      bad("invalid reference clock");
    }
  }
  if ((w.root === null && ids.size) || (w.root !== null && !ids.has(w.root))) {
    bad("missing reference clock");
  }
  if (!Array.isArray(w.rules) || w.rules.length > 32) {
    bad("invalid timeline rules");
  }
  for (const r of w.rules) {
    if (typeof r.name !== "string" || typeof r.expr !== "string") {
      bad("invalid timeline rule");
    }
    reg.compileView(r.expr);
  }
  const a = w.analysis;
  if (a !== undefined) {
    if (
      !a ||
      !a.trdp ||
      !["cycle", "timeout", "tolerance"].every(
        (k) => Number.isFinite(a.trdp[k]) && a.trdp[k] >= 0
      ) ||
      !a.transactions ||
      !Number.isFinite(a.transactions.timeout) ||
      a.transactions.timeout <= 0 ||
      typeof a.transactions.uaPlain !== "boolean" ||
      !a.anomalies ||
      !Object.keys(AN_DEFAULT).every(
        (k) => Number.isFinite(a.anomalies[k]) && a.anomalies[k] > 0
      ) ||
      !Number.isInteger(a.anomalies.minSamples) ||
      a.anomalies.minSamples < 3 ||
      a.anomalies.minSamples > 2048 ||
      a.anomalies.sigma > 100 ||
      a.anomalies.relative > 1000 ||
      a.anomalies.gapFactor <= 1 ||
      !coSettingsValid(a.correlation) ||
      typeof a.correlation.cross !== "boolean"
    ) {
      bad("invalid analysis settings");
    }
    const known = new Map(
      [...reg.known].filter(
        ([k]) =>
          !k.startsWith("transaction.") &&
          k !== "anomaly" &&
          !k.startsWith("anomaly.") &&
          k !== "correlation" &&
          !k.startsWith("correlation.") &&
          !k.startsWith("filter.id.") &&
          !k.startsWith("virtual.") &&
          !k.startsWith("pdu.") &&
          !k.startsWith("reassembled.")
      )
    );
    transactionRules(a.transactions.rules, known);
  }
  const n = w.navigation;
  if (n !== null) {
    if (
      !n ||
      typeof n.corrected !== "boolean" ||
      !navValidRange(n.domain) ||
      !Array.isArray(n.cursors) ||
      n.cursors.length !== 2 ||
      !n.cursors.every(finiteNull)
    ) {
      bad("invalid linked range");
    }
    if (n.ct) {
      const c = n.ct;
      if (
        !["view", "all", ...cs.map((_, i) => String(i))].includes(c.scope) ||
        !["comid", "tcp", "udp", "link", "none"].includes(c.group) ||
        typeof c.traffic !== "string" ||
        !Number.isFinite(c.gap) ||
        c.gap < 0 ||
        typeof c.anomalies !== "boolean" ||
        !Array.isArray(c.range) ||
        c.range.length !== 2 ||
        !c.range.every(finiteNull) ||
        (c.range[0] != null && c.range[1] != null && c.range[0] > c.range[1])
      ) {
        bad("invalid timeline settings");
      }
      reg.compileView(c.traffic);
    }
  }
  return w;
}
async function wsRestore(b) {
  const w = b.workspace;
  if (liveSocket || liveLoading || livePending()) {
    throw Error("Stop live reception before restoring a workspace.");
  }
  if (
    !["bundleCaptures", "bundleSchemas", "bundlePlugins"].every((id) => $(id).checked) ||
    [...document.querySelectorAll(".bundleCaptureChoice")].some((x) => !x.checked)
  ) {
    throw Error("Select all workspace entries for an exact restore.");
  }
  if (
    !confirm(
      "Replace current captures, profiles, named filters and decoder definitions with this workspace?"
    )
  ) {
    return;
  }
  const allowImportedWasmoon =
    $("luaEngine").value !== "wasm" ||
    !$("bundleEnableLua").checked ||
    !b.ps.some((p) => p.kind === "lua" && p.enabled) ||
    psRuntimeConsent("wasmoon", "Trust the enabled Lua sources in this workspace?");
  const ps = b.ps.map((p) => ({
      ...p,
      enabled:
        p.kind !== "js" &&
        p.enabled &&
        (p.kind !== "lua" ||
          ($("bundleEnableLua").checked &&
            ($("luaEngine").value !== "wasm" || allowImportedWasmoon))),
    })),
    project = compileCustom(b.defs);
  compileXmlProjects(ps.filter((p) => p.kind === "xml" && p.enabled));
  replaceCaptureState();
  config = migrateConfig(copyConfig(w.config));
  setDecodeAs(config.decodeAs ?? []);
  if (w.analysis) {
    const a = w.analysis;
    trdpAnalysisSettings = structuredClone(a.trdp);
    txSettings = structuredClone(a.transactions);
    anSettings = structuredClone(a.anomalies);
    coSettings = structuredClone(a.correlation);
    try {
      for (const [k, v] of [
        [trdpAnalysisStorage, trdpAnalysisSettings],
        [txKey, txSettings],
        ["packetscope.anomaly.v1", anSettings],
        ["packetscope.correlation.v1", coSettings],
      ]) {
        localStorage.setItem(k, JSON.stringify(v));
      }
    } catch {}
  }
  plugins = ps;
  customDefs = b.defs;
  customProject = project;
  for (const [k, v] of project.catalog) {
    config.knownLua[k] = v;
  }
  refreshRegistry();
  refreshSelectors();
  syncColumns();
  ctRules = structuredClone(w.rules);
  ctSave();
  persist();
  try {
    localStorage.setItem(pluginKey, JSON.stringify(plugins));
    localStorage.setItem(customKey, JSON.stringify(customDefs));
  } catch (e) {
    status("Workspace settings are session-only: " + e.message);
  }
  await reloadPlugins();
  for (let i = 0; i < b.cs.length; i++) {
    const x = w.captures[i].scope;
    if (x) {
      importScopes.set(b.cs[i], {
        ...x,
        fn: x.expr ? compileFilter(x.expr, modelKeys) : null,
      });
    }
    wsAnnotationOverrides.set(
      b.cs[i],
      new Map(w.captures[i].annotations.map((a) => [a.source, a]))
    );
  }
  syncModels.clear();
  syncRoot = null;
  referenceFrame = null;
  navState = null;
  $("filter").value = w.filter;
  $("bundleDialog").close();
  await addCaptures(b.cs);
  let restoredSelection = null;
  setBusy(true);
  try {
    if (
      captures.length !== w.captures.length ||
      captures.some((c, i) => c.source !== b.cs[i] || c.count !== w.captures[i].count)
    ) {
      syncModels.clear();
      syncRoot = null;
      for (const k of Object.keys(SYNC_FIELDS)) {
        packetStores.fields.columns.get(k)?.reset();
      }
      for (const p of packets) {
        syncFields(p);
      }
      if (coSettings.cross) {
        await indexCorrelation();
      }
      await applyFilter();
      throw Error("Capture count mismatch; clock models discarded. Workspace not fully restored.");
    }
    syncModels = new Map(w.models);
    syncRoot = w.root;
    for (const k of Object.keys(SYNC_FIELDS)) {
      packetStores.fields.columns.get(k)?.reset();
    }
    for (let i = 0; i < packets.length; i++) {
      syncFields(packets[i]);
      if (i && !(i % 8192)) {
        await tick();
      }
    }
    if (coSettings.cross) {
      await indexCorrelation();
    }
    const maps = w.captures.map((c) => new Map(c.annotations.map((a) => [a.source, a])));
    for (const p of packets) {
      const a = maps[p.file].get(p.f["frame.source_number"]);
      packetCommentText(p.f, a?.comment || "");
      if (a?.bookmark) {
        fieldSet(p.f, "frame.bookmarked", true);
      } else {
        fieldDelete(p.f, "frame.bookmarked");
      }
    }
    referenceFrame = wsFind(w.reference);
    refreshReference();
    invalidatePostings();
    packetSortCache = null;
    virtualDirty = true;
    navState = w.navigation ? structuredClone(w.navigation) : null;
    $("ctClock").value = navState?.corrected ? "corrected" : "original";
    $("fileFilter").value = w.fileFilter;
    $("filter").value = w.filter;
    if (!(await applyFilter())) {
      throw Error("Saved display filter could not be restored; check decoder activation.");
    }
    restoredSelection = wsFind(w.selected);
    if (w.selected && !restoredSelection) {
      throw Error("Saved frame is not loaded; workspace selection could not be restored.");
    }
  } finally {
    setBusy(false);
  }
  if (restoredSelection && !jumpTimeline(restoredSelection.id)) {
    throw Error("Saved frame selection could not be restored.");
  }
  status(
    "Workspace restored · " +
      fmt(packets.length) +
      " packets · " +
      syncModels.size +
      " aligned captures"
  );
  bundleMessage("Analysis workspace restored.");
  bundlePending = null;
}
