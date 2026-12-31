function persist() {
  try {
    localStorage.setItem(configKey, JSON.stringify(config));
    storageWarning = "";
    return true;
  } catch (e) {
    storageWarning = "LocalStorage unavailable: " + e.message;
    return false;
  }
}
function refreshRegistry() {
  invalidateBitmaps();
  const discovered = new Map([...luaFields, ...jsProject.catalog, ...uaIndexedCatalog]);
  for (const k of packetStores.fields.columns.keys()) {
    if (isBasicIndexedPath(k) && discovered.size < 16384) {
      discovered.set(k, k);
    }
  }
  registry = compileRegistry(config, discovered);
  colorRules = profile()
    .rules.filter((r) => r.enabled)
    .map((r) => {
      const fn = registry.compile(r.expr);
      return {
        fn,
        raw: hasPayloadPlan(fn.plan),
        bits: null,
        style: "background-color:" + r.color + ";color:" + r.textColor,
      };
    });
}
let virtualDirty = true,
  virtualKeys = new Set(),
  lastDisplayedKeys = new Set(DISPLAYED_BUILTINS);
function rebuildVirtuals(appendFrom = null) {
  if (!virtualDirty) {
    return;
  }
  invalidatePostings();
  const old = rebuildVirtuals.deltaSnapshot,
    extend =
      appendFrom !== null &&
      appendFrom > 0 &&
      !config.virtuals.length &&
      !virtualKeys.size &&
      old?.stores === packetStores &&
      old.count === appendFrom &&
      old.last === packets[appendFrom - 1];
  let state;
  if (extend) {
    state = computeDeltas(packets, false, false, old.state, appendFrom);
  } else {
    for (const k of virtualKeys) {
      packetStores.fields.columns.get(k)?.reset();
    }
    state = computeVirtuals(packets, config, luaFields, false);
  }
  rebuildVirtuals.deltaSnapshot = !config.virtuals.length
    ? {
        stores: packetStores,
        count: packets.length,
        last: packets.at(-1),
        state,
      }
    : null;
  virtualKeys = new Set(config.virtuals.map((v) => "virtual." + v.id));
  virtualDirty = false;
}
function rebuildDisplayed(out, previousView = null) {
  const keys = displayedKeys(config, luaFields),
    old = rebuildDisplayed.deltaSnapshot;
  let state;
  if (
    previousView !== null &&
    !config.virtuals.length &&
    old?.stores === packetStores &&
    old.rows === previousView &&
    lastDisplayedKeys.size === DISPLAYED_BUILTINS.size
  ) {
    state = computeDeltas(out, true, false, old.state, previousView.length);
  } else {
    for (const k of new Set([...lastDisplayedKeys, ...keys])) {
      if (keys.has(k) || !virtualKeys.has(k)) {
        packetStores.fields.columns.get(k)?.reset();
      }
    }
    state = computeVirtuals(out, config, luaFields, true, true);
  }
  rebuildDisplayed.deltaSnapshot = !config.virtuals.length
    ? { stores: packetStores, rows: out, state }
    : null;
  lastDisplayedKeys = keys;
}
function syncNavigation() {
  const n = config.navigation;
  $("packetNavigation").hidden = !n.enabled;
  $("pageSize").value = String(n.size);
  if (!n.enabled) {
    page = 0;
    $("fileFilter").value = "";
  }
}
function refreshSelectors() {
  syncNavigation();
  $("messageRowsToggle").checked = config.messageRows !== false;
  const sel = $("profileSelect");
  sel.replaceChildren(...config.profiles.map((p) => new Option(p.name, p.id)));
  sel.value = config.active;
  const quick = $("quickNamed");
  quick.replaceChildren(
    new Option("ƒ Filter", ""),
    new Option("TCP", "tcp"),
    new Option("UDP", "udp"),
    ...config.filters.map((f) => new Option(f.id, "filter.id." + f.id))
  );
  const b = $("baseBadge");
  b.hidden = !profile().base;
  b.textContent = "Base: " + profile().base;
  b.title = profile().base;
}
function syncColumns() {
  grid.sortData = [];
  packetSortCache = null;
  grid.columns = profile().columns.map((c, i) => ({
    field: "c" + i,
    text: escapeHtml(c.label),
    size: c.width ? c.width + "px" : "100%",
    sortable: true,
    resizable: true,
    render: (rec) => {
      const physical = psPhysicalSduId(rec.recid);
      if (physical) {
        const p = packets[physical[0] - 1],
          scope = p && psPacketSdus(p)[physical[1]];
        if (!scope) {
          return "";
        }
        const f = psSduFieldView(null, p, scope),
          v =
            c.field === "@number"
              ? "↳ " + p.id + ".S" + (physical[1] + 1)
              : c.field === "@info"
                ? scope.path
                : c.field === "@length"
                  ? (scope.range?.len ?? "—")
                  : c.field.startsWith("@") || c.field.startsWith("frame.time")
                    ? columnValue(p, c.field, registry, captures[p.file].name, true)
                    : registry.compiled.has(c.field)
                      ? registry.compiled.get(c.field)(f)
                      : psRegistryField(f, c.field, registry.known);
        return escapeHtml(Array.isArray(v) ? v.join(", ") : (v ?? "—"));
      }
      const mid = psMessageId(rec.recid);
      if (mid !== null) {
        const r = unifiedRows[mid - 1],
          p = r && packets[r.frame - 1];
        if (!p) {
          return "";
        }
        const index = psSduIndex(rec.recid),
          scope = index === null ? null : psMessageSdus(r)[index];
        const v = scope
          ? c.field === "@number"
            ? "↳ M" + r.id + ".S" + (index + 1)
            : c.field === "@info"
              ? scope.path + " · " + (scope.fields["opcua.node_id"] ?? "")
              : c.field === "@length"
                ? (scope.range?.len ?? "—")
                : c.field.startsWith("@") || c.field.startsWith("frame.time")
                  ? psMessageColumnValue(r, p, c.field, registry, captures[p.file].name)
                  : registry.compiled.has(c.field)
                    ? registry.compiled.get(c.field)(psSduFieldView(r, p, scope))
                    : psRegistryField(psSduFieldView(r, p, scope), c.field, registry.known)
          : psMessageColumnValue(r, p, c.field, registry, captures[p.file].name);
        return escapeHtml(Array.isArray(v) ? v.join(", ") : (v ?? "—"));
      }
      const p = packets[rec.recid - 1];
      if (!p) {
        return "";
      }
      const v = columnValue(
        p,
        c.field,
        registry,
        captures[p.file].name,
        config.messageRows !== false
      );
      return (
        (c.field === "@number" && p.f["frame.ref_time"]
          ? '<span title="Time reference" style="color:#a65100;font-weight:700">REF </span>'
          : "") + escapeHtml(Array.isArray(v) ? v.join(", ") : (v ?? "—"))
      );
    },
  }));
  grid.initColumnOnOff?.();
}
async function switchProfile(id) {
  if (busy || !config.profiles.some((p) => p.id === id)) {
    return;
  }
  config.active = id;
  refreshRegistry();
  refreshSelectors();
  syncColumns();
  $("filter").value = profile().query;
  persist();
  await applyFilter(true, false);
}
$("profileSelect").onchange = (e) => switchProfile(e.target.value);
$("quickNamed").onchange = (e) => {
  const k = e.target.value;
  if (k) {
    const input = $("filter");
    input.value = input.value.trim() ? "(" + input.value.trim() + ") && " + k : k;
    input.focus();
    input.className = "";
  }
  e.target.value = "";
};
const status = (s, m) => {
  $("message").textContent = s;
  if (m !== undefined) {
    $("metrics").textContent = m;
  }
};
const currentEmpty = () => {
  let e = $("empty");
  if (!e) {
    e = document.createElement("div");
    e.id = "empty";
    $("grid").append(e);
  }
  e.textContent = packets.length ? "No matching packets" : "Open files or import a bundle";
  e.hidden = !!(view.length || frameContext?.rows.length);
};
function setBusy(b, quiet = false) {
  busy = b;
  document.body.classList.toggle("live-import-busy", b && quiet);
  for (const k of [
    "open",
    "liveOpen",
    "append",
    "openDirect",
    "appendDirect",
    "bundleExport",
    "workspaceExport",
    "apply",
    "reset",
    "activateLua",
    "stopLua",
    "luaEngine",
    "luaBudget",
    "luaReplayEnabled",
    "wasmoonLocal",
    "wasmoonBundled",
    "wasmoonCDN",
    "wasmoonTest",
    "luaReload",
    "fileFilter",
    "csv",
    "dashboard",
    "timeline",
    "events",
    "statistics",
    "topoOpen",
    "igmpOpen",
    "mxOpen",
    "ctOpen",
    "fpOpen",
    "anOpen",
    "coOpen",
    "gotoFrame",
    "syOpen",
    "ptOpen",
    "basics",
    "exportPcap",
    "compare",
    "profileSelect",
    "settings",
    "quickNamed",
    "messageRowsToggle",
    "customButton",
    "unifiedOpen",
    "txOpen",
    "tcpPerfOpen",
    "trdpAnalysisOpen",
    "timingOpen",
  ]) {
    $(k).disabled = b && (!quiet || !["apply", "reset"].includes(k));
  }
  for (const e of $("pluginList").querySelectorAll("input,button")) {
    e.disabled = b;
  }
}
function showFiles() {
  const f = $("fileFilter"),
    v = f.value;
  f.replaceChildren(new Option("All", ""));
  $("files").replaceChildren();
  captures.forEach((c) => {
    f.add(new Option(c.name, String(c.id)));
    const el = document.createElement("span");
    el.className = "chip";
    el.textContent =
      c.name + " · " + fmt(c.count) + (c.scope ? " / " + fmt(c.scanned) + " scoped" : "");
    el.title =
      c.name +
      " · " +
      (c.source.size / 1048576).toFixed(1) +
      " MiB · File-backed" +
      (c.scope
        ? " · Model scope: " + c.excluded + " excluded; " + (c.scope.expr || "time range")
        : "") +
      " · Right-click: close capture";
    el.oncontextmenu = (e) => showContext(e, [["Close capture", () => closeCapture(c.id)]], c.name);
    $("files").append(el);
  });
  f.value = v;
  if (typeof peMobileCaptureChanged === "function") {
    peMobileCaptureChanged();
  }
}
function packetFields(p) {
  return p.f;
}
function psScopedRawMatch(frameBits, messageHits, p, leaf, r) {
  const original = leaf.original ?? leaf;
  if (r && messageHits?.has(original)) {
    return messageHits.get(original).has(r.id);
  }
  return !!(frameBits?.get(original)?.[(p.id - 1) >>> 5] & (1 << ((p.id - 1) & 31)));
}
function sduRowMatches(r, p, scope, fn) {
  return (
    !fn ||
    uaSduMatches(fn.plan, r, p, scope, (leaf, _fields, message) =>
      psScopedRawMatch(applyFilter.sduRaw, applyFilter.messageRaw, p, leaf, message)
    )
  );
}
function renderPage(preserveScroll = false, previousView = null) {
  const recordsEl = () =>
    document.getElementById("grid_" + grid.name + "_records") ||
    $("grid").querySelector(".w2ui-grid-records");
  const el = preserveScroll ? recordsEl() : null,
    top = preserveScroll
      ? (el?.scrollTop ?? grid.last?.vscroll?.scrollTop ?? grid.last?.scrollTop ?? 0)
      : 0,
    left = preserveScroll
      ? (el?.scrollLeft ?? grid.last?.vscroll?.scrollLeft ?? grid.last?.scrollLeft ?? 0)
      : 0;
  const ordered = packetDisplayView(),
    context = typeof frameContext !== "undefined" && frameContext;
  const size = config.navigation.enabled ? config.navigation.size : Math.max(1, ordered.length),
    pages = Math.ceil(ordered.length / size);
  page = Math.max(0, Math.min(page, pages - 1));
  grid.selectNone();
  const messageRows = psMessageRowsByFrame(
      unifiedRows,
      config.messageRows !== false || config.sduRows === true
    ),
    plain =
      !context &&
      !(typeof applyFilter !== "undefined" && applyFilter.typedRows) &&
      !config.navigation.enabled &&
      !grid.sortData?.length &&
      !colorRules.length &&
      !messageRows &&
      !config.sduRows,
    extend =
      plain &&
      previousView !== null &&
      renderPage.plainView === previousView &&
      renderPage.plainRows === grid.records &&
      grid.records.length === previousView.length,
    rows = extend ? grid.records.slice() : [];
  let messageCount = 0,
    sduCount = 0;
  const typed = !context && typeof applyFilter !== "undefined" ? applyFilter.typedRows : null;
  const msgFilter = !context && (activeFilter || profile().base) ? filterFn : null;
  for (
    let i = extend ? previousView.length : page * size,
      end = Math.min(ordered.length, (page + 1) * size);
    i < end;
    i++
  ) {
    const p = ordered[i],
      row = { recid: p.id };
    if (typed) {
      for (const id of typed.get(p.id) ?? [p.id]) {
        if (typeof id === "number") {
          for (const rule of colorRules) {
            if (
              rule.bits
                ? !!(rule.bits[(p.id - 1) >>> 5] & (1 << ((p.id - 1) & 31)))
                : !rule.raw && rule.fn(p.f)
            ) {
              row.w2ui = { style: rule.style };
              break;
            }
          }
          rows.push(row);
        } else {
          const sdu = id.startsWith("sdu_") || id.includes("_sdu_");
          rows.push({
            recid: id,
            w2ui: {
              style: sdu
                ? "background-color:#edf6ed;color:#255b36"
                : "background-color:#e6f4f9;color:#164b64",
              class: "ps-message-row",
            },
          });
          if (sdu) {
            sduCount++;
          } else {
            messageCount++;
          }
        }
      }
      continue;
    }
    for (const rule of colorRules) {
      if (
        rule.bits
          ? !!(rule.bits[(p.id - 1) >>> 5] & (1 << ((p.id - 1) & 31)))
          : !rule.raw && rule.fn(p.f)
      ) {
        row.w2ui = { style: rule.style };
        break;
      }
    }
    rows.push(row);
    if (config.sduRows) {
      for (const [index, scope] of psPacketSdus(p).entries()) {
        if (!sduRowMatches(null, p, scope, msgFilter)) {
          continue;
        }
        rows.push({
          recid: psSduRecordId(p.id, index),
          w2ui: {
            style: "background-color:#edf6ed;color:#255b36",
            class: "ps-message-row",
          },
        });
        sduCount++;
      }
    }
    if (messageRows) {
      for (const r of messageRows.get(p.id) || []) {
        const scopes =
          config.sduRows ||
          (config.sduScope !== false &&
            msgFilter &&
            (uaPlanScoped(msgFilter.plan) || r.sduData?.length))
            ? psMessageSdus(r)
            : [];
        const matching = scopes
          .map((scope, index) => ({ scope, index }))
          .filter(({ scope }) => sduRowMatches(r, p, scope, msgFilter));
        const visible =
          msgFilter &&
          (uaPlanScoped(msgFilter.plan) || (config.sduScope !== false && r.sduData?.length))
            ? config.sduScope !== false && scopes.length
              ? matching.length > 0
              : sduRowMatches(r, p, null, msgFilter)
            : msgFilter && hasPayloadPlan(msgFilter.plan)
              ? sduRowMatches(r, p, null, msgFilter)
              : psMessageVisible(r, p, msgFilter);
        if (config.messageRows !== false && visible) {
          rows.push({
            recid: psMessageRecordId(r.id),
            w2ui: {
              style: "background-color:#e6f4f9;color:#164b64",
              class: "ps-message-row",
            },
          });
          messageCount++;
        }
        if (config.sduRows) {
          for (const { index } of matching) {
            rows.push({
              recid: psMessageRecordId(r.id) + "_sdu_" + index,
              w2ui: {
                style: "background-color:#edf6ed;color:#255b36",
                class: "ps-message-row",
              },
            });
            sduCount++;
          }
        }
      }
    }
  } // W2UI bulk replacement: never call add/addRow per record.
  grid.records = rows;
  grid.total = rows.length;
  if (grid.last) {
    grid.last.scrollTop = top;
    grid.last.scrollLeft = left;
    grid.last.searchIds = [];
    grid.last.idCache = {};
    if (grid.last.vscroll) {
      grid.last.vscroll.scrollTop = top;
      grid.last.vscroll.scrollLeft = left;
    }
  }
  grid.refresh();
  if (typeof psSelectionRecordId === "function") {
    const recid = psSelectionRecordId(
      typeof selected === "undefined" ? null : selected,
      typeof selectedMessage === "undefined" ? null : selectedMessage,
      typeof selectedSduIndex === "undefined" ? null : selectedSduIndex
    );
    if (recid != null && rows.some((r) => r.recid === recid)) {
      grid.select?.(recid);
    }
  }
  renderPage.plainView = plain ? ordered : null;
  renderPage.plainRows = plain ? grid.records : null;
  if (preserveScroll) {
    const next = recordsEl();
    if (next) {
      next.scrollTop = top;
      next.scrollLeft = left;
      const frozen = document.getElementById("grid_" + grid.name + "_frecords");
      if (frozen) {
        frozen.scrollTop = next.scrollTop;
      }
    }
  }
  currentEmpty();
  $("count").textContent =
    (context ? "Context: " + fmt(ordered.length) + " frames · Filter: " : "") +
    (typed
      ? fmt(applyFilter.typedCount) +
        " matching rows · " +
        fmt(view.length) +
        " source frames / " +
        fmt(packets.length) +
        " packets"
      : fmt(view.length) +
        " / " +
        fmt(packets.length) +
        " packets" +
        (messageCount
          ? " · +" + fmt(messageCount) + " messages" + (config.navigation.enabled ? " on page" : "")
          : "") +
        (sduCount ? " · +" + fmt(sduCount) + " SDUs" : ""));
  $("page").textContent = pages ? `${fmt(page + 1)} / ${fmt(pages)}` : "0 / 0";
  $("prev").disabled = page === 0;
  $("next").disabled = page + 1 >= pages;
}
async function applyFilter(
  resetPage = true,
  saveQuery = true,
  preserveScroll = false,
  queryOverride = undefined,
  keepFrameContext = false,
  appendFrom = null
) {
  rebuildVirtuals(appendFrom);
  const input = $("filter"),
    text = (queryOverride ?? input.value).trim(),
    base = profile().base.trim(),
    validation = (state) => {
      if (input.value.trim() === text) {
        input.className = state;
      }
    };
  let fn;
  try {
    const a = registry.compileView(base),
      b = registry.compileView(text);
    fn = base && text ? bitmapLogic("and", a, b) : base ? a : b;
    validation(text ? "valid" : "");
  } catch (e) {
    validation("invalid");
    status("Filter error: " + e.message);
    return false;
  }
  const gen = ++filterGeneration,
    started = performance.now(),
    file = $("fileFilter").value,
    bm = { hits: 0, misses: 0, operations: 0 },
    planKey = liveStablePlanKey(fn.plan),
    snapshot = applyFilter.appendSnapshot;
  const incremental =
    appendFrom !== null &&
    appendFrom > 0 &&
    !frameContext &&
    planKey !== null &&
    snapshot?.planKey === planKey &&
    snapshot.gen === gen - 1 &&
    snapshot.view === view &&
    snapshot.count === appendFrom &&
    snapshot.last === packets[appendFrom - 1] &&
    snapshot.file === file &&
    snapshot.profile === profile() &&
    snapshot.text === text &&
    snapshot.base === base;
  const out = incremental ? view.slice() : [];
  let count = packets.length,
    mode = "scan";
  const passAll = !base && !text && file === "";
  const pluginScopeKeys = new Set();
  for (const r of typeof jsProject !== "undefined" ? jsProject.active.values() : []) {
    if (r.sdus) {
      for (const f of r.fields) {
        pluginScopeKeys.add(f.key);
      }
    }
  }
  if (typeof psLuaSduEnabled === "function" && psLuaSduEnabled()) {
    for (const k of luaFields.keys()) {
      pluginScopeKeys.add(k);
    }
  }
  const scoped =
    config.sduScope !== false &&
    (uaPlanScoped(fn.plan) || psPluginScopeRelevant(fn.plan, pluginScopeKeys));
  const typed = psRowTypedPlan(fn.plan),
    typedRows = typed ? new Map() : null;
  let typedCount = 0;
  const sduRaw = new Map(),
    messageRaw = new Map();
  if (
    (typed || scoped || config.sduRows || config.messageRows !== false || uaPlanScoped(fn.plan)) &&
    hasPayloadPlan(fn.plan)
  ) {
    const visit = async (plan) => {
      if (plan.rawPayload) {
        const rows = ["tcp.reassembled.data", "ip.reassembled.data"].includes(plan.rawPayload.key)
          ? new Set()
          : null;
        sduRaw.set(
          plan,
          await evalBitmap(plan, packets.length, gen, bm, bitmapEpoch, new Map(), false, rows)
        );
        if (rows) {
          messageRaw.set(plan, rows);
        }
      } else {
        if (plan.a) {
          await visit(plan.a);
        }
        if (plan.b) {
          await visit(plan.b);
        }
      }
    };
    try {
      await visit(fn.plan);
    } catch (e) {
      if (e.message === "BITMAP_CANCEL") {
        return false;
      }
      validation("invalid");
      status("Filter error: " + e.message);
      return false;
    }
  }
  const rawFor = (p) => (leaf, _fields, r) => psScopedRawMatch(sduRaw, messageRaw, p, leaf, r);
  const sduPlanKeys = scoped ? psSduPlanFields(fn.plan) : null;
  const scopedMatch = (p) => psPacketScopedMatch(p, unifiedRows, fn.plan, rawFor(p), sduPlanKeys);
  if (typed) {
    mode = "Row type";
    const plans = psTypedRowPlans(fn.plan),
      visibility = psRowVisibility(config),
      byFrame = psMessageRowsByFrame(unifiedRows, visibility.pdu || visibility.sdu);
    for (let i = 0; i < packets.length; i++) {
      const p = packets[i];
      if (file === "" || String(p.file) === file) {
        const ids = psTypedRows(
          p,
          byFrame?.get(p.id),
          unifiedRows,
          plans,
          rawFor(p),
          scoped,
          sduPlanKeys,
          visibility
        );
        if (ids.length) {
          out.push(p);
          if (ids.length !== 1 || ids[0] !== p.id) {
            typedRows.set(p.id, ids);
          }
          typedCount += ids.length;
        }
      }
      if (i % 8192 === 8191) {
        await tick();
        if (gen !== filterGeneration) {
          return false;
        }
      }
    }
  } else if (scoped) {
    mode = "SDU scope";
    const cacheKey =
        packets.length >= 10000 && psSduCacheablePlan(fn.plan, pluginScopeKeys)
          ? "sdu:" + JSON.stringify([packets.length, base, text, file])
          : null,
      epoch = bitmapEpoch,
      hit = cacheKey && bitmapCache.get(cacheKey);
    if (hit) {
      mode = "SDU bitmap (warm)";
      bm.hits++;
      for (const i of bitmapIds(hit)) {
        out.push(packets[i]);
        if (out.length % 65536 === 0) {
          await tick();
          if (gen !== filterGeneration || epoch !== bitmapEpoch) {
            return false;
          }
        }
      }
    } else {
      const bits = cacheKey ? new Uint32Array(Math.ceil(packets.length / 32)) : null;
      if (bits) {
        bm.misses++;
      }
      for (let i = 0; i < packets.length; i++) {
        const p = packets[i];
        if ((file === "" || String(p.file) === file) && scopedMatch(p)) {
          out.push(p);
          if (bits) {
            bits[i >>> 5] |= 1 << (i & 31);
          }
        }
        if (i % 8192 === 8191) {
          await tick();
          if (gen !== filterGeneration || epoch !== bitmapEpoch) {
            return false;
          }
        }
      }
      if (bits) {
        bitmapPut(cacheKey, bits);
      }
    }
  } else if (incremental) {
    count = packets.length - appendFrom;
    mode = "Live append";
    for (let i = appendFrom; i < packets.length; i++) {
      const p = packets[i];
      if (passAll || ((file === "" || String(p.file) === file) && fn(packetFields(p)))) {
        out.push(p);
      }
    }
  } else if (passAll) {
    for (let i = 0; i < count; i++) {
      out.push(packets[i]);
    }
    mode = "all";
  } else if ((base || text) && (count >= 10000 || hasPayloadPlan(fn.plan)) && fn.plan) {
    try {
      const bits = await evalBitmap(fn.plan, count, gen, bm);
      if (gen !== filterGeneration) {
        return false;
      }
      mode = "Bitmap" + (bm.hits ? " (warm)" : " (new)");
      let i = 0;
      for (const id of bitmapIds(bits)) {
        const p = packets[id];
        if (file === "" || String(p.file) === file) {
          out.push(p);
        }
        if ((++i & 65535) === 0) {
          await tick();
          if (gen !== filterGeneration) {
            return false;
          }
        }
      }
    } catch (e) {
      if (e.message === "BITMAP_CANCEL") {
        return false;
      }
      validation("invalid");
      status("Filter error: " + e.message);
      return false;
    }
  } else {
    const candidate = candidates(base, text);
    count = candidate ? candidate.ids.length : packets.length;
    mode = candidate
      ? "Index " + candidate.key + (candidate.cached ? " (warm)" : " (new)")
      : "scan";
    for (let i = 0; i < count; i++) {
      const p = packets[candidate ? candidate.ids[i] : i];
      if (passAll || ((file === "" || String(p.file) === file) && fn(packetFields(p)))) {
        out.push(p);
      }
      if (i % 50000 === 49999) {
        await tick();
        if (gen !== filterGeneration) {
          return false;
        }
      }
    }
  }
  if (gen !== filterGeneration) {
    return false;
  }
  const scanMs = performance.now() - started;
  const displayedStart = performance.now();
  rebuildDisplayed(out, incremental ? view : null);
  const displayedMs = performance.now() - displayedStart;
  if (colorRules.some((r) => r.raw)) {
    const local = new Map();
    for (const rule of colorRules) {
      if (rule.raw) {
        try {
          rule.bits = await evalBitmap(
            rule.fn.plan,
            packets.length,
            gen,
            bm,
            bitmapEpoch,
            local,
            true
          );
        } catch (e) {
          if (e.message === "BITMAP_CANCEL") {
            return false;
          }
          rule.bits = null;
          status("Color filter error: " + e.message);
        }
      }
    }
    if (gen !== filterGeneration) {
      return false;
    }
  }
  if (frameContext && !keepFrameContext) {
    frameContext = null;
    $("frameContextBadge").hidden = true;
    page = 0;
  }
  view = out;
  applyFilter.typedRows = typedRows;
  applyFilter.typedCount = typedCount;
  applyFilter.sduRaw = sduRaw;
  applyFilter.messageRaw = messageRaw;
  applyFilter.appendSnapshot = {
    view: out,
    count: packets.length,
    last: packets.at(-1),
    file,
    profile: profile(),
    text,
    base,
    gen,
    planKey,
  };
  filterFn = fn;
  activeFilter = text;
  if (typed) {
    const id = psSelectionRecordId(selected, selectedMessage, selectedSduIndex),
      frame = selectedMessage?.frame ?? selected;
    if (
      id &&
      (!view.includes(packets[frame - 1]) ||
        !(typedRows.get(frame) ?? [frame]).includes(id) ||
        (selectedMessage && unifiedRows[selectedMessage.id - 1] !== selectedMessage))
    ) {
      clearMessageSelection();
    } else if (id && selectedMessage) {
      selectApplicationMessage(selectedMessage.id, selectedSduIndex);
    } else if (id && selectedSduIndex !== null) {
      selectPhysicalSdu(selected, selectedSduIndex);
    }
  } else if (selected) {
    const p = packets[selected - 1],
      scope = selectedSduIndex === null ? null : psPacketSdus(p)[selectedSduIndex];
    if (
      !view.includes(p) ||
      (selectedSduIndex !== null &&
        (!config.sduRows || !scope || !sduRowMatches(null, p, scope, fn)))
    ) {
      clearMessageSelection();
    } else if (scope) {
      selectPhysicalSdu(selected, selectedSduIndex);
    } else {
      selectPacket(selected);
    }
  } else if (selectedMessage) {
    const r = selectedMessage,
      p = packets[r.frame - 1],
      scopes = psMessageSdus(r),
      scope = selectedSduIndex === null ? null : scopes[selectedSduIndex];
    const visible =
      selectedSduIndex !== null
        ? config.sduRows && scope && sduRowMatches(r, p, scope, fn)
        : config.messageRows !== false &&
          (config.sduScope !== false &&
          scopes.length &&
          (uaPlanScoped(fn.plan) || r.sduData?.length)
            ? scopes.some((s) => sduRowMatches(r, p, s, fn))
            : sduRowMatches(r, p, null, fn));
    if (unifiedRows[r.id - 1] === r && view.includes(p) && visible) {
      selectApplicationMessage(r.id, selectedSduIndex);
    } else {
      clearMessageSelection();
    }
  }
  if (saveQuery && profile().query !== text) {
    profile().query = text;
    persist();
  }
  if (resetPage) {
    page = 0;
  }
  const gridStart = performance.now();
  renderPage(preserveScroll, incremental ? snapshot.view : null);
  perfStats.filter = {
    packets: packets.length,
    matches: out.length,
    candidates: count,
    mode,
    bitmap: { ...bm, cacheEntries: bitmapCache.size, cacheBytes: bitmapBytes },
    scanMs,
    displayedMs,
    gridMs: performance.now() - gridStart,
    totalMs: performance.now() - started,
  };
  status(
    (storageWarning ? storageWarning + " · " : "") +
      "View: " +
      profile().name +
      " · Filter: " +
      ([base, text].filter(Boolean).join(" AND ") || "all packets"),
    `${fmt(view.length)} matches · ${(performance.now() - started).toFixed(1)} ms including grid`
  );
  return true;
}
// Live imports use the last explicitly committed profile query, never text being edited.
async function refreshLivePacketFilter(
  resetPage = false,
  preserveScroll = true,
  appendFrom = null
) {
  const committed = profile().query;
  if (await applyFilter(resetPage, false, preserveScroll, committed, false, appendFrom)) {
    return true;
  }
  return committed !== "" && (await applyFilter(resetPage, false, preserveScroll, ""));
}
let queuedDisplayFilter = null,
  queuedDisplayFilterAt = 0,
  displayFilterRunning = false;
function requestDisplayFilter(query = $("filter").value) {
  if (busy && !liveLoading) {
    return;
  }
  queuedDisplayFilter = query.trim();
  queuedDisplayFilterAt = performance.now();
  if (!busy && !liveLoading) {
    void flushDisplayFilter();
  }
}
async function flushDisplayFilter() {
  if (busy || displayFilterRunning || queuedDisplayFilter === null) {
    return;
  }
  displayFilterRunning = true;
  try {
    while (!busy && queuedDisplayFilter !== null) {
      const query = queuedDisplayFilter,
        requested = queuedDisplayFilterAt,
        start = performance.now();
      queuedDisplayFilter = null;
      const ok = await applyFilter(true, true, false, query);
      if (ok) {
        const end = performance.now(),
          generation = filterGeneration;
        trackFilterInteraction(perfStats, requested, start, end, {
          now: () => performance.now(),
          visible: () => document.visibilityState === "visible",
          schedule:
            typeof requestAnimationFrame === "function" ? (fn) => requestAnimationFrame(fn) : null,
          current: () => filterGeneration === generation && queuedDisplayFilter === null,
        });
        if (
          typeof liveLatency !== "undefined" &&
          liveAutoMode &&
          (liveSocket || liveLoading || livePending())
        ) {
          liveLatency.filterApplied(requested, start, end);
          if (!liveLoading) {
            liveRender();
          }
        }
      }
    }
  } catch (e) {
    status("Filter error: " + e.message);
  } finally {
    displayFilterRunning = false;
  }
}
async function addCaptures(
  files,
  {
    preserveView = false,
    appendToCapture = null,
    live = false,
    deferUnified = false,
    analysisFrom = null,
  } = {}
) {
  if (busy || !files.length) {
    return;
  }
  if (typeof resetIndustrialTiming === "function") {
    resetIndustrialTiming();
  }
  setBusy(true, live);
  let totalBytes = 0,
    added = 0,
    excludedTotal = 0,
    errors = [],
    started = performance.now(),
    decodeMs = 0,
    pluginMs = 0,
    previews = 0,
    parallel = {
      workers: 0,
      batches: 0,
      workerCpuMs: 0,
      jsPackets: 0,
      fallbacks: 0,
      warning: "",
    },
    storage = {
      cacheHits: 0,
      cacheMisses: 0,
      cacheIndexBytes: 0,
      fingerprintMs: 0,
      cacheWarning: "",
    };
  try {
    await annotationQueue;
    for (const file of files) {
      status("Reading " + file.name + " …");
      try {
        const decodeStart = performance.now();
        const existing = appendToCapture === null ? null : captures[appendToCapture];
        if (
          appendToCapture !== null &&
          (!live ||
            !existing?.liveMeta ||
            existing.name !== file.name ||
            files.length !== 1 ||
            existing.liveMeta.offset !== existing.source.size ||
            file.size < existing.source.size)
        ) {
          throw Error("Invalid live capture continuation");
        }
        const c = existing || {
          id: captures.length,
          name: file.name,
          source: file,
          reader: new CaptureReader(file, IO_BLOCK, fileSettings.cacheMiB / 8),
          count: 0,
          excluded: 0,
          scanned: 0,
          scope: importScopes.get(file),
          ...(live ? { liveMeta: { offset: 0 } } : {}),
        };
        if (existing) {
          totalBytes += file.size - c.source.size;
          c.reader.replaceFile(file);
          c.source = file;
          c.annotationKey = null;
          c.annotationHash = null;
        } else {
          if (!live) {
            await annotationRestore(c);
          }
          captures.push(c);
          totalBytes += file.size;
        }
        let last = performance.now(),
          lastPreview = last,
          previewAt = 0;
        try {
          for await (const batch of parallelDecoded(
            c,
            scopedMetadata(
              c,
              c.liveMeta
                ? fileMetadata(c.reader, c.liveMeta)
                : captureMetadata(c, fileSettings.persist, storage, (n) => {
                    if (n === file.size || n % (64 * 1024 * 1024) === 0) {
                      status(
                        "Checking file fingerprint " +
                          file.name +
                          " · " +
                          Math.round((100 * n) / file.size) +
                          " %"
                      );
                    }
                  }),
              c.scope
            ),
            parallel
          )) {
            let block = null,
              blockStart = 0,
              bulk = false;
            if (batch.rows) {
              const start = packets.length;
              appendColumnBlocks(packetStores.meta, batch.rows.headers, start, batch.meta.length);
              appendColumnBlocks(packetStores.fields, batch.rows.fields, start, batch.meta.length);
              bulk = classicMergeBatch(
                batch.meta,
                start,
                c.id,
                file.name,
                baseTime ?? batch.meta[0].ts
              );
            } else {
              blockStart = batch.meta[0].off;
              const z = batch.meta[batch.meta.length - 1];
              block = await c.reader.packet(blockStart, z.off + z.cap - blockStart);
            }
            for (let i = 0; i < batch.meta.length; i++) {
              const m = batch.meta[i],
                nativeComment = m.nativeComment,
                id = packets.length + 1;
              delete m.nativeComment;
              if (baseTime === null && m.ts !== null) {
                baseTime = m.ts;
              }
              const relative = m.ts === null || baseTime === null ? null : m.ts - baseTime;
              let packet = mergeDecoded(m, batch.rows, i, id, c.id, relative, file.name, bulk);
              if (!packet) {
                const x = decode(block, { ...m, off: m.off - blockStart });
                Object.assign(x.f, {
                  "frame.number": id,
                  "frame.file": file.name,
                  "frame.time_relative": relative,
                });
                packet = packRow(packetStores, m, x, id, c.id);
              }
              fieldSet(packet.f, "frame.source_number", m.sourceFrame ?? c.count + 1);
              if (nativeComment || c.workspaceAnnotations || c.annotationRecord) {
                annotationFields(packet, c, nativeComment);
              }
              if (batch.jsFailed && packet.f.udp && !ipFragmentMeta(packet)) {
                const r = psJsRoute(jsProject, "udp", packet.sp, packet.dp);
                if (r?.workerSafe) {
                  fieldSet(packet.f, r.prefix + ".status", "error");
                  fieldSet(
                    packet.f,
                    r.prefix + ".error",
                    "Decode worker failed: " + parallel.warning
                  );
                }
              }
              syncFields(packet);
              transport.add(packet);
              packets.push(packet);
              c.count++;
              added++;
              if ((c.count & 1023) === 0 && performance.now() - last > 35) {
                status("Decoding " + file.name + " · " + fmt(c.count) + " packets");
                await tick();
                last = performance.now();
              }
            }
            if (
              decodeSettings.preview &&
              !worker &&
              !luaIR &&
              !xmlProject.telegrams.size &&
              !customProject.byPort.size &&
              !jsProject.active.size &&
              c.count >= Math.max(8192, previewAt * 2) &&
              performance.now() - lastPreview > 500
            ) {
              virtualDirty = true;
              showFiles();
              if (
                await (live
                  ? refreshLivePacketFilter(false, true)
                  : applyFilter(false, false, live))
              ) {
                previews++;
                previewAt = c.count;
                status("Preview · " + fmt(c.count) + " packets decoded (capture not complete)");
                await tick();
              }
              lastPreview = performance.now();
            }
          }
        } catch (e) {
          errors.push(file.name + ": " + e.message);
          if (!c.count && !existing) {
            captures.pop();
          }
        } finally {
          excludedTotal += c.excluded || 0;
          decodeMs += performance.now() - decodeStart;
        }
      } catch (e) {
        errors.push(file.name + ": " + e.message);
      }
    }
    virtualDirty = true;
    showFiles();
    const pluginStart = performance.now();
    let ipAnalysisMs = 0,
      jsAnalysisMs = 0;
    if (added) {
      if (analysisOn("ip") && !(live && deferUnified)) {
        const ipStart = performance.now();
        try {
          await indexIPReassembly(
            live && analysisFrom !== null
              ? Math.min(analysisFrom, packets.length - added)
              : packets.length - added,
            appendToCapture !== null
          );
        } catch (e) {
          errors.push("IP-Reassembly: " + e.message);
        }
        ipAnalysisMs = performance.now() - ipStart;
      }
      await indexXml(packets.length - added);
      await indexCustom(packets.length - added);
      const jsStart = performance.now();
      await indexJs(packets.length - added, true);
      jsAnalysisMs = performance.now() - jsStart;
    }
    if ((worker || luaIR) && added) {
      try {
        await indexLua(packets.length - added);
      } catch (e) {
        errors.push("Lua: " + e.message);
        terminateLua();
        clearLuaData();
      }
    }
    let unifiedMs = 0;
    if (added) {
      if (live && deferUnified) {
        refreshRegistry();
      } else {
        const unifiedStart = performance.now();
        try {
          await indexUnified({ appendOnly: live });
        } catch (e) {
          errors.push("Unified Reassembly: " + e.message);
        }
        unifiedMs = performance.now() - unifiedStart;
      }
    }
    pluginMs = performance.now() - pluginStart;
    restoreReference();
    if (live) {
      await refreshLivePacketFilter(
        !preserveView,
        true,
        deferUnified && added && !errors.length ? packets.length - added : null
      );
    } else if (!(await applyFilter(!preserveView, true, live))) {
      $("filter").value = "";
      await applyFilter(!preserveView, true, live);
    }
    const ms = performance.now() - started;
    perfStats.load = {
      packets: added,
      excluded: excludedTotal,
      bytes: totalBytes,
      parallel,
      previews,
      storage: {
        ...storage,
        mode: "file-backed",
        readers: captures.map((c) => ({ name: c.name, ...c.reader.stats() })),
      },
      decodeAndReadMs: decodeMs,
      pluginMs,
      ipAnalysisMs,
      jsAnalysisMs,
      unifiedMs,
      unifiedDeferred: live && deferUnified,
      analysisSettings: { ...config.analysis },
      totalMs: ms,
    };
    status(
      (errors.length ? "Warning: " + errors.join(" | ") : "Loaded: " + fmt(added) + " packets") +
        (excludedTotal ? " · " + fmt(excludedTotal) + " excluded by model scope" : "") +
        (live && deferUnified ? " · Reassembly pending (last analyzed snapshot retained)" : "") +
        (parallel.fallbacks ? " · Decode-Fallback: " + parallel.warning : "") +
        (storage.cacheWarning ? " · Index cache: " + storage.cacheWarning : "") +
        (captures.some((c) => c.annotationWarning)
          ? " · Some annotations could not be restored"
          : ""),
      `${(totalBytes / 1048576).toFixed(1)} MiB · ${ms.toFixed(0)} ms total`
    );
    return { added, errors, excluded: excludedTotal };
  } finally {
    setBusy(false);
  }
}
