function showHex(p, a, start = 0) {
  start = Math.max(
    0,
    Math.min(Math.floor(start / 16) * 16, Math.max(0, Math.floor((a.length - 1) / 16) * 16))
  );
  const limit = Math.min(a.length, start + 16384),
    html = [],
    host = $("hex");
  const per = host.clientWidth > 0 && host.clientWidth < 545 ? 8 : 16;
  host.psColumns = per;
  host.psBytes = a;
  host.psStart = start;
  for (let i = start; i < limit; i += per) {
    let h = "",
      s = "";
    for (let j = i; j < Math.min(i + per, limit); j++) {
      h += `<span class="hexbyte" data-offset="${j}">${hex2[a[j]]}</span> `;
      s += `<span class="hexbyte" data-offset="${j}">${escapeHtml(a[j] >= 32 && a[j] <= 126 ? String.fromCharCode(a[j]) : ".")}</span>`;
    }
    html.push(
      i.toString(16).padStart(6, "0") +
        "  " +
        h +
        " ".repeat((per - Math.min(per, limit - i)) * 3) +
        " " +
        s
    );
  }
  host.innerHTML =
    html.join("\n") +
    (a.length > 16384
      ? "\n… Showing bytes " +
        start +
        "–" +
        (limit - 1) +
        " of " +
        a.length +
        " · select a field to jump to its byte range."
      : "");
}
function mark(off, len) {
  const host = $("hex"),
    ranges = (Array.isArray(off) ? off : [{ off, len }]).filter(
      (x) => Number.isSafeInteger(x.off) && Number.isSafeInteger(x.len) && x.off >= 0 && x.len > 0
    );
  const at = ranges[0]?.off,
    merged = [];
  for (const r of ranges.sort((a, b) => a.off - b.off)) {
    const last = merged.at(-1);
    if (last && r.off <= last.off + last.len) {
      last.len = Math.max(last.len, r.off + r.len - last.off);
    } else {
      merged.push({ ...r });
    }
  }
  host.psMarkedRanges = merged;
  for (const el of host.querySelectorAll(".marked")) {
    el.classList.remove("marked");
  }
  if (!ranges.length) {
    return;
  }
  const data = host.psBytes,
    start = host.psStart ?? 0;
  if (data && at < data.byteLength && (at < start || at >= start + 16384)) {
    showHex(null, data, at);
  }
  let first;
  for (const el of host.querySelectorAll("[data-offset]")) {
    const i = Number(el.dataset.offset);
    if (merged.some((r) => i >= r.off && i < r.off + r.len)) {
      el.classList.add("marked");
      first ??= el;
    }
  }
  first?.scrollIntoView({ block: "nearest" });
}
// Detail hierarchy is independent of the packet list and its display filter.
// A flat W2UI record array represents expandable layer rows and indented child rows.
let detailGroups = [],
  detailClosed = new Set(),
  detailTreeClosed = new Set(),
  detailSearchClosed = new Set(),
  detailSearchTreeClosed = new Set(),
  detailSearchKey = "",
  detailSelection = null;
const detailDiagnostics = { count: 0, last: null };
function psRecordDetailFailure(stage, error) {
  detailDiagnostics.count++;
  detailDiagnostics.last = {
    stage,
    message: String(error?.message ?? error).slice(0, 512),
  };
}
function psVisibleTree(items) {
  const out = [];
  let hiddenDepth = null;
  for (const x of items) {
    if (hiddenDepth !== null) {
      if (x.depth > hiddenDepth) {
        continue;
      }
      hiddenDepth = null;
    }
    if (x.hidden) {
      hiddenDepth = x.depth;
      continue;
    }
    out.push(x);
  }
  return out;
}
function psTreeFields(items, base = 0) {
  return psVisibleTree(items).map((x) => ({
    key:
      (x.generated ? "[" + x.text + "]" : x.text) +
      (x.expert?.severity ? " [" + x.expert.severity + "]" : ""),
    rawKey: x.key ?? "",
    v: x.value ?? "",
    depth: x.depth,
    off: x.off < 0 ? -1 : base + x.off,
    len: x.len,
    tree: true,
    arrayParent: x.arrayParent,
    arrayChild: x.arrayChild,
    byteValue: x.byteValue,
    structuredGroup: x.structuredGroup,
    defaultCollapsed: x.defaultCollapsed,
  }));
}
function psMergedPluginFields(items, entries, base = 0, prefix = "") {
  const tree = psTreeFields(items || [], base).map((x) => ({
      ...x,
      rawKey: x.rawKey ? prefix + x.rawKey : "",
    })),
    shown = new Set(tree.map((x) => x.rawKey));
  for (const [key, v] of entries) {
    if (!shown.has(prefix + key) && !key.includes("._columns.")) {
      tree.push({ key, rawKey: prefix + key, v, off: -1, len: 0 });
    }
  }
  return tree;
}
async function psLuaDetail(m) {
  if (luaIR) {
    const r = luaIR.decode({ ...m, detail: true });
    if (r.error) {
      throw Error(r.error);
    }
    return r.details || [];
  }
  if (worker) {
    const { bytes, ...meta } = m,
      { result } = await rpc("batch", {
        packets: [
          {
            ...meta,
            hex: Array.from(bytes, (x) => hex2[x]).join(""),
            detail: true,
          },
        ],
      });
    const r = result?.[0];
    if (r?.error) {
      throw Error(r.error);
    }
    return r?.details || [];
  }
  return [];
}
function psPacketJsDetails(p, buf, packet) {
  const transport = p.f.tcp ? "tcp" : p.f.udp ? "udp" : null,
    route = transport && psJsRoute(jsProject, transport, p.sp, p.dp);
  if (
    !route ||
    route.framing ||
    ipFragmentMeta(p) ||
    !["decoded", "no_fields"].includes(p.f[route.prefix + ".status"])
  ) {
    return [];
  }
  return (
    route.run(
      new DataView(buf, packet.off + p.payload, p.payloadEnd - p.payload),
      p,
      "packet",
      () => {},
      true
    ) || []
  );
}

function detailValue(v) {
  return Array.isArray(v)
    ? v.map(detailValue).join(", ")
    : ArrayBuffer.isView(v)
      ? v instanceof Uint8Array || v instanceof DataView
        ? uaHexText(new Uint8Array(v.buffer, v.byteOffset, v.byteLength))
        : Array.from(v, detailValue).join(", ")
      : v instanceof ArrayBuffer
        ? uaHexText(new Uint8Array(v))
        : v == null
          ? "—"
          : typeof v === "object"
            ? JSON.stringify(v)
            : String(v);
}
function detailPreview(v, byteValue = false) {
  if (v instanceof Uint8Array || v instanceof DataView || v instanceof ArrayBuffer) {
    const a =
      v instanceof ArrayBuffer
        ? new Uint8Array(v)
        : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    return uaHexText(a.subarray(0, 32)) + (a.length > 32 ? " … (" + a.length + " bytes)" : "");
  }
  if (ArrayBuffer.isView(v) && v.length > 16) {
    return Array.from(v.subarray(0, 16), detailValue).join(", ") + " … (" + v.length + " elements)";
  }
  if (Array.isArray(v) && v.length > 16) {
    return v.slice(0, 16).map(detailValue).join(", ") + " … (" + v.length + " elements)";
  }
  if (typeof v === "string" && v.length > 160) {
    return (
      v.slice(0, byteValue ? 95 : 160) +
      " …" +
      (byteValue ? " (" + (v.length + 1) / 3 + " bytes)" : "")
    );
  }
  return detailValue(v);
}
function detailMatches(groups, query, regex = false) {
  if (!query.trim()) {
    return groups.map((g) => ({ ...g, visible: g.fields })).filter((g) => g.visible.length);
  }
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean),
    pattern = regex && query.trim() ? new RegExp(query, "i") : null;
  return groups
    .map((g) => {
      const keep = new Set(),
        stack = [];
      for (const f of g.fields) {
        while (stack.length && (!f.tree || stack.at(-1).depth >= f.depth)) {
          stack.pop();
        }
        const hay = g.name + " " + f.key + " " + (f.rawKey ?? "") + " " + detailValue(f.v);
        if (
          pattern
            ? [g.name, f.key, f.rawKey ?? "", detailValue(f.v)].some((v) => pattern.test(v))
            : terms.every((t) => hay.toLowerCase().includes(t))
        ) {
          keep.add(f);
          for (const parent of stack) {
            keep.add(parent);
          }
        }
        if (f.tree && f.hasChildren) {
          stack.push(f);
        }
      }
      return { ...g, visible: g.fields.filter((f) => keep.has(f)) };
    })
    .filter((g) => g.visible.length);
}
const detailGrid = new W2Grid({
  name: "packetDetails",
  show: { toolbar: false, footer: false, columnHeaders: true },
  multiSelect: true,
  recordHeight: 23,
  columns: [
    {
      field: "layer",
      text: "Layer",
      size: "27%",
      resizable: true,
      render: (r) => (r.kind === "layer" ? detailArrow(r.recid, r.open) : "") + escapeHtml(r.layer),
    },
    {
      field: "key",
      text: "Key",
      size: "39%",
      resizable: true,
      render: (r) =>
        r.kind === "layer"
          ? ""
          : "　".repeat(1 + Math.min(r.depth ?? 0, 16)) +
            (r.kind === "subtree" ? detailArrow(r.recid, r.open) : "") +
            escapeHtml(r.key),
    },
    {
      field: "value",
      text: "Value",
      size: "34%",
      resizable: true,
      render: (r) =>
        escapeHtml(
          r.kind === "layer"
            ? r.value + " fields"
            : (r.rawKey ?? r.key) === "trdp.version" && Number.isInteger(r.value)
              ? (r.value >> 8) +
                "." +
                (r.value & 255) +
                " (0x" +
                r.value.toString(16).padStart(4, "0") +
                ")"
              : (psS7ReturnLabel(r.rawKey ?? r.key, r.value) ?? detailPreview(r.value, r.byteValue))
        ),
    },
  ],
  records: [],
  // Protocol details reflect captured bytes; W2UI must not delete their rows.
  onDelete(e) {
    e.preventDefault();
  },
  onCopy(e) {
    const ids = detailSelectedIds();
    if (!ids.length) {
      return;
    }
    const text = detailCopyText(detailGroups, ids);
    if (e.detail) {
      e.detail.text = text;
    } else {
      e.text = text;
    }
  },
  onClick(e) {
    const r = detailGrid.get(e.detail?.recid ?? e.recid);
    if (!r) {
      return;
    }
    detailSelection = r.recid;
    if (typeof e.done === "function") {
      e.done(() => {
        if (detailGrid.getSelection) {
          detailSelection = detailGrid.getSelection().at(-1) ?? null;
        }
        syncDetailSelection();
        $("grid_packetDetails_focus")?.focus?.({ preventScroll: true });
      });
    } else {
      mark(r.off, r.len);
      $("grid_packetDetails_focus")?.focus?.({ preventScroll: true });
    }
  },
  onDblClick(e) {
    const r = detailGrid.get(e.detail?.recid ?? e.recid),
      expr = fieldCondition(r);
    if (expr) {
      applyFieldCondition(expr, false);
    }
  },
});
detailGrid.render($("tree"));
if (typeof peProtectReadOnlyGrid === "function") {
  peProtectReadOnlyGrid(detailGrid, $("tree"));
}
if (typeof peBindTouchColumns === "function") {
  peBindTouchColumns(detailGrid, $("tree"));
}
function renderDetails(options) {
  const preserve = options?.preserveScroll === true,
    scroller = $("grid_packetDetails_records"),
    oldTop = preserve ? (scroller?.scrollTop ?? detailGrid.last?.vscroll?.scrollTop ?? 0) : 0,
    oldLeft = preserve ? (scroller?.scrollLeft ?? detailGrid.last?.vscroll?.scrollLeft ?? 0) : 0,
    rowHeight = detailGrid.recordHeight || 23,
    oldRows = detailGrid.records ?? [],
    anchorId = options?.anchorId ?? oldRows[Math.floor(oldTop / rowHeight)]?.recid,
    oldIndex = preserve ? oldRows.findIndex((r) => r.recid === anchorId) : -1;
  const query = $("detailSearch").value,
    searching = !!query.trim(),
    rows = [];
  const searchKey = query + "\0" + ($("detailRegex").psRegex === true);
  if (searchKey !== detailSearchKey) {
    detailSearchKey = searchKey;
    detailSearchClosed.clear();
    detailSearchTreeClosed.clear();
  }
  const layerClosed = searching ? detailSearchClosed : detailClosed,
    treeClosed = searching ? detailSearchTreeClosed : detailTreeClosed;
  let groups,
    error = "";
  try {
    groups = detailMatches(detailGroups, query, $("detailRegex").psRegex === true);
    $("detailSearch").setAttribute?.("aria-invalid", "false");
  } catch (e) {
    $("detailSearch").setAttribute?.("aria-invalid", "true");
    error = "Invalid regex: " + e.message;
    groups = [];
  }
  let total = 0,
    matches = 0;
  const old = detailSelectedIds();
  for (const g of detailGroups) {
    total += g.fields.length;
  }
  for (const g of groups) {
    matches += g.visible.length;
    const open = !layerClosed.has(g.id);
    rows.push({
      recid: g.rowId,
      kind: "layer",
      groupId: g.id,
      layer: g.name,
      key: "",
      value: g.visible.length,
      open,
      w2ui: {
        style: "background-color:#edf2f7;color:#314c65;font-weight:600",
        class: "ps-layer",
      },
    });
    if (open) {
      let closedDepth = null;
      for (const f of g.visible) {
        if (closedDepth !== null) {
          if (f.tree && f.depth > closedDepth) {
            continue;
          }
          closedDepth = null;
        }
        const subtree = f.tree && f.hasChildren,
          collapsed = subtree && treeClosed.has(f.rowId);
        rows.push({
          recid: f.rowId,
          kind: subtree ? "subtree" : "field",
          groupId: g.id,
          layer: "",
          key: f.displayKey ?? f.key,
          value: f.v,
          byteValue: f.byteValue,
          depth: f.depth,
          open: !collapsed,
          rawKey: f.rawKey ?? f.key,
          rawValue: f.v,
          off: f.off,
          len: f.len,
          arrayChild: f.arrayChild,
          w2ui: { class: "ps-field" },
        });
        if (collapsed) {
          closedDepth = f.depth;
        }
      }
    }
  }
  const newIndex = preserve ? rows.findIndex((r) => r.recid === anchorId) : -1,
    targetTop = preserve
      ? Math.max(
          0,
          oldTop + (oldIndex >= 0 && newIndex >= 0 ? (newIndex - oldIndex) * rowHeight : 0)
        )
      : 0;
  detailGrid.selectNone();
  detailGrid.records = rows;
  detailGrid.total = rows.length;
  if (detailGrid.last) {
    detailGrid.last.searchIds = [];
    detailGrid.last.idCache = {};
    detailGrid.last.scrollTop = targetTop;
    if (detailGrid.last.vscroll) {
      detailGrid.last.vscroll.scrollTop = targetTop;
      detailGrid.last.vscroll.scrollLeft = oldLeft;
    }
  }
  detailGrid.refresh();
  const kept = old.filter((id) => rows.some((r) => r.recid === id));
  detailSelection = kept.at(-1) ?? null;
  for (const id of kept) {
    detailGrid.select(id);
  }
  if (kept.length) {
    syncDetailSelection();
  } else {
    mark(-1, 0);
  }
  if (preserve) {
    const el = $("grid_packetDetails_records");
    if (el) {
      el.scrollTop = targetTop;
      el.scrollLeft = oldLeft;
      if (detailGrid.last?.vscroll) {
        detailGrid.last.vscroll.scrollTop = el.scrollTop;
        detailGrid.last.vscroll.scrollLeft = el.scrollLeft;
      }
      if (detailGrid.last) {
        detailGrid.last.scrollTop = el.scrollTop;
      }
      detailGrid.scroll?.();
    }
  }
  $("detailCount").textContent =
    error || (searching ? `${matches} / ${total} fields` : `${total} fields`);
  $("detailEmpty").hidden = rows.length > 0;
  $("detailEmpty").textContent =
    error ||
    (selected == null && !selectedMessage ? "Select a packet" : "No matching protocol fields");
  $("detailExpand").disabled = $("detailCollapse").disabled = !!error || !groups.length;
}
function detailArrow(id, open) {
  return (
    '<span class="detailToggle" data-detail-toggle="' +
    id +
    '" title="' +
    (open ? "Collapse" : "Expand") +
    '">' +
    (open ? "▾" : "▸") +
    "</span> "
  );
}
function detailSelectedIds() {
  const ids = detailGrid.getSelection?.() ?? [];
  return ids.length ? ids : detailSelection == null ? [] : [detailSelection];
}
function detailSelectionFields(groups, ids) {
  const chosen = new Set(ids),
    out = [];
  for (const g of groups) {
    let depth = null;
    const layer = chosen.has(g.rowId);
    if (layer) {
      out.push({ key: g.name, heading: true });
    }
    for (const f of g.fields) {
      if (depth !== null && (!f.tree || f.depth <= depth)) {
        depth = null;
      }
      const pick = chosen.has(f.rowId);
      if (layer || depth !== null || pick) {
        out.push(f);
      }
      if (pick && f.hasChildren) {
        depth = f.depth;
      }
    }
  }
  return out;
}
function syncDetailSelection() {
  const ids = detailSelectedIds(),
    items = detailSelectionFields(detailGroups, ids);
  mark(
    items.flatMap(
      (f) => f.byteRanges ?? (f.off >= 0 && f.len > 0 ? [{ off: f.off, len: f.len }] : [])
    )
  );
}
function detailCopyText(groups, ids) {
  const items = detailSelectionFields(groups, ids);
  if (items.length === 1 && !items[0].heading && !items[0].hasChildren) {
    return detailValue(items[0].v);
  }
  let arrayDepth = null;
  const lines = [];
  for (const f of items) {
    if (arrayDepth !== null) {
      if (!f.heading && f.tree && f.depth > arrayDepth) {
        continue;
      }
      arrayDepth = null;
    }
    lines.push(
      f.heading
        ? f.key
        : "  ".repeat(Math.min(f.depth ?? 0, 16)) +
            f.key +
            (f.v === ""
              ? ""
              : " = " + (Array.isArray(f.v) ? "[" + detailValue(f.v) + "]" : detailValue(f.v)))
    );
    if (f.arrayParent && f.hasChildren) {
      arrayDepth = f.depth;
    }
  }
  return lines.join("\n");
}
function toggleDetailRow(id) {
  const searching = !!$("detailSearch").value.trim(),
    r = detailGrid.get(id);
  if (!r) {
    return;
  }
  const set =
      r.kind === "layer"
        ? searching
          ? detailSearchClosed
          : detailClosed
        : searching
          ? detailSearchTreeClosed
          : detailTreeClosed,
    k = r.kind === "layer" ? r.groupId : id;
  set.has(k) ? set.delete(k) : set.add(k);
  detailGrid.selectNone();
  detailSelection = id;
  renderDetails({ preserveScroll: true, anchorId: id });
}
function psOrderPacketLayers(groups, showReassembly = true) {
  const isReference = (g) =>
    /^Reassembly references|^IP Reassembly \/ TCP PDU|^Reassembled message M/.test(g.name);
  const rank = (g) =>
    g.name === "Frame"
      ? 0
      : g.name === "Payload"
        ? 30
        : g.name === "PRP"
          ? 35
          : g.name === "Decode As"
            ? 40
            : isReference(g)
              ? 50
              : /^Expert \/ Packet Annotations|^Lua error|^Decoder diagnostics/.test(g.name)
                ? 60
                : g.name === "Virtual Fields"
                  ? 70
                  : 10;
  return groups
    .filter((g) => showReassembly || !isReference(g))
    .map((g, i) => ({ g, i, rank: rank(g) }))
    .sort((a, b) => a.rank - b.rank || a.i - b.i)
    .map((x) => x.g);
}
function setDetailGroups(groups) {
  groups = psOrderPacketLayers(groups, config.showReassemblyDetails !== false);
  let rowId = 0;
  const counts = new Map();
  detailSelection = null;
  detailGrid.selectNone();
  detailTreeClosed.clear();
  detailSearchClosed.clear();
  detailSearchTreeClosed.clear();
  detailGroups = groups.map((g) => {
    const n = (counts.get(g.name) || 0) + 1;
    counts.set(g.name, n);
    return {
      ...g,
      id: g.name + "#" + n,
      rowId: ++rowId,
      fields: (() => {
        const list = psDetailArrayGroups(g.fields);
        return list.map((f, i) => {
          const row = {
            ...f,
            rowId: ++rowId,
            hasChildren: !!(f.tree && list[i + 1]?.tree && list[i + 1].depth > f.depth),
          };
          if (row.hasChildren && row.defaultCollapsed) {
            detailTreeClosed.add(row.rowId);
          }
          return row;
        });
      })(),
    };
  });
  renderDetails();
}
$("detailSearch").addEventListener("input", renderDetails);
$("detailSearch").addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    e.preventDefault();
    $("detailSearch").value = "";
    renderDetails();
  }
});
$("detailReset").onclick = () => {
  $("detailSearch").value = "";
  renderDetails();
  $("detailSearch").focus();
};
$("detailExpand").onclick = () => {
  const searching = !!$("detailSearch").value.trim();
  (searching ? detailSearchClosed : detailClosed).clear();
  (searching ? detailSearchTreeClosed : detailTreeClosed).clear();
  renderDetails({ preserveScroll: true });
};
$("detailCollapse").onclick = () => {
  const set = $("detailSearch").value.trim() ? detailSearchClosed : detailClosed;
  for (const g of detailGroups) {
    set.add(g.id);
  }
  renderDetails({ preserveScroll: true });
};
$("detailRegex").onclick = () => {
  const b = $("detailRegex");
  b.psRegex = !b.psRegex;
  b.setAttribute("aria-pressed", String(b.psRegex));
  renderDetails();
  $("detailSearch").focus();
}; // W2UI starts a delayed focus/selection operation on mousedown. A tree
// disclosure control is not a row selection; intercept before that operation.
function detailToggleMouseDown(e) {
  if (e.button !== 0 || !e.target.closest?.("[data-detail-toggle]")) {
    return;
  }
  e.preventDefault();
  e.stopPropagation();
}
$("tree").addEventListener("mousedown", detailToggleMouseDown, true);
$("tree").addEventListener(
  "click",
  (e) => {
    const a = e.target.closest?.("[data-detail-toggle]");
    if (!a) {
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    toggleDetailRow(Number(a.dataset.detailToggle));
  },
  true
);
if (window.ResizeObserver) {
  new ResizeObserver(() => detailGrid.resize()).observe($("tree"));
} else {
  window.addEventListener("resize", () => detailGrid.resize());
}
let detailRequest = 0;
function clearMessageSelection() {
  selectedMessage = null;
  selectedSduIndex = null;
  selected = null;
  detailRequest++;
  $("hex").psBytes = null;
  $("hexTitle").textContent = "Packet bytes · Hex / ASCII";
  $("hex").psBytes = null;
  $("hex").textContent = "Select a packet";
  setDetailGroups([]);
}
// Keep real frame numbers and synthetic W2UI record identifiers in separate namespaces.
function onPacketGridClick(e) {
  const recid = e.detail?.recid ?? e.recid;
  if (recid == null) {
    return;
  }
  const physical = psPhysicalSduId(recid);
  if (physical) {
    return selectPhysicalSdu(...physical);
  }
  const mid = psMessageId(recid);
  if (mid !== null) {
    return selectApplicationMessage(mid, psSduIndex(recid));
  }
  const id = Number(recid);
  if (Number.isSafeInteger(id) && id > 0) {
    return selectPacket(id);
  }
}
// Keep filter-consistent parent protocol fields on SDU rows. Never copy a
// sibling-owned value, aggregate a sibling subtree, or invent a byte range.
function psSduContextGroups(groups, scope, view, allScopes = []) {
  const owned = new Set(scope.owned ?? []);
  for (const keys of new Set(allScopes.map((x) => x.owned))) {
    for (const key of keys ?? []) {
      owned.add(key);
    }
  }
  const same = (a, b) =>
    Object.is(a, b) ||
    (Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((v, i) => Object.is(v, b[i])));
  const result = [];
  for (const g of groups) {
    if (/^Reassembly references|^IP Reassembly \/ TCP PDU|^Reassembled message M/.test(g.name)) {
      continue;
    }
    const fields = [];
    for (const f of g.fields) {
      const key = f.rawKey ?? f.key;
      if (!key) {
        continue;
      }
      const bare = key.replace(/^(?:pdu|reassembled)\./, "");
      if (
        Object.hasOwn(scope.fields ?? {}, bare) ||
        owned.has(bare) ||
        (scope.kind !== "plugin" && uaScopedKey(bare))
      ) {
        continue;
      }
      const value = view[key];
      if (value === undefined || !same(value, f.v)) {
        continue;
      }
      // Context is flat: removing sibling children must not leave orphan tree nodes.
      const {
        tree,
        depth,
        hasChildren,
        defaultCollapsed,
        structuredGroup,
        arrayParent,
        arrayChild,
        rowId,
        ...field
      } = f;
      fields.push(field);
    }
    if (fields.length) {
      result.push({ name: g.name, fields });
    }
  }
  return result;
}
async function selectPhysicalSdu(id, index) {
  const p = packets[id - 1],
    scope = p && psPacketSdus(p)[index];
  if (!scope) {
    return;
  }
  const pending = selectPacket(id),
    token = detailRequest;
  selectedSduIndex = index;
  await pending;
  if (
    token !== detailRequest ||
    selected !== id ||
    packets[id - 1] !== p ||
    selectedSduIndex !== index
  ) {
    return;
  }
  const fields = psSduDetailFields(scope, p.payload),
    context = psSduContextGroups(
      detailGroups,
      scope,
      psSduFieldView(null, p, scope),
      psPacketSdus(p)
    );
  setDetailGroups([{ name: "SDU · " + scope.path, fields }, ...context]);
  if (scope.range) {
    mark(p.payload + scope.range.off, scope.range.len);
  }
  $("hexTitle").textContent = "Packet bytes · SDU " + (index + 1);
}
function messageDetailGroups(r, items = [], diagnostics = []) {
  const meta = [
    ...(r.app
      ? [
          { key: "Reconstructed IP length", v: r.length },
          { key: "UDP payload offset in IP datagram", v: r.app.offset },
        ]
      : []),
    { key: "reassembly.message", v: r.id },
    { key: "reassembly.protocol", v: r.protocol },
    { key: "Completion frame", v: r.frame },
    { key: "Source frames", v: r.frames },
    { key: "Message length", v: r.app?.length ?? r.length },
    { key: "Type", v: r.kind },
  ].map((x) => ({ ...x, off: -1, len: 0 }));
  const prefix = psMessagePrefix(r),
    entries = Object.entries(r.app?.fields ?? r.fields ?? {}),
    isError = (k) => k === "reassembly.lua_error" || k.endsWith(".error");
  const fields = psMergedPluginFields(
    items,
    entries.filter(([k]) => !isError(k)),
    0,
    prefix
  );
  if (!fields.length) {
    fields.push({
      key: "Decode status",
      v: "No application fields were indexed for this message",
      off: -1,
      len: 0,
    });
  }
  const groups = [
    { name: "Application · " + psMessageProtocol(r), fields },
    { name: "Reassembled message M" + r.id, fields: meta },
  ];
  if (r.pluginEvents) {
    const annotations = [
      ...r.pluginEvents.comments.map((c) => ({
        key: c.engine + " comment",
        v: c.text,
        off: -1,
        len: 0,
      })),
      ...r.pluginEvents.experts.map((e) => ({
        key: e.engine + " · " + e.severity + " / " + e.group,
        v: e.message,
        off: -1,
        len: 0,
        expert: { severity: e.severity, group: e.group },
      })),
    ];
    if (r.pluginEvents.commentProjectionLimited || r.pluginEvents.expertProjectionLimited) {
      annotations.push({
        key: "Frame projection limit",
        v: "Additional message events retained here, not indexed on the completion frame",
        off: -1,
        len: 0,
      });
    }
    if (annotations.length) {
      groups.push({
        name: "Plugin comments & expert info",
        fields: annotations,
      });
    }
  }

  const errors = [
    ...entries.filter(([k]) => isError(k)).map(([key, v]) => ({ key, v, off: -1, len: 0 })),
    ...diagnostics.map((v) => ({ key: "Detail status", v, off: -1, len: 0 })),
  ];
  if (errors.length) {
    groups.push({ name: "Decoder diagnostics", fields: errors });
  }
  return groups;
}
// The initial indexed view and error fallbacks must also be SDU-scoped.
function psScopedMessageDetailGroups(r, scope, items = [], diagnostics = []) {
  const parent = messageDetailGroups(r, items, diagnostics),
    p = packets[r.frame - 1];
  const fields =
    scope.kind === "plugin"
      ? psSduDetailFields(scope)
      : items
          .filter((x) => x.key === scope.path || x.key?.startsWith(scope.path + "."))
          .map((x) => ({
            ...x,
            v: x.value,
            depth: Math.max(0, (x.depth ?? 0) - 1),
          }));
  const context = p
    ? psSduContextGroups(parent.slice(0, 1), scope, psSduFieldView(r, p, scope), psMessageSdus(r))
    : [];
  return [
    {
      name: "SDU · " + scope.path,
      fields: fields.length
        ? fields
        : Object.entries(scope.fields)
            .filter(([key]) => key.startsWith(scope.path + ".") || uaAliasKey(key))
            .map(([key, v]) => ({ key, v, off: -1, len: 0 })),
    },
    ...context,
    ...parent.slice(1),
  ];
}
let selectedSduIndex = null;
async function selectApplicationMessage(id, sduIndex = null) {
  const r = unifiedRows[id - 1];
  if (!psIsApplicationMessage(r) || (sduIndex !== null && !psMessageSdus(r)[sduIndex])) {
    return;
  }
  if (typeof peMobileShowDetails === "function") {
    peMobileShowDetails();
  }
  const changed = selectedMessage !== r || selectedSduIndex !== sduIndex;
  selectedSduIndex = sduIndex;
  const scope = sduIndex === null ? null : psMessageSdus(r)[sduIndex];
  selected = null;
  selectedMessage = r;
  $("hex").psBytes = null;
  const token = ++detailRequest;
  const current = () =>
    token === detailRequest && selectedMessage === r && unifiedRows[id - 1] === r;
  if (changed) {
    $("detailSearch").value = "";
    detailClosed.clear();
  }
  $("hexTitle").textContent = "Message bytes · Hex / ASCII";
  $("hex").textContent = "Reconstructing message M" + id + " …";
  // Indexing has already decoded these fields. Never blank the panel while obtaining bytes or a tree.
  const detail = (items = [], diagnostics = []) =>
    scope
      ? psScopedMessageDetailGroups(r, scope, items, diagnostics)
      : messageDetailGroups(r, items, diagnostics);
  setDetailGroups(detail());
  let data;
  try {
    data = psMessageBytes(r, await unifiedBinary(r));
  } catch (e) {
    if (current()) {
      psRecordDetailFailure("message-bytes", e);
      $("hex").textContent = "Message bytes unavailable: " + (e.message || e);
      setDetailGroups(detail([], ["Message bytes unavailable: " + (e.message || e)]));
    }
    return;
  }
  if (!current()) {
    return;
  }
  const diagnostics = [];
  try {
    showHex(null, data);
  } catch (e) {
    psRecordDetailFailure("message-hex", e);
    diagnostics.push("Hex display: " + (e.message || e));
    $("hex").textContent = diagnostics.at(-1);
  }
  let items = [];
  try {
    items = await unifiedDetailItems(r, data);
  } catch (e) {
    if (current()) {
      psRecordDetailFailure("message-decode", e);
    }
    diagnostics.push("Structured detail decode: " + (e.message || e));
  }
  if (!current()) {
    return;
  }
  try {
    setDetailGroups(detail(items, diagnostics));
    if (scope) {
      if (scope.range) {
        mark(scope.range.off, scope.range.len);
      }
      $("hexTitle").textContent = "Message bytes · SDU " + (sduIndex + 1);
    }
  } catch (e) {
    psRecordDetailFailure("message-render", e);
    setDetailGroups(
      detail([], [...diagnostics, "Structured detail rendering: " + (e.message || e)])
    );
  }
}
function psPacketMessageFieldKeys(p) {
  if (config.messageRows === false) {
    return null;
  }
  const ids = p.f["reassembly.message"];
  if (ids == null) {
    return null;
  }
  const keys = new Set();
  for (const id of [].concat(ids)) {
    const r = unifiedRows[id - 1];
    if (!psIsApplicationMessage(r) || r.frame !== p.id) {
      continue;
    }
    const prefix = psMessagePrefix(r);
    for (const k of Object.keys(r.app?.fields ?? r.fields ?? {})) {
      keys.add(prefix + k);
    }
  }
  return keys;
}
async function selectPacket(id) {
  const p = packets[id - 1];
  if (!p) {
    return;
  }
  if (typeof peMobileShowDetails === "function") {
    peMobileShowDetails();
  }
  selectedMessage = null;
  selectedSduIndex = null;
  selected = id;
  $("hex").psBytes = null;
  $("hexTitle").textContent = "Packet bytes · Hex / ASCII";
  const token = ++detailRequest;
  try {
    const { buf, packet } = await packetBuffer(captures[p.file], p);
    if (token !== detailRequest || packets[id - 1] !== p || selected !== id) {
      return;
    }
    const d = decode(buf, packet, true);
    for (const g of d.groups) {
      for (const e of g.fields) {
        if (e.key.endsWith(".checksum.status") || e.key === "tcp.window_size") {
          e.v = p.f[e.key] ?? e.v;
        }
      }
    }
    for (const k of ["tcp", "udp"]) {
      const g = d.groups.find((g) => g.name === k.toUpperCase());
      if (g) {
        for (const key of [k + ".time_delta", k + ".time_relative", k + ".stream.pnum"]) {
          if (p.f[key] !== undefined) {
            g.fields.push({ key, v: p.f[key], off: -1, len: 0 });
          }
        }
      }
    }
    if (p.f.syslog) {
      const fields = Object.entries(fieldSnapshot(p.f))
        .filter(([k]) => k === "syslog" || k.startsWith("syslog."))
        .map(([key, v]) => ({ key, v, off: -1, len: 0 }));
      d.groups.push({ name: "Syslog", fields });
    }
    if (Number.isFinite(p.ts)) {
      d.groups[0].fields.unshift({
        key: "Absolute time (UTC)",
        v: annotationIso(p),
        off: -1,
        len: 0,
      });
    }
    d.groups[0].fields.unshift(
      ...[
        "frame.number",
        "frame.file",
        "frame.capture_id",
        "frame.protocols",
        "frame.interface_id",
        "frame.interface_name",
        "frame.section_number",
        "frame.link_type",
        "frame.time_relative",
        "frame.time_displayed",
        "frame.time_delta",
        "frame.time_delta_displayed",
        "frame.ref_time",
        "frame.time_reference",
        "frame.time_reference_ms",
        "frame.time_corrected_utc",
        "frame.time_offset_ms",
        "frame.time_drift_ppm",
        "frame.time_aligned",
      ]
        .filter((key) => p.f[key] != null)
        .map((key) => ({ key, v: p.f[key], off: -1, len: 0 }))
    );
    // Include filterable aliases such as ip.addr and udp.port without duplicating decoded fields.
    const aliases = {
      IPv4: ["ip.addr"],
      IPv6: ["ipv6.addr"],
      UDP: ["udp.port", "udp.stream"],
      TCP: ["tcp.port", "tcp.stream"],
    };
    for (const g of d.groups) {
      for (const key of aliases[g.name] || []) {
        if (p.f[key] != null) {
          g.fields.push({ key, v: p.f[key], off: -1, len: 0 });
        }
      }
    }
    const messageFieldKeys = psPacketMessageFieldKeys(p);
    const recon = Object.entries(fieldSnapshot(p.f))
      .filter(
        ([k]) =>
          !messageFieldKeys?.has(k) &&
          (k.startsWith("ip.reassembl") ||
            (k.startsWith("reassembled.") && !k.startsWith("reassembled.opcua.")) ||
            k.startsWith("reassembly.") ||
            k.startsWith("pdu.") ||
            k.startsWith("tcp.reassembled."))
      )
      .map(([key, v]) => ({ key, v, off: -1, len: 0 }));
    if (recon.length) {
      d.groups.push({
        name:
          config.messageRows !== false
            ? "Reassembly references (original packet bytes)"
            : "IP Reassembly / TCP PDU (original hex unchanged)",
        fields: recon,
      });
    }
    const uaIds = p.f["reassembly.message"];
    if (uaIds !== undefined) {
      let idx = 0;
      for (const mid of Array.isArray(uaIds) ? uaIds : [uaIds]) {
        const r = unifiedRows[mid - 1];
        if (r?.kind !== "OPC UA Message") {
          continue;
        }
        const spans = uaPhysicalSpans(r, { ...packet, id: p.id }, buf);
        if (!spans.length && r.frame !== p.id) {
          continue;
        }
        const complete = spans.reduce((n, x) => n + x.len, 0) === r.appData?.length;
        const detailItems = r.appData
          ? uaServiceDetailItems(
              r.appData,
              r.fields["opcua.message.security_assumption"],
              complete && config.showOpcuaPasswords === true,
              true
            )
          : [];
        const ranges = new Map(detailItems.filter((x) => x.key).map((x) => [x.key, x]));
        const range = (k) => uaProjectRange(spans, ranges.get(k));
        const completion = packets[r.frame - 1],
          uaIdsAtEnd = []
            .concat(completion?.f["reassembly.message"] ?? [])
            .filter(
              (id) =>
                unifiedRows[id - 1]?.kind === "OPC UA Message" &&
                unifiedRows[id - 1]?.frame === r.frame
            ),
          messageIndex = uaIdsAtEnd.indexOf(mid),
          base = uaIdsAtEnd.length > 1 ? "opcua.messages[" + messageIndex + "]." : "opcua.";
        idx++;
        const structured = psTreeFields(
          detailItems.filter(
            (x) => x.key && (x.detailOnly || /^opcua\.(?:header|parameters)\./.test(x.key))
          ),
          0
        ).map((f) => ({
          ...f,
          rawKey: base + f.rawKey.slice(6),
          ...range(f.rawKey),
        }));
        const shown = new Set(detailItems.filter((x) => x.key).map((x) => x.key));
        for (const [k, v] of Object.entries(r.fields)) {
          if (/^opcua\.(?:header|parameters)\./.test(k) && !shown.has(k)) {
            structured.push({
              key: k,
              rawKey: base + k.slice(6),
              v,
              off: -1,
              len: 0,
            });
          }
        }
        const summary = Object.entries(r.fields)
          .filter(([k]) =>
            ["opcua.service_name", "opcua.service_id", "opcua.decode_status"].includes(k)
          )
          .map(([key, v]) => ({ key, v, ...range(key) }));
        d.groups.push({
          name:
            "OPC UA · " +
            (r.uaDecoded?.name || r.fields["opcua.service_name"] || "Message") +
            " [" +
            (idx - 1) +
            "]",
          fields: [
            ...summary,
            ...(!complete
              ? [
                  {
                    key: "Byte location",
                    v: spans.length
                      ? "Only bytes present in this frame are highlighted; select message M" +
                        r.id +
                        " for the complete value"
                      : "Select reassembled message M" +
                        r.id +
                        " for exact service byte highlighting",
                    off: -1,
                    len: 0,
                  },
                ]
              : []),
            ...structured,
          ],
        });
      }
    }
    const expert = Object.entries(fieldSnapshot(p.f)).filter(
      ([k]) =>
        k.startsWith("tcp.analysis.") ||
        k.startsWith("trdp.analysis.") ||
        k === "frame.bookmarked" ||
        k === "frame.comment" ||
        k === "frame.plugin_comment" ||
        (k.startsWith("expert.plugin.") && !k.includes(".raw.") && k !== "expert.plugin.key")
    );
    if (expert.length) {
      d.groups.push({
        name: "Expert / Packet Annotations",
        fields: expert.map(([key, v]) => ({ key, v, off: -1, len: 0 })),
      });
    }
    if (p.f.trdp && xmlProject.telegrams.size) {
      const details = decodeXmlData(xmlProject, packet, buf, true);
      if (details.length) {
        d.groups.push({ name: "TRDP XML Dataset", fields: details });
      }
    }
    if (completeTrdpPd(p)) {
      const spans = new Map(
        d.groups
          .flatMap((g) => g.fields)
          .filter((x) => x.key.startsWith("trdp.") && x.off >= 0 && x.len > 0)
          .map((x) => [x.key, x])
      );
      for (const x of recon) {
        if (!x.key.startsWith("pdu.trdp.")) {
          continue;
        }
        const y = spans.get(x.key.slice(4));
        if (y && JSON.stringify(x.v) === JSON.stringify(y.v)) {
          x.off = y.off;
          x.len = y.len;
        }
      }
    }
    d.groups.push(...customDecode(customProject, packet, buf));
    if (p.lua) {
      let items = [],
        detailError = "";
      try {
        const bytes = new Uint8Array(buf, packet.off + p.payload, p.payloadEnd - p.payload);
        items = await psLuaDetail({
          id: p.id,
          proto: p.f.tcp ? "tcp" : "udp",
          sp: p.sp,
          dp: p.dp,
          bytes,
          src: p.src,
          dst: p.dst,
          dlSrc: p.f?.["eth.src"],
          dlDst: p.f?.["eth.dst"],
          ts: p.ts,
          stage: "packet",
          nativeFields: luaIR
            ? luaIR.extractors?.length
              ? psLuaFieldInputs(luaIR.extractors, p)
              : undefined
            : wasmoonExtractors.length
              ? psLuaFieldInputs(wasmoonExtractors, p)
              : undefined,
        });
      } catch (e) {
        detailError = e.message;
      }
      if (token !== detailRequest || packets[id - 1] !== p || selected !== id) {
        return;
      }
      const fields = psMergedPluginFields(items, Object.entries(p.lua), p.payload);
      if (detailError) {
        psRecordDetailFailure("packet-lua-detail", detailError);
        fields.push({
          key: "Detail decode error",
          v: detailError,
          off: -1,
          len: 0,
        });
      }
      if (fields.length) {
        d.groups.push({
          name: "Lua · " + (p.lua.protocol || "Dissector"),
          fields,
        });
      }
    }
    if (jsProject.active.size) {
      const entries = Object.entries(fieldSnapshot(p.f)).filter(([k]) => k.startsWith("js.")),
        items = psPacketJsDetails(p, buf, packet),
        fields = psMergedPluginFields(items, entries, p.payload);
      if (fields.length) {
        d.groups.push({
          name: "JavaScript · " + (p.f["js._columns.protocol"] || "Dissector"),
          fields,
        });
      }
    }
    if (p.luaError) {
      d.groups.push({
        name: "Lua error",
        fields: [{ key: "error", v: p.luaError, off: -1, len: 0 }],
      });
    }
    const virtual = Object.entries(fieldSnapshot(p.f)).filter(([k]) => k.startsWith("virtual."));
    if (virtual.length) {
      d.groups.push({
        name: "Virtual Fields",
        fields: virtual.map(([key, v]) => ({ key, v, off: -1, len: 0 })),
      });
    }
    showHex(p, new Uint8Array(buf, packet.off, packet.cap));
    setDetailGroups(d.groups);
  } catch (e) {
    if (token === detailRequest && selected === id) {
      psRecordDetailFailure("packet-detail", e);
      $("hex").textContent = "Packet unreadable: " + e.message;
      setDetailGroups([]);
    }
  }
}
renderDetails();
