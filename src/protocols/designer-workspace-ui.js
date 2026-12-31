// Protocol Designer workspace: keep all old controls wired, relocate them into task-specific sections.
let tdInspected = null,
  tdInspectorOpen = false;
const pdEl = (tag, attrs = {}, ...children) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") {
      e.textContent = v;
    } else if (k === "class") {
      e.className = v;
    } else {
      e.setAttribute(k, v);
    }
  }
  e.append(...children);
  return e;
};
function pdButton(id, text, fn) {
  const b = pdEl("button", { id, type: "button", text });
  b.onclick = fn;
  return b;
}
function pdSection(text) {
  return pdEl("div", { class: "pdSection", text });
}
function pdPair(...items) {
  return pdEl("div", { class: "pdPair" }, ...items);
}
const pdDialog = $("customDialog"),
  pdEditor = $("customEditor"),
  pdTyped = $("typedDesigner"),
  pdLayout = $("tdLayout"),
  pdTest = $("tdTest"),
  pdFooter = $("tdFooter");
const pdOldIntro = pdDialog.querySelector(":scope > p"),
  pdOldActions = pdDialog.querySelector(":scope > .actions"),
  pdForm = pdEditor.querySelector(":scope > .customForm");
const pdNav = pdEl("aside", { id: "pdNav" }),
  pdMain = pdEl("section", { id: "pdMain" }),
  pdShell = pdEl("div", { id: "pdShell" }, pdNav, pdMain),
  pdTitle = pdEl("h3", { id: "pdTitle" }),
  pdSubtitle = pdEl("p", { id: "pdSubtitle" }),
  pdHeading = pdEl("div", {}, pdTitle, pdSubtitle);
const pdSettings = pdEl("section", { id: "pdProtocolSettings" }),
  pdWork = pdEl("div", { id: "pdWork" }),
  pdInspector = pdEl("aside", { id: "pdInspector", hidden: "" });
const pdPropBtn = pdButton("tdPropertiesTab", "Protocol settings", () => tdSetTab("settings"));
const pdInspectorBtn = pdButton("tdToggleInspector", "Field properties", () => {
  tdInspectorOpen = !tdInspectorOpen;
  tdInspector();
});
pdDialog.insertBefore(pdShell, pdFooter);
const pdFile = pdEl(
  "details",
  {},
  pdEl("summary", { text: "Import / export" }),
  $("customImport"),
  $("customExport"),
  $("customJS"),
  $("advancedSchema"),
  $("customFile")
);
$("customNew").textContent = "+ New";
$("customDelete").textContent = "Delete";
$("tdNewType").textContent = "+ New";
$("tdDeleteType").textContent = "Delete";
$("tdProtocolTab").textContent = "Protocol layout";
$("tdTypesTab").textContent = "Type library";
$("tdTestTab").textContent = "Test & generate";
const pdTypeControls = pdEl(
  "div",
  { id: "pdTypeControls" },
  $("tdTypeSelect"),
  pdPair($("tdNewType"), $("tdRenameType"), $("tdDeleteType"))
);
pdNav.append(
  pdSection("Protocol"),
  $("customSelect"),
  pdPair($("customNew"), $("customDelete")),
  $("tdProtocolTab"),
  pdPropBtn,
  $("tdTestTab"),
  pdSection("Reusable types"),
  $("tdTypesTab"),
  pdTypeControls,
  pdFile
);
$("tdTypeSelect").title = "Choose a reusable named type";
$("customSelect").title = "Choose a protocol";
$("tdTypeBar").replaceChildren(pdEl("label", {}, "Underlying type ", $("tdTypeBase")));
pdLayout.querySelector(":scope > .actions").append(pdInspectorBtn);
pdWork.append($("tdGrid"), pdInspector);
pdLayout.insertBefore(pdWork, $("tdAdvanced"));
pdSettings.append(
  pdEl("div", { class: "pdCard" }, pdEl("h3", { text: "Protocol matching" }), pdForm)
);
const framingCard = pdEl(
  "div",
  { class: "pdCard" },
  pdEl("h3", { text: "TCP message framing" }),
  pdEl("p", {
    class: "muted",
    text: "Choose how complete application messages are extracted from a TCP byte stream.",
  })
);
pdSettings.append(framingCard);
pdMain.append(pdHeading, pdEditor);
pdEditor.append(pdSettings);
pdDialog.insertBefore(pdShell, pdFooter);
pdOldIntro.remove();
pdOldActions.remove();
$("tdTabs").remove();
function tdLayoutShell() {
  const p = cp(),
    isType = tdTab === "types",
    isTest = tdTab === "test",
    isSettings = tdTab === "settings";
  pdPropBtn.setAttribute("aria-pressed", String(isSettings));
  pdSettings.hidden = !isSettings;
  pdTyped.hidden = isSettings;
  pdLayout.hidden = isTest || isSettings;
  pdTest.hidden = !isTest;
  pdTypeControls.hidden = !isType;
  pdTitle.textContent = isType
    ? "Type library" + (tdTypeName ? " / " + tdTypeName : "")
    : isTest
      ? "Test & generate"
      : isSettings
        ? "Protocol settings"
        : p?.id || "Protocol layout";
  pdSubtitle.textContent = isType
    ? "Define a reusable type once, then use it in any field or array."
    : isTest
      ? (p?.id || "No protocol selected") + " · Encode values and decode binary payloads."
      : isSettings
        ? "Transport, port, byte order and TCP framing."
        : p
          ? `${p.transport.toUpperCase()} · Port ${p.port} · ${p.endian === "le" ? "Little endian" : "Big endian"} · ${p.enabled === false ? "Disabled" : "Enabled"}`
          : "Create a protocol to define its binary layout.";
  if (isSettings) {
    pdFraming();
  }
  if (isType && tdTypeName) {
    pdTitle.textContent = "Type library / " + tdTypeName;
  }
}
function pdFraming() {
  framingCard.replaceChildren(pdEl("h3", { text: "TCP message framing" }));
  const p = cp();
  if (!p || p.transport !== "tcp") {
    framingCard.append(
      pdEl("p", {
        class: "muted",
        text: "Available for TCP protocols. UDP uses datagram boundaries.",
      })
    );
    return;
  }
  const sel = pdEl("select");
  for (const [v, t] of [
    ["none", "Per TCP segment (no framing)"],
    ["fixed", "Fixed message size"],
    ["length", "Length prefix"],
  ]) {
    sel.add(new Option(t, v));
  }
  sel.value = p.framing?.type || "none";
  sel.onchange = () => {
    if (sel.value === "none") {
      delete p.framing;
    } else if (sel.value === "fixed") {
      p.framing = { type: "fixed", size: 1 };
    } else {
      p.framing = { type: "length", offset: 0, bits: 16, add: 2 };
    }
    tdMark();
    pdFraming();
  };
  framingCard.append(pdEl("label", {}, "Framing mode", sel));
  if (!p.framing) {
    return;
  }
  const f = p.framing;
  function prop(k, label, options) {
    const el = pdEl(options ? "select" : "input");
    if (options) {
      for (const [v, t] of options) {
        el.add(new Option(t, v));
      }
      el.value = String(f[k] ?? p.endian);
    } else {
      el.type = "number";
      el.value = String(f[k] ?? 0);
    }
    el.onchange = () => {
      f[k] = options && k === "endian" ? el.value : Number(el.value);
      tdMark();
    };
    framingCard.append(pdEl("label", {}, label, el));
  }
  if (f.type === "fixed") {
    prop("size", "Message size (bytes)");
  } else {
    prop("offset", "Length field offset");
    prop(
      "bits",
      "Length field type",
      [8, 16, 32, 64].map((n) => [n, "UINT" + n])
    );
    prop("endian", "Length byte order", [
      ["be", "Big endian"],
      ["le", "Little endian"],
    ]);
    prop("add", "Length adjustment (bytes)");
  }
}
for (const id of ["customId", "customTransport", "customPort", "customEndian", "customEnabled"]) {
  const el = $(id),
    old = el.onchange;
  el.onchange = () => {
    old?.();
    const p = cp();
    if (id === "customId" && p) {
      $("customSelect").selectedOptions[0].textContent = p.id;
    }
    tdMark();
    tdLayoutShell();
  };
}
function tdInspectorSummary(f) {
  const box = $("tdFieldSummary");
  if (!box || !f) {
    return;
  }
  const mode = f.mode || "scalar",
    type = f.type.startsWith("@") ? f.type.slice(1) : f.type;
  box.textContent =
    mode === "dynamic"
      ? `Length: UINT${f.lengthBits ?? 16} (${f.lengthUnit || "elements"}) → ${type}[]`
      : mode === "fixed"
        ? `${type}[${f.count ?? 1}]`
        : mode === "expression"
          ? `${type}[${f.countExpr || "1"}]`
          : type;
}
function tdInspector() {
  tdInspected = tdSelected;
  pdInspector.hidden = !tdInspectorOpen;
  pdInspectorBtn.setAttribute("aria-pressed", String(tdInspectorOpen));
  pdInspector.replaceChildren();
  if (!tdInspectorOpen) {
    return;
  }
  const f = tdSelected;
  pdInspector.append(pdEl("h3", { text: "Field properties" }));
  if (!f || !tdLocate(tdRoot(), f)) {
    pdInspector.append(
      pdEl("p", {
        text: "Select a field in the layout to view its additional properties.",
      })
    );
    return;
  }
  pdInspector.append(
    pdEl("p", { text: f.id }),
    pdEl("div", { id: "tdFieldSummary", class: "pdLayoutBadge" })
  );
  tdInspectorSummary(f);
  const prop = (label, k, value, options, parse = (x) => x) => {
    const el = pdEl(options ? "select" : "input");
    if (options) {
      for (const [v, t] of options) {
        el.add(new Option(t, v));
      }
      el.value = String(value);
    } else {
      el.value = String(value ?? "");
    }
    el.setAttribute("aria-label", f.id + " " + k);
    el.onchange = () => {
      tdChange(f, k, parse(el.value));
      tdInspectorSummary(f);
    };
    pdInspector.append(pdEl("label", {}, label, el));
  };
  const order = [
    ["", "Inherit"],
    ["be", "Big endian"],
    ["le", "Little endian"],
  ];
  if (f.mode === "dynamic") {
    prop("Length byte order", "lengthEndian", f.lengthEndian || "", order);
    prop(
      "Data offset (auto = after length)",
      "dataOffset",
      f.dataOffset ?? "auto",
      null,
      (x) => x.trim() || "auto"
    );
  }
  if (f.mode === "expression") {
    prop("Length unit", "lengthUnit", f.lengthUnit || "elements", [
      ["elements", "Elements"],
      ["bytes", "Bytes"],
    ]);
  }
  prop("Element byte order", "endian", f.endian || "", order);
  prop("Description", "description", f.description || "");
  if (f.type.startsWith("@")) {
    pdInspector.append(
      pdButton("tdGoType", "Open type " + f.type.slice(1) + " ↗", () => {
        tdTypeName = f.type.slice(1);
        tdSetTab("types");
      })
    );
  }
  pdInspector.append(pdButton("tdExtraOptions", "Advanced options (JSON) …", () => tdEditExtra(f)));
}
// Type library selection is available immediately, including when empty.
const pdOriginalRender = tdRender;
tdRender = function () {
  pdOriginalRender();
  tdLayoutShell();
};
// Time columns for existing profiles; UTC strings are generated only on demand.
const tcOptions = [
  ["@time", "Time (s)", 110, "Relative to first packet or active reference"],
  ["frame.time_utc", "UTC time", 250, "ISO 8601, UTC, nanosecond format"],
  ["frame.time_corrected_utc", "Corrected UTC", 250, "Aligned clock time; original if unaligned"],
  ["frame.time_offset_ms", "Clock correction (ms)", 140, "Applied offset and drift"],
  [
    "frame.time_displayed",
    "Time Displayed (s)",
    145,
    "From the first displayed packet in each capture",
  ],
  ["frame.time_delta", "Delta (s)", 120, "Since previous captured packet"],
  ["frame.time_delta_displayed", "Delta Displayed (s)", 150, "Since previous displayed packet"],
  ["frame.time_reference", "Reference time (s)", 145, "Signed seconds from reference packet"],
];
const tcDialog = pdEl("dialog", { id: "timeColumnsDialog" });
tcDialog.style.cssText = "width:min(580px,94vw);padding:20px;border-radius:8px";
document.body.append(tcDialog);
$("timeColumnsOpen").onclick = () => {
  const tcHeading = tcDialog.querySelector("h2") || pdEl("h2", { text: "Time columns" }),
    tcGrip = tcDialog.querySelector(".peGrip");
  tcDialog.replaceChildren(
    tcHeading,
    pdEl("p", {
      class: "muted",
      text: "Choose time columns for the current view. Analysis order is unaffected.",
    })
  );
  const checks = [];
  for (const [key, label, width, desc] of tcOptions) {
    const c = pdEl("input", { type: "checkbox" });
    c.checked = profile().columns.some((x) => x.field === key);
    checks.push([c, key, label, width]);
    const wrap = pdEl(
      "label",
      {},
      c,
      pdEl("span", {}, pdEl("strong", { text: label }), pdEl("small", { text: desc }))
    );
    wrap.style.cssText =
      "display:flex;align-items:flex-start;gap:10px;padding:10px 0;border-bottom:1px solid #e0e7ef;cursor:pointer";
    wrap.querySelector("small").style.cssText = "display:block;color:#60748a;margin-top:2px";
    tcDialog.append(wrap);
  }
  const cancel = pdButton("timeColumnsCancel", "Cancel", () => tcDialog.close()),
    save = pdButton("timeColumnsSave", "Apply", () => {
      const cols = profile().columns;
      for (const [c, k, l, w] of checks) {
        const i = cols.findIndex((x) => x.field === k);
        if (c.checked && i < 0) {
          const pos = cols.findIndex((x) => x.field === "@source");
          cols.splice(pos < 0 ? cols.length : pos, 0, {
            field: k,
            label: l,
            width: w,
          });
        } else if (!c.checked && i >= 0 && cols.length > 1) {
          cols.splice(i, 1);
        }
      }
      persist();
      syncColumns();
      renderPage();
      tcDialog.close();
    });
  save.className = "primary";
  tcDialog.append(pdEl("div", { class: "actions" }, cancel, save));
  if (tcGrip) {
    tcDialog.append(tcGrip);
  } else {
    peWindowControls(tcDialog);
  }
  tcDialog.showModal();
};
const pdHelp = helpTopics.find((x) => x.id === "protocols");
if (pdHelp) {
  pdHelp.html +=
    "<h3>Designer workspace</h3><p>Use the sidebar to select a protocol, Protocol settings, Type library, or Test &amp; generate. The layout grid is the main workspace. <b>Element type</b> is the type of one array item; <b>Length field type</b> is the unsigned prefix. Open Field properties to change byte order, data offset, description, or advanced options.</p>";
}
const timeHelp = helpTopics.find((x) => x.id === "virtual");
const timeTopic = {
  id: "time-columns",
  title: "Time columns & UTC",
  keywords: "utc time displayed iso8601 timestamp delta columns tcp udp",
  html: "<h2>Time columns &amp; UTC</h2><p>Tools → Time columns enables UTC time, Time Displayed, Delta and Delta Displayed for the current profile. UTC is formatted as ISO 8601 with nine fractional digits; available capture precision is preserved up to nanoseconds. Time Displayed starts at zero for the first displayed packet per capture, before any grid sorting. Display-dependent fields are not valid in the display filter itself.</p><p>Use <code>tcp</code> or <code>udp</code> as a standalone filter. Press Enter to apply an exact field name. UTC may be compared using its canonical nine-digit format.</p>",
};
helpTopics.push(timeTopic);
helpIndex.push({
  ...timeTopic,
  search: (timeTopic.title + " " + timeTopic.keywords + " " + timeTopic.html).toLowerCase(),
});
if (pdHelp) {
  const it = helpIndex.find((x) => x.id === pdHelp.id);
  if (it) {
    it.html = pdHelp.html;
  }
}

refreshRegistry();
refreshSelectors();
syncColumns();
$("filter").value = profile().query;
renderPage();
status(storageWarning || "Ready · Files stay in your browser · W2UI 2.0");

const exportDialog = document.createElement("dialog");
exportDialog.id = "packetExportDialog";
exportDialog.innerHTML = `<div class="dashHead"><h2>Export packets</h2></div><div class="pxBody"><label>Packet scope <select id="pxScope"><option value="view">Displayed packets (current filter)</option><option value="all">All loaded packets (model scope)</option></select></label><label>File format <select id="pxFormat"><option value="pcapng">PCAPNG (.pcapng)</option></select></label><p class="muted" id="pxInfo"></p><label id="pxDirectLabel"><input type="checkbox" id="pxDirect"> Save directly to disk (recommended for large exports)</label><div id="pxProgressArea" hidden><progress id="pxProgress" max="100" value="0"></progress><p id="pxState" role="status" aria-live="polite"></p></div><p id="pxError" role="alert"></p></div><div class="actions"><button id="pxCancel">Cancel</button><button class="primary" id="pxStart">Export</button></div>`;
document.body.append(exportDialog);
let pxRunning = false,
  pxCancelled = false;
const pxCount = () => ($("pxScope").value === "all" ? packets : view).length;
function pxInfo() {
  const n = pxCount();
  $("pxInfo").textContent =
    fmt(n) +
    " packets · Original capture order · Packet comments and timestamps preserved. Model-filtered packets cannot be recovered by export.";
  $("pxStart").disabled = pxRunning || !n;
}
function openPacketExport() {
  if (busy || pxRunning) {
    return;
  }
  $("pxScope").value = "view";
  $("pxError").textContent = "";
  $("pxProgressArea").hidden = true;
  $("pxCancel").textContent = "Cancel";
  $("pxDirectLabel").hidden = typeof window.showSaveFilePicker !== "function";
  $("pxDirect").checked = !$("pxDirectLabel").hidden;
  pxInfo();
  exportDialog.showModal();
}
$("pxScope").onchange = pxInfo;
$("pxCancel").onclick = () => {
  if (pxRunning) {
    pxCancelled = true;
    $("pxState").textContent = "Cancelling …";
    $("pxCancel").disabled = true;
  } else {
    exportDialog.close();
  }
};
exportDialog.addEventListener("cancel", (e) => {
  if (pxRunning) {
    e.preventDefault();
    $("pxCancel").click();
  }
});
$("pxStart").onclick = async () => {
  if (pxRunning || busy || !pxCount()) {
    return;
  }
  pxRunning = true;
  pxCancelled = false;
  setBusy(true);
  $("pxStart").disabled = true;
  $("pxScope").disabled = true;
  $("pxDirect").disabled = true;
  $("pxProgressArea").hidden = false;
  $("pxProgress").value = 0;
  $("pxState").textContent = "Preparing export …";
  $("pxError").textContent = "";
  let stream = null;
  const chunks = [];
  const name = "packetexplorer-" + $("pxScope").value + ".pcapng";
  const ps = $("pxScope").value === "all" ? packets : view;
  const started = performance.now();
  try {
    if ($("pxDirect").checked && typeof window.showSaveFilePicker === "function") {
      const h = await window.showSaveFilePicker({
        suggestedName: name,
        types: [
          {
            description: "PCAPNG capture",
            accept: { "application/octet-stream": [".pcapng"] },
          },
        ],
      });
      if (pxCancelled) {
        throw new DOMException("Export cancelled", "AbortError");
      }
      stream = await h.createWritable();
    }
    await new Promise((r) => setTimeout(r, 0));
    const bytes = await writePcapng(ps, captures, {
      write: async (a) => {
        if (stream) {
          await stream.write(a);
        } else {
          chunks.push(a);
        }
      },
      cancelled: () => pxCancelled,
      progress: (n, total, bytes) => {
        $("pxProgress").value = total ? (n / total) * 100 : 0;
        const sec = (performance.now() - started) / 1000;
        $("pxState").textContent =
          "Encoding / writing " +
          fmt(n) +
          " / " +
          fmt(total) +
          " packets · " +
          (bytes / 1048576).toFixed(1) +
          " MiB · " +
          sec.toFixed(1) +
          " s";
        status($("pxState").textContent);
      },
    });
    if (pxCancelled) {
      throw new DOMException("Export cancelled", "AbortError");
    }
    $("pxState").textContent = stream ? "Finalizing file …" : "Preparing browser download …";
    await new Promise((r) => setTimeout(r, 0));
    if (pxCancelled) {
      throw new DOMException("Export cancelled", "AbortError");
    }
    const direct = !!stream;
    if (stream) {
      await stream.close();
      stream = null;
    } else {
      const blob = new Blob(chunks, { type: "application/octet-stream" });
      download(name, blob, "application/octet-stream");
    }
    $("pxState").textContent =
      (direct ? "Saved " : "Download started: ") +
      fmt(ps.length) +
      " packets · " +
      (bytes / 1048576).toFixed(1) +
      " MiB";
    status($("pxState").textContent);
    $("pxCancel").textContent = "Close";
  } catch (e) {
    if (stream) {
      try {
        await stream.abort();
      } catch {}
    }
    const msg = e.name === "AbortError" ? "Export cancelled" : "Export failed: " + e.message;
    $("pxError").textContent = msg;
    $("pxState").textContent = msg;
    status(msg);
  } finally {
    chunks.length = 0;
    pxRunning = false;
    setBusy(false);
    $("pxCancel").disabled = false;
    $("pxScope").disabled = false;
    $("pxDirect").disabled = false;
    pxInfo();
  }
};
const pxHelp = {
  id: "packet-export",
  title: "Export packets",
  keywords: "pcapng file export progress cancel save disk",
  html: "<h2>Export packets</h2><p>File → Export packets opens a dialog. Choose displayed packets or all loaded packets, then export to PCAPNG. Packets remain in capture order, independent of the grid sort. Progress shows the number of encoded packets and bytes. Cancel stops the operation before finalization. Direct disk output is available in supported browsers; otherwise PacketExplorer prepares a browser download in memory. Model-filtered packets are not included.</p>",
};
helpTopics.push(pxHelp);
helpIndex.push({
  ...pxHelp,
  search: (pxHelp.title + " " + pxHelp.keywords + " " + pxHelp.html).toLowerCase(),
});

// Full-project JSON workspace; existing array-based schema remains the interchange format.
const pjTab = pdButton("pdJsonTab", "JSON editor", () => tdSetTab("json"));
pdFile.before(pjTab);
pdFile.hidden = true;
const pjText = pdEl("textarea", {
  id: "pdJsonText",
  "aria-label": "Protocol definitions JSON",
  spellcheck: "false",
  wrap: "off",
  autocomplete: "off",
  autocapitalize: "off",
});
const pjState = pdEl("p", {
  id: "pdJsonState",
  role: "status",
  "aria-live": "polite",
});
const pjInput = pdEl("input", {
  id: "pdJsonFile",
  type: "file",
  accept: ".json,application/json",
  hidden: "",
});
let pjBaseline = "",
  pjLoaded = false;
const pjDirty = () => pjLoaded && pjText.value !== pjBaseline;
function pjMessage(message, kind = "info") {
  pjState.textContent = message;
  pjState.dataset.kind = kind;
}
function pjParse() {
  const raw = JSON.parse(pjText.value);
  const defs = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && typeof raw.id === "string"
      ? [raw]
      : null;
  if (!defs) {
    throw Error("Expected an array of protocol definitions, or one protocol object.");
  }
  compileCustom(defs);
  return defs;
}
function pjRefresh() {
  customSync();
  tdAttach();
  pjText.value = JSON.stringify(designerDraft, null, 2);
  pjBaseline = pjText.value;
  pjLoaded = true;
  pjMessage(
    `${designerDraft.length} protocol(s) · ${Object.keys(tdTypes).length} reusable type(s).`
  );
  pjButtons();
}
function pjButtons() {
  const dirty = pjDirty();
  pjApply.disabled = !dirty;
  pjRevert.disabled = !dirty;
  $("customJS").disabled = dirty;
}
function pjValidate() {
  try {
    const defs = pjParse();
    pjMessage(`Valid JSON schema · ${defs.length} protocol(s).`, "success");
    return defs;
  } catch (e) {
    pjMessage(e.message || String(e), "error");
    return null;
  }
}
function pjApplyDraft() {
  const defs = pjValidate();
  if (!defs) {
    return false;
  }
  const selected = cp()?.id;
  designerDraft = tdClone(defs);
  tdLoadTypes();
  const index = designerDraft.findIndex((p) => p.id === selected);
  tdSelected = null;
  tdFolded.clear();
  typedRender(Math.max(0, index));
  pjRefresh();
  tdMark();
  pjMessage("Applied to designer draft. Save & re-decode to activate the changes.", "success");
  return true;
}
const pjApply = pdButton("pdJsonApply", "Apply to designer", pjApplyDraft);
pjApply.className = "primary";
const pjFormat = pdButton("pdJsonFormat", "Format JSON", () => {
  try {
    pjText.value = JSON.stringify(JSON.parse(pjText.value), null, 2);
    pjButtons();
    pjMessage("JSON formatted. Validate or apply the changes.");
  } catch (e) {
    pjMessage(e.message, "error");
  }
});
const pjValidateBtn = pdButton("pdJsonValidate", "Validate", pjValidate);
const pjRevert = pdButton("pdJsonRevert", "Revert editor", () => {
  if (!pjDirty() || confirm("Discard unapplied JSON changes?")) {
    pjRefresh();
  }
});
const pjImport = pdButton("pdJsonImport", "Import JSON …", () => {
  if (!pjDirty() || confirm("Replace the unapplied JSON in the editor?")) {
    pjInput.click();
  }
});
const pjExport = pdButton("pdJsonExport", "Export JSON …", () => {
  const defs = pjValidate();
  if (defs) {
    download("packetexplorer-protocols.json", JSON.stringify(defs, null, 2), "application/json");
  }
});
$("customJS").textContent = "Export JS codec";
const pjPanel = pdEl(
  "section",
  { id: "pdJsonPanel", hidden: "" },
  pdEl("p", {
    class: "pjHint",
    text: "Edit the complete protocol collection, including reusable types, framing and advanced field properties. Changes are staged until applied. Save & re-decode activates the draft.",
  }),
  pdEl(
    "div",
    { class: "pjActions" },
    pjApply,
    pjValidateBtn,
    pjFormat,
    pjRevert,
    pdEl("span", { class: "pjSpacer" }),
    pjImport,
    pjExport,
    $("customJS"),
    pjInput
  ),
  pjText,
  pjState
);
pdEditor.append(pjPanel);
pjText.addEventListener("input", () => {
  pjButtons();
  pjMessage(pjDirty() ? "Unapplied JSON changes." : "No unapplied changes.");
});
pjText.addEventListener("keydown", (e) => {
  if (e.key === "Tab" && !e.shiftKey) {
    e.preventDefault();
    const start = pjText.selectionStart,
      end = pjText.selectionEnd;
    pjText.setRangeText("  ", start, end, "end");
    pjText.dispatchEvent(new Event("input"));
  } else if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    pjApplyDraft();
  }
});
pjInput.onchange = async () => {
  try {
    const file = pjInput.files[0];
    if (!file) {
      return;
    }
    if (file.size > 16 * 1024 * 1024) {
      throw Error("JSON file exceeds the 16 MiB editor limit.");
    }
    const text = await file.text();
    if (tdTab !== "json" || !$("customDialog").open) {
      return;
    }
    pjText.value = text;
    pjButtons();
    pjMessage(`Loaded ${file.name}. Review and apply to replace the designer draft.`);
    pjValidate();
  } catch (e) {
    pjMessage(e.message, "error");
  } finally {
    pjInput.value = "";
  }
};
const pjPreviousShell = tdLayoutShell;
tdLayoutShell = function () {
  pjPreviousShell();
  const active = tdTab === "json";
  pjTab.setAttribute("aria-pressed", String(active));
  pjPanel.hidden = !active;
  for (const id of ["customSelect", "customNew", "customDelete"]) {
    $(id).disabled = active;
  }
  if (active) {
    pdTyped.hidden = true;
    pdSettings.hidden = true;
    pdTitle.textContent = "JSON editor";
    pdSubtitle.textContent = "Full protocol collection · Import, export and advanced editing";
    if (!pjLoaded) {
      pjRefresh();
    }
  } else {
    pjLoaded = false;
    $("customJS").disabled = false;
  }
};
const pjPreviousTab = tdSetTab;
tdSetTab = function (t) {
  if (tdTab === "json" && t !== "json" && pjDirty()) {
    if (!confirm("Leave the JSON editor and discard unapplied changes?")) {
      return;
    }
    pjLoaded = false;
  }
  if (t === "json" && tdTab !== "json") {
    pjLoaded = false;
  }
  pjPreviousTab(t);
};
const pjPreviousSave = $("customSave").onclick;
$("customSave").onclick = function () {
  if (tdTab === "json" && pjDirty() && !pjApplyDraft()) {
    return;
  }
  return pjPreviousSave();
};
const pjPreviousClose = $("customClose").onclick;
$("customClose").onclick = function () {
  if (tdTab === "json" && pjDirty() && !confirm("Close and discard unapplied JSON changes?")) {
    return;
  }
  pjPreviousClose();
};
$("customDialog").addEventListener("cancel", (e) => {
  if (tdTab === "json" && pjDirty() && !confirm("Close and discard unapplied JSON changes?")) {
    e.preventDefault();
  }
});
$("customDialog").addEventListener("close", () => {
  pjLoaded = false;
});
if (pdHelp) {
  pdHelp.html +=
    "<h3>JSON editor</h3><p>Open Protocol Designer → JSON editor to edit the entire collection, including the shared type library and TCP framing. Import loads a JSON file for review. Validate checks the schema; Format JSON indents it. Apply to designer (Ctrl+Enter) updates the visual draft, and Save &amp; re-decode activates it. Export JSON downloads the validated editor content, even before applying. Leaving the editor with unapplied changes requires confirmation.</p><p>The Element type selector retains the actual field type (for example INT16), independently of the array length field type.</p>";
  const item = helpIndex.find((x) => x.id === pdHelp.id);
  if (item) {
    item.html = pdHelp.html;
    item.search = (item.title + " " + item.keywords + " " + item.html).toLowerCase();
  }
}

// Application-owned type picker: native Windows select popups can highlight the item
// under the stationary pointer, not necessarily the actual current value.
let tdPicker = null;
function tdCloseTypePicker(restore = false) {
  const p = tdPicker;
  if (!p) {
    return;
  }
  tdPicker = null;
  p.menu.remove();
  p.anchor.setAttribute("aria-expanded", "false");
  p.anchor.removeAttribute("aria-activedescendant");
  if (restore && p.anchor.isConnected) {
    p.anchor.focus({ preventScroll: true });
  }
}
function tdOpenTypePicker(anchor, f, options) {
  if (tdPicker?.anchor === anchor) {
    tdCloseTypePicker(true);
    return;
  }
  tdCloseTypePicker();
  const current = String(f.type ?? ""),
    menu = document.createElement("div"),
    header = document.createElement("div"),
    list = document.createElement("div");
  menu.id = "tdTypeMenu";
  header.className = "tdTypeHeader";
  header.textContent = "Current type: " + (options.find((o) => o[0] === current)?.[1] ?? current);
  list.id = "tdTypeOptions";
  list.setAttribute("role", "listbox");
  list.setAttribute("aria-label", "Element types");
  menu.append(header, list);
  const entries = options.some((o) => o[0] === current)
    ? options
    : [...options, [current, current + " (unknown)"]];
  const p = {
    anchor,
    menu,
    list,
    f,
    current,
    entries,
    active: Math.max(
      0,
      entries.findIndex((o) => o[0] === current)
    ),
    buttons: [],
  };
  tdPicker = p;
  function choose(i) {
    if (tdPicker !== p) {
      return;
    }
    const value = entries[i][0];
    tdCloseTypePicker();
    if (value !== current) {
      try {
        tdChange(f, "type", value);
      } catch (e) {
        customError(e);
      }
    }
    const next = Array.from($("tdGrid").querySelectorAll(".tdTypeButton")).find(
      (b) => b._tdField === f
    );
    (next || anchor).focus({ preventScroll: true });
  }
  p.choose = choose;
  entries.forEach(([value, label], i) => {
    const b = document.createElement("button"),
      name = document.createElement("span"),
      check = document.createElement("span");
    b.type = "button";
    b.className = "tdTypeOption";
    b.id = "tdTypeOption" + i;
    b.tabIndex = -1;
    b.setAttribute("role", "option");
    b.setAttribute("aria-selected", String(value === current));
    name.textContent = label;
    check.className = "tdTypeCheck";
    check.textContent = value === current ? "✓" : "";
    check.setAttribute("aria-hidden", "true");
    b.append(name, check);
    b.addEventListener("pointerdown", (e) => e.preventDefault());
    b.onclick = (e) => {
      e.stopPropagation();
      choose(i);
    };
    list.append(b);
    p.buttons.push(b);
  });
  $("customDialog").append(menu);
  anchor.setAttribute("aria-expanded", "true");
  anchor.setAttribute("aria-controls", list.id);
  anchor.setAttribute("aria-activedescendant", p.buttons[p.active].id);
  const r = anchor.getBoundingClientRect(),
    d = $("customDialog").getBoundingClientRect();
  const top = Math.max(6, d.top + 6),
    bottom = Math.min(innerHeight - 6, d.bottom - 6),
    left = Math.max(6, d.left + 6),
    right = Math.min(innerWidth - 6, d.right - 6),
    width = Math.min(Math.max(230, r.width), right - left);
  const down = bottom - r.bottom - 4,
    up = r.top - top - 4;
  const below = down >= Math.min(350, up) || down >= up;
  const height = Math.max(60, Math.min(410, below ? down : up));
  menu.style.width = width + "px";
  menu.style.maxHeight = height + "px";
  menu.style.left = Math.max(left, Math.min(r.left, right - width)) + "px";
  menu.style.top = below
    ? r.bottom + 4 + "px"
    : Math.max(top, r.top - 4 - menu.getBoundingClientRect().height) + "px";
  p.buttons[p.active].scrollIntoView({ block: "nearest" });
}
function tdTypePickerControl(parent, f, options) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "tdTypeButton";
  button._tdField = f;
  button.title = "type";
  button.setAttribute("aria-label", f.id + " type");
  button.setAttribute("aria-haspopup", "listbox");
  button.setAttribute("aria-expanded", "false");
  const text = document.createElement("span"),
    arrow = document.createElement("span");
  text.textContent = options.find((o) => o[0] === f.type)?.[1] ?? String(f.type);
  arrow.textContent = "▾";
  arrow.setAttribute("aria-hidden", "true");
  button.append(text, arrow);
  button.onfocus = () => tdSelect(f, parent.closest("tr"));
  button.onclick = (e) => {
    e.stopPropagation();
    tdSelect(f, parent.closest("tr"));
    tdOpenTypePicker(button, f, options);
  };
  button.onkeydown = (e) => {
    const p = tdPicker?.anchor === button ? tdPicker : null;
    if (e.key === "Escape" && p) {
      e.preventDefault();
      e.stopPropagation();
      tdCloseTypePicker(true);
      return;
    }
    if (e.key === "Tab" && p) {
      tdCloseTypePicker();
      return;
    }
    if (!p) {
      if (["ArrowDown", "ArrowUp"].includes(e.key)) {
        e.preventDefault();
        tdOpenTypePicker(button, f, options);
      }
      return;
    }
    if (["Enter", " "].includes(e.key)) {
      e.preventDefault();
      p.choose(p.active);
      return;
    }
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
      e.preventDefault();
      p.active =
        e.key === "Home"
          ? 0
          : e.key === "End"
            ? p.entries.length - 1
            : Math.max(
                0,
                Math.min(p.entries.length - 1, p.active + (e.key === "ArrowDown" ? 1 : -1))
              );
      p.buttons.forEach((b, i) => b.classList.toggle("tdKeyboard", i === p.active));
      button.setAttribute("aria-activedescendant", p.buttons[p.active].id);
      p.buttons[p.active].scrollIntoView({ block: "nearest" });
    }
  };
  parent.append(button);
  return button;
}
document.addEventListener(
  "pointerdown",
  (e) => {
    if (tdPicker && !tdPicker.menu.contains(e.target) && !tdPicker.anchor.contains(e.target)) {
      tdCloseTypePicker();
    }
  },
  true
);
document.addEventListener(
  "focusin",
  (e) => {
    if (tdPicker && !tdPicker.menu.contains(e.target) && !tdPicker.anchor.contains(e.target)) {
      tdCloseTypePicker();
    }
  },
  true
);
window.addEventListener("resize", () => tdCloseTypePicker());
$("tdGrid").addEventListener("scroll", () => tdCloseTypePicker());
$("customDialog").addEventListener("close", () => tdCloseTypePicker());
