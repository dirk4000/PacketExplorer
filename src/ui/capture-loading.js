// Common capture-load interface. A live chunk bypasses metadata preview/model filtering only.
async function loadCaptureFiles(
  files,
  {
    skipTimeFilter = false,
    preserveView = false,
    appendToCapture = null,
    live = false,
    replace = false,
    deferUnified = false,
    analysisFrom = null,
  } = {}
) {
  if (!files.length || busy || bundleBusy) {
    return null;
  }
  if (skipTimeFilter) {
    for (const f of files) {
      importScopes.delete(f);
    }
    return await addCaptures(files, {
      preserveView,
      appendToCapture,
      live,
      deferUnified,
      analysisFrom,
    });
  }
  await prepareCaptureImport(files, { replace });
  return true;
}
async function loadFiles(files, { append = false, direct = false } = {}) {
  if (busy || bundleBusy) {
    return;
  }
  const caps = [],
    ps = [];
  const bundles = files.filter((f) => /\.zip$/i.test(f.name));
  if (bundles.length) {
    if (files.length !== 1) {
      status("Open ZIP bundles one at a time.");
      alert("Open ZIP bundles one at a time.");
      return;
    }
    await inspectBundle(bundles[0], { append });
    return;
  }
  for (const f of files) {
    if (/\.(pcap(?:ng)?|cap)$/i.test(f.name)) {
      caps.push(f);
    } else if (/\.(lua|xml|js)$/i.test(f.name)) {
      ps.push(f);
    } else if (/\.json$/i.test(f.name)) {
      try {
        if (f.size > 16777216) {
          throw Error("Protocol JSON exceeds 16 MiB");
        }
        const arr = JSON.parse(await f.text());
        compileCustom(arr);
        const next = [...customDefs.filter((x) => !arr.some((a) => a.id === x.id)), ...arr];
        if (
          arr.some((a) => customDefs.some((x) => x.id === a.id)) &&
          !confirm("Replace protocols with matching IDs?")
        ) {
          continue;
        }
        const project = compileCustom(next);
        localStorage.setItem(customKey, JSON.stringify(next));
        customDefs = next;
        customProject = project;
        for (const [k, v] of project.catalog) {
          config.knownLua[k] = v;
        }
        setBusy(true);
        try {
          await indexCustom();
          await indexUnified();
          refreshRegistry();
          persist();
          await applyFilter(false, false);
        } finally {
          setBusy(false);
        }
      } catch (e) {
        status("JSON: " + e.message);
      }
    } else {
      status("Unsupported file: " + f.name);
    }
  }
  if (ps.length) {
    for (const kind of ["lua", "xml", "js"]) {
      await importPlugins(
        ps.filter((f) => f.name.toLowerCase().endsWith("." + kind)),
        kind
      );
    }
  }
  if (caps.length) {
    if (direct) {
      if (!append) {
        if (captures.length && !confirm("Replace currently loaded captures?")) {
          return;
        }
        replaceCaptureState();
      }
      await loadCaptureFiles(caps, { skipTimeFilter: true });
    } else {
      await loadCaptureFiles(caps, { replace: !append });
    }
  }
}
$("bundleInput").onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (f) {
    await inspectBundle(f);
  }
};
$("bundleApply").onclick = importBundle;
$("bundleClose").onclick = () => $("bundleDialog").close();
$("bundleDialog").onclose = () => {
  bundlePending = null;
};
$("bundleImportSettings").onclick = () => $("bundleInput").click();
$("bundleExport").onclick = $("bundleExportSettings").onclick = () => exportBundle(false);
$("workspaceExport").onclick = () => exportBundle(true);
$("captureInput").onchange = (e) => {
  const fs = [...e.target.files],
    append = appendSelection,
    direct = directSelection;
  appendSelection = directSelection = false;
  e.target.value = "";
  loadFiles(fs, { append, direct }).catch((err) => status(err.message));
};

const settingsTerms = {
  decodeAs: "decode as protocol port assignment override native tcp udp mapping alternate port",
  general: "general packet list navigation page grid pagination details reassembly metadata layer",
  security: "security password credentials opcua cleartext privacy sensitive username token",
  plugins:
    "watch memory variables call stack debugger lua xml plugin dissector import export zip bundle enable disable delete remove localstorage registration status debug debugging print log profiling compiler ir",
  storage:
    "performance worker decoding cache opfs storage memory index benchmark analysis reassembly anomaly correlation tcp trdp transactions fast mode",
  profiles: "profile view base filter",
  columns: "columns packet list",
  filters: "named filter conditions",
  colors: "colors highlighting rules",
  virtual: "virtual fields delta calculation expression",
  dashboard: "dashboard charts plot",
  timeline: "signal timeline time series",
  triggers: "trigger events timeout",
};
function filterSettingsNav(select = true) {
  const q = $("settingsSearch").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  let first = null,
    active = false;
  for (const b of document.querySelectorAll(".settingsTabs button")) {
    const hay = (b.textContent + " " + (settingsTerms[b.dataset.tab] || "")).toLowerCase();
    b.hidden = !q.every((t) => hay.includes(t));
    if (!b.hidden) {
      first ??= b;
      if (b.dataset.tab === settingsTab) {
        active = true;
      }
    }
  }
  $("settingsNoResults").hidden = !!first;
  if (select && first && !active) {
    flushSettingsGrid();
    settingsTab = first.dataset.tab;
    renderSettings();
  }
}
$("settingsSearch").oninput = () => filterSettingsNav();
$("pluginSearch").oninput = renderPlugins;
for (const menu of document.querySelectorAll(".topMenu")) {
  menu.addEventListener("toggle", () => {
    if (menu.open) {
      for (const other of document.querySelectorAll(".topMenu")) {
        if (other !== menu) {
          other.open = false;
        }
      }
    }
  });
  menu.addEventListener("click", (e) => {
    if (e.target.closest("button")) {
      menu.open = false;
    }
  });
}
document.addEventListener("click", (e) => {
  if (!e.target.closest(".topMenu")) {
    for (const m of document.querySelectorAll(".topMenu")) {
      m.open = false;
    }
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    for (const m of document.querySelectorAll(".topMenu")) {
      m.open = false;
    }
  }
});
$("settingsPerfLab").onclick = () => {
  $("perfOpen").click();
};
// Move settings controls out of the benchmark dialog, retaining their event listeners.
for (const id of ["decodeWorkers", "decodePreview", "rawCacheSize", "persistIndex"]) {
  const el = $(id),
    parent = el.closest("label");
  if (parent) {
    $("storageControls").append(parent);
  } else {
    $("storageControls").append(el);
  }
}
