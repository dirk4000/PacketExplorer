// Runtime consent is local browser policy, never imported from a settings file or workspace.
const runtimeTrustKey = "PacketExplorer.runtimeTrust.v1";
function psNormalizeRuntimeTrust(value) {
  return Object.fromEntries(
    ["js", "wasmoon"].map((k) => [k, ["yes", "no", "ask"].includes(value?.[k]) ? value[k] : "ask"])
  );
}
let runtimeTrust = psNormalizeRuntimeTrust(null),
  draftRuntimeTrust = null;
try {
  runtimeTrust = psNormalizeRuntimeTrust(
    JSON.parse(localStorage.getItem(runtimeTrustKey) || "null")
  );
} catch {}
function psRuntimeAllowed(kind) {
  return runtimeTrust[kind] !== "no";
}
function psRuntimeConsent(kind, message) {
  if (!psRuntimeAllowed(kind)) {
    status((kind === "js" ? "JavaScript" : "Wasmoon") + " blocked by Settings → Security.");
    return false;
  }
  return runtimeTrust[kind] === "yes" || confirm(message);
}
let draft = null,
  settingsTab = "profiles",
  pluginSettingsTab = "general";
const node = (tag, attrs = {}, ...children) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") {
      e.className = v;
    } else if (k === "text") {
      e.textContent = v;
    } else if (k === "on") {
      Object.assign(e, v);
    } else if (k === "value") {
      e.value = v;
    } else if (k === "checked") {
      e.checked = v;
    } else {
      e.setAttribute(k, v);
    }
  }
  e.append(...children);
  return e;
};
const button = (text, fn, title = text) =>
  node("button", { type: "button", text, title, on: { onclick: fn } });
const dprofile = () => draft.profiles.find((p) => p.id === draft.active);
function note(text) {
  return node("p", { class: "settingNote", text });
}
function label(text) {
  return node("label", { class: "settingLabel", text });
}
function editInput(value, change, placeholder = "", cls = "", type = "text") {
  const el = node("input", {
    type,
    value,
    placeholder,
    title: placeholder,
    class: cls,
    ...(type === "number" ? { step: "any" } : {}),
  });
  el.oninput = () => change(el.value);
  return el;
}
function editorExpression(value, change, placeholder = "Filter expression") {
  const input = editInput(value, change, placeholder, "settingInput expr"),
    popup = node("div", { class: "settingSuggest", hidden: "" }),
    wrap = node("div", { class: "exprWrap" }, input, popup);
  let opts = [],
    index = 0,
    range = [];
  const hide = () => {
    popup.hidden = true;
    opts = [];
  };
  const choose = (i) => {
    if (!opts[i]) {
      return;
    }
    input.setRangeText(opts[i], ...range, "end");
    change(input.value);
    hide();
    input.focus();
  };
  const show = (force = false) => {
    const pos = input.selectionStart,
      left = input.value.slice(0, pos),
      word = left.match(/[A-Za-z_][\w.]*$/)?.[0] || "";
    if (!word && !force) {
      hide();
      return;
    }
    if (/(?:==|!=|>=|<=|>|<|contains|matches)\s*$/.test(left.slice(0, pos - word.length))) {
      hide();
      return;
    }
    opts = [
      ...knownFields(draft, luaFields).keys(),
      ...(placeholder === "Calculation"
        ? [
            "delta",
            "previous",
            "delta_displayed",
            "previous_displayed",
            "abs",
            "round",
            "floor",
            "ceil",
            "min",
            "max",
            "coalesce",
            "moving_avg",
            "moving_max",
            "stddev",
            "rate",
            "count_if",
            "changed",
            "latency",
            "elapsed_since",
            "at",
            "sum",
            "avg",
            "array_min",
            "array_max",
            "array_count",
          ]
        : []),
    ]
      .filter((k) => k.toLowerCase().startsWith(word.toLowerCase()) && k !== word)
      .sort()
      .slice(0, 40);
    range = [pos - word.length, pos + (input.value.slice(pos).match(/^[\w.]*/)?.[0].length || 0)];
    index = 0;
    popup.replaceChildren(
      ...opts.map((k, i) => {
        const b = button(k, () => choose(i));
        b.classList.toggle("active", i === 0);
        b.onmousedown = (e) => e.preventDefault();
        return b;
      })
    );
    popup.hidden = !opts.length;
  };
  input.oninput = () => {
    change(input.value);
    show();
  };
  input.onblur = hide;
  input.onkeydown = (e) => {
    if (e.ctrlKey && e.key === " ") {
      e.preventDefault();
      show(true);
      return;
    }
    if (!opts.length) {
      return;
    }
    if (["ArrowDown", "ArrowUp", "Tab", "Enter", "Escape"].includes(e.key)) {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === "Escape") {
        hide();
      } else if (e.key === "Tab" || e.key === "Enter") {
        choose(index);
      } else {
        index = (index + (e.key === "ArrowDown" ? 1 : -1) + opts.length) % opts.length;
        [...popup.children].forEach((b, i) => b.classList.toggle("active", i === index));
        popup.children[index].scrollIntoView({ block: "nearest" });
      }
    }
  };
  return wrap;
}
function rowActions(arr, i, remove = true) {
  const move = (d) => {
    const j = i + d;
    if (j >= 0 && j < arr.length) {
      [arr[i], arr[j]] = [arr[j], arr[i]];
      renderSettings();
    }
  };
  const a = button("↑", () => move(-1), "Move up"),
    b = button("↓", () => move(1), "Move down");
  a.disabled = i === 0;
  b.disabled = i === arr.length - 1;
  const wrap = node("div", { class: "rowActions" }, a, b);
  if (remove) {
    wrap.append(
      button(
        "×",
        () => {
          arr.splice(i, 1);
          renderSettings();
        },
        "Remove"
      )
    );
  }
  return wrap;
}
function newId() {
  return "view_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 7);
}
let settingsGrid = null,
  contextMenu = null,
  settingsGridSeq = 0,
  flushSettingsGrid = () => {};
function closeContext() {
  contextMenu?.remove();
  contextMenu = null;
}
function disposeSettingsGrid() {
  closeContext();
  flushSettingsGrid = () => {};
  if (settingsGrid) {
    settingsGrid.destroy();
    settingsGrid = null;
  }
}
function showContext(e, items, heading = "") {
  e.preventDefault();
  e.stopPropagation();
  closeContext();
  const menu = node("div", { class: "contextMenu", role: "menu" });
  if (heading) {
    menu.append(node("div", { class: "menuTitle", text: heading, title: heading }));
  }
  for (const [title, fn, disabled] of items) {
    if (!title) {
      menu.append(node("hr"));
      continue;
    }
    const b = button(title, () => {
      closeContext();
      fn();
    });
    b.disabled = !!disabled;
    menu.append(b);
  }
  ($("settingsDialog").open ? $("settingsDialog") : document.body).append(menu);
  contextMenu = menu;
  const r = menu.getBoundingClientRect();
  menu.style.left = Math.max(0, Math.min(e.clientX, innerWidth - r.width - 5)) + "px";
  menu.style.top = Math.max(0, Math.min(e.clientY, innerHeight - r.height - 5)) + "px";
}
document.addEventListener("pointerdown", (e) => {
  if (contextMenu && !contextMenu.contains(e.target)) {
    closeContext();
  }
});
document.addEventListener(
  "keydown",
  (e) => {
    if (e.key === "Escape" && contextMenu) {
      e.preventDefault();
      closeContext();
    }
  },
  true
);
window.addEventListener("resize", closeContext);
function mountSettingsGrid(host, options) {
  const g = new W2Grid({
    name: "ps_settings_" + ++settingsGridSeq,
    recordHeight: 28,
    ...options,
    show: {
      toolbar: false,
      footer: false,
      columnHeaders: true,
      ...options.show,
    },
  });
  settingsGrid = g;
  g.render(host);
  if (typeof peBindTouchColumns === "function") {
    peBindTouchColumns(g, host);
  }
  requestAnimationFrame(() => {
    if (settingsGrid === g) {
      g.resize();
    }
  });
  return g;
}
function renderNamedGrid(body) {
  body.append(
    note(
      "Global across views. Double-click to edit ID, condition or description; drag row handles. Each ID is available as filter.id.<ID>."
    )
  );
  const host = node("div", { class: "settingsGrid" });
  body.append(host);
  const records = draft.filters.map((f, i) => ({ recid: i + 1, ...f }));
  const fields = ["id", "expr", "description"];
  const g = mountSettingsGrid(host, {
    show: { orderColumn: true },
    reorderRows: true,
    multiSelect: false,
    columns: [
      {
        field: "id",
        text: "ID",
        size: "23%",
        editable: { type: "text" },
        resizable: true,
      },
      {
        field: "expr",
        text: "Condition",
        size: "49%",
        editable: { type: "text" },
        resizable: true,
      },
      {
        field: "description",
        text: "Description",
        size: "28%",
        editable: { type: "text" },
        resizable: true,
      },
    ].map((c) => ({
      ...c,
      render: (r) => escapeHtml(r.w2ui?.changes?.[c.field] ?? r[c.field]),
    })),
    records,
    onChange(e) {
      const d = e.detail ?? e;
      const r = g.get(d.recid);
      const k = fields[d.column] ?? (fields.includes(d.column) ? d.column : null);
      const value = d.value?.new ?? d.value_new ?? d.value;
      if (r && k && typeof value === "string") {
        const apply = () => {
          r[k] = value;
          sync();
        };
        if (typeof e.done === "function") {
          e.done(apply);
        } else {
          apply();
        }
      }
    },
    onReorderRow(e) {
      if (typeof e.done === "function") {
        e.done(sync);
      } else {
        queueMicrotask(sync);
      }
    },
  });
  flushSettingsGrid = sync;
  function sync() {
    draft.filters = g.records.map((r) =>
      Object.fromEntries(fields.map((k) => [k, String(r.w2ui?.changes?.[k] ?? r[k] ?? "")]))
    );
  }
  const add = button("＋ Named Filter", () => {
    sync();
    let i = 1;
    while (draft.filters.some((f) => f.id === "filter" + i)) {
      i++;
    }
    draft.filters.push({ id: "filter" + i, expr: "frame", description: "" });
    renderSettings();
  });
  const remove = () => {
    sync();
    const ids = g.getSelection();
    draft.filters = g.records
      .filter((r) => !ids.includes(r.recid))
      .map((r) =>
        Object.fromEntries(fields.map((k) => [k, String(r.w2ui?.changes?.[k] ?? r[k] ?? "")]))
      );
    renderSettings();
  };
  body.append(
    node(
      "div",
      { class: "settingTop" },
      add,
      button("Remove selected", remove),
      button("Edit condition…", () => {
        const r = g.get(g.getSelection()[0]);
        if (!r) {
          return;
        }
        sync();
        const i = g.records.indexOf(r);
        const editor = node(
          "div",
          { class: "columnEditor" },
          editorExpression(
            draft.filters[i].expr,
            (v) => {
              draft.filters[i].expr = v;
              r.expr = v;
              if (r.w2ui?.changes) {
                delete r.w2ui.changes.expr;
              }
            },
            "Condition"
          ),
          button("Apply", () => {
            g.refresh();
            editor.remove();
          })
        );
        body.append(editor);
      })
    )
  );
  host.addEventListener(
    "contextmenu",
    (e) => {
      const row = e.target.closest('tr[recid],tr[id*="_rec_"]');
      if (!row) {
        return;
      }
      const rid = row.getAttribute("recid") ?? row.id.split("_rec_").pop();
      const id = g.records.find((r) => String(r.recid) === rid)?.recid;
      if (id == null) {
        return;
      }
      g.selectNone();
      g.select(id);
      showContext(e, [["Remove selected", remove]]);
    },
    true
  );
}
function renderColumnEditor(body, p) {
  const catalog = columnFieldCatalog(draft, luaFields, registry.known, p.columns),
    byKey = new Map(catalog.map((x) => [x.key, x]));
  let reg;
  try {
    reg = compileRegistry(draft, luaFields);
  } catch {
    reg = registry;
  }
  const preview = packets.slice(0, 100).map((x) => clonePacket(x));
  try {
    computeVirtuals(preview, draft, luaFields);
  } catch {}
  const host = node("div", { class: "settingsGrid preview psColumnPreview" }),
    available = node("select", {
      id: "columnAvailable",
      size: 9,
      "aria-label": "Available fields",
    }),
    active = node("select", {
      id: "columnActive",
      size: 9,
      "aria-label": "Current columns",
    });
  const search = node("input", {
    id: "columnSearch",
    type: "search",
    placeholder: "Search field name or description…",
    "aria-label": "Search available fields",
    autocomplete: "off",
    spellcheck: "false",
  });
  const category = node(
    "select",
    { id: "columnCategory", "aria-label": "Protocol or field category" },
    new Option("All protocols and fields", ""),
    ...[...new Set(catalog.map((x) => x.category))]
      .sort((a, b) =>
        a === "Packet overview" ? -1 : b === "Packet overview" ? 1 : a.localeCompare(b)
      )
      .map((x) => new Option(x, x))
  );
  const title = node("input", {
      id: "columnTitle",
      type: "text",
      maxlength: 100,
      "aria-label": "Column title",
      placeholder: "Column title",
    }),
    width = node("input", {
      id: "columnWidth",
      type: "number",
      min: 0,
      max: 2000,
      step: 1,
      value: "120",
      "aria-label": "Column width (pixels)",
    });
  const description = node("div", {
      class: "psColumnDescription",
      id: "columnDescription",
    }),
    count = node("span", {
      class: "muted",
      id: "columnResultCount",
      "aria-live": "polite",
    }),
    notice = node("div", {
      class: "psColumnStatus",
      id: "columnNotice",
      "aria-live": "polite",
    }),
    mode = node("h3", { id: "columnMode", text: "New column" });
  const prev = button(
      "‹",
      () => {
        offset -= pageSize;
        renderAvailable(false);
      },
      "Previous fields"
    ),
    next = button(
      "›",
      () => {
        offset += pageSize;
        renderAvailable(false);
      },
      "Next fields"
    );
  const clear = button(
    "Clear",
    () => {
      search.value = "";
      offset = 0;
      renderAvailable(true);
    },
    "Clear search"
  );
  const add = button("Add column", commit);
  add.id = "columnCommit";
  add.classList.add("primary");
  const fresh = button("＋ New column", () => startNew(true));
  fresh.id = "columnNew";
  const remove = button("Remove", () => {
    sync();
    if (!selected || p.columns.length <= 1) {
      return;
    }
    const i = p.columns.indexOf(selected);
    if (i < 0) {
      return;
    }
    p.columns.splice(i, 1);
    selected = null;
    startNew(false);
    rebuildPreview();
    message("Column removed.");
  });
  remove.id = "columnRemove";
  const up = button("↑", () => move(-1), "Move selected column up"),
    down = button("↓", () => move(1), "Move selected column down");
  up.id = "columnUp";
  down.id = "columnDown";
  let selected = null,
    picked = null,
    g = null,
    lookup = new Map(),
    offset = 0;
  const pageSize = 200;
  const left = node(
    "section",
    { class: "psColumnPanel" },
    node("h3", { text: "Available fields" }),
    node("label", {}, "Protocol / category", category),
    node("div", { class: "psColumnSearchRow" }, search, clear),
    available,
    node("div", { class: "psColumnListTools" }, count, prev, next),
    description
  );
  const right = node(
    "section",
    { class: "psColumnPanel" },
    node("h3", { text: "Current columns" }),
    active,
    node("div", { class: "psColumnActions" }, fresh, up, down, remove),
    mode,
    node(
      "div",
      { class: "psColumnProperties" },
      node("label", {}, "Title", title),
      node("label", {}, "Width (px, 0 = auto)", width)
    ),
    add,
    notice
  );
  body.append(
    node("div", { class: "psColumnPicker" }, left, right),
    node(
      "div",
      { class: "settingTop" },
      node("div", { class: "psColumnPreviewTitle", text: "Packet preview" }),
      button("Default columns", () => {
        sync();
        p.columns = defaultColumns();
        selected = null;
        startNew(false);
        rebuildPreview();
        message("Default columns restored in draft.");
      })
    ),
    note(
      "Preview: up to 100 captured packets. Drag headers to reorder or resize; double-click a header to edit. Save to apply to the selected profile."
    ),
    host
  );
  function message(text, error = false) {
    notice.textContent = text;
    notice.dataset.error = String(error);
  }
  function refreshActive() {
    const index = p.columns.indexOf(selected);
    active.replaceChildren(
      ...p.columns.map(
        (c, i) =>
          new Option(
            i +
              1 +
              ". " +
              c.label +
              "  ·  " +
              c.field +
              (c.width ? "  (" + c.width + " px)" : "  (auto)"),
            String(i)
          )
      )
    );
    active.selectedIndex = index;
    up.disabled = index <= 0;
    down.disabled = index < 0 || index >= p.columns.length - 1;
    remove.disabled = index < 0 || p.columns.length <= 1;
    mode.textContent = index < 0 ? "New column" : "Edit column " + (index + 1);
    add.textContent = index < 0 ? "Add column" : "Update column";
    add.disabled = !picked || (index < 0 && p.columns.length >= 100);
  }
  function chooseField(key, updateTitle = true) {
    picked = byKey.get(key) ?? null;
    if (picked) {
      if (updateTitle) {
        title.value = picked.title;
      }
      description.replaceChildren(
        node("code", { text: picked.key }),
        node("span", {
          text:
            picked.description +
            (p.columns.some((c) => c.field === key) ? " · Already in this view" : ""),
        })
      );
      for (const packet of preview) {
        try {
          const v = columnValue(packet, key, reg, captures[packet.file]?.name ?? "");
          if (v != null) {
            const sample = String(Array.isArray(v) ? v.join(", ") : v);
            description.append(
              node("span", {
                class: "psColumnSample",
                text: "Example: " + sample.slice(0, 160) + (sample.length > 160 ? " …" : ""),
              })
            );
            break;
          }
        } catch {}
      }
    } else {
      if (updateTitle) {
        title.value = "";
      }
      description.textContent = "No matching field.";
    }
    add.disabled = !picked || (!selected && p.columns.length >= 100);
  }
  function renderAvailable(selectFirst) {
    const matches = searchColumnFields(catalog, search.value, category.value);
    // Keep selection visible when changing category/search; render a bounded page even for large OPC UA catalogs.
    const exact = matches.findIndex(
      (x) => x.key.toLowerCase() === search.value.trim().toLowerCase()
    );
    if (selectFirst && exact >= 0) {
      offset = Math.floor(exact / pageSize) * pageSize;
    }
    offset = Math.max(
      0,
      Math.min(offset, Math.max(0, Math.floor((matches.length - 1) / pageSize) * pageSize))
    );
    const visible = matches.slice(offset, offset + pageSize);
    available.replaceChildren(
      ...visible.map(
        (x) =>
          new Option(
            x.standard ? x.description + "  ·  " + x.key : x.key + "  ·  " + x.description,
            x.key
          )
      )
    );
    count.textContent = matches.length
      ? offset + 1 + "–" + (offset + visible.length) + " of " + matches.length + " fields"
      : "0 fields";
    prev.disabled = offset === 0;
    next.disabled = offset + visible.length >= matches.length;
    const same = visible.find((x) => x.key === picked?.key),
      nextField =
        (exact >= offset && exact < offset + visible.length ? matches[exact] : null) ??
        same ??
        visible[0];
    available.value = nextField?.key ?? "";
    if (!nextField) {
      available.selectedIndex = -1;
    }
    if (nextField?.key !== picked?.key || !picked) {
      chooseField(nextField?.key, true);
    }
  }
  function startNew(focus) {
    selected = null;
    picked = null;
    title.value = "";
    width.value = "120";
    search.value = "";
    category.value = "";
    offset = 0;
    renderAvailable(true);
    picked = null;
    available.selectedIndex = -1;
    title.value = "";
    description.textContent = "Choose an available field or search by name or meaning.";
    refreshActive();
    message("");
    if (focus) {
      search.focus();
    }
  }
  function edit(c) {
    if (!c) {
      return;
    }
    selected = c;
    picked = null;
    search.value = c.field;
    category.value = "";
    offset = 0;
    renderAvailable(true);
    title.value = c.label;
    width.value = String(c.width);
    refreshActive();
    message("");
  }
  function sync() {
    if (!g) {
      return;
    }
    const old = p.columns;
    p.columns = g.columns
      .map((col) => {
        const c = lookup.get(col.field);
        if (!c) {
          return null;
        }
        const v = String(col.size);
        if (/^\d+(?:\.\d+)?px$/.test(v)) {
          c.width = Math.max(40, Math.min(2000, Math.round(parseFloat(v))));
        } else if (v.endsWith("%")) {
          c.width = 0;
        }
        return c;
      })
      .filter(Boolean);
    if (!p.columns.length) {
      p.columns = old;
    }
    refreshActive();
  }
  function rebuildPreview() {
    // Update only the W2UI preview, keeping the search and selection controls alive.
    if (g) {
      g.destroy();
      g = null;
      settingsGrid = null;
    }
    lookup = new Map(p.columns.map((c, i) => ["c" + i, c]));
    const records = preview.map((x) => ({
      recid: x.id,
      ...Object.fromEntries(
        [...lookup].map(([key, c]) => {
          const v = columnValue(x, c.field, reg, captures[x.file]?.name ?? "");
          return [key, escapeHtml(Array.isArray(v) ? v.join(", ") : (v ?? "—"))];
        })
      ),
    }));
    if (!records.length) {
      records.push({
        recid: 1,
        ...Object.fromEntries([...lookup].map(([k, c]) => [k, escapeHtml(c.field)])),
      });
    }
    const after = (e) => {
      const current = g,
        done = () => {
          if (g === current) {
            sync();
            if (selected) {
              width.value = String(selected.width);
            }
          }
        };
      if (typeof e.done === "function") {
        e.done(done);
      } else {
        queueMicrotask(done);
      }
    };
    g = mountSettingsGrid(host, {
      reorderColumns: true,
      columns: [...lookup].map(([key, c]) => ({
        field: key,
        text: escapeHtml(c.label),
        size: c.width ? c.width + "px" : "100%",
        resizable: true,
        sortable: false,
      })),
      records,
      onColumnDragEnd: after,
      onColumnResize: after,
    });
    flushSettingsGrid = sync;
    refreshActive();
  }
  function commit() {
    try {
      sync();
      const value = columnDraftValues(picked?.key, title.value, width.value, catalog),
        editing = !!selected;
      if (editing) {
        Object.assign(selected, value);
      } else {
        if (p.columns.length >= 100) {
          throw Error("At most 100 columns per profile.");
        }
        p.columns.push(value);
        selected = value;
      }
      rebuildPreview();
      chooseField(value.field, false);
      message(editing ? "Column updated." : "Column added.");
    } catch (e) {
      message(e.message, true);
    }
  }
  function move(delta) {
    sync();
    const i = p.columns.indexOf(selected),
      j = i + delta;
    if (i < 0 || j < 0 || j >= p.columns.length) {
      return;
    }
    [p.columns[i], p.columns[j]] = [p.columns[j], p.columns[i]];
    rebuildPreview();
    message("Column order updated.");
  }
  search.oninput = () => {
    offset = 0;
    renderAvailable(true);
  };
  category.onchange = () => {
    offset = 0;
    renderAvailable(true);
  };
  search.onkeydown = (e) => {
    if (e.key === "ArrowDown" || e.key === "Enter") {
      e.preventDefault();
      available.focus();
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      search.value = "";
      offset = 0;
      renderAvailable(true);
    }
  };
  available.onchange = () => {
    chooseField(available.value, true);
    message("");
  };
  available.ondblclick = () => {
    if (picked) {
      commit();
    }
  };
  available.onkeydown = (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      commit();
    }
  };
  active.onchange = () => {
    const c = p.columns[Number(active.value)];
    sync();
    edit(c);
  };
  active.onkeydown = (e) => {
    if (e.key === "Delete") {
      e.preventDefault();
      remove.click();
    } else if (e.altKey && ["ArrowUp", "ArrowDown"].includes(e.key)) {
      e.preventDefault();
      move(e.key === "ArrowUp" ? -1 : 1);
    }
  };
  const columnAt = (e) => {
    const cell = e.target.closest('td[col],th[col],td[id*="_column_"],th[id*="_column_"]');
    if (!cell) {
      return null;
    }
    const idx = Number(cell.getAttribute("col") ?? cell.id.match(/_column_(\d+)/)?.[1]);
    return lookup.get(g?.columns[idx]?.field);
  };
  host.addEventListener(
    "contextmenu",
    (e) => {
      const c = columnAt(e);
      if (!c) {
        return;
      }
      showContext(e, [
        [
          "Edit column…",
          () => {
            sync();
            edit(c);
          },
        ],
        [
          "Remove column",
          () => {
            sync();
            edit(c);
            remove.click();
          },
          p.columns.length <= 1,
        ],
      ]);
    },
    true
  );
  host.addEventListener("dblclick", (e) => {
    const c = columnAt(e);
    if (c) {
      sync();
      edit(c);
    }
  });
  startNew(false);
  rebuildPreview();
}

function renderVirtualEditor(body) {
  body.append(
    note(
      "Virtual fields are calculated before filtering, except delta_displayed(), previous_displayed() and expressions using display-dependent fields, which run after filtering. Evaluation is top to bottom; earlier fields can be referenced. State is per capture and optional grouping keys. Missing values stay empty. Display-dependent fields can be used in columns, colors and graphs, not in the packet filter itself."
    )
  );
  draft.virtuals.forEach((v, i) => {
    body.append(
      node(
        "div",
        { class: "settingRow virtualRow" },
        editInput(v.id, (x) => (v.id = x), "ID (virtual.<ID>)"),
        editorExpression(v.expr, (x) => (v.expr = x), "Calculation"),
        editInput(v.description, (x) => (v.description = x), "Description"),
        rowActions(draft.virtuals, i)
      )
    );
  });
  const add = (id, expr, description) => {
    let k = id,
      i = 2;
    while (Object.hasOwn(BASE_FIELDS, "virtual." + k) || draft.virtuals.some((v) => v.id === k)) {
      k = id + i++;
    }
    draft.virtuals.push({ id: k, expr, description });
    renderSettings();
  };
  body.append(
    node(
      "div",
      { class: "settingTop" },
      button("＋ Virtual Field", () => add("value", "frame.len", "")),
      button("＋ Displayed Jitter (ms)", () =>
        add(
          "displayedJitter",
          "abs(virtual.deltaDisplayedMs - 10)",
          "Deviation from the view nominal 10 ms cycle"
        )
      ),
      button("＋ Packet interval (ms)", () =>
        add("deltaMs", "delta(frame.time_epoch) * 1000", "Time since previous packet in ms")
      ),
      button("＋ UDP cycle (ms)", () =>
        add(
          "cycleMs",
          "delta(frame.time_epoch, ip.src, ip.dst, udp.srcport, udp.dstport) * 1000",
          "UDP cycle per direction / flow"
        )
      ),
      button("＋ TCP Sequence Delta", () =>
        add(
          "seqDelta",
          "delta(tcp.seq, ip.src, ip.dst, tcp.srcport, tcp.dstport)",
          "TCP sequence difference per flow"
        )
      )
    )
  );
  const examples = [
    [
      "meanCycle",
      "moving_avg(virtual.deltaDisplayedMs, 100)",
      "Mean of the last 100 displayed cycles",
    ],
    ["peakCycle", "moving_max(virtual.deltaDisplayedMs, 100)", "Maximum of the last 100 cycles"],
    ["jitterStd", "stddev(virtual.deltaDisplayedMs, 100)", "Population standard deviation in ms"],
    [
      "bitsPerSecond",
      "rate(frame.len * 8, 1, trdp.comid)",
      "Bits/s in the last 1 s window per ComID",
    ],
    [
      "violations",
      "count_if(virtual.deltaDisplayedMs > 15)",
      "Number of cycle violations in the view",
    ],
    ["sizeChanged", "changed(frame.len, trdp.comid)", "1 if size changes, otherwise 0"],
    [
      "sinceError",
      "elapsed_since(virtual.deltaDisplayedMs > 15) * 1000",
      "Milliseconds since last cycle violation",
    ],
    [
      "responseMs",
      "latency(udp.dstport == 12345, udp.srcport == 12345, max(udp.srcport, udp.dstport)) * 1000",
      "Example UDP client/server flow; one outstanding request per client port",
    ],
    [
      "cycleMs",
      "delta(frame.time_epoch, ip.src, ip.dst, trdp.comid) * 1000",
      "TRDP cycle per stream",
    ],
    ["displayedCycle", "delta_displayed(frame.time_epoch) * 1000", "Cycle of the filtered view"],
    ["jitterMs", "abs(virtual.deltaDisplayedMs - 10)", "Deviation from nominal 10 ms cycle"],
    [
      "seqGap",
      "(delta(trdp.sequence, ip.src, ip.dst, trdp.comid) + 4294967296) % 4294967296",
      "32-bit sequence difference including wraparound",
    ],
    ["payloadBits", "data.len * 8", "Payload in bits"],
    ["payloadPercent", "round(data.len / frame.len * 100)", "Payload percentage"],
    ["lengthChange", "delta_displayed(frame.len)", "Size change from previous displayed packet"],
    ["previousLen", "previous(frame.len)", "Previous packet size"],
    ["previousDisplayedLen", "previous_displayed(frame.len)", "Previous displayed packet size"],
    ["payloadOrZero", "coalesce(data.len, 0)", "Replace missing field with 0"],
    ["clamped", "min(max(virtual.deltaDisplayedMs, 0), 100)", "Clamp value to 0–100 ms"],
    ["wholeMs", "floor(virtual.deltaDisplayedMs)", "Round down to whole ms"],
    ["ceilMs", "ceil(virtual.deltaDisplayedMs)", "Round up to whole ms"],
  ];
  const table = node(
    "table",
    { class: "vfHelp" },
    node("tr", {}, ...["ID", "Expression", "Meaning", ""].map((text) => node("th", { text })))
  );
  for (const [id, expr, desc] of examples) {
    table.append(
      node(
        "tr",
        {},
        node("td", { text: id }),
        node("td", {}, node("code", { text: expr })),
        node("td", { text: desc }),
        node(
          "td",
          {},
          button("＋", () => add(id, expr, desc), "Use example")
        )
      )
    );
  }
  body.append(
    node("h3", { text: "Examples & functions" }),
    note(
      "frame.time_delta and frame.time_delta_displayed are built-in fields (seconds); virtual.deltaDisplayedMs uses milliseconds. TRDP PD headers are decoded natively; Lua can decode custom datasets. Delta is not request/response latency."
    ),
    table
  );
}
const analysisOn = (k) => analysisActive(config.analysis, k);
function renderAnalysisSettings() {
  const host = $("analysisControls"),
    a = draft.analysis;
  host.replaceChildren();
  const h = document.createElement("h3");
  h.textContent = "Automatic capture analysis";
  host.append(h);
  const note = document.createElement("p");
  note.textContent =
    "Disable expensive analysis passes for faster loading. Disabled analysis fields remain known to filters but contain no analysis results. Basic decoding, basic stream IDs, filters and timeline remain available. Disabled analysis views may be empty until re-enabled.";
  host.append(note);
  const row = (key, title, disabled = false) => {
    const l = document.createElement("label"),
      c = document.createElement("input");
    c.type = "checkbox";
    c.checked = a[key];
    c.disabled = disabled;
    c.onchange = () => {
      a[key] = c.checked;
      renderAnalysisSettings();
    };
    l.style.cssText = "display:flex;align-items:center;gap:8px;margin:6px 0";
    l.append(c, document.createTextNode(title));
    host.append(l);
  };
  row("enabled", "Enable automatic capture analysis");
  const bar = document.createElement("div");
  bar.style.cssText = "display:flex;flex-wrap:wrap;gap:8px;margin:10px 0";
  for (const [title, fn] of [
    [
      "Fast mode (all off)",
      () => {
        a.enabled = false;
      },
    ],
    [
      "All on",
      () =>
        Object.assign(a, {
          enabled: true,
          ...Object.fromEntries(Object.keys(ANALYSIS_OPTIONS).map((k) => [k, true])),
        }),
    ],
    [
      "All off",
      () => {
        for (const k of Object.keys(ANALYSIS_OPTIONS)) {
          a[k] = false;
        }
      },
    ],
  ]) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = title;
    b.onclick = () => {
      fn();
      renderAnalysisSettings();
    };
    bar.append(b);
  }
  host.append(bar);
  for (const [k, title] of Object.entries(ANALYSIS_OPTIONS)) {
    row(k, title, !a.enabled || (k === "correlation" && !a.anomaly));
  }
  const foot = document.createElement("p");
  foot.className = "muted";
  foot.textContent =
    "Correlation requires Anomaly detection. Transaction analysis uses available reconstructed messages. Save & apply refreshes analysis results for loaded captures.";
  host.append(foot);
}
function renderDecodeAs(body) {
  const rows = (draft.decodeAs ??= []);
  body.append(
    node("h3", { text: "Decode As · native protocols" }),
    note(
      "Map a TCP or UDP source/destination port to a native application decoder. Enabled rules override automatic detection; if both endpoints match, the first enabled rule wins. Original ports, payload and stream identifiers remain unchanged. Save re-decodes loaded captures; stop live reception first. Filter on decode_as to see matched rules, decode_as.side for source/destination, and decode_as.status to diagnose payload acceptance. A Syslog rule explicitly enables decoding on that port; nonconformant readable text is retained with a warning. Inspect decode_as.reason for warnings/rejections. Open Plugins → Plugin diagnostics to see actual registered routes and per-route counts. TCP TRDP MD is packet-level only."
    )
  );
  const table = node("table", {
      class: "settingTable",
      style: "width:100%;border-collapse:collapse",
    }),
    head = node("tr");
  for (const name of ["Enabled", "Transport", "Port", "Protocol", "Order / Remove"]) {
    head.append(node("th", { text: name, style: "text-align:left;padding:5px" }));
  }
  table.append(node("thead", {}, head));
  const tb = node("tbody");
  for (const [i, r] of rows.entries()) {
    const enabled = node("input", {
        type: "checkbox",
        checked: r.enabled,
        "aria-label": "Enable rule " + (i + 1),
        on: { onchange: (e) => (r.enabled = e.target.checked) },
      }),
      transport = node(
        "select",
        { "aria-label": "Transport " + (i + 1) },
        new Option("TCP", "tcp"),
        new Option("UDP", "udp")
      );
    transport.value = r.transport;
    transport.onchange = () => {
      r.transport = transport.value;
      if (!Object.hasOwn(DECODE_AS_PROTOCOLS[r.transport], r.protocol)) {
        r.protocol = "DNS";
      }
      renderSettings();
    };
    const port = node("input", {
        type: "number",
        min: 0,
        max: 65535,
        step: 1,
        value: r.port ?? "",
        style: "width:90px",
        "aria-label": "Port " + (i + 1),
        on: {
          oninput: (e) => (r.port = e.target.value === "" ? null : Number(e.target.value)),
        },
      }),
      protocol = node(
        "select",
        { "aria-label": "Protocol " + (i + 1) },
        ...Object.keys(DECODE_AS_PROTOCOLS[r.transport]).map((k) => new Option(k, k))
      );
    protocol.value = r.protocol;
    protocol.onchange = () => (r.protocol = protocol.value);
    const tr = node("tr");
    for (const control of [enabled, transport, port, protocol, rowActions(rows, i)]) {
      tr.append(node("td", { style: "padding:5px;vertical-align:middle" }, control));
    }
    tb.append(tr);
  }
  table.append(tb);
  body.append(
    table,
    button("＋ Add mapping", () => {
      if (rows.length >= 256) {
        $("settingsError").textContent = "Maximum 256 rules";
        return;
      }
      rows.push({
        enabled: true,
        transport: "tcp",
        port: 14840,
        protocol: "OPC UA",
      });
      renderSettings();
    }),
    button("Reset to automatic", () => {
      draft.decodeAs = [];
      renderSettings();
    }),
    note(
      "Example: TCP 14840 → OPC UA; UDP 15353 → DNS. Filter on opcua / dns or on the original tcp.port / udp.port. Data disables native application dissection for a port; independent custom/Lua plugins are not disabled."
    )
  );
}
async function reDecodeAsLoaded() {
  const sources = captures.map((c) => ({
    source: c.source,
    scope: c.scope,
    count: c.count,
  }));
  const w = await wsSnapshot();
  const input = $("filter").value;
  for (const [i, c] of sources.entries()) {
    if (c.scope) {
      importScopes.set(c.source, c.scope);
    } else {
      importScopes.delete(c.source);
    }
    wsAnnotationOverrides.set(
      c.source,
      new Map(w.captures[i].annotations.map((a) => [a.source, a]))
    );
  }
  replaceCaptureState();
  syncModels = new Map(w.models);
  syncRoot = w.root;
  $("filter").value = input;
  setBusy(false);
  const result = await addCaptures(sources.map((c) => c.source));
  setBusy(true);
  try {
    const exact =
      captures.length === sources.length &&
      captures.every((c, i) => c.source === sources[i].source && c.count === sources[i].count);
    if (!exact) {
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
      throw Error(
        "Re-decode returned different capture counts; clock models discarded. " +
          (result?.errors || []).join(" | ")
      );
    }
    referenceFrame = wsFind(w.reference);
    refreshReference();
    navState = w.navigation;
    $("ctClock").value = navState?.corrected ? "corrected" : "original";
    $("fileFilter").value = w.fileFilter;
    $("filter").value = input;
    await applyFilter(false, false);
    const chosen = wsFind(w.selected);
    if (chosen) {
      await selectPacket(chosen.id);
    }
    if (result?.errors?.length) {
      throw Error(result.errors.join(" | "));
    }
    status("Decode As: re-decoded " + fmt(packets.length) + " packets");
  } finally {
    setBusy(false);
  }
}
const pluginSettingsTabs = ["general", "status", "debug"];
function setPluginSettingsTab(tab, { focus = false, refresh = true, scroll = true } = {}) {
  if (!pluginSettingsTabs.includes(tab)) {
    return;
  }
  pluginSettingsTab = tab;
  for (const name of pluginSettingsTabs) {
    const suffix = name[0].toUpperCase() + name.slice(1),
      selected = name === tab,
      button = $("pluginTab" + suffix);
    button.setAttribute("aria-selected", String(selected));
    button.tabIndex = selected ? 0 : -1;
    $("pluginPanel" + suffix).hidden = !selected;
    if (selected && focus) {
      button.focus();
    }
  }
  if (scroll) {
    const parent = $("settingsPluginPanel").closest(".settingsContent");
    if (parent) {
      parent.scrollTop = 0;
    }
  }
  if (!refresh) {
    return;
  }
  if (tab === "status" && !busy) {
    renderDecoderRegistry();
    if ($("dissectorPerf").open) {
      renderDissectorProfile();
    }
  }
  if (tab === "debug") {
    renderPluginPrintLog();
  }
}
function bindPluginSettingsTabs() {
  for (const name of pluginSettingsTabs) {
    const button = $("pluginTab" + name[0].toUpperCase() + name.slice(1));
    button.onclick = () => setPluginSettingsTab(name);
    button.onkeydown = (e) => {
      let i = pluginSettingsTabs.indexOf(name);
      if (e.key === "ArrowRight") {
        i = (i + 1) % pluginSettingsTabs.length;
      } else if (e.key === "ArrowLeft") {
        i = (i + pluginSettingsTabs.length - 1) % pluginSettingsTabs.length;
      } else if (e.key === "Home") {
        i = 0;
      } else if (e.key === "End") {
        i = pluginSettingsTabs.length - 1;
      } else {
        return;
      }
      e.preventDefault();
      setPluginSettingsTab(pluginSettingsTabs[i], { focus: true });
    };
  }
}
bindPluginSettingsTabs();
function renderSettings() {
  disposeSettingsGrid();
  const body = $("settingsBody"),
    p = dprofile();
  body.replaceChildren();
  $("settingsPluginPanel").hidden = settingsTab !== "plugins";
  $("settingsStoragePanel").hidden = settingsTab !== "storage";
  body.hidden = ["plugins", "storage"].includes(settingsTab);
  $("settingsError").textContent = "";
  for (const b of document.querySelectorAll(".settingsTabs button")) {
    b.setAttribute("aria-selected", String(b.dataset.tab === settingsTab));
    if (b.dataset.tab === settingsTab) {
      $("settingsCategory").textContent = b.textContent;
    }
  }
  const pane = body.closest?.(".settingsContent");
  if (pane && pane.dataset.category !== settingsTab) {
    pane.dataset.category = settingsTab;
    pane.scrollTop = 0;
  }
  if (settingsTab === "security") {
    body.append(node("h3", { text: "Plugin runtime trust" }));
    for (const [kind, label] of [
      ["js", "Direct JavaScript"],
      ["wasmoon", "Wasmoon Lua (WebAssembly)"],
    ]) {
      const select = node("select", {
        id: "runtimeTrust-" + kind,
        "aria-label": label + " trust",
      });
      select.replaceChildren(
        ...[
          ["yes", "Yes"],
          ["no", "No"],
          ["ask", "Ask"],
        ].map(([value, label]) => new Option(label, value))
      );
      select.value = (draftRuntimeTrust ?? runtimeTrust)[kind];
      select.onchange = () => {
        draftRuntimeTrust ??= { ...runtimeTrust };
        draftRuntimeTrust[kind] = select.value;
      };
      body.append(node("label", { class: "generalOption" }, label, select));
    }
    body.append(
      note(
        "Yes: trust all sources for this runtime without repeated consent. No: block this runtime and disable its active plugins. Ask: request consent on activation or source changes (default). JavaScript has full page privileges; Wasmoon is not a hardened sandbox. Only trust reviewed sources. Saved locally in this browser, never imported from a workspace."
      )
    );
    const chk = node("input", {
      id: "showOpcuaPasswords",
      type: "checkbox",
      checked: draft.showOpcuaPasswords === true,
    });
    chk.onchange = () => (draft.showOpcuaPasswords = chk.checked);
    body.append(
      node("h3", { text: "Sensitive protocol fields" }),
      node("label", { class: "generalOption" }, chk, "Show unencrypted OPC UA passwords"),
      note(
        "Off by default. Displays passwords only in selected packet/message details. Encrypted tokens are not decrypted; missing channel policy is marked unverified. Password text is not added to the filter index. Raw captured bytes may still contain credentials."
      )
    );
    return;
  }
  if (settingsTab === "decodeAs") {
    renderDecodeAs(body);
    return;
  }
  if (settingsTab === "plugins") {
    setPluginSettingsTab(pluginSettingsTab, { refresh: false, scroll: false });
    renderPlugins();
    return;
  }
  if (settingsTab === "storage") {
    renderAnalysisSettings();
    return;
  }
  if (!["filters", "virtual", "general"].includes(settingsTab)) {
    const sel = node("select", { "aria-label": "Edit profile" });
    sel.replaceChildren(...draft.profiles.map((x) => new Option(x.name || "(unnamed)", x.id)));
    sel.value = draft.active;
    sel.onchange = () => {
      flushSettingsGrid();
      draft.active = sel.value;
      renderSettings();
    };
    body.append(
      node(
        "div",
        { class: "settingTop" },
        node("strong", { text: "Profile" }),
        sel,
        button("＋ New", () => {
          const id = newId();
          draft.profiles.push({
            id,
            name: "New view",
            base: "",
            query: "",
            columns: defaultColumns(),
            rules: [],
            dashboard: defaultDashboard(),
            timeline: [],
            triggers: [],
          });
          draft.active = id;
          renderSettings();
        }),
        button("Duplicate", () => {
          flushSettingsGrid();
          const x = copyConfig(p);
          x.id = newId();
          x.name += " copy";
          draft.profiles.push(x);
          draft.active = x.id;
          renderSettings();
        }),
        button("Delete", () => {
          if (draft.profiles.length === 1) {
            $("settingsError").textContent = "At least one profile must remain.";
            return;
          }
          draft.profiles = draft.profiles.filter((x) => x.id !== p.id);
          draft.active = draft.profiles[0].id;
          renderSettings();
        })
      )
    );
  }
  if (settingsTab === "profiles") {
    body.append(
      label("Display name"),
      editInput(
        p.name,
        (v) => {
          p.name = v;
          const sel = body.querySelector("select");
          sel.selectedOptions[0].textContent = v || "(unnamed)";
        },
        "Profile name",
        "settingInput"
      ),
      label("Base filter (optional)"),
      editorExpression(p.base, (v) => (p.base = v), "e.g. udp && filter.id.trdp"),
      note(
        "The base filter is always active while this view is selected. The filter bar adds a condition using AND."
      ),
      label("Additional view filter"),
      editorExpression(p.query, (v) => (p.query = v), "Optional initial filter"),
      note("The last additional filter is stored per profile. Switch views without reconfiguring.")
    );
  }
  if (settingsTab === "general") {
    const chk = node("input", {
      type: "checkbox",
      checked: draft.navigation.enabled,
    });
    const size = node(
      "select",
      { "aria-label": "Packets per page" },
      ...[10000, 50000, 100000].map((n) => new Option(fmt(n), String(n)))
    );
    size.value = String(draft.navigation.size);
    size.disabled = !chk.checked;
    chk.onchange = () => {
      draft.navigation.enabled = chk.checked;
      size.disabled = !chk.checked;
    };
    size.onchange = () => (draft.navigation.size = Number(size.value));
    body.append(
      node("h3", { text: "Packet list" }),
      node("label", { class: "generalOption" }, chk, "Paginate the packet list"),
      node("label", { class: "generalOption" }, "Packets per page", size),
      note(
        "By default, the grid scrolls through all matching packets. Pagination adds a capture selector and can reduce memory use for large captures."
      )
    );
    const messageRows = node("input", {
      id: "settingsMessageRows",
      type: "checkbox",
      checked: draft.messageRows !== false,
    });
    messageRows.onchange = () => (draft.messageRows = messageRows.checked);
    body.append(
      node("label", { class: "generalOption" }, messageRows, "Show virtual message rows")
    );
    const reassembly = node("input", {
      id: "showReassemblyDetails",
      type: "checkbox",
      checked: draft.showReassemblyDetails !== false,
    });
    reassembly.onchange = () => (draft.showReassemblyDetails = reassembly.checked);
    const sduScope = node("input", {
      id: "sduScope",
      type: "checkbox",
      checked: draft.sduScope !== false,
    });
    sduScope.onchange = () => (draft.sduScope = sduScope.checked);
    const sduRows = node("input", {
      id: "sduRows",
      type: "checkbox",
      checked: draft.sduRows === true,
    });
    sduRows.onchange = () => (draft.sduRows = sduRows.checked);
    body.append(
      node("h3", { text: "Service data units (SDUs)" }),
      node("label", { class: "generalOption" }, sduScope, "Match conditions within the same SDU"),
      node("label", { class: "generalOption" }, sduRows, "Show individual SDU rows"),
      note(
        "Correlates fields within decoded OPC UA entries or explicitly marked plugin SDUs. Parent frames remain available; PCAP export contains original frames only."
      )
    );
    body.append(
      node("h3", { text: "Packet details" }),
      node("label", { class: "generalOption" }, reassembly, "Show reassembly reference groups"),
      note(
        "Hide supplementary reassembly metadata in packet and message details. Decoded application fields, filters, columns, message rows and reassembly analysis remain available."
      )
    );
  }
  if (settingsTab === "columns") {
    renderColumnEditor(body, p);
  }
  if (settingsTab === "filters") {
    renderNamedGrid(body);
  }
  if (settingsTab === "virtual") {
    renderVirtualEditor(body);
  }
  if (settingsTab === "dashboard") {
    renderDashboardEditor(body, p);
  }
  if (settingsTab === "timeline") {
    renderTimelineEditor(body, p);
  }
  if (settingsTab === "triggers") {
    renderTriggerEditor(body, p);
  }
  if (settingsTab === "colors") {
    body.append(
      note(
        "First matching enabled rule wins. A new background color sets its RGB complement as text color. Text color can be changed independently."
      )
    );
    p.rules.forEach((r, i) => {
      const chk = node("input", {
        type: "checkbox",
        checked: r.enabled,
        title: "Enable rule",
        "aria-label": "Enable rule",
      });
      chk.onchange = () => (r.enabled = chk.checked);
      const sample = node("div", {
        class: "rulePreview",
        text: "Example · " + r.name,
      });
      const paint = () => {
        sample.style.backgroundColor = r.color;
        sample.style.color = r.textColor;
      };
      const fg = editInput(
        r.textColor,
        (v) => {
          r.textColor = v;
          paint();
        },
        "Textfarbe",
        "",
        "color"
      );
      const bg = editInput(
        r.color,
        (v) => {
          r.color = v;
          r.textColor = complementary(v);
          fg.value = r.textColor;
          paint();
        },
        "Hintergrundfarbe",
        "",
        "color"
      );
      paint();
      body.append(
        node(
          "div",
          { class: "settingRow ruleRow" },
          chk,
          editInput(
            r.name,
            (v) => {
              r.name = v;
              sample.textContent = "Example · " + v;
            },
            "Rule name"
          ),
          editorExpression(r.expr, (v) => (r.expr = v), "Filter expression"),
          node("label", { class: "colorPicker" }, "Hintergrund", bg),
          node("label", { class: "colorPicker" }, "Text", fg),
          rowActions(p.rules, i),
          sample
        )
      );
    });
    body.append(
      button("＋ Farbregel", () => {
        p.rules.push({
          name: "Neue Regel",
          expr: "frame",
          color: "#ffe5a7",
          textColor: complementary("#ffe5a7"),
          enabled: true,
        });
        renderSettings();
      })
    );
  }
}

function renderDashboardEditor(body, p) {
  body.append(
    note(
      "Dashboard per profile. All graphs use the entire filtered view; thresholds are optional. Click a point to jump to its packet."
    ),
    button("＋ Chart", () => {
      if (p.dashboard.length >= 24) {
        return;
      }
      p.dashboard.push({
        field: "virtual.deltaDisplayedMs",
        label: "Delta Displayed",
        unit: "ms",
        low: "",
        high: "",
        mode: "line",
      });
      renderSettings();
    })
  );
  for (const [i, d] of p.dashboard.entries()) {
    const field = node("select", { "aria-label": "Field" });
    field.replaceChildren(...[...knownFields(draft, luaFields)].map(([k]) => new Option(k, k)));
    field.value = d.field;
    field.onchange = () => (d.field = field.value);
    const mode = node(
      "select",
      { "aria-label": "Display style" },
      new Option("Linie", "line"),
      new Option("Punkte", "scatter")
    );
    mode.value = d.mode;
    mode.onchange = () => (d.mode = mode.value);
    body.append(
      node(
        "div",
        { class: "settingRow dashSetting" },
        field,
        editInput(d.label, (v) => (d.label = v), "Titel"),
        editInput(d.unit, (v) => (d.unit = v), "Unit"),
        editInput(d.low, (v) => (d.low = v), "Lower limit", "", "number"),
        editInput(d.high, (v) => (d.high = v), "Upper limit", "", "number"),
        mode,
        rowActions(p.dashboard, i)
      )
    );
  }
}
function openSettings(tab = "general", change = null) {
  if (busy) {
    return;
  }
  disposeSettingsGrid();
  draft = copyConfig(config);
  draftRuntimeTrust = { ...runtimeTrust };
  settingsTab = tab;
  pluginSettingsTab = "general";
  $("settingsSearch").value = "";
  filterSettingsNav(false);
  if (change) {
    change(draft);
  }
  $("settingsDialog").showModal();
  renderSettings();
}
$("settings").onclick = () => openSettings();
function fieldCondition(r) {
  if (/\.user_identity_token\.body\.password(?:_candidate)?$/.test(r?.rawKey ?? "")) {
    return null;
  }
  if (r?.kind !== "field" || r.arrayChild || !fields().has(r.rawKey) || r.rawValue == null) {
    return null;
  }
  if (PAYLOAD_FILTER_KEYS.has(r.rawKey)) {
    return /^(?:[0-9a-f]{2}:)*[0-9a-f]{2}$/i.test(r.rawValue)
      ? r.rawKey + " == " + r.rawValue
      : null;
  }
  const vs = Array.isArray(r.rawValue) ? r.rawValue : [r.rawValue];
  if (
    !vs.length ||
    vs.some(
      (v) =>
        !["string", "number", "boolean"].includes(typeof v) ||
        (typeof v === "number" && !Number.isFinite(v))
    )
  ) {
    return null;
  }
  const expr = vs.map(
    (v) => r.rawKey + " == " + (typeof v === "string" ? JSON.stringify(v) : String(v))
  );
  return expr.length === 1 ? expr[0] : "(" + expr.join(" || ") + ")";
}
function applyFieldCondition(expr, append) {
  if (busy || !expr) {
    return;
  }
  const input = $("filter"),
    old = input.value.trim();
  input.value = append && old ? "(" + old + ") && (" + expr + ")" : expr;
  hideSuggest();
  applyFilter();
}
function uniqueFieldId(list, key) {
  let base = key.replace(/[^A-Za-z0-9_]/g, "_");
  if (!/^[A-Za-z_]/.test(base)) {
    base = "field_" + base;
  }
  let id = base,
    n = 2;
  while (list.some((f) => f.id === id)) {
    id = base + "_" + n++;
  }
  return id;
}
async function copyField(text) {
  try {
    if (!navigator.clipboard) {
      throw Error("clipboard");
    }
    await navigator.clipboard.writeText(text);
    status("Copied to clipboard");
  } catch {
    const t = node("textarea", { value: text });
    const focus = document.activeElement,
      host =
        focus?.closest("dialog[open]") ||
        [...document.querySelectorAll("dialog[open]")].at(-1) ||
        document.body;
    host.append(t);
    t.select();
    try {
      if (!document.execCommand("copy")) {
        throw Error("copy");
      }
      status("Copied to clipboard");
    } catch {
      window.prompt("To copy:", text);
    } finally {
      t.remove();
      focus?.focus?.({ preventScroll: true });
    }
  }
}
function plotField(key) {
  openDashboard(key);
}
let dashDomain = null,
  dashFull = null,
  dashSeries = [],
  dashSingle = false,
  dashClockContext = null;
function sharedPlotTime(p, c) {
  return c ? (c.corrected ? syncTime(p) : p.ts) - c.origin : p.f["frame.time_relative"];
}
function sharedPlotLabel(c) {
  return c
    ? " · " + (c.corrected ? "Corrected" : "Original") + " UTC origin: " + scopeDate(c.origin)
    : "";
}
function openDashboard(key = null, context = null) {
  dashClockContext = context;
  dashDomain = null;
  dashFull = null;
  dashSeries = [];
  dashSingle = typeof key === "string";
  const defs = dashSingle
    ? [
        {
          field: key,
          label: key,
          unit: key === "virtual.deltaDisplayedMs" ? "ms" : "",
          low: "",
          high: "",
          mode: "line",
        },
      ]
    : profile().dashboard;
  let lo = Infinity,
    hi = -Infinity;
  for (const d of defs) {
    const points = [];
    for (const p of context?.rows ?? view) {
      const x = sharedPlotTime(p, context),
        y = p.f[d.field];
      if (Number.isFinite(x) && Number.isFinite(y)) {
        points.push({ x, y, id: p.id, file: p.file });
        lo = Math.min(lo, x);
        hi = Math.max(hi, x);
      }
    }
    if (context) {
      points.sort((a, b) => a.x - b.x || a.id - b.id);
    }
    dashSeries.push({ d, points });
  }
  if (Number.isFinite(lo)) {
    if (lo === hi) {
      lo -= 0.0005;
      hi += 0.0005;
    }
    dashFull = [lo, hi];
    dashDomain = dashFull.slice();
  }
  if (context && !dashFull) {
    dashFull = context.domain.slice();
  }
  if (context && dashFull) {
    dashFull = [Math.min(dashFull[0], context.domain[0]), Math.max(dashFull[1], context.domain[1])];
    dashDomain = context.domain.slice();
  }
  $("dashTitle").textContent =
    (dashSingle ? "Field plot · " + key : "Dashboard · " + profile().name) +
    sharedPlotLabel(context);
  $("dashEdit").hidden = dashSingle;
  $("dashboardDialog").showModal();
  drawDashboard();
}
function setDashDomain(a, b) {
  if (!dashFull || !Number.isFinite(a) || !Number.isFinite(b) || b - a < 1e-8) {
    return;
  }
  const span = Math.min(b - a, dashFull[1] - dashFull[0]);
  a = Math.max(dashFull[0], Math.min(a, dashFull[1] - span));
  dashDomain = [a, a + span];
  drawDashboard();
}
function zoomDash(scale, anchor) {
  if (!dashDomain) {
    return;
  }
  const [a, b] = dashDomain,
    t = anchor ?? (a + b) / 2;
  setDashDomain(t + (a - t) * scale, t + (b - t) * scale);
}
function panDash(fraction) {
  if (!dashDomain) {
    return;
  }
  const [a, b] = dashDomain,
    shift = (b - a) * fraction;
  setDashDomain(a + shift, b + shift);
}
function jumpDashboard(id) {
  $("dashboardDialog").close();
  return jumpTimeline(id);
}
function drawDashboard() {
  if (dashClockContext && dashDomain && $("dashboardDialog").open) {
    navRememberPlot(dashClockContext, dashDomain);
  }
  syncTimePan("dashPan", dashFull, dashDomain, setDashDomain);
  const host = $("dashCharts");
  host.replaceChildren();
  if (!dashSeries.length) {
    host.append(note("No charts yet. Use ⚙ Charts to add one."));
    return;
  }
  $("dashFrom").value = dashDomain ? Number(dashDomain[0].toFixed(9)) : "";
  $("dashTo").value = dashDomain ? Number(dashDomain[1].toFixed(9)) : "";
  $("dashRange").textContent = dashDomain
    ? `Time range: ${dashDomain[0].toFixed(6)} – ${dashDomain[1].toFixed(6)} s`
    : "No numeric data";
  for (const { d, points } of dashSeries) {
    const c = node("canvas", {
        width: 800,
        height: 280,
        "aria-label": d.label || d.field,
      }),
      info = node("small"),
      card = node(
        "section",
        { class: "dashCard" },
        node("h3", {
          text: (d.label || d.field) + (d.unit ? " (" + d.unit + ")" : ""),
        }),
        c,
        info
      );
    host.append(card);
    const ctx = c.getContext("2d"),
      L = 72,
      R = 782,
      T = 14,
      B = 244;
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, c.width, c.height);
    if (!dashDomain) {
      info.textContent = "No values";
      continue;
    }
    const [x0, x1] = dashDomain,
      visible = points.filter((p) => p.x >= x0 && p.x <= x1);
    if (!visible.length) {
      info.textContent = "No values in time range";
      continue;
    }
    let lo = Infinity,
      hi = -Infinity,
      sum = 0;
    for (const p of visible) {
      lo = Math.min(lo, p.y);
      hi = Math.max(hi, p.y);
      sum += p.y;
    }
    const low = lo,
      high = hi;
    for (const v of [d.low, d.high]) {
      if (v !== "") {
        lo = Math.min(lo, Number(v));
        hi = Math.max(hi, Number(v));
      }
    }
    {
      const center = (lo + hi) / 2,
        span = Math.max(hi - lo, Math.abs(center) * 0.02, 1e-9);
      const pad = span * 0.08;
      lo = center - span / 2 - pad;
      hi = center + span / 2 + pad;
    }
    const px = (x) => L + ((x - x0) / (x1 - x0)) * (R - L),
      py = (y) => B - ((y - lo) / (hi - lo)) * (B - T);
    ctx.font = "12px system-ui";
    for (let i = 0; i <= 4; i++) {
      const x = L + (i * (R - L)) / 4,
        y = B - (i * (B - T)) / 4;
      ctx.strokeStyle = "#dce4ec";
      ctx.beginPath();
      ctx.moveTo(L, y);
      ctx.lineTo(R, y);
      ctx.moveTo(x, T);
      ctx.lineTo(x, B);
      ctx.stroke();
      ctx.fillStyle = "#314c65";
      ctx.textAlign = "right";
      ctx.fillText(Number((lo + (i * (hi - lo)) / 4).toPrecision(5)), L - 6, y + 4);
      ctx.textAlign = "center";
      ctx.fillText(Number((x0 + (i * (x1 - x0)) / 4).toPrecision(6)), x, B + 18);
    }
    ctx.save();
    ctx.beginPath();
    ctx.rect(L, T, R - L, B - T);
    ctx.clip();
    ctx.strokeStyle = "#b42318";
    ctx.setLineDash([5, 4]);
    for (const v of [d.low, d.high]) {
      if (v !== "") {
        ctx.beginPath();
        ctx.moveTo(L, py(Number(v)));
        ctx.lineTo(R, py(Number(v)));
        ctx.stroke();
      }
    }
    ctx.setLineDash([]);
    if (dashClockContext) {
      for (const [i, t] of (dashClockContext.cursors || []).entries()) {
        if (t == null || t < x0 || t > x1) {
          continue;
        }
        ctx.strokeStyle = i ? "#b45309" : "#2879b8";
        ctx.beginPath();
        ctx.moveTo(px(t), T);
        ctx.lineTo(px(t), B);
        ctx.stroke();
        ctx.fillStyle = ctx.strokeStyle;
        ctx.fillText(i ? "B" : "A", px(t), T + 12);
      }
    }
    ctx.fillStyle = ctx.strokeStyle = "#1169bd";
    if (d.mode === "line") {
      ctx.beginPath();
      let last = null;
      for (const p of visible) {
        if (last === null || p.file !== last.file || p.x < last.x) {
          ctx.moveTo(px(p.x), py(p.y));
        } else {
          ctx.lineTo(px(p.x), py(p.y));
        }
        last = p;
      }
      ctx.stroke();
    }
    for (const p of visible) {
      ctx.fillRect(px(p.x) - 1, py(p.y) - 1, 2, 2);
    }
    ctx.restore();
    info.textContent = `${fmt(visible.length)} values · Min ${low.toPrecision(5)} · Ø ${(sum / visible.length).toPrecision(5)} · Max ${high.toPrecision(5)}`;
    const coords = (e) => {
      const r = c.getBoundingClientRect();
      return [
        ((e.clientX - r.left) * c.width) / r.width,
        ((e.clientY - r.top) * c.height) / r.height,
      ];
    };
    const time = (x) => x0 + ((Math.max(L, Math.min(R, x)) - L) / (R - L)) * (x1 - x0);
    c.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const [x] = coords(e);
        zoomDash(e.deltaY > 0 ? 1.5 : 1 / 1.5, time(x));
      },
      { passive: false }
    );
    let start = null;
    const selection = node("div", { class: "plotSelection", hidden: "" });
    card.style.position = "relative";
    card.append(selection);
    c.onpointerdown = (e) => {
      start = coords(e);
      start.touch = e.pointerType === "touch";
      c.setPointerCapture(e.pointerId);
    };
    c.onpointermove = (e) => {
      if (!start || start.touch) {
        return;
      }
      const [x] = coords(e),
        r = c.getBoundingClientRect(),
        cr = card.getBoundingClientRect(),
        a = Math.max(L, Math.min(R, Math.min(x, start[0]))),
        b = Math.max(L, Math.min(R, Math.max(x, start[0])));
      selection.hidden = false;
      Object.assign(selection.style, {
        left: r.left - cr.left + (a * r.width) / c.width + "px",
        top: r.top - cr.top + (T * r.height) / c.height + "px",
        width: ((b - a) * r.width) / c.width + "px",
        height: ((B - T) * r.height) / c.height + "px",
      });
    };
    c.onpointercancel = () => {
      start = null;
      selection.hidden = true;
    };
    c.onpointerup = (e) => {
      selection.hidden = true;
      if (!start) {
        return;
      }
      const [x, y] = coords(e),
        [sx, sy] = start,
        touch = start.touch;
      start = null;
      if (touch && Math.abs(y - sy) > Math.abs(x - sx) && Math.abs(y - sy) > 8) {
        return;
      }
      if (touch && Math.abs(x - sx) > 8) {
        panDash(-(x - sx) / (R - L));
        return;
      }
      if (Math.abs(x - sx) > 8) {
        const a = time(Math.min(x, sx)),
          b = time(Math.max(x, sx));
        setDashDomain(a, b);
        return;
      }
      let best = null,
        dist = Infinity;
      for (const p of visible) {
        const z = (px(p.x) - x) ** 2 + (py(p.y) - y) ** 2;
        if (z < dist) {
          dist = z;
          best = p;
        }
      }
      if (best && dist < 900) {
        jumpDashboard(best.id);
      }
    };
  }
}
$("dashboard").onclick = () => openDashboard();
$("dashIn").onclick = () => zoomDash(0.5);
$("dashOut").onclick = () => zoomDash(2);
$("dashPrev").onclick = () => panDash(-0.5);
$("dashNext").onclick = () => panDash(0.5);
$("dashApply").onclick = () => {
  if ($("dashFrom").value !== "" && $("dashTo").value !== "") {
    setDashDomain(Number($("dashFrom").value), Number($("dashTo").value));
  }
};
$("dashClose").onclick = () => $("dashboardDialog").close();
$("dashReset").onclick = () => {
  dashDomain = dashFull?.slice() || null;
  drawDashboard();
};
$("dashEdit").onclick = () => {
  $("dashboardDialog").close();
  openSettings("dashboard");
};
$("closePlot").onclick = () => $("fieldPlotDialog").close();
function copySelectedDetail() {
  const ids = detailSelectedIds();
  if (ids.length) {
    copyField(detailCopyText(detailGroups, ids));
  } else {
    status("Select a protocol field first");
  }
}
$("detailCopy").onclick = copySelectedDetail;
// W2UI's hidden focus input may be focused asynchronously. Route shortcuts only
// to the active details grid, including the brief body-focus transition after a row click.
let detailCopyOwner = false;
function detailCopyTarget(target) {
  return !!target?.closest?.("#tree, #detailCopy");
}
function detailCopyShortcutTarget(target, owner, body, hasTextSelection) {
  return detailCopyTarget(target) || (target === body && owner && !hasTextSelection);
}
document.addEventListener(
  "pointerdown",
  (e) => {
    detailCopyOwner = detailCopyTarget(e.target);
  },
  true
);
document.addEventListener(
  "focusin",
  (e) => {
    if (e.target !== document.body) {
      detailCopyOwner = detailCopyTarget(e.target);
    }
  },
  true
);
document.addEventListener(
  "keydown",
  (e) => {
    if (
      !(e.ctrlKey || e.metaKey) ||
      e.altKey ||
      e.key?.toLowerCase() !== "c" ||
      !detailSelectedIds().length
    ) {
      return;
    }
    if (
      !detailCopyShortcutTarget(
        e.target,
        detailCopyOwner,
        document.body,
        !!window.getSelection()?.toString()
      )
    ) {
      return;
    }
    e.preventDefault();
    e.stopImmediatePropagation();
    copySelectedDetail();
  },
  true
);
document.addEventListener(
  "copy",
  (e) => {
    const ids = detailSelectedIds();
    if (
      !ids.length ||
      !e.clipboardData ||
      !detailCopyShortcutTarget(
        e.target,
        detailCopyOwner,
        document.body,
        !!window.getSelection()?.toString()
      )
    ) {
      return;
    }
    e.preventDefault();
    e.stopImmediatePropagation();
    e.clipboardData.setData("text/plain", detailCopyText(detailGroups, ids));
  },
  true
);
$("tree").addEventListener(
  "contextmenu",
  (e) => {
    const row = e.target.closest('tr[recid],tr[id*="_rec_"]');
    if (!row) {
      return;
    }
    const id = row.getAttribute("recid") ?? row.id.split("_rec_").pop();
    const r = detailGrid.records.find((r) => String(r.recid) === id);
    if (!r) {
      return;
    }
    if (!detailSelectedIds().includes(r.recid)) {
      detailGrid.selectNone();
      detailGrid.select(r.recid);
      detailSelection = r.recid;
      syncDetailSelection();
    }
    if (r.kind !== "field") {
      showContext(e, [["Copy selection / subtree", copySelectedDetail]], "Protocol fields");
      return;
    }
    const key = r.rawKey,
      v = r.rawValue,
      expr = fieldCondition(r),
      known = !r.arrayChild && fields().has(key),
      numeric = typeof v === "number" && Number.isFinite(v);
    showContext(
      e,
      [
        ["Copy selection / subtree", copySelectedDetail],
        [
          "Add as column",
          () =>
            openSettings("columns", (c) => {
              const p = c.profiles.find((p) => p.id === c.active);
              p.columns.push({ field: key, label: key, width: 140 });
            }),
          !known || busy || profile().columns.some((c) => c.field === key),
        ],
        [
          "Apply as filter",
          () => applyFieldCondition(expr, false),
          !expr || busy || displayedKeys(config, luaFields).has(key),
        ],
        [
          "Add to existing filter (AND)",
          () => applyFieldCondition(expr, true),
          !expr || busy || displayedKeys(config, luaFields).has(key),
        ],
        [
          "Save as named filter…",
          () =>
            openSettings("filters", (c) =>
              c.filters.push({
                id: uniqueFieldId(c.filters, key),
                expr,
                description: key + " = " + detailValue(v),
              })
            ),
          !expr || busy,
        ],
        [
          "Create color highlighting…",
          () =>
            openSettings("colors", (c) =>
              c.profiles
                .find((p) => p.id === c.active)
                .rules.unshift({
                  name: key + " = " + detailValue(v),
                  expr,
                  color: "#ffe5a7",
                  textColor: complementary("#ffe5a7"),
                  enabled: true,
                })
            ),
          !expr || busy,
        ],
        [
          "Create virtual field…",
          () =>
            openSettings("virtual", (c) =>
              c.virtuals.push({
                id: uniqueFieldId(c.virtuals, key),
                expr: key,
                description: "Calculated from " + key,
              })
            ),
          !known || !numeric || busy,
        ],
        ["Plot as chart", () => plotField(key), !known || !numeric || busy],
        [
          "Add to dashboard…",
          () =>
            openSettings("dashboard", (c) =>
              c.profiles
                .find((p) => p.id === c.active)
                .dashboard.push({
                  field: key,
                  label: key,
                  unit: "",
                  low: "",
                  high: "",
                  mode: "line",
                })
            ),
          !known || !numeric || busy,
        ],
        [
          "Add to signal timeline…",
          () =>
            openSettings("timeline", (c) => {
              const p = c.profiles.find((p) => p.id === c.active);
              (p.timeline ??= []).push(tlDef(key, typeof v === "boolean" ? "digital" : "line"));
            }),
          !known || !(numeric || typeof v === "boolean") || busy,
        ],
        ["", null],
        ["Copy key", () => copyField(key)],
        ["Copy value", () => copyField(detailValue(v))],
        ["Copy key = value", () => copyField(key + " = " + detailValue(v))],
      ],
      key + " = " + detailValue(v)
    );
  },
  true
);
for (const b of document.querySelectorAll(".settingsTabs button")) {
  b.onclick = () => {
    flushSettingsGrid();
    settingsTab = b.dataset.tab;
    renderSettings();
  };
}
$("cancelSettings").onclick = () => $("settingsDialog").close();
$("settingsDialog").onclose = () => {
  if ($("settingsDialog").open) {
    return;
  }
  disposeSettingsGrid();
  draft = null;
  draftRuntimeTrust = null;
};
$("saveSettings").onclick = async () => {
  try {
    flushSettingsGrid();
    draft.knownLua = {
      ...draft.knownLua,
      ...config.knownLua,
      ...Object.fromEntries(luaFields),
    };
    validateConfig(draft, luaFields);
    const changed = Object.keys(ANALYSIS_OPTIONS).some(
        (k) => analysisActive(config.analysis, k) !== analysisActive(draft.analysis, k)
      ),
      routeChanged = JSON.stringify(config.decodeAs ?? []) !== JSON.stringify(draft.decodeAs ?? []);
    const trustChanged = JSON.stringify(runtimeTrust) !== JSON.stringify(draftRuntimeTrust);
    if (trustChanged && !pluginChangeAllowed()) {
      throw Error("Stop live reception before changing runtime trust.");
    }
    const routeRefresh =
      routeChanged || (settingsTab === "decodeAs" && !!draft.decodeAs?.length && !!captures.length);
    if (routeRefresh && (busy || liveSocket || liveLoading || livePending())) {
      throw Error("Stop live reception before changing Decode As.");
    }
    if (trustChanged) {
      localStorage.setItem(runtimeTrustKey, JSON.stringify(draftRuntimeTrust));
      runtimeTrust = { ...draftRuntimeTrust };
      if (runtimeTrust.js === "no") {
        for (const p of plugins) {
          if (p.kind === "js") {
            p.enabled = false;
          }
        }
      }
      if (runtimeTrust.wasmoon === "no" && $("luaEngine").value === "wasm") {
        for (const p of plugins) {
          if (p.kind === "lua") {
            p.enabled = false;
          }
        }
        $("luaEngine").value = committedLuaEngine = "ir";
      }
      savePlugins();
    }
    config = copyConfig(draft);
    setDecodeAs(config.decodeAs ?? []);
    virtualDirty = true;
    persist();
    refreshRegistry();
    refreshSelectors();
    syncColumns();
    $("filter").value = profile().query;
    $("settingsDialog").close();
    if (trustChanged) {
      await reloadPlugins();
    }
    if (routeRefresh && captures.length) {
      setBusy(true);
      try {
        await reDecodeAsLoaded();
      } catch (e) {
        status("Decode As refresh failed: " + e.message);
        alert("Decode As refresh failed: " + e.message);
      } finally {
        setBusy(false);
      }
      return;
    }
    if (changed && packets.length) {
      setBusy(true);
      try {
        resetUnified();
        resetIPAnalysis();
        if (analysisOn("ip")) {
          await indexIPReassembly(0);
        }
        await indexUnified();
        await applyFilter(false);
        if (selected) {
          selectPacket(selected);
        }
      } catch (e) {
        status("Analysis refresh failed: " + e.message);
        alert("Analysis refresh failed: " + e.message);
      } finally {
        setBusy(false);
      }
    }
    await applyFilter(true, false);
  } catch (e) {
    $("settingsError").textContent = e.message;
  }
};
$("exportSettings").onclick = () => {
  try {
    flushSettingsGrid();
    const exported = {
      ...draft,
      knownLua: {
        ...draft.knownLua,
        ...config.knownLua,
        ...Object.fromEntries(luaFields),
      },
    };
    validateConfig(exported, luaFields);
    download("packetexplorer-settings.json", JSON.stringify(exported, null, 2), "application/json");
  } catch (e) {
    $("settingsError").textContent = e.message;
  }
};
$("importSettings").onclick = () => $("settingsInput").click();
$("settingsInput").onchange = async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file || !draft) {
    return;
  }
  try {
    const c = migrateConfig(JSON.parse(await file.text()));
    validateConfig(c, luaFields);
    draft = copyConfig(c);
    renderSettings();
    $("settingsError").textContent = "Import validated. Save to apply configuration.";
  } catch (err) {
    $("settingsError").textContent = "Import: " + err.message;
  }
};

const pluginKey = "PacketScope.plugins.v1";
let plugins = [],
  luaCompileIssues = new Map(),
  luaActiveFiles = new Set(),
  xmlProject = { telegrams: new Map(), catalog: new Map() },
  pluginWarning = "";
try {
  const p = JSON.parse(localStorage.getItem(pluginKey) || "[]");
  if (Array.isArray(p)) {
    const restored = p.filter(
      (x) =>
        x &&
        ["lua", "xml", "js"].includes(x.kind) &&
        typeof x.code === "string" &&
        typeof x.name === "string" &&
        typeof x.id === "string"
    );
    validatePluginLimits(restored);
    plugins = restored;
    if (!psRuntimeAllowed("js")) {
      for (const x of plugins) {
        if (x.kind === "js") {
          x.enabled = false;
        }
      }
    }
  }
} catch (e) {
  plugins = [];
  pluginWarning = e.message;
}
let dissectorProfile = psDissectorProfile(),
  jsProject = psJsProject([], dissectorProfile, "JavaScript / Main", pluginPrintLog),
  jsIndexed = new Set();
psReplayBudgetApply(Object.values(psReplayResources()), replayBudgetMiB);
// RC38: bounded background jobs, ordered commit in the caller.
function psBackgroundPool(code, n) {
  const url = URL.createObjectURL(new Blob([code], { type: "text/javascript" })),
    slots = [],
    queue = [];
  let closed = false;
  const finish = (slot, error, value) => {
    const job = slot.job;
    if (!job) {
      if (error && !slot.dead) {
        slot.dead = true;
        slot.w.terminate();
        pump();
      }
      return;
    }
    clearTimeout(slot.timer);
    slot.job = null;
    if (error) {
      slot.dead = true;
      slot.w.terminate();
      job.reject(error);
    } else {
      job.resolve(value);
    }
    pump();
  };
  function pump() {
    if (closed) {
      return;
    }
    for (const slot of slots) {
      if (slot.dead || slot.job || !queue.length) {
        continue;
      }
      const job = (slot.job = queue.shift());
      slot.timer = setTimeout(() => finish(slot, Error("Background worker timeout")), 60000);
      try {
        slot.w.postMessage(job.data, job.transfer);
      } catch (e) {
        finish(slot, e);
      }
    }
    if (slots.every((x) => x.dead)) {
      while (queue.length) {
        queue.shift().reject(Error("No background worker available"));
      }
    }
  }
  try {
    for (let i = 0; i < n; i++) {
      const w = new Worker(url),
        slot = { w, job: null, dead: false };
      slots.push(slot);
      w.onmessage = (e) =>
        e.data.error ? finish(slot, Error(e.data.error)) : finish(slot, null, e.data);
      w.onerror = (e) => finish(slot, Error(e.message || "Background worker failed"));
      w.onmessageerror = () => finish(slot, Error("Background worker transfer failed"));
    }
  } catch (e) {
    for (const x of slots) {
      x.w.terminate();
    }
    throw e;
  } finally {
    URL.revokeObjectURL(url);
  }
  return {
    run(data, transfer = []) {
      return new Promise((resolve, reject) => {
        if (closed) {
          reject(Error("Background pool closed"));
          return;
        }
        queue.push({ data, transfer, resolve, reject });
        pump();
      });
    },
    close() {
      closed = true;
      for (const x of slots) {
        clearTimeout(x.timer);
        x.w.terminate();
        if (x.job) {
          x.job.reject(Error("Background pool closed"));
        }
        x.job = null;
      }
      while (queue.length) {
        queue.shift().reject(Error("Background pool closed"));
      }
    },
  };
}
function psBackgroundCount() {
  return (
    decodeSettings.workers || Math.max(2, Math.min(4, (navigator.hardwareConcurrency || 4) - 1))
  );
}
async function reindexJsWorkers(from) {
  const n = psBackgroundCount(),
    stats = { workers: 0, batches: 0, packets: 0, errors: 0, ms: 0 },
    t0 = performance.now();
  perfStats.jsReindex = stats;
  const plan = psJsWorkerPlan(
    jsProject,
    plugins.filter((p) => p.kind === "js" && p.enabled),
    dissectorProfile.enabled
  );
  if (n < 2 || !plan.entries.length || packets.length - from < 1024) {
    return false;
  }
  const source =
    $("core").textContent +
    "\n" +
    $("jsDissectorCore").textContent +
    "\nconst plan=" +
    JSON.stringify(plan) +
    ";\n" +
    `onmessage=async e=>{try{const {file,begin,end,items,times,addresses}=e.data,buf=await file.slice(begin,end).arrayBuffer(),plugin=psJsWorkerDecoder(plan,buf),fields=new ColumnStore(),transfer=[],m={};for(let k=0,j=0;k<items.length;k+=8,j++){m.frame=items[k+1];m.ts=Number.isNaN(times[j])?null:times[j];plugin.decode(fields,items[k],m,items[k+2],items[k+3],addresses[items[k+4]],addresses[items[k+5]],items[k+6],items[k+7])}postMessage({fields:exportColumns(fields,transfer),count:plugin.count,profile:plugin.takeProfile()},transfer)}catch(e){postMessage({error:String(e.message||e)})}}`;
  let pool;
  try {
    pool = psBackgroundPool(source, n);
    stats.workers = n;
  } catch (e) {
    stats.warning = e.message;
    return false;
  }
  function* batches() {
    let b = null;
    const limit = 16384;
    for (let i = from; i < packets.length; i++) {
      const p = packets[i],
        r = p.f.udp && psJsRoute(jsProject, "udp", p.sp, p.dp);
      if (!r?.workerSafe || ipFragmentMeta(p)) {
        continue;
      }
      const off = p.off + p.payload,
        len = Math.max(0, p.payloadEnd - p.payload),
        end = off + len;
      if (
        b &&
        (b.fileId !== p.file ||
          off < b.begin ||
          end - b.begin > 8 * 1024 * 1024 ||
          i - b.start >= limit)
      ) {
        yield b;
        b = null;
      }
      if (!b) {
        b = {
          fileId: p.file,
          start: i,
          begin: off,
          end,
          items: new Uint32Array(limit * 8),
          times: new Float64Array(limit),
          addresses: [],
          dict: new Map(),
          count: 0,
          last: 0,
        };
      }
      b.end = Math.max(b.end, end);
      const address = (a) => {
        let k = b.dict.get(a);
        if (k === undefined) {
          k = b.addresses.length;
          b.addresses.push(a);
          b.dict.set(a, k);
        }
        return k;
      };
      const k = b.count * 8;
      b.items[k] = b.last = i - b.start;
      b.items[k + 1] = p.id;
      b.items[k + 2] = p.sp;
      b.items[k + 3] = p.dp;
      b.items[k + 4] = address(p.src);
      b.items[k + 5] = address(p.dst);
      b.items[k + 6] = off - b.begin;
      b.items[k + 7] = len;
      b.times[b.count++] = p.ts ?? NaN;
    }
    if (b) {
      yield b;
    }
  }
  const queue = [];
  const iter = batches();
  const schedule = () => {
    const x = iter.next();
    if (x.done) {
      return;
    }
    const b = x.value,
      items = b.items.subarray(0, b.count * 8),
      times = b.times.subarray(0, b.count);
    delete b.items;
    delete b.times;
    delete b.dict;
    queue.push({
      b,
      job: pool
        .run(
          {
            file: captureBlob(captures[b.fileId]),
            begin: b.begin,
            end: b.end,
            items,
            times,
            addresses: b.addresses,
          },
          [items.buffer, times.buffer]
        )
        .then(
          (value) => ({ value }),
          (error) => ({ error })
        ),
    });
  };
  try {
    let last = performance.now();
    for (let i = 0; i < n; i++) {
      schedule();
    }
    while (queue.length) {
      const { b, job } = queue.shift(),
        r = await job;
      if (r.error) {
        stats.errors += b.count;
        stats.warning = r.error.message;
        for (let i = b.start; i <= b.start + b.last; i++) {
          const p = packets[i],
            route = p.f.udp && psJsRoute(jsProject, "udp", p.sp, p.dp);
          if (!route?.workerSafe || ipFragmentMeta(p)) {
            continue;
          }
          fieldSet(p.f, route.prefix + ".status", "error");
          fieldSet(p.f, route.prefix + ".error", "Decode worker failed: " + r.error.message);
        }
      } else {
        const blocks = importColumns(r.value.fields);
        appendColumnBlocks(packetStores.fields, blocks, b.start, b.last + 1);
        stats.batches++;
        stats.packets += r.value.count;
        if (dissectorProfile.enabled) {
          psProfileMerge(dissectorProfile, r.value.profile);
        }
      }
      schedule();
      if (performance.now() - last > 25) {
        await tick();
        last = performance.now();
      }
    }
    return true;
  } finally {
    pool.close();
    stats.ms = performance.now() - t0;
  }
}
async function activateJs() {
  if (typeof psScopeJsonCache !== "undefined") {
    psScopeJsonCache.clear();
  }
  const hadComments = jsIndexed.has("frame.plugin_comment.js"),
    hadExpert = jsIndexed.has("expert.plugin.raw.js");
  for (const k of jsIndexed) {
    packetStores.fields.columns.get(k)?.reset();
  }
  jsIndexed.clear();
  if (hadComments || hadExpert) {
    for (const p of packets) {
      if (hadComments && p.f["frame.plugin_comment"]) {
        psRefreshPluginComment(p.f);
      }
      if (hadExpert && p.f["expert.plugin"]) {
        psRefreshExpert(p.f);
      }
    }
  }
  jsProject = psJsProject(
    plugins.filter((p) => p.kind === "js" && p.enabled && psRuntimeAllowed("js")),
    dissectorProfile,
    "JavaScript / Main",
    pluginPrintLog
  );
  if (typeof replayBudgetMiB !== "undefined") {
    psReplayBudgetApply(Object.values(psReplayResources()), replayBudgetMiB);
  }
  for (const [k, v] of jsProject.catalog) {
    config.knownLua[k] = v;
  }
  await indexJs();
}
async function indexJs(from = 0, skipWorkerResults = false) {
  if (!jsProject.active.size) {
    return;
  }
  virtualDirty = true;
  invalidatePostings();
  invalidatePluginDebug();
  let last = performance.now(),
    target;
  const put = (k, v) => fieldSet(target.f, k, v);
  for (const k of jsProject.catalog.keys()) {
    jsIndexed.add(k);
  }
  if ([...jsProject.active.values()].some((r) => r.sdus)) {
    jsIndexed.add(PS_SDU_JS);
  }
  if ([...jsProject.active.values()].some((r) => r.expert)) {
    jsIndexed.add("expert.plugin.raw.js");
  }
  if (!skipWorkerResults) {
    skipWorkerResults = await reindexJsWorkers(from);
  }
  for (let i = from; i < packets.length; i++) {
    const p = packets[i],
      pr = p.f.udp ? "udp" : p.f.tcp ? "tcp" : null,
      r = pr && psJsRoute(jsProject, pr, p.sp, p.dp);
    if (r && !(skipWorkerResults && r.workerSafe && p.f[r.prefix + ".status"] !== undefined)) {
      target = p;
      if (r.framing) {
        put(
          r.prefix + ".status",
          p.payloadEnd > p.payload
            ? r.fragment
              ? "awaiting_message"
              : "awaiting_pdu"
            : "no_payload"
        );
      } else if (ipFragmentMeta(p)) {
        put(r.prefix + ".status", "awaiting_datagram");
      } else {
        try {
          const c = captures[p.file],
            off = p.off + p.payload,
            len = Math.max(0, p.payloadEnd - p.payload),
            d = c.buf
              ? new DataView(c.buf, off, len)
              : c.reader.cached(off, len) || (await c.reader.data(off, len));
          r.run(d, p, "packet", put);
        } catch (e) {
          put(r.prefix + ".status", "error");
          put(r.prefix + ".error", psPluginErrorText(e, "Packet indexing", r.file));
        }
      }
    }
    if (p.f["frame.plugin_comment.js"]) {
      psRefreshPluginComment(p.f);
    }
    if (p.f["expert.plugin.raw.js"]) {
      psRefreshExpert(p.f);
    }
    if ((i & 1023) === 1023 && performance.now() - last > 25) {
      await tick();
      last = performance.now();
    }
  }
}
function savePlugins() {
  try {
    if (plugins.length) {
      localStorage.setItem(pluginKey, JSON.stringify(plugins));
    } else {
      localStorage.removeItem(pluginKey);
    }
    return true;
  } catch (e) {
    $("luaStatus").textContent = "Plugins could not be saved: " + e.message;
    return false;
  }
}
let luaPortFilename = "converted.js";
function openLuaPort(code, name) {
  const result = psLuaToJs(
    code,
    name,
    plugins.filter((p) => p.kind === "lua" && (p.module || isLuaLibrary(p)) && p.name !== name)
  );
  luaPortFilename = String(name || "converted.lua").replace(/\.lua$/i, "") + ".js";
  $("luaPortSummary").textContent =
    (result.complete
      ? "Supported subset translated. Review and verify output before enabling."
      : result.issues.length +
        " unresolved issue(s). " +
        result.issues.map((x) => "Line " + x.line + ": " + x.message).join(" | ")) +
    (result.warnings?.length
      ? " " + result.warnings.length + " review note(s); see PORT NOTE comments."
      : "");
  $("luaPortCode").value = result.code;
  $("luaPortDialog").showModal();
}
$("luaPortClose").onclick = () => $("luaPortDialog").close();
$("luaPortEditor").onclick = () => openLuaPort($("luaCode").value, $("pluginName").value);
$("luaPortDownload").onclick = () =>
  download(luaPortFilename, $("luaPortCode").value, "text/javascript");
function renderPlugins() {
  renderDecoderRegistry();
  const host = $("pluginList");
  host.replaceChildren();
  if (!plugins.length) {
    host.append(node("p", { class: "muted", text: "No plugins installed." }));
  }
  for (const p of plugins) {
    if (
      !(p.name + " " + p.kind + " " + (p.enabled ? "enabled" : "disabled"))
        .toLowerCase()
        .includes(($("pluginSearch").value || "").toLowerCase())
    ) {
      continue;
    }
    const ch = node("input", { type: "checkbox", checked: !!p.enabled });
    ch.title = p.enabled ? "Enabled – disable" : "Disabled – enable";
    ch.setAttribute("aria-label", (p.enabled ? "Disable: " : "Enable: ") + p.name);
    ch.disabled = busy;
    ch.onchange = () => {
      if (
        ch.checked &&
        ((p.kind === "js" &&
          !psRuntimeConsent(
            "js",
            "Trust this JavaScript plugin? It runs with full page privileges, can read captures and settings, access the network, and freeze the UI."
          )) ||
          (p.kind === "lua" &&
            $("luaEngine").value === "wasm" &&
            !psRuntimeConsent(
              "wasmoon",
              "Trust this Wasmoon Lua plugin? Only use reviewed code; Wasmoon is not a hardened sandbox."
            )))
      ) {
        ch.checked = false;
        return;
      }
      return changePlugins(() => (p.enabled = ch.checked));
    };
    const del = button("Remove", () => {
      if (!confirm("Plugin " + p.name + " permanently remove?")) {
        return;
      }
      return changePlugins(() => {
        plugins = plugins.filter((x) => x.id !== p.id);
        if ($("pluginName").value === p.name) {
          $("luaCode").value = "";
          $("pluginName").value = "custom.lua";
          document.querySelector(".pluginEditor").open = false;
        }
      });
    });
    del.disabled = busy;
    del.classList.add("pluginRemove");
    host.append(
      node(
        "div",
        { class: "pluginRow" },
        ch,
        node(
          "div",
          { class: "pluginIdentity" },
          node("strong", { text: p.name }),
          node("span", {
            class: "pluginStatus",
            text:
              p.kind.toUpperCase() +
              (p.kind === "lua" ? (p.module ? " · Module" : " · Entry") : "") +
              " · " +
              (p.enabled
                ? p.kind === "lua"
                  ? luaCompileIssues.has(p.name)
                    ? "ERROR: " + luaCompileIssues.get(p.name)
                    : ($("luaEngine").value === "ir" ? luaActiveFiles : wasmoonActiveFiles).has(
                          p.name
                        )
                      ? "Active"
                      : p.module
                        ? "Enabled (module not loaded)"
                        : "Enabled (not running)"
                  : p.kind === "js" && jsProject.issues.has(p.name)
                    ? "ERROR: " + jsProject.issues.get(p.name)
                    : "Enabled"
                : "Disabled"),
          })
        ),
        node("span", {
          class: "pluginSize",
          text: fmt(p.code.length) + " chars",
          title: fmt(p.code.length) + " characters",
        }),
        node(
          "div",
          { class: "pluginActions" },
          ...(p.kind === "lua"
            ? [
                button(p.module ? "Module" : "Entry", () =>
                  changePlugins(() => (p.module = !p.module))
                ),
              ]
            : []),
          ...(p.kind === "lua"
            ? p.module
              ? [
                  button("Migration …", () => {
                    alert(
                      "Lua libraries are included automatically when you convert an entry that requires them. Use Convert to JS on the entry plugin, not on this library."
                    );
                  }),
                ]
              : [button("Convert to JS …", () => openLuaPort(p.code, p.name))]
            : []),
          pluginAction("pluginSource", "Source", () => openPluginEditor(p.id)),
          del
        )
      )
    );
  }
}

function psEditorLocation(message, defaultFile, files) {
  const text = String(message ?? "");
  let best = null;
  for (const file of [...new Set([defaultFile, ...files].filter(Boolean))].sort(
    (a, b) => b.length - a.length
  )) {
    for (const label of [file + '\":', file + "':", file + ":", file + '"]:']) {
      let at = -1;
      while ((at = text.indexOf(label, at + 1)) >= 0) {
        const prev = text[at - 1];
        if (prev && (/[\w./-]/.test(prev) || prev === "\\")) {
          continue;
        }
        const m = /^(\d+)(?::(\d+))?(?=[:\s\]·,)]|$)/.exec(text.slice(at + label.length));
        if (m && Number(m[1]) > 0 && (!best || at < best.at)) {
          best = {
            file,
            line: Number(m[1]),
            column: m[2] ? Number(m[2]) : null,
            at,
          };
        }
      }
    }
  }
  if (!best && defaultFile) {
    const m = /\b(?:line|ln)\s+(\d+)(?:\s*[,;:]?\s*(?:column|col)\s+(\d+))?/i.exec(text);
    if (m && Number(m[1]) > 0) {
      best = {
        file: defaultFile,
        line: Number(m[1]),
        column: m[2] ? Number(m[2]) : null,
      };
    }
  }
  return best
    ? { file: best.file, line: best.line, column: best.column }
    : { file: defaultFile || "", line: null, column: null };
}
function psEditorLineStarts(code) {
  const starts = [0];
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}
function psEditorPosition(starts, offset) {
  let lo = 0,
    hi = starts.length;
  while (lo + 1 < hi) {
    const m = (lo + hi) >> 1;
    if (starts[m] <= offset) {
      lo = m;
    } else {
      hi = m;
    }
  }
  return { line: lo + 1, column: offset - starts[lo] + 1 };
}
function psEditorTarget(code, starts, line, column) {
  if (!Number.isSafeInteger(line) || line < 1 || line > starts.length) {
    return null;
  }
  const start = starts[line - 1],
    end = line < starts.length ? starts[line] - 1 : code.length;
  const caret = column == null ? start : Math.min(end, start + Math.max(0, column - 1));
  return { start: caret, end: column == null ? end : Math.min(end, caret + 1) };
}

let pluginEditorState = null;
function pluginEditorDraft() {
  return {
    name: $("pluginEditorName").value.trim(),
    code: $("pluginEditorCode").value,
    enabled: $("pluginEditorEnabled").checked,
  };
}
function pluginEditorIsDirty() {
  const s = pluginEditorState;
  if (!s) {
    return false;
  }
  const d = pluginEditorDraft();
  return d.name !== s.saved.name || d.code !== s.saved.code || d.enabled !== s.saved.enabled;
}
function pluginEditorUpdate() {
  const s = pluginEditorState;
  if (!s) {
    return;
  }
  const code = $("pluginEditorCode"),
    pos = psEditorPosition(s.starts, code.selectionStart ?? 0);
  $("pluginEditorPosition").textContent =
    "Ln " + pos.line + ", Col " + pos.column + " · " + s.starts.length + " lines";
  $("pluginEditorDirty").textContent = pluginEditorIsDirty() ? "Unsaved changes" : "Saved";
  $("pluginEditorLine").max = s.starts.length;
  pluginEditorGutter();
}
function pluginEditorGutter() {
  const s = pluginEditorState;
  if (!s) {
    return;
  }
  const code = $("pluginEditorCode"),
    g = $("pluginEditorGutter"),
    top = code.scrollTop,
    first = Math.max(0, Math.floor((top - 10) / 20)),
    last = Math.min(s.starts.length, Math.ceil((top + code.clientHeight) / 20) + 2),
    pos = psEditorPosition(s.starts, code.selectionStart ?? 0).line,
    rows = [];
  for (let i = first; i < last; i++) {
    const item = node("div", {
      text: String(i + 1),
      class: i + 1 === pos ? "editorCurrentLine" : "",
    });
    item.style.top = 10 + i * 20 - top + "px";
    rows.push(item);
  }
  g.replaceChildren(...rows);
}
function pluginEditorGoto(line, column = null) {
  const s = pluginEditorState,
    code = $("pluginEditorCode");
  if (!s) {
    return false;
  }
  const target = psEditorTarget(code.value, s.starts, Number(line), column);
  if (!target) {
    $("pluginEditorMessage").textContent = "Line is unavailable in this source.";
    return false;
  }
  code.focus({ preventScroll: true });
  code.setSelectionRange(target.start, target.end);
  code.scrollTop = Math.max(0, 10 + (line - 1) * 20 - Math.max(0, code.clientHeight / 2 - 10));
  if (column != null) {
    const ch = code.value.slice(s.starts[line - 1], target.start).replace(/\t/g, "    ").length;
    code.scrollLeft = Math.max(0, ch * 8 - code.clientWidth / 2);
  } else {
    code.scrollLeft = 0;
  }
  $("pluginEditorLine").value = line;
  pluginEditorUpdate();
  return true;
}
function pluginEditorIssue(message, file, level = "Error", extra = {}) {
  return {
    level,
    message: String(message),
    ...psEditorLocation(
      message,
      file,
      plugins.map((p) => p.name)
    ),
    ...extra,
  };
}
function pluginEditorOutput(rows) {
  const s = pluginEditorState;
  if (!s) {
    return;
  }
  s.rows = rows;
  const host = $("pluginEditorOutputRows");
  host.replaceChildren();
  let errors = 0,
    warnings = 0;
  for (const d of rows) {
    if (d.level === "Error") {
      errors++;
    }
    if (d.level === "Warning") {
      warnings++;
    }
    const line = d.line ? String(d.line) + (d.column ? ":" + d.column : "") : "—",
      tr = node("tr", {});
    tr.dataset.level = d.level;
    for (const value of [d.level, d.file || "—", line, d.message]) {
      tr.append(node("td", { text: value }));
    }
    if (
      d.line &&
      d.file &&
      (d.file === pluginEditorDraft().name || plugins.some((p) => p.name === d.file))
    ) {
      tr.dataset.jump = "true";
      tr.tabIndex = 0;
      tr.title = "Double-click or Enter to go to source";
      tr.ondblclick = () => pluginEditorJump(d);
      tr.onkeydown = (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          pluginEditorJump(d);
        }
      };
    }
    host.append(tr);
  }
  $("pluginEditorEmpty").hidden = rows.length > 0;
  $("pluginEditorOutputCount").textContent =
    errors +
    " errors · " +
    warnings +
    " warnings" +
    (rows.some((d) => d.line) ? " · Double-click to go to source" : "");
}
function pluginEditorJump(d) {
  if (!d.line) {
    return;
  }
  if (d.file !== pluginEditorDraft().name) {
    const next =
      plugins.find((p) => p.name === d.file && p.kind === pluginEditorState?.kind) ??
      plugins.find((p) => p.name === d.file);
    if (!next) {
      $("pluginEditorMessage").textContent = "Source file not installed: " + d.file;
      return;
    }
    if (!pluginEditorCanClose()) {
      return;
    }
    openPluginEditor(next.id);
  }
  pluginEditorGoto(d.line, d.column);
}
function pluginEditorCanClose() {
  return (
    !pluginEditorState ||
    (!pluginEditorState.working &&
      (!pluginEditorIsDirty() || confirm("Discard unsaved source changes?")))
  );
}
function pluginEditorControls() {
  const s = pluginEditorState;
  if (!s) {
    return;
  }
  for (const id of [
    "pluginEditorCheck",
    "pluginEditorApply",
    "pluginEditorRefresh",
    "pluginEditorClose",
    "pluginEditorConvert",
    "pluginEditorDownload",
  ]) {
    $(id).disabled = !!s.working;
  }
  $("pluginEditorName").readOnly = !!s.id || s.working;
  $("pluginEditorEnabled").disabled = !!s.working;
  $("pluginEditorCode").readOnly = !!s.working;
}
function pluginEditorLuaWarnings(code, file, ast = null) {
  try {
    return psLuaImplicitGlobals(ast ?? psLuaParse(code, file), file).warnings.map((w) =>
      pluginEditorIssue(w.message, file, "Warning", {
        line: w.line,
        column: null,
      })
    );
  } catch {
    return [];
  }
}
function pluginEditorKnownDiagnostics(p) {
  const rows = [],
    seen = new Set(),
    add = (message, file, level = "Error") => {
      if (message && !seen.has(message)) {
        seen.add(message);
        rows.push(pluginEditorIssue(message, file, level));
      }
    };
  if (p.kind === "js") {
    add(jsProject.issues.get(p.name), p.name);
  } else if (p.kind === "lua") {
    rows.push(...pluginEditorLuaWarnings(p.code, p.name));
    add(luaCompileIssues.get(p.name), p.name);
    for (const [file, message] of luaCompileIssues) {
      if (
        file !== p.name &&
        psEditorLocation(message, file, [p.name, ...plugins.map((x) => x.name)]).file === p.name
      ) {
        add(message, file);
      }
    }
    for (const line of $("luaDiagnostics").textContent.split("\n").filter(Boolean)) {
      const d = psEditorLocation(
        line,
        "",
        plugins.map((x) => x.name)
      );
      if (
        d.file === p.name ||
        (!d.file && p.enabled && plugins.filter((x) => x.kind === "lua" && x.enabled).length === 1)
      ) {
        add(line, p.name, d.line ? "Error" : "Warning");
      }
    }
  }
  return rows;
}
function openPluginEditor(id) {
  const p = id ? plugins.find((x) => x.id === id) : null;
  if (id && !p) {
    return;
  }
  if (pluginEditorState?.working) {
    return;
  }
  const s = (pluginEditorState = {
    id: p?.id ?? null,
    kind: p?.kind ?? "lua",
    module: !!p?.module,
    saved: {
      name: p?.name ?? "custom.lua",
      code: (p?.code ?? "").replace(/\r\n?/g, "\n"),
      enabled: !!p?.enabled,
    },
    working: false,
    starts: [0],
    rows: [],
  });
  $("pluginEditorName").value = s.saved.name;
  $("pluginEditorCode").value = s.saved.code;
  $("pluginEditorEnabled").checked = s.saved.enabled;
  s.starts = psEditorLineStarts($("pluginEditorCode").value);
  $("pluginEditorEngine").textContent =
    s.kind === "lua"
      ? "Lua · " +
        ($("luaEngine").value === "ir" ? "Compiled IR" : "Wasmoon / WASM") +
        (s.module ? " · Module" : " · Entry")
      : s.kind === "js"
        ? "JavaScript · Dissector"
        : "XML · TRDP project";
  $("pluginEditorConvert").hidden = s.kind !== "lua" || s.module;
  $("pluginEditorMessage").textContent = p
    ? "Apply saves source and reloads active decoders."
    : "New plugin · disabled until explicitly enabled.";
  pluginEditorControls();
  pluginEditorOutput(p ? pluginEditorKnownDiagnostics(p) : []);
  const dialog = $("pluginEditorDialog");
  if (!dialog.open) {
    dialog.showModal();
  }
  const code = $("pluginEditorCode");
  code.focus({ preventScroll: true });
  code.setSelectionRange(0, 0);
  code.scrollTop = 0;
  code.scrollLeft = 0;
  pluginEditorUpdate();
}
function pluginEditorClose() {
  if (pluginEditorCanClose()) {
    $("pluginEditorDialog").close();
  }
}
function pluginEditorInput() {
  const s = pluginEditorState;
  if (!s) {
    return;
  }
  s.starts = psEditorLineStarts($("pluginEditorCode").value);
  if (s.rows.length) {
    pluginEditorOutput([]);
    $("pluginEditorMessage").textContent =
      "Source changed; check syntax or Apply to refresh diagnostics.";
  }
  pluginEditorUpdate();
}
// Native Function checks JS syntax without executing it. When syntax fails,
// a disposable worker gives a browser-native line/column. The unconditional
// throw precedes any source, so no user statements execute even on valid syntax.
function pluginEditorJsLocation(code) {
  return new Promise((resolve) => {
    let w,
      url,
      timer,
      settled = false;
    const done = (result) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      w?.terminate();
      if (url) {
        URL.revokeObjectURL(url);
      }
      resolve(result);
    };
    try {
      const prefix =
        '"use strict";\nthrow "PacketExplorer syntax-only";\nvoid function(register,psPrint,psLog,psDebug){\n"use strict";\n';
      url = URL.createObjectURL(new Blob([prefix, code, "\n};"], { type: "text/javascript" }));
      w = new Worker(url);
      w.onerror = (e) => {
        e.preventDefault();
        const n = Number(e.lineno) - 4,
          c = Number(e.colno);
        done(
          n >= 1 && n <= psEditorLineStarts(code).length
            ? { line: n, column: c > 0 ? c : null }
            : null
        );
      };
      timer = setTimeout(() => done(null), 1500);
    } catch {
      done(null);
    }
  });
}
async function pluginEditorValidate(d, s) {
  const rows = [];
  try {
    const suffix = s.kind === "lua" ? ".lua" : s.kind === "js" ? ".js" : ".xml";
    if (
      !d.name ||
      !d.name.toLowerCase().endsWith(suffix) ||
      d.name.length > 512 ||
      /[\x00-\x1f\x7f\\]/.test(d.name) ||
      d.name.split("/").some((x) => !x || x === "." || x === "..")
    ) {
      throw Error("Use a valid " + suffix + " filename.");
    }
    if (d.code.length > 2097152) {
      throw Error("Source limit: 2 Mi characters");
    }
    if (plugins.some((x) => x.id !== s.id && x.kind === s.kind && x.name === d.name)) {
      throw Error("A plugin with this name already exists.");
    }
    if (s.kind === "lua" && $("luaEngine").value === "ir") {
      const ast = psLuaParse(d.code, d.name);
      rows.push(...pluginEditorLuaWarnings(d.code, d.name, ast));
    } else if (s.kind === "js") {
      try {
        new Function("register", "psPrint", "psLog", "psDebug", '"use strict";\n' + d.code);
      } catch (e) {
        const loc = await pluginEditorJsLocation(d.code);
        rows.push(pluginEditorIssue(e.message, d.name, "Error", loc ?? {}));
      }
    } else if (s.kind === "xml") {
      compileXmlProjects([{ ...d, kind: "xml" }]);
    } else {
      rows.push(...pluginEditorLuaWarnings(d.code, d.name));
      rows.push(
        pluginEditorIssue(
          "Wasmoon syntax and registration are checked by the selected runtime when an enabled plugin is applied.",
          d.name,
          "Info"
        )
      );
    }
  } catch (e) {
    rows.push(pluginEditorIssue(e.message, d.name));
  }
  return rows;
}
async function pluginEditorCheck(apply = false) {
  const s = pluginEditorState;
  if (!s || s.working) {
    return;
  }
  if (apply && !pluginChangeAllowed()) {
    $("pluginEditorMessage").textContent =
      "Stop live reception or wait for processing to finish before applying.";
    return;
  }
  const d = pluginEditorDraft();
  s.working = true;
  pluginEditorControls();
  $("pluginEditorMessage").textContent = apply
    ? "Checking source before Apply …"
    : "Checking syntax …";
  let rows = [];
  try {
    rows = await pluginEditorValidate(d, s);
    if (pluginEditorState !== s) {
      return;
    }
    pluginEditorOutput(rows);
    if (rows.some((r) => r.level === "Error")) {
      $("pluginEditorMessage").textContent = "Source has errors. Nothing was saved.";
      return;
    }
    if (!apply) {
      $("pluginEditorMessage").textContent = rows.length
        ? "Check complete; see Output."
        : "Syntax check passed. Apply to save and register.";
      return;
    }
    if (
      d.enabled &&
      (s.kind === "js" || (s.kind === "lua" && $("luaEngine").value === "wasm")) &&
      (pluginEditorIsDirty() || !s.id) &&
      !psRuntimeConsent(
        s.kind === "js" ? "js" : "wasmoon",
        s.kind === "js"
          ? "Trust this JavaScript source? It runs with full page privileges, including capture and network access."
          : "Trust this Wasmoon Lua source? It is not a hardened sandbox."
      )
    ) {
      $("pluginEditorMessage").textContent = "Apply canceled; source not saved.";
      return;
    }
    if (!pluginChangeAllowed()) {
      $("pluginEditorMessage").textContent =
        "Stop live reception or wait for processing to finish before applying.";
      return;
    }
    const id = s.id ?? newId(),
      result = await changePlugins(() => {
        const existing = plugins.find((x) => x.id === id);
        if (existing) {
          existing.code = d.code;
          existing.enabled = d.enabled;
        } else {
          plugins.push({
            id,
            kind: s.kind,
            name: d.name,
            code: d.code,
            enabled: d.enabled,
            ...(s.kind === "lua" ? { module: s.module } : {}),
          });
        }
      });
    if (pluginEditorState !== s) {
      return;
    }
    if (!result?.saved) {
      pluginEditorOutput([
        ...rows,
        pluginEditorIssue(result?.error || "Plugin was not saved.", d.name),
      ]);
      $("pluginEditorMessage").textContent = "Apply failed; draft retained.";
      return;
    }
    s.id = id;
    s.saved = { ...d };
    const installed = plugins.find((x) => x.id === id);
    rows = pluginEditorKnownDiagnostics(installed ?? { ...d, kind: s.kind });
    if (result.error) {
      rows.push(pluginEditorIssue(result.error, d.name));
    }
    if (
      d.enabled &&
      s.kind === "lua" &&
      !rows.some((r) => r.level === "Error") &&
      !($("luaEngine").value === "ir" ? luaActiveFiles : wasmoonActiveFiles).has(d.name)
    ) {
      rows.push(
        pluginEditorIssue(
          s.module
            ? "Module saved, not currently loaded by an entry."
            : "Source saved but plugin is not active. Review runtime status.",
          d.name,
          s.module ? "Info" : "Warning"
        )
      );
    }
    if (!rows.length) {
      rows.push(
        pluginEditorIssue(
          d.enabled
            ? "Source saved and decoders reloaded."
            : "Source saved. Plugin remains disabled.",
          d.name,
          "Info"
        )
      );
    }
    pluginEditorOutput(rows);
    $("pluginEditorMessage").textContent = rows.some((r) => r.level === "Error")
      ? "Source saved; registration or reload reported errors. Correct them and Apply again."
      : d.enabled
        ? "Source saved. See Output for runtime status."
        : "Source saved; disabled.";
  } catch (e) {
    pluginEditorOutput([...rows, pluginEditorIssue(e.message, d.name)]);
    $("pluginEditorMessage").textContent = "Operation failed; see Output.";
  } finally {
    if (pluginEditorState === s) {
      s.working = false;
      pluginEditorControls();
      pluginEditorUpdate();
    }
  }
}
$("pluginEditorNew").onclick = () => openPluginEditor();
$("pluginEditorClose").onclick = pluginEditorClose;
$("pluginEditorDialog").addEventListener("cancel", (e) => {
  e.preventDefault();
  pluginEditorClose();
});
$("pluginEditorDialog").addEventListener("close", () => {
  pluginEditorState = null;
});
$("pluginEditorCode").addEventListener("input", pluginEditorInput);
$("pluginEditorCode").addEventListener("scroll", pluginEditorGutter);
for (const ev of ["click", "keyup", "select"]) {
  $("pluginEditorCode").addEventListener(ev, pluginEditorUpdate);
}
$("pluginEditorName").oninput = pluginEditorInput;
$("pluginEditorEnabled").onchange = pluginEditorUpdate;
$("pluginEditorGo").onclick = () => pluginEditorGoto(Number($("pluginEditorLine").value));
$("pluginEditorLine").onkeydown = (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    $("pluginEditorGo").click();
  }
};
$("pluginEditorCheck").onclick = () => pluginEditorCheck(false);
$("pluginEditorApply").onclick = () => pluginEditorCheck(true);
async function pluginEditorPacketDiagnostics(p) {
  const rows = [],
    seen = new Set(),
    routes = { udp: new Map(), tcp: new Map() },
    names = plugins.map((x) => x.name);
  if (p.kind === "lua" && luaIR) {
    for (const r of luaIR.routeInfo) {
      if (r.file === p.name) {
        routes[r.transport]?.set(r.port, r);
      }
    }
  }
  const solo = plugins.filter((x) => x.kind === "lua" && x.enabled && !x.module).length === 1,
    all = packets.length;
  let last = performance.now();
  const add = (err, frame) => {
    for (const text of [].concat(err ?? [])) {
      if (!text || seen.has(String(text)) || rows.length >= 20) {
        continue;
      }
      seen.add(String(text));
      const d = pluginEditorIssue(text, p.name);
      d.message = "Frame " + frame + " · " + d.message;
      rows.push(d);
    }
  };
  for (let i = 0; i < all && rows.length < 20; i++) {
    const q = packets[i],
      f = q.f,
      pr = f.udp ? "udp" : f.tcp ? "tcp" : null;
    if (!pr) {
      continue;
    }
    if (p.kind === "js") {
      const r = psJsRoute(jsProject, pr, q.sp, q.dp);
      if (r?.file === p.name) {
        const k = r.prefix + ".error";
        add(f[k] ?? f["pdu." + k] ?? f["reassembled." + k], q.id);
      }
    } else if (p.kind === "lua") {
      const err =
        q.luaError ?? f["pdu.reassembly.lua_error"] ?? f["reassembled.reassembly.lua_error"];
      if (err) {
        const loc = psEditorLocation(String(err), "", names),
          match = routes[pr].get(q.dp) || routes[pr].get(q.sp);
        if (
          loc.file === p.name ||
          match ||
          (!luaIR &&
            solo &&
            !p.module &&
            luaPorts[pr]?.some((port) => port === q.sp || port === q.dp))
        ) {
          add(err, q.id);
        }
      }
    }
    if ((i & 4095) === 4095 && performance.now() - last > 20) {
      await tick();
      last = performance.now();
      if (packets.length !== all) {
        break;
      }
    }
  }
  return rows;
}
$("pluginEditorRefresh").onclick = async () => {
  const s = pluginEditorState;
  if (!s || s.working) {
    return;
  }
  if (pluginEditorIsDirty()) {
    $("pluginEditorMessage").textContent = "Check syntax or Apply the draft first.";
    return;
  }
  const p = plugins.find((x) => x.id === s.id);
  if (busy || liveSocket || liveLoading || livePending()) {
    $("pluginEditorMessage").textContent =
      "Stop live reception or wait for processing to finish before scanning diagnostics.";
    return;
  }
  s.working = true;
  pluginEditorControls();
  $("pluginEditorMessage").textContent = "Collecting registration and packet diagnostics …";
  try {
    const rows = p ? pluginEditorKnownDiagnostics(p) : [];
    if (p?.enabled && p.kind !== "xml") {
      rows.push(...(await pluginEditorPacketDiagnostics(p)));
    }
    if (pluginEditorState === s) {
      pluginEditorOutput(rows);
      $("pluginEditorMessage").textContent =
        "Diagnostics refreshed (up to 20 distinct packet errors).";
    }
  } catch (e) {
    if (pluginEditorState === s) {
      pluginEditorOutput([pluginEditorIssue(e.message, p?.name ?? "")]);
    }
  } finally {
    if (pluginEditorState === s) {
      s.working = false;
      pluginEditorControls();
      pluginEditorUpdate();
    }
  }
};
$("pluginEditorDownload").onclick = () => {
  const d = pluginEditorDraft(),
    s = pluginEditorState;
  if (s) {
    download(
      d.name || "plugin." + s.kind,
      d.code,
      s.kind === "js" ? "text/javascript" : s.kind === "xml" ? "application/xml" : "text/plain"
    );
  }
};
$("pluginEditorConvert").onclick = () => {
  const s = pluginEditorState,
    d = pluginEditorDraft();
  if (s?.kind === "lua" && !s.module) {
    openLuaPort(d.code, d.name);
  }
};
$("pluginEditorDialog").addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
    e.preventDefault();
    pluginEditorCheck(true);
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "g") {
    e.preventDefault();
    $("pluginEditorLine").focus();
    $("pluginEditorLine").select();
  } else if (
    e.key === "Tab" &&
    e.target === $("pluginEditorCode") &&
    !e.shiftKey &&
    !e.ctrlKey &&
    !e.altKey &&
    !e.metaKey &&
    !e.target.readOnly
  ) {
    e.preventDefault();
    e.target.setRangeText("    ", e.target.selectionStart, e.target.selectionEnd, "end");
    pluginEditorInput();
  }
});
if (typeof ResizeObserver === "function") {
  new ResizeObserver(() => pluginEditorGutter()).observe($("pluginEditorCode"));
}

function pluginAction(cls, label, fn) {
  const b = button(label, fn);
  b.classList.add(cls);
  return b;
}
let xmlIndexedKeys = new Set();
async function indexXml(from = 0) {
  virtualDirty = true;
  if (from === 0) {
    for (const k of xmlIndexedKeys) {
      packetStores.fields.columns.get(k)?.reset();
    }
    xmlIndexedKeys.clear();
  }
  if (!xmlProject.telegrams.size) {
    return;
  }
  for (let i = from; i < packets.length; i++) {
    const p = packets[i];
    if (p.f.trdp && xmlProject.telegrams.size) {
      const { buf, packet } = await packetBuffer(captures[p.file], p);
      for (const x of decodeXmlData(xmlProject, packet, buf)) {
        fieldSet(p.f, x.key, x.v);
        xmlIndexedKeys.add(x.key);
      }
    }
    if (i % 10000 === 9999) {
      await tick();
    }
  }
}
function isLuaLibrary(p) {
  try {
    const ast = psLuaParse(p.code, p.name);
    if (
      ast.at(-1)?.[0] !== "return" ||
      ast
        .slice(0, -1)
        .some(
          (x) =>
            !["local", "localmulti", "localfn", "set"].includes(x[0]) &&
            !(
              x[0] === "exec" &&
              x[1]?.[0] === "call" &&
              x[1][1]?.[0] === "var" &&
              x[1][1][1] === "print"
            )
        )
    ) {
      return false;
    }
    const stack = [ast];
    while (stack.length) {
      const a = stack.pop();
      if (
        a[0] === "var" &&
        ["Proto", "ProtoField", "ProtoExpert", "DissectorTable", "set_plugin_info"].includes(a[1])
      ) {
        return false;
      }
      for (const x of a) {
        if (Array.isArray(x)) {
          stack.push(x);
        }
      }
    }
    return true;
  } catch {
    return false;
  }
}
// RC87 added standard native TCP desegmentation to Wasmoon. Only the
// PacketExplorer-specific framing callbacks remain unavailable there.
function usesWasmoonUnsupportedFraming(p) {
  return /\bpacketscope_(?:framing|fragment)\b/.test(p.code);
}
function pluginChangeAllowed() {
  if (busy) {
    return false;
  }
  if (liveSocket || liveLoading || livePending()) {
    status("Stop live reception before changing plugins or Lua engines.");
    return false;
  }
  return true;
}
let committedLuaEngine = "ir",
  committedLuaBudget = "32768";
async function reloadPlugins() {
  if (!pluginChangeAllowed()) {
    return;
  }
  if (!psRuntimeAllowed("wasmoon") && $("luaEngine").value === "wasm") {
    for (const p of plugins) {
      if (p.kind === "lua") {
        p.enabled = false;
      }
    }
    $("luaEngine").value = committedLuaEngine = "ir";
  }
  invalidatePluginDebug();
  luaCompileIssues.clear();
  luaActiveFiles.clear();
  $("luaDiagnostics").hidden = true;
  $("luaDiagnostics").textContent = "";
  setBusy(true);
  try {
    xmlProject = compileXmlProjects(plugins.filter((p) => p.enabled && p.kind === "xml"));
    for (const [k, v] of xmlProject.catalog) {
      config.knownLua[k] = v;
    }
    await indexXml();
    await activateJs();
    refreshRegistry();
    persist();
  } finally {
    setBusy(false);
  }
  const active = plugins.filter((p) => p.enabled && p.kind === "lua");
  if ($("luaEngine").value === "wasm") {
    setBusy(true);
    let ok;
    try {
      ok = await runWasmoonSelfTest();
    } finally {
      setBusy(false);
    }
    if (!ok) {
      await stopRuntime();
      const reason = $("wasmoonTestStatus").textContent;
      $("luaStatus").textContent = reason;
      showLuaDiagnostics(reason);
      renderPlugins();
      return;
    }
  }
  if (active.some((p) => !p.module)) {
    if ($("luaEngine").value === "ir") {
      await activateCompiled(active);
    } else if (active.some(usesWasmoonUnsupportedFraming)) {
      await stopRuntime();
      $("luaStatus").textContent =
        "Wasmoon supports native TCP desegmentation, but custom PacketExplorer framing/fragment callbacks require Compiled IR.";
      showLuaDiagnostics($("luaStatus").textContent);
    } else {
      await activateRuntime(active);
    }
  } else {
    await stopRuntime();
  }
  $("luaInspect").disabled = !luaIR;
  if (selected) {
    selectPacket(selected);
  }
  renderPlugins();
  if (!active.length) {
    $("luaStatus").textContent =
      "XML: " +
      xmlProject.telegrams.size +
      " ComIDs · " +
      xmlProject.catalog.size +
      " fields · no active Lua · JS: " +
      jsProject.active.size +
      " registered protocol(s), " +
      jsProject.issues.size +
      " rejected plugin(s)";
  }
}
function validateLuaFieldName(k) {
  if (
    (Object.hasOwn(BASE_FIELDS, k) && !TRDP_LUA_COMPAT.has(k)) ||
    ["js.", "filter.", "virtual.", "trdp.data.", "trdp.xml."].some((prefix) => k.startsWith(prefix))
  ) {
    throw Error("Reserved field: " + k);
  }
}
function validatePluginLimits(ps) {
  if (!Array.isArray(ps) || ps.length > 256) {
    throw Error("Plugin limit (256 installed files)");
  }
  let total = 0;
  for (const p of ps) {
    if (
      !p ||
      typeof p.code !== "string" ||
      p.code.length > 2097152 ||
      typeof p.name !== "string" ||
      !p.name ||
      p.name.length > 512
    ) {
      throw Error("Invalid or oversized plugin (2 Mi characters per file)");
    }
    total += p.code.length;
    if (total > 8388608) {
      throw Error("Installed plugin source limit (8 Mi characters)");
    }
  }
}
async function changePlugins(fn) {
  if (liveSocket || liveLoading || livePending()) {
    status("Stop live reception before changing plugins.");
    renderPlugins();
    return { saved: false, error: "Stop live reception first." };
  }
  if (busy) {
    renderPlugins();
    return { saved: false, error: "Application busy." };
  }
  const old = JSON.stringify(plugins);
  fn();
  try {
    validatePluginLimits(plugins);
    compileXmlProjects(plugins.filter((p) => p.enabled && p.kind === "xml"));
    if (!savePlugins()) {
      throw Error("LocalStorage full or blocked");
    }
  } catch (e) {
    plugins = JSON.parse(old);
    renderPlugins();
    $("luaStatus").textContent = e.message;
    return { saved: false, error: e.message };
  }
  try {
    await reloadPlugins();
    return { saved: true };
  } catch (e) {
    const error = psPluginErrorText(e, "Plugin reload");
    $("luaStatus").textContent = "Plugin error: " + error;
    return { saved: true, error };
  }
}
function luaFolderName(file) {
  const parts = String(file.webkitRelativePath || "").split("/");
  if (parts.length < 2 || parts.some((x) => !x || x === "." || x === ".." || x.includes("\\"))) {
    throw Error("Invalid Lua folder path");
  }
  const name = parts.slice(1).join("/");
  if (name.length > 512 || !name.toLowerCase().endsWith(".lua")) {
    throw Error("Invalid Lua file name");
  }
  return name;
}
async function importPlugins(files, kind, module = false, folder = false) {
  if (folder) {
    files = files.filter((f) => f.name.toLowerCase().endsWith(".lua"));
  }
  if (!files.length) {
    if (folder) {
      status("No Lua files in selected folder");
    }
    return;
  }
  if (
    files.length > 256 ||
    files.some((f) => f.size > 2097152) ||
    files.reduce((n, f) => n + f.size, 0) > 8388608
  ) {
    status("Plugin import exceeds file or aggregate size limit");
    return;
  }
  const added = [];
  for (const f of files) {
    let name;
    try {
      name = folder ? luaFolderName(f) : f.name;
    } catch (e) {
      status(e.message);
      return;
    }
    const code = await f.text();
    added.push({
      id: newId(),
      name,
      kind,
      code,
      enabled: kind === "xml",
      ...(kind === "lua" ? { module: module || isLuaLibrary({ name, code }) } : {}),
    });
  }
  if (new Set(added.map((p) => p.name)).size !== added.length) {
    status("Duplicate plugin path in import");
    return;
  }
  if (
    added.length &&
    added.some((p) => plugins.some((x) => x.kind === p.kind && x.name === p.name)) &&
    !confirm("Replace plugins with matching names?")
  ) {
    return;
  }
  await changePlugins(() => {
    for (const p of added) {
      plugins = plugins.filter((x) => x.kind !== p.kind || x.name !== p.name);
      plugins.push(p);
    }
  });
}
const activateRuntime = $("activateLua").onclick,
  stopRuntime = $("stopLua").onclick;
// Keep the normal single-compile path. Only isolate entries after a compile failure.
function compilePluginSet(active) {
  const validate = (entries) => {
    const ir = psLuaCompile(entries, {
      packetBudget: Number($("luaBudget").value),
      printLog: pluginPrintLog,
    });
    for (const k of Object.keys(ir.fields)) {
      if (
        (Object.hasOwn(BASE_FIELDS, k) && !TRDP_LUA_COMPAT.has(k)) ||
        k.startsWith("js.") ||
        k.startsWith("filter.") ||
        k.startsWith("virtual.") ||
        k.startsWith("trdp.data.") ||
        k.startsWith("trdp.xml.")
      ) {
        throw Error("Reserved field: " + k);
      }
    }
    return ir;
  };
  try {
    const ir = validate(active);
    luaActiveFiles = new Set(
      active
        .filter(
          (p) =>
            !p.module ||
            ir.loadedModules.includes(
              p.name
                .replace(/\/init\.lua$/i, "")
                .replace(/\.lua$/i, "")
                .replace(/\//g, ".")
            )
        )
        .map((p) => p.name)
    );
    return ir;
  } catch (first) {
    const modules = new Map(
      active
        .filter((p) => p.module)
        .map((p) => [
          p.name
            .replace(/\/init\.lua$/i, "")
            .replace(/\.lua$/i, "")
            .replace(/\//g, "."),
          p,
        ])
    );
    const dependencies = new Map();
    const closure = (p, set) => {
      if (set.has(p)) {
        return;
      }
      set.add(p);
      let req = dependencies.get(p);
      if (!req) {
        req = new Set();
        const walk = (a) => {
          if (!Array.isArray(a)) {
            return;
          }
          if (
            a[0] === "call" &&
            a[1]?.[0] === "var" &&
            a[1][1] === "require" &&
            a[2]?.[0]?.[0] === "lit"
          ) {
            req.add(a[2][0][1]);
          }
          for (const x of a) {
            if (Array.isArray(x)) {
              walk(x);
            }
          }
        };
        walk(psLuaParse(p.code, p.name));
        dependencies.set(p, req);
      }
      for (const name of req) {
        const m = modules.get(name);
        if (m) {
          closure(m, set);
        }
      }
    };
    let accepted = new Set(),
      ir = null;
    for (const entry of active.filter((p) => !p.module)) {
      try {
        const candidate = new Set(accepted);
        closure(entry, candidate);
        const next = validate([...candidate]);
        accepted = candidate;
        ir = next;
      } catch (e) {
        luaCompileIssues.set(entry.name, psPluginErrorText(e, "Lua compilation", entry.name));
      }
    }
    luaActiveFiles = new Set(
      [...accepted]
        .filter(
          (p) =>
            !p.module ||
            ir?.loadedModules.includes(
              p.name
                .replace(/\/init\.lua$/i, "")
                .replace(/\.lua$/i, "")
                .replace(/\//g, ".")
            )
        )
        .map((p) => p.name)
    );
    if (!ir) {
      throw first;
    }
    return ir;
  }
}
function decoderTable(host, headers, rows, renderCell = null) {
  if (!host) {
    return;
  }
  host.replaceChildren();
  if (!rows.length) {
    host.append(note("No registered routes or results."));
    return;
  }
  const table = node("table", {
      class: "settingTable",
      style: "width:100%;border-collapse:collapse;font-size:12px",
    }),
    head = node("tr");
  for (const h of headers) {
    head.append(node("th", { text: h, style: "text-align:left;padding:4px" }));
  }
  table.append(node("thead", {}, head));
  const tb = node("tbody");
  let i = 0;
  for (const row of rows) {
    const tr = node("tr");
    let j = 0;
    for (const v of row) {
      const cell = node("td", {
          text: String(v ?? "—"),
          style: "padding:4px;vertical-align:top;overflow-wrap:anywhere",
        }),
        custom = renderCell?.(i, j++);
      if (custom) {
        cell.replaceChildren(custom);
      }
      tr.append(cell);
    }
    tb.append(tr);
    i++;
  }
  table.append(tb);
  host.append(table);
}
function registeredDecoderRoutes() {
  const out = [];
  for (const r of decodeAsRules) {
    if (r.enabled) {
      out.push({
        kind: "Decode As",
        transport: r.transport,
        port: r.port,
        protocol: r.protocol,
        file: "Native",
        order: r.order,
      });
    }
  }
  if (luaIR) {
    for (const r of luaIR.routeInfo) {
      out.push({
        ...r,
        kind: "Lua IR",
        statelessReplay: !!luaIR.replay?.routes[r.transport]?.get(r.port)?.enabled,
        execution: r.fragment
          ? "Lua IR / UDP Message"
          : r.framing
            ? "Lua IR / TCP PDU"
            : luaIR.nativeInfo.find((n) => n.protocol === r.protocol)?.engine ||
              "Generic/optimized IR",
      });
    }
  } else if (worker) {
    for (const [transport, ports] of Object.entries(luaPorts)) {
      for (const port of ports) {
        out.push({
          kind: "Lua legacy",
          transport,
          port,
          protocol: "Unknown",
          file: "Aggregate",
          statelessReplay:
            transport === "udp" &&
            typeof wasmoonReplay !== "undefined" &&
            !!wasmoonReplay?.routes.udp.get(port)?.enabled,
        });
      }
    }
  }
  for (const [transport, routes] of Object.entries(jsProject.routes)) {
    for (const [port, r] of routes) {
      out.push({
        kind: "JavaScript",
        execution: r.fragment
          ? "JS / UDP Message"
          : r.framing
            ? "JS / TCP PDU"
            : r.workerSafe
              ? "JS / UDP Decode Worker eligible"
              : "Native JavaScript",
        transport: r.transport,
        port,
        protocol: r.id,
        file: r.file,
        statelessReplay: !!r.statelessReplay,
      });
    }
  }
  return out;
}
function renderDecoderRegistry() {
  const routes = registeredDecoderRoutes();
  decoderTable(
    $("pluginRegistration"),
    ["Plugin", "Role", "Status", "Registered routes", "Reason"],
    plugins
      .filter((p) => p.kind === "lua" || p.kind === "js")
      .map((p) => {
        if (p.kind === "js") {
          const rr = routes.filter((r) => r.kind === "JavaScript" && r.file === p.name),
            issue = jsProject.issues.get(p.name);
          return [
            p.name,
            "JavaScript",
            !p.enabled ? "Disabled" : issue ? "Rejected" : rr.length ? "Accepted" : "Not running",
            rr
              .map(
                (r) =>
                  r.transport.toUpperCase() +
                  " " +
                  r.port +
                  " (" +
                  r.protocol +
                  (r.statelessReplay ? ", stateless live replay" : "") +
                  ")"
              )
              .join(", ") || "—",
            issue || "—",
          ];
        }
        const rr = routes.filter((r) => r.kind === "Lua IR" && r.file === p.name);
        const issue = luaCompileIssues.get(p.name);
        const state = !p.enabled
          ? "Disabled"
          : issue
            ? "Rejected"
            : luaIR
              ? luaActiveFiles.has(p.name)
                ? "Accepted"
                : p.module
                  ? "Module not loaded"
                  : "Not running"
              : worker
                ? wasmoonActiveFiles.has(p.name)
                  ? "Accepted"
                  : p.module
                    ? "Module not loaded"
                    : "Not running"
                : "Not running";
        return [
          p.name,
          p.module ? "Module" : "Dissector",
          state,
          rr
            .map(
              (r) =>
                r.transport.toUpperCase() +
                " " +
                r.port +
                " (" +
                r.protocol +
                (r.statelessReplay ? ", stateless live replay" : "") +
                ")"
            )
            .join(", ") || "—",
          issue ||
            (state === "Accepted" && luaIR?.warnings?.some((w) => w.file === p.name)
              ? luaIR.warnings.filter((w) => w.file === p.name).length +
                " implicit global warning(s) · see Source"
              : null) ||
            (state === "Accepted" && !rr.length && !p.module
              ? luaIR
                ? "No TCP/UDP port registered"
                : "Wasmoon routes are aggregated"
              : "—"),
        ];
      })
  );
  decoderTable(
    $("pluginRoutes"),
    ["Engine", "Transport", "Port", "Protocol", "Plugin"],
    routes.map((r) => [
      r.execution || r.kind,
      r.transport.toUpperCase(),
      r.port,
      r.protocol,
      r.file,
    ])
  );
}
let pluginDebugReport = null;
function invalidatePluginDebug() {
  pluginDebugReport = null;
  if ($("pluginRouteStats")) {
    $("pluginRouteStats").replaceChildren(
      note("Results stale. Refresh diagnostics to count current packets.")
    );
  }
  if ($("pluginDebugExport")) {
    $("pluginDebugExport").disabled = true;
  }
  if ($("pluginDebugText")) {
    $("pluginDebugText").textContent = "Capture or plugin state changed. Refresh diagnostics.";
  }
}
function buildPluginDebug() {
  const ir = luaIR,
    report = {
      format: "packetscope.plugin-diagnostics",
      version: 2,
      app: "0.14.0",
      engine: $("luaEngine").value,
      engineStatus: $("luaStatus").textContent,
      scope:
        "All loaded frames; framed Lua/JS TCP and UDP message counts are completion-frame counts (not number of messages)",
      packetCount: packets.length,
      filter: $("filter").value,
      visiblePackets: view.length,
      plugins: [],
      legacy: null,
      luaReplayCache:
        ir?.replay?.stats() ??
        (typeof wasmoonReplay !== "undefined" ? wasmoonReplay?.stats() : null) ??
        null,
      routeOverlaps: [],
      routes: registeredDecoderRoutes().map((r) => ({
        ...r,
        matched: 0,
        decoded: 0,
        noFields: 0,
        errors: 0,
        rejected: 0,
        notIndexed: 0,
        other: 0,
        warnings: 0,
        firstReason: "",
        sampleFrame: null,
      })),
    };
  const grouped = new Map();
  for (const r of report.routes) {
    const key = r.transport + ":" + r.port,
      list = grouped.get(key) ?? [];
    list.push(r);
    grouped.set(key, list);
  }
  for (const [key, list] of grouped) {
    if (new Set(list.map((r) => r.kind)).size > 1) {
      report.routeOverlaps.push({
        route: key,
        decoders: list.map((r) => ({
          engine: r.kind,
          file: r.file,
          protocol: r.protocol,
        })),
        reason: "Multiple decoder engines registered; verify intended overlap and framing.",
      });
    }
  }
  const byName = new Map(),
    routeMaps = { udp: new Map(), tcp: new Map() };
  for (const p of plugins) {
    const x = {
      name: p.name,
      kind: p.kind,
      role: p.module ? "module" : "entry",
      enabled: !!p.enabled,
      state: !p.enabled
        ? "Disabled"
        : p.kind === "js"
          ? jsProject.issues.has(p.name)
            ? "Compile error"
            : [...jsProject.active.values()].some((r) => r.file === p.name)
              ? "Active JS"
              : "Not running"
          : p.kind !== "lua"
            ? "XML (not Lua)"
            : luaCompileIssues.has(p.name)
              ? "Compile error"
              : !ir
                ? worker
                  ? wasmoonActiveFiles.has(p.name)
                    ? "Active (aggregate counters)"
                    : p.module
                      ? "Module not loaded"
                      : "Not running"
                  : "Not running"
                : luaActiveFiles.has(p.name)
                  ? "Active"
                  : p.module
                    ? "Module not loaded"
                    : "Not running",
      compileError:
        (p.kind === "js" ? jsProject.issues.get(p.name) : luaCompileIssues.get(p.name)) || null,
      requires:
        (ir?.dependencies ?? wasmoonDependencies).find((d) => d.name === p.name)?.requires || [],
      routes: [],
      registeredFields: [],
      matching: 0,
      decoded: 0,
      noFields: 0,
      errors: 0,
      rejected: 0,
      notIndexed: 0,
      firstErrors: [],
      emittedFields: {},
      indexedFields: {},
      sampleFrames: [],
      warnings: (ir?.warnings ?? []).filter((w) => w.file === p.name).map((w) => ({ ...w })),
    };
    report.plugins.push(x);
    if (p.kind === "lua") {
      byName.set(p.name, x);
    }
  }
  if (ir) {
    for (const route of ir.routeInfo) {
      const x = byName.get(route.file);
      if (x) {
        x.routes.push(route);
        routeMaps[route.transport].set(route.port, x);
      }
    }
    for (const [field, file] of Object.entries(ir.fieldOwners)) {
      byName.get(file)?.registeredFields.push(field);
    }
  }
  const legacy =
    worker && !ir
      ? {
          matching: 0,
          decoded: 0,
          noFields: 0,
          errors: 0,
          notIndexed: 0,
          firstErrors: [],
          emittedFields: {},
          indexedFields: {},
          sampleFrames: [],
          routes: luaPorts,
          registeredFields: [...luaFields.keys()],
        }
      : null;
  report.legacy = legacy;
  if (ir || legacy) {
    for (const p of packets) {
      const pr = p.f.udp ? "udp" : p.f.tcp ? "tcp" : null;
      if (!pr) {
        continue;
      }
      const x = ir
        ? routeMaps[pr].get(p.dp) || routeMaps[pr].get(p.sp)
        : (luaPorts[pr] || []).includes(p.dp) || (luaPorts[pr] || []).includes(p.sp)
          ? legacy
          : null;
      if (!x) {
        continue;
      }
      x.matching++;
      if (
        (pr === "tcp" && ir?.framing(p.sp, p.dp)) ||
        (pr === "udp" && ir?.udpFragment?.(p.sp, p.dp))
      ) {
        const prefix = pr === "tcp" ? "pdu." : "reassembled.",
          err = p.f[prefix + "reassembly.lua_error"];
        if (err) {
          x.errors++;
          if (x.firstErrors.length < 5) {
            x.firstErrors.push({ frame: p.id, error: String(err) });
          }
          continue;
        }
        if (
          !(pr === "tcp"
            ? p.f["tcp.reassembled.count"]
            : p.f["udp.reassembly.reassembled_in"] === p.id)
        ) {
          x.notIndexed++;
          continue;
        }
        let n = 0;
        for (const k of x.registeredFields) {
          if (fieldHas(p.f, prefix + k)) {
            n++;
            x.emittedFields[k] = (x.emittedFields[k] || 0) + 1;
            x.indexedFields[k] = (x.indexedFields[k] || 0) + 1;
          }
        }
        if (n) {
          x.decoded++;
        } else {
          x.noFields++;
        }
        if (x.sampleFrames.length < 5) {
          x.sampleFrames.push({ frame: p.id, fields: n });
        }
        continue;
      }
      if (p.luaError) {
        x.errors++;
        if (x.firstErrors.length < 5) {
          x.firstErrors.push({ frame: p.id, error: p.luaError });
        }
        continue;
      }
      if (!p.lua) {
        x.notIndexed++;
        continue;
      }
      let n = 0;
      x.decoded++;
      for (const k of Object.keys(p.lua)) {
        if (luaFields.has(k)) {
          n++;
          x.emittedFields[k] = (x.emittedFields[k] || 0) + 1;
          if (fieldHas(p.f, k)) {
            x.indexedFields[k] = (x.indexedFields[k] || 0) + 1;
          }
        }
      }
      if (!n) {
        x.noFields++;
      }
      if (x.sampleFrames.length < 5) {
        x.sampleFrames.push({ frame: p.id, fields: n });
      }
    }
  }
  const native = new Map(),
    lr = { udp: new Map(), tcp: new Map() };
  for (const r of report.routes) {
    if (r.kind === "Decode As") {
      native.set(r.transport + ":" + r.port, r);
    } else if (r.kind !== "JavaScript") {
      lr[r.transport]?.set(r.port, r);
    }
  }
  for (const p of packets) {
    const f = p.f,
      pr = f.udp ? "udp" : f.tcp ? "tcp" : null;
    if (!pr) {
      continue;
    }
    if (f.decode_as) {
      const r = native.get(pr + ":" + f["decode_as.port"]);
      if (r) {
        r.matched++;
        const st = f["decode_as.status"],
          reason = f["decode_as.reason"];
        if (st === "decoded") {
          r.decoded++;
          if (reason) {
            r.warnings++;
          }
        } else if (st === "rejected") {
          r.rejected++;
        } else {
          r.other++;
        }
        if (reason && !r.firstReason) {
          r.firstReason = reason;
          r.sampleFrame = p.id;
        }
      }
    }
    const r = lr[pr].get(p.dp) || lr[pr].get(p.sp);
    if (r) {
      r.matched++;
      if (r.framing || r.fragment) {
        const prefix = pr === "tcp" ? "pdu." : "reassembled.",
          err = f[prefix + "reassembly.lua_error"];
        if (err) {
          r.errors++;
          if (!r.firstReason) {
            r.firstReason = String(err);
            r.sampleFrame = p.id;
          }
        } else if (
          !(pr === "tcp" ? f["tcp.reassembled.count"] : f["udp.reassembly.reassembled_in"] === p.id)
        ) {
          r.other++;
        } else if (byName.get(r.file)?.registeredFields.some((k) => fieldHas(f, prefix + k))) {
          r.decoded++;
        } else {
          r.noFields++;
        }
        continue;
      }
      if (p.luaError) {
        r.errors++;
        if (!r.firstReason) {
          r.firstReason = p.luaError;
          r.sampleFrame = p.id;
        }
      } else if (!p.lua) {
        r.notIndexed++;
      } else if (Object.keys(p.lua).some((k) => luaFields.has(k) && fieldHas(f, k))) {
        r.decoded++;
      } else {
        r.noFields++;
      }
    }
  }
  const jsRoutes = report.routes.filter((r) => r.kind === "JavaScript");
  if (jsRoutes.length) {
    for (const x of report.plugins.filter((x) => x.kind === "js")) {
      x.routes = jsRoutes.filter((r) => r.file === x.name);
      x.registeredFields = [...jsProject.active.values()]
        .filter((r) => r.file === x.name)
        .flatMap((r) => r.fields.map((f) => f.key));
    }
    const lookup = new Map(jsRoutes.map((r) => [r.transport + ":" + r.port, r]));
    for (const p of packets) {
      const pr = p.f.udp ? "udp" : p.f.tcp ? "tcp" : null;
      if (!pr) {
        continue;
      }
      const r = lookup.get(pr + ":" + p.dp) || lookup.get(pr + ":" + p.sp);
      if (!r) {
        continue;
      }
      r.matched++;
      const k = "js." + r.protocol,
        st =
          p.f["pdu." + k + ".status"] ?? p.f["reassembled." + k + ".status"] ?? p.f[k + ".status"],
        states = Array.isArray(st) ? st : [st];
      if (states.includes("error")) {
        r.errors++;
      } else if (states.includes("decoded")) {
        r.decoded++;
      } else if (states.includes("no_fields")) {
        r.noFields++;
      } else if (states.includes("rejected")) {
        r.rejected++;
      } else {
        r.other++;
      }
      const reason =
        p.f["pdu." + k + ".error"] ?? p.f["reassembled." + k + ".error"] ?? p.f[k + ".error"];
      if (reason && !r.firstReason) {
        r.firstReason = String(reason);
        r.sampleFrame = p.id;
      }
    }
    for (const x of report.plugins.filter((x) => x.kind === "js")) {
      for (const r of x.routes) {
        x.matching += r.matched;
        x.decoded += r.decoded;
        x.errors += r.errors;
        x.rejected += r.rejected;
        x.noFields += r.noFields;
        x.notIndexed += r.other;
        if (r.errors && r.firstReason && x.firstErrors.length < 5) {
          x.firstErrors.push({ frame: r.sampleFrame, error: r.firstReason });
        }
      }
    }
  }
  return report;
}
function refreshPluginDebug() {
  if (busy) {
    return;
  }
  const d = (pluginDebugReport = buildPluginDebug()),
    lines = [
      `PacketExplorer ${d.app}`,
      `Engine: ${d.engine} | ${d.engineStatus}`,
      `Capture: ${d.packetCount} packets | Display: ${d.visiblePackets} | Filter: ${d.filter || "(none)"}`,
      "",
    ];
  for (const x of d.plugins) {
    lines.push(`${x.name} [${x.role}] — ${x.state}`);
    if (x.compileError) {
      lines.push("  ERROR: " + x.compileError);
    }
    for (const w of x.warnings ?? []) {
      lines.push("  WARNING: implicit global " + w.name + " at " + w.file + ":" + w.line);
    }
    if (x.requires.length) {
      lines.push("  Requires: " + x.requires.join(", "));
    }
    if (x.routes.length) {
      lines.push(
        "  Routes: " +
          x.routes
            .map((r) => r.transport.toUpperCase() + " " + r.port + " (" + r.protocol + ")")
            .join(", ")
      );
    }
    if (x.registeredFields.length) {
      lines.push("  Registered: " + x.registeredFields.join(", "));
    }
    if (x.routes.length) {
      lines.push(
        `  Matched ${x.matching} | Decoded ${x.decoded} | No fields ${x.noFields} | Errors ${x.errors} | Rejected ${x.rejected} | Not indexed ${x.notIndexed}`
      );
      if (!x.matching) {
        lines.push("  WARNING: no loaded packets match the registered ports.");
      }
      if (x.matching && x.noFields === x.matching) {
        lines.push("  WARNING: dissector returned no indexed fields.");
      }
      for (const k of x.kind === "js"
        ? []
        : new Set([...x.registeredFields, ...Object.keys(x.emittedFields)])) {
        lines.push(
          `  ${k}: emitted ${x.emittedFields[k] || 0}, indexed ${x.indexedFields[k] || 0}`
        );
      }
      for (const e of x.firstErrors) {
        lines.push(`  Frame ${e.frame}: ${e.error}`);
      }
      if (x.sampleFrames.length) {
        lines.push(
          "  Sample frames: " +
            x.sampleFrames.map((f) => f.frame + " (" + f.fields + " fields)").join(", ")
        );
      }
    }
    lines.push("");
  }
  for (const overlap of d.routeOverlaps) {
    lines.push(
      "WARNING: " +
        overlap.route +
        " — " +
        overlap.decoders
          .map((r) => r.engine + " / " + r.file + " (" + r.protocol + ")")
          .join(", ") +
        " · " +
        overlap.reason
    );
  }
  if (d.luaReplayCache) {
    lines.push("Lua stateless replay: " + JSON.stringify(d.luaReplayCache));
  }
  if (d.legacy) {
    lines.push("Legacy Wasmoon: aggregate only", JSON.stringify(d.legacy, null, 2));
  }
  renderDecoderRegistry();
  decoderTable(
    $("pluginRouteStats"),
    [
      "Engine / plugin",
      "Route",
      "Protocol",
      "Matched",
      "Decoded with fields",
      "No fields",
      "Errors",
      "Rejected",
      "Other / pending",
      "Warnings",
      "First reason / frame",
    ],
    d.routes.map((r) => [
      r.kind + " / " + r.file,
      r.transport.toUpperCase() + " " + r.port,
      r.protocol,
      r.matched,
      r.decoded,
      r.noFields,
      r.errors,
      r.rejected,
      r.other + r.notIndexed,
      r.warnings,
      r.firstReason
        ? r.firstReason + " (frame " + r.sampleFrame + ")"
        : r.matched
          ? "—"
          : "No matching packets",
    ])
  );
  $("pluginDebugText").textContent = lines.join("\n");
  $("pluginDebugExport").disabled = false;
}
function dissectorProfileReport() {
  const rows = [...dissectorProfile.rows.values()]
    .map((r) => ({
      ...r,
      avgUs: r.calls ? (r.totalMs * 1000) / r.calls : 0,
      maxMs: r.engine.startsWith("Wasmoon") ? null : r.maxMs,
    }))
    .sort((a, b) => b.totalMs - a.totalMs);
  return {
    format: "packetscope.dissector-performance",
    version: 1,
    enabled: dissectorProfile.enabled,
    scope:
      "Actual calls since reset; repeated decoding is counted; worker elapsed times summed; Wasmoon RPC aggregate; no file IO or framing",
    rows,
  };
}
function renderDissectorProfile() {
  const report = dissectorProfileReport();
  $("dissectorProfileStatus").textContent =
    (report.enabled ? "Profiling enabled" : "Profiling disabled") +
    " · " +
    fmt(report.rows.reduce((n, r) => n + r.calls, 0)) +
    " calls since reset" +
    (busy ? " · Import running (partial results)" : "");
  decoderTable(
    $("dissectorProfileTable"),
    [
      "Engine",
      "Plugin",
      "Protocol",
      "Stage",
      "Calls",
      "Decoded",
      "No fields",
      "Rejected",
      "Errors",
      "Budget errors",
      "Total ms",
      "Mean µs",
      "Max ms",
    ],
    report.rows.map((r) => [
      r.engine,
      r.file,
      r.protocol,
      r.stage,
      r.calls,
      r.decoded,
      r.noFields,
      r.rejected,
      r.errors,
      r.budgetErrors,
      r.totalMs.toFixed(2),
      r.avgUs.toFixed(2),
      r.maxMs === null ? "—" : r.maxMs.toFixed(3),
    ])
  );
}
$("dissectorProfileEnabled").onchange = () => {
  if (busy || liveSocket || liveLoading || livePending()) {
    $("dissectorProfileEnabled").checked = dissectorProfile.enabled;
    status("Stop live reception / wait for import before changing profiling.");
    return;
  }
  dissectorProfile.enabled = $("dissectorProfileEnabled").checked;
  renderDissectorProfile();
};
$("dissectorProfileReset").onclick = () => {
  if (busy || liveSocket || liveLoading || livePending()) {
    status("Stop live reception / wait for import before resetting profiling.");
    return;
  }
  dissectorProfile.rows.clear();
  renderDissectorProfile();
};
$("dissectorProfileRefresh").onclick = renderDissectorProfile;
$("dissectorPerf").addEventListener("toggle", () => {
  if ($("dissectorPerf").open) {
    renderDissectorProfile();
  }
});
$("dissectorProfileExport").onclick = () =>
  download(
    "packetexplorer-dissector-performance.json",
    JSON.stringify(dissectorProfileReport(), null, 2),
    "application/json"
  );
$("pluginDebugScan").onclick = refreshPluginDebug;
