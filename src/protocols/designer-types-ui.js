// Reusable types and hierarchical, directly editable protocol layout grid.
let tdTypes = Object.create(null),
  tdTypeName = "",
  tdTab = "protocol",
  tdSelected = null,
  tdFolded = new Set(),
  tdDrag = null;
const tdClone = (x) => JSON.parse(JSON.stringify(x));
const tdIdent = /^[A-Za-z_][A-Za-z0-9_]*$/;
const tdPrimitive = [
  "UINT8",
  "INT8",
  "UINT16",
  "INT16",
  "UINT32",
  "INT32",
  "UINT64",
  "INT64",
  "FLOAT32",
  "FLOAT64",
  "BOOL8",
  "STRING",
  "STRUCT",
];
function tdLoadTypes() {
  tdTypes = Object.create(null);
  for (const p of designerDraft) {
    for (const [k, v] of Object.entries(p.types || {})) {
      tdTypes[k] = tdClone(v);
    }
  }
  tdTypeName = Object.keys(tdTypes)[0] || "";
  tdAttach();
}
function tdAttach() {
  for (const p of designerDraft) {
    if (Object.keys(tdTypes).length) {
      p.types = tdClone(tdTypes);
    } else {
      delete p.types;
    }
  }
}
function tdRoot() {
  return tdTab === "types"
    ? tdTypes[tdTypeName]?.type === "STRUCT"
      ? tdTypes[tdTypeName].fields
      : null
    : cp()?.fields;
}
function tdAllFields(fs, fn) {
  for (const f of fs || []) {
    fn(f);
    if (f.type === "STRUCT") {
      tdAllFields(f.fields, fn);
    }
  }
}
function tdReferences(name, newName) {
  let n = 0;
  const fix = (f) => {
    if (f.type === "@" + name) {
      n++;
      if (newName) {
        f.type = "@" + newName;
      }
    }
  };
  for (const p of designerDraft) {
    tdAllFields(p.fields, fix);
  }
  for (const t of Object.values(tdTypes)) {
    fix(t);
    tdAllFields(t.fields, fix);
  }
  return n;
}
function tdValidate() {
  customSync();
  tdAttach();
  if (!designerDraft.length && Object.keys(tdTypes).length) {
    throw Error("Create at least one protocol before saving the type library.");
  }
  compileCustom(designerDraft);
  $("customStatus").textContent = "Schema validated successfully.";
}
function typedRender(index = 0, keep = false) {
  const sel = $("customSelect");
  sel.replaceChildren(...designerDraft.map((p, i) => new Option(p.id, i)));
  sel.value = String(Math.max(0, Math.min(index, designerDraft.length - 1)));
  const p = cp();
  $("customEditor").hidden = false;
  for (const k of ["customId", "customTransport", "customPort", "customEndian", "customEnabled"]) {
    $(k).disabled = !p;
  }
  if (p) {
    $("customId").value = p.id;
    $("customTransport").value = p.transport;
    $("customPort").value = p.port;
    $("customEndian").value = p.endian;
    $("customEnabled").checked = p.enabled !== false;
  } else {
    $("customId").value = "";
  }
  if (!keep) {
    tdSelected = null;
    tdFolded.clear();
  }
  tdRender();
}
function tdSetTab(t) {
  tdCloseTypePicker();
  customSync();
  tdTab = t;
  tdSelected = null;
  tdFolded.clear();
  tdRender();
}
function tdRender() {
  for (const [k, t] of [
    ["tdProtocolTab", "protocol"],
    ["tdTypesTab", "types"],
    ["tdTestTab", "test"],
  ]) {
    $(k).setAttribute("aria-pressed", String(t === tdTab));
  }
  $("tdTypeBar").hidden = tdTab !== "types";
  $("tdLayout").hidden = tdTab === "test";
  $("tdTest").hidden = tdTab !== "test";
  $("tdAdvanced").hidden = true;
  tdLayoutShell();
  if (tdTab === "test" || tdTab === "settings" || tdTab === "json") {
    return;
  }
  const names = Object.keys(tdTypes).sort();
  if (!names.includes(tdTypeName)) {
    tdTypeName = names[0] || "";
  }
  const sel = $("tdTypeSelect");
  sel.replaceChildren(...names.map((n) => new Option(n, n)));
  sel.value = tdTypeName;
  const base = $("tdTypeBase");
  base.replaceChildren(
    ...tdPrimitive
      .filter((t) => t !== "STRING")
      .concat(names.filter((n) => n !== tdTypeName).map((n) => "@" + n))
      .map((t) => {
        const selected = t === (tdTypes[tdTypeName]?.type || "STRUCT");
        return new Option(t.startsWith("@") ? "Type: " + t.slice(1) : t, t, selected, selected);
      })
  );
  base.value = tdTypes[tdTypeName]?.type || "STRUCT";
  for (const k of ["tdRenameType", "tdDeleteType", "tdTypeBase"]) {
    $(k).disabled = !tdTypeName;
  }
  tdDrawGrid();
}
function tdNewField(list) {
  let id = "field",
    i = 2;
  while (list.some((f) => f.id === id)) {
    id = "field" + i++;
  }
  return { id, type: "UINT16", mode: "scalar", offset: "auto" };
}
function tdLocate(fs, target, parent = null) {
  for (let i = 0; i < (fs || []).length; i++) {
    const f = fs[i];
    if (f === target) {
      return { list: fs, index: i, parent };
    }
    if (f.type === "STRUCT") {
      const found = tdLocate(f.fields, target, f);
      if (found) {
        return found;
      }
    }
  }
  return null;
}
function tdSelect(f, tr) {
  tdSelected = f;
  for (const r of $("tdGrid").querySelectorAll("tr.tdSelected")) {
    r.classList.remove("tdSelected");
  }
  tr?.classList.add("tdSelected");
  tdButtons();
  if (tdInspected !== f) {
    tdInspector();
  }
}
function tdButtons() {
  const root = tdRoot(),
    loc = tdLocate(root, tdSelected);
  $("tdAdd").disabled = !root;
  $("tdChild").disabled = !loc || tdSelected.type !== "STRUCT";
  $("tdRemove").disabled = !loc;
  $("tdExpand").disabled = !root;
  $("tdCollapse").disabled = !root;
}
function tdMark() {
  tdAttach();
  $("customStatus").textContent = "Draft changed · Save to re-decode captures.";
}
function tdChange(f, k, v) {
  if (k === "type") {
    if (f.type === v) {
      return;
    }
    if (
      f.type === "STRUCT" &&
      f.fields?.length &&
      !confirm("Replace this inline structure? Its child fields will be removed.")
    ) {
      tdDrawGrid();
      return;
    }
    f.type = v;
    if (v === "STRUCT") {
      f.fields = [tdNewField([])];
    } else {
      delete f.fields;
    }
    tdFolded.delete(f);
    if (v === "STRING") {
      f.mode = "dynamic";
      f.lengthBits = 16;
      f.lengthUnit = "bytes";
      f.dataOffset = "auto";
    }
    tdMark();
    tdDrawGrid();
    return;
  }
  if (k === "mode") {
    f.mode = v;
    if (v === "dynamic") {
      f.lengthBits ??= 16;
      f.lengthUnit ??= "elements";
      f.dataOffset ??= "auto";
    }
    if (v === "fixed") {
      f.count ??= 1;
    }
    if (v === "expression") {
      f.countExpr ??= "1";
      f.lengthUnit ??= "elements";
    }
    if (f.type === "STRING") {
      f.lengthUnit = "bytes";
    }
    tdMark();
    tdDrawGrid();
    return;
  }
  f[k] = v;
  tdMark();
  if (k !== "id" && tdInspected === f) {
    tdInspectorSummary(f);
  }
}
function tdEditExtra(f) {
  const d = document.createElement("dialog"),
    a = document.createElement("textarea"),
    ok = document.createElement("button"),
    cancel = document.createElement("button"),
    title = document.createElement("h3"),
    msg = document.createElement("p");
  d.style.cssText = "width:min(720px,94vw);padding:16px";
  title.textContent = "Advanced field options · " + f.id;
  a.style.cssText = "width:100%;height:230px;font-family:monospace;box-sizing:border-box";
  const basic = new Set([
    "id",
    "type",
    "mode",
    "offset",
    "endian",
    "lengthBits",
    "lengthUnit",
    "lengthEndian",
    "dataOffset",
    "count",
    "countExpr",
    "fields",
    "description",
  ]);
  a.value = JSON.stringify(
    Object.fromEntries(Object.entries(f).filter(([k]) => !basic.has(k))),
    null,
    2
  );
  const hint = document.createElement("p");
  hint.textContent =
    "Optional JSON: scale, bias, enum, bits, when, checksum. The layout and array columns remain in the grid.";
  ok.textContent = "Apply";
  cancel.textContent = "Cancel";
  cancel.onclick = () => d.close();
  ok.onclick = () => {
    try {
      const next = JSON.parse(a.value);
      if (
        !next ||
        typeof next !== "object" ||
        Array.isArray(next) ||
        Object.keys(next).some(
          (k) => basic.has(k) || ["__proto__", "constructor", "prototype"].includes(k)
        )
      ) {
        throw Error("Only advanced field options are allowed");
      }
      for (const k of Object.keys(f)) {
        if (!basic.has(k)) {
          delete f[k];
        }
      }
      Object.assign(f, next);
      tdMark();
      d.close();
      tdDrawGrid();
    } catch (e) {
      msg.textContent = e.message;
    }
  };
  d.append(title, hint, a, ok, cancel, msg);
  document.body.append(d);
  d.onclose = () => d.remove();
  d.showModal();
}
function tdMove(source, target, inside = false, after = false) {
  const root = tdRoot(),
    a = tdLocate(root, source),
    b = tdLocate(root, target);
  if (!a || !b || source === target) {
    return false;
  }
  if (source.type === "STRUCT" && tdLocate(source.fields, target)) {
    customError(Error("Cannot move a structure into its own descendants."));
    return false;
  }
  const dest = inside && target.type === "STRUCT" ? (target.fields ??= []) : b.list;
  if (dest.some((f) => f !== source && f.id === source.id)) {
    customError(Error("Duplicate field name at destination: " + source.id));
    return false;
  }
  a.list.splice(a.index, 1);
  const at =
    inside && target.type === "STRUCT" ? dest.length : dest.indexOf(target) + (after ? 1 : 0);
  dest.splice(at, 0, source);
  tdSelected = source;
  if (inside) {
    tdFolded.delete(target);
  }
  tdMark();
  tdDrawGrid();
  return true;
}
function tdDrawGrid() {
  tdCloseTypePicker();
  const host = $("tdGrid"),
    scroll = host.scrollTop,
    left = host.scrollLeft;
  host.replaceChildren();
  const root = tdRoot();
  tdButtons();
  if (!root) {
    tdInspector();
    const note = document.createElement("p");
    note.style.padding = "12px";
    note.textContent =
      tdTab === "types"
        ? tdTypeName
          ? "This type is an alias. Choose its underlying type above."
          : "Create a named type to reuse in any protocol."
        : "Create a protocol to start editing its fields.";
    host.append(note);
    return;
  }
  const table = document.createElement("table"),
    head = document.createElement("thead"),
    body = document.createElement("tbody"),
    hr = document.createElement("tr");
  const heads = [
    ["Field / structure", 28],
    ["Element type", 22],
    ["Mode", 19],
    ["Offset", 10],
    ["Length field type", 13],
    ["Count / unit", 8],
  ];
  for (const [text, w] of heads) {
    const th = document.createElement("th");
    th.textContent = text;
    th.style.width = w + "%";
    hr.append(th);
  }
  head.append(hr);
  table.append(head, body);
  host.append(table);
  const typeOpts = tdPrimitive.concat(
    Object.keys(tdTypes)
      .sort()
      .map((n) => "@" + n)
  );
  const op = (v, label = v) => [v, label];
  const orders = [op("", "Inherit"), op("be", "BE"), op("le", "LE")];
  function cell(tr) {
    const c = document.createElement("td");
    tr.append(c);
    return c;
  }
  function na(tr) {
    const c = cell(tr);
    c.className = "tdNA";
    c.textContent = "—";
  }
  function control(parent, f, k, value, options, parse = (x) => x) {
    let el;
    if (options) {
      el = document.createElement("select");
      const selected = String(value ?? "");
      for (const x of options) {
        const [v, l] = Array.isArray(x) ? x : [x, x];
        const active = String(v) === selected;
        el.add(new Option(l, v, active, active));
      }
      if (!Array.from(el.options).some((o) => o.value === selected)) {
        el.add(new Option(selected + " (unknown)", selected, true, true));
      }
      el.value = selected;
    } else {
      el = document.createElement("input");
      el.type = "text";
      el.value = String(value ?? "");
    }
    el.title = k;
    el.setAttribute("aria-label", f.id + " " + k);
    el.onfocus = () => tdSelect(f, parent.closest("tr"));
    el.onchange = () => {
      tdSelect(f, parent.closest("tr"));
      try {
        tdChange(f, k, parse(el.value));
        if (k === "id") {
          for (const input of parent
            .closest("tr")
            .querySelectorAll("input[aria-label],select[aria-label],.tdTypeButton[aria-label]")) {
            input.setAttribute("aria-label", f.id + " " + input.title);
          }
        }
      } catch (e) {
        customError(e);
      }
    };
    parent.append(el);
    if (options) {
      el.value = String(value ?? "");
    }
    return el;
  }
  const off = (v) => (v.trim() === "" ? "auto" : v.trim());
  function walk(fs, level) {
    for (const f of fs) {
      const tr = document.createElement("tr");
      if (f === tdSelected) {
        tr.className = "tdSelected";
      }
      tr.onclick = () => tdSelect(f, tr);
      const c = cell(tr),
        name = document.createElement("div");
      name.className = "tdName";
      name.style.paddingLeft = Math.min(level * 15, 85) + "px";
      const h = document.createElement("span");
      h.className = "tdHandle";
      h.textContent = "⠿";
      h.title = "Drag field";
      h.draggable = true;
      h.ondragstart = (e) => {
        tdDrag = f;
        e.dataTransfer.setData("text/plain", f.id);
        e.dataTransfer.effectAllowed = "move";
      };
      h.ondragend = () => {
        tdDrag = null;
        for (const r of body.querySelectorAll(".tdDrop")) {
          r.classList.remove("tdDrop");
        }
      };
      name.append(h);
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = f.type === "STRUCT" ? (tdFolded.has(f) ? "▸" : "▾") : "·";
      b.disabled = f.type !== "STRUCT";
      b.title = "Expand / collapse structure";
      b.onclick = (e) => {
        e.stopPropagation();
        tdFolded.has(f) ? tdFolded.delete(f) : tdFolded.add(f);
        tdDrawGrid();
      };
      name.append(b);
      control(name, f, "id", f.id, null, (x) => x.trim());
      c.append(name);
      c.ondragover = (e) => {
        if (tdDrag && tdDrag !== f && f.type === "STRUCT") {
          e.preventDefault();
          e.stopPropagation();
          tr.classList.add("tdDrop");
          e.dataTransfer.dropEffect = "move";
        }
      };
      c.ondrop = (e) => {
        if (tdDrag && f.type === "STRUCT") {
          e.preventDefault();
          e.stopPropagation();
          tdMove(tdDrag, f, true);
          tdDrag = null;
        }
      };
      tr.ondragover = (e) => {
        if (tdDrag && tdDrag !== f) {
          e.preventDefault();
          tr.classList.add("tdDrop");
          e.dataTransfer.dropEffect = "move";
        }
      };
      tr.ondragleave = (e) => {
        if (!tr.contains(e.relatedTarget)) {
          tr.classList.remove("tdDrop");
        }
      };
      tr.ondrop = (e) => {
        e.preventDefault();
        const rect = tr.getBoundingClientRect();
        if (tdDrag) {
          tdMove(tdDrag, f, false, e.clientY > rect.top + rect.height / 2);
        }
        tdDrag = null;
        tr.classList.remove("tdDrop");
      };
      const typeCell = cell(tr);
      tdTypePickerControl(
        typeCell,
        f,
        typeOpts.map((t) => op(t, t.startsWith("@") ? t.slice(1) + " (type)" : t))
      );
      typeCell.title = "Type of one element, including each repeated array element";
      const mode = f.mode || "scalar";
      control(cell(tr), f, "mode", mode, [
        op("scalar", "Scalar"),
        op("fixed", "Fixed array"),
        op("dynamic", "Dynamic array"),
        op("expression", "Expression"),
      ]);
      control(cell(tr), f, "offset", f.offset ?? "auto", null, off);
      if (mode === "dynamic") {
        const length = cell(tr);
        length.className = "tdLength";
        control(
          length,
          f,
          "lengthBits",
          f.lengthBits ?? 16,
          [8, 16, 32, 64].map((n) => op(String(n), "UINT" + n)),
          Number
        );
        control(cell(tr), f, "lengthUnit", f.lengthUnit || "elements", [
          op("elements", "Elements"),
          op("bytes", "Bytes"),
        ]);
      } else {
        na(tr);
        if (mode === "fixed") {
          control(cell(tr), f, "count", f.count ?? 1, null, Number);
        } else if (mode === "expression") {
          control(cell(tr), f, "countExpr", f.countExpr || "1");
        } else {
          na(tr);
        }
      }
      body.append(tr);
      if (f.type === "STRUCT" && !tdFolded.has(f)) {
        walk(f.fields || [], level + 1);
      }
    }
  }
  walk(root, 0);
  host.scrollTop = scroll;
  host.scrollLeft = left;
  tdButtons();
  tdInspector();
}

$("tdProtocolTab").onclick = () => tdSetTab("protocol");
$("tdTypesTab").onclick = () => tdSetTab("types");
$("tdTestTab").onclick = () => tdSetTab("test");
$("tdTypeSelect").onchange = () => {
  tdTypeName = $("tdTypeSelect").value;
  tdSelected = null;
  tdFolded.clear();
  tdRender();
};
$("tdNewType").onclick = () => {
  const name = prompt("New type name (letters, digits, underscore):", "Device");
  if (name == null) {
    return;
  }
  if (!tdIdent.test(name) || Object.hasOwn(tdTypes, name)) {
    customError(Error("Invalid or duplicate type name"));
    return;
  }
  tdTypes[name] = { type: "STRUCT", fields: [tdNewField([])] };
  tdTypeName = name;
  tdSelected = null;
  tdMark();
  tdRender();
};
$("tdRenameType").onclick = () => {
  const old = tdTypeName,
    name = prompt("Rename type:", old);
  if (name == null || name === old) {
    return;
  }
  if (!tdIdent.test(name) || Object.hasOwn(tdTypes, name)) {
    customError(Error("Invalid or duplicate type name"));
    return;
  }
  tdTypes[name] = tdTypes[old];
  delete tdTypes[old];
  tdReferences(old, name);
  tdTypeName = name;
  tdMark();
  tdRender();
};
$("tdDeleteType").onclick = () => {
  if (tdReferences(tdTypeName)) {
    customError(Error("Type is still referenced. Remove its instances first."));
    return;
  }
  if (!confirm("Delete type " + tdTypeName + "?")) {
    return;
  }
  delete tdTypes[tdTypeName];
  tdTypeName = "";
  tdSelected = null;
  tdMark();
  tdRender();
};
$("tdTypeBase").onchange = () => {
  const d = tdTypes[tdTypeName],
    v = $("tdTypeBase").value;
  if (!d || !v) {
    return;
  }
  if (
    d.type === "STRUCT" &&
    d.fields?.length &&
    !confirm("Replace this structure with an alias?")
  ) {
    $("tdTypeBase").value = d.type;
    return;
  }
  d.type = v;
  if (v === "STRUCT") {
    d.fields = [tdNewField([])];
  } else {
    delete d.fields;
  }
  tdSelected = null;
  tdMark();
  tdRender();
};
$("tdAdd").onclick = () => {
  const root = tdRoot();
  if (!root) {
    return;
  }
  const at = tdLocate(root, tdSelected),
    list = at?.list ?? root,
    f = tdNewField(list);
  list.splice(at ? at.index + 1 : list.length, 0, f);
  tdSelected = f;
  tdMark();
  tdDrawGrid();
};
$("tdChild").onclick = () => {
  if (tdSelected?.type !== "STRUCT") {
    return;
  }
  const parent = tdSelected,
    list = (parent.fields ??= []),
    f = tdNewField(list);
  list.push(f);
  tdFolded.delete(parent);
  tdSelected = f;
  tdMark();
  tdDrawGrid();
};
$("tdRemove").onclick = () => {
  const at = tdLocate(tdRoot(), tdSelected);
  if (!at) {
    return;
  }
  if (
    tdSelected.type === "STRUCT" &&
    tdSelected.fields?.length &&
    !confirm("Delete structure and all child fields?")
  ) {
    return;
  }
  at.list.splice(at.index, 1);
  tdSelected = null;
  tdMark();
  tdDrawGrid();
};
$("tdExpand").onclick = () => {
  tdFolded.clear();
  tdDrawGrid();
};
$("tdCollapse").onclick = () => {
  tdAllFields(tdRoot(), (f) => {
    if (f.type === "STRUCT") {
      tdFolded.add(f);
    }
  });
  tdDrawGrid();
};
$("tdValidate").onclick = () => {
  try {
    tdValidate();
  } catch (e) {
    customError(e);
  }
};
$("customButton").onclick = () => {
  if (busy) {
    return;
  }
  designerDraft = tdClone(customDefs);
  tdLoadTypes();
  tdTab = "protocol";
  $("customStatus").textContent = "";
  $("customDialog").showModal();
  typedRender();
};
$("customNew").onclick = () => {
  customSync();
  let id = "protocol",
    i = 2;
  while (designerDraft.some((p) => p.id === id)) {
    id = "protocol" + i++;
  }
  designerDraft.push({ ...tdClone(customSample), id });
  tdAttach();
  tdTab = "protocol";
  typedRender(designerDraft.length - 1);
};
$("customDelete").onclick = () => {
  if (!cp() || !confirm("Delete protocol " + cp().id + "?")) {
    return;
  }
  designerDraft.splice(Number($("customSelect").value), 1);
  typedRender();
};
$("customFile").onchange = async (e) => {
  try {
    const f = e.target.files[0];
    if (!f) {
      return;
    }
    const d = JSON.parse(await f.text());
    compileCustom(d);
    designerDraft = d;
    tdLoadTypes();
    tdTab = "protocol";
    typedRender();
  } catch (e) {
    customError(e);
  } finally {
    e.target.value = "";
  }
};
const tdOldSave = $("customSave").onclick,
  tdOldExport = $("customExport").onclick,
  tdOldJS = $("customJS").onclick,
  tdOldVector = $("customVector").onclick;
for (const [id, fn] of [
  ["customSave", tdOldSave],
  ["customExport", tdOldExport],
  ["customJS", tdOldJS],
  ["customVector", tdOldVector],
]) {
  $(id).onclick = () => {
    try {
      tdValidate();
      return fn();
    } catch (e) {
      customError(e);
    }
  };
}
$("advancedSchema").onclick = () => {
  customSync();
  tdAttach();
  const p = cp();
  if (tdTab !== "types" && !p) {
    return;
  }
  if (tdTab === "types" && !tdTypeName) {
    return;
  }
  const isType = tdTab === "types",
    d = document.createElement("dialog"),
    a = document.createElement("textarea"),
    ok = document.createElement("button"),
    cancel = document.createElement("button"),
    m = document.createElement("p");
  d.style.cssText = "width:min(900px,95vw);padding:16px";
  a.style.cssText = "width:100%;height:55vh;font-family:monospace;box-sizing:border-box";
  a.value = JSON.stringify(isType ? tdTypes[tdTypeName] : p, null, 2);
  ok.textContent = "Apply";
  cancel.textContent = "Cancel";
  cancel.onclick = () => d.close();
  ok.onclick = () => {
    try {
      const next = JSON.parse(a.value);
      if (!next || typeof next !== "object" || Array.isArray(next)) {
        throw Error("Expected JSON object");
      }
      if (isType) {
        tdTypes[tdTypeName] = next;
        tdAttach();
      } else {
        const index = Number($("customSelect").value);
        if (next.types) {
          for (const [k, v] of Object.entries(next.types)) {
            tdTypes[k] = v;
          }
        }
        designerDraft[index] = next;
        tdAttach();
      }
      d.close();
      typedRender(Number($("customSelect").value), true);
      tdMark();
    } catch (e) {
      m.textContent = e.message;
    }
  };
  d.append(a, ok, cancel, m);
  document.body.append(d);
  d.onclose = () => d.remove();
  d.showModal();
};
const tdOldExample = $("customValueExample").onclick;
$("customValueExample").onclick = () => {
  try {
    const p = cp();
    tdAttach();
    if (!p) {
      throw Error("Select a protocol");
    }
    if (!Object.keys(tdTypes).length) {
      return tdOldExample();
    }
    const d = compileCustom([{ ...p, enabled: true }]).byPort.get(
      p.transport + ":" + Number(p.port)
    )[0];
    function sample(fs) {
      return Object.fromEntries(
        fs
          .filter((f) => !f.checksum)
          .map((f) => {
            const single = () =>
              f.type === "STRUCT" ? sample(f.fields) : f.type === "BOOL8" ? false : 0;
            return [
              f.id,
              f.type === "STRING"
                ? ""
                : f.mode === "fixed"
                  ? Array.from({ length: Math.min(f.count, 64) }, single)
                  : f.mode === "dynamic" || f.mode === "expression"
                    ? []
                    : single(),
            ];
          })
      );
    }
    $("customValues").value = JSON.stringify(sample(d.fields), null, 2);
  } catch (e) {
    customError(e);
  }
};
// Add the reusable-type workflow to the existing English Help Center.
const tdHelp = helpTopics.find((x) => x.id === "protocols");
if (tdHelp) {
  tdHelp.html += `<h3>Reusable types and arrays</h3><p>Open <b>Type library</b>, create a named structure or an alias, then edit its fields directly in the hierarchical grid. In Protocol layout choose the named type as <b>Element type</b>. Select Scalar, Fixed array, Dynamic array or Expression independently.</p><svg viewBox="0 0 640 100" style="width:100%;max-width:640px" role="img" aria-label="Dynamic array layout"><rect x="5" y="18" width="125" height="42" rx="4" fill="#ffe5ae"/><text x="67" y="43" text-anchor="middle" font-size="13">UINT16 count</text><g fill="#dceaff" stroke="#95b5d1"><rect x="140" y="18" width="150" height="42" rx="4"/><rect x="300" y="18" width="150" height="42" rx="4"/><rect x="460" y="18" width="150" height="42" rx="4"/></g><g font-size="13" text-anchor="middle"><text x="215" y="43">Device[0]</text><text x="375" y="43">Device[1]</text><text x="535" y="43">Device[2]</text><text x="67" y="80">Length type</text><text x="375" y="80">Element type: @Device</text></g></svg><p><code>Offset / length @</code> locates the unsigned length prefix. <code>Data offset = auto</code> starts immediately after it. Length unit selects element count or byte count. Both byte orders can be configured independently. Drag field handles to move layout fields; drop on an inline structure name to nest them. Named type definitions are shared, not copied into instances. Column sorting is intentionally disabled for the schema grid because order determines the binary layout.</p>`;
}

if (tdHelp) {
  const item = helpIndex.find((x) => x.id === tdHelp.id);
  if (item) {
    item.html = tdHelp.html;
    item.search +=
      " reusable types type library cardinality length prefix alias drag drop hierarchy";
  }
}
