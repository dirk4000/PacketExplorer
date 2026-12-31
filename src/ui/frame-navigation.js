// Restore the packet list after temporarily showing a frame hidden by the active filter.
function frameContextReturn() {
  if (!frameContext) {
    return;
  }

  const saved = frameContext;
  frameContext = null;
  $("frameContextBadge").hidden = true;
  page = saved.page;
  renderPage();

  if (
    saved.record != null &&
    typeof saved.record === "string" &&
    grid.records?.some((record) => record.recid === saved.record)
  ) {
    grid.selectNone();
    grid.select(saved.record);

    const row = grid.get?.(saved.record, true);
    if (Number.isInteger(row)) {
      grid.scrollIntoView?.(row);
    }

    onPacketGridClick({ recid: saved.record });
  } else if (saved.selected && view.some((packet) => packet.id === saved.selected)) {
    jumpTimeline(saved.selected);
  } else if (typeof clearMessageSelection === "function") {
    clearMessageSelection();
  }
}
function jumpTimeline(id) {
  if (busy || !Number.isSafeInteger(Number(id))) {
    return false;
  }
  id = Number(id);
  const p = packets[id - 1];
  if (!p || p.id !== id) {
    status("Frame " + id + " is not loaded.");
    return false;
  }
  const typed = typeof applyFilter === "undefined" ? null : applyFilter.typedRows,
    visible = psFrameRowVisible(view, typed, id);
  let changed = false;
  if (visible && frameContext) {
    page = frameContext.page;
    frameContext = null;
    $("frameContextBadge").hidden = true;
    changed = true;
  }
  if (!visible) {
    const saved = frameContext || {
      page,
      selected,
      record: psSelectionRecordId(
        selected,
        typeof selectedMessage === "undefined" ? null : selectedMessage,
        typeof selectedSduIndex === "undefined" ? null : selectedSduIndex
      ),
    };
    frameContext = {
      ...saved,
      rows: packets.slice(Math.max(0, id - 501), Math.min(packets.length, id + 500)),
    };
    $("frameContextBadge").hidden = false;
    page = 0;
    changed = true;
  }
  const index = packetDisplayView().findIndex((p) => p.id === id);
  if (index < 0) {
    return false;
  }
  if (config.navigation.enabled) {
    const target = Math.floor(index / config.navigation.size);
    if (target !== page) {
      page = target;
      changed = true;
    }
  }
  if (changed) {
    renderPage();
  }
  grid.selectNone();
  grid.select(id);
  const row = grid.get?.(id, true);
  if (Number.isInteger(row)) {
    grid.scrollIntoView?.(row);
  }
  selectPacket(id);
  if (!visible) {
    status("Frame #" + id + " · temporary unfiltered context. Original display filter unchanged.");
  }
  return true;
}
function openGotoFrame() {
  if (busy) {
    return;
  }
  if (!packets.length) {
    status("No frames loaded.");
    return;
  }
  const input = $("gotoFrameNumber");
  input.max = String(packets.length);
  input.value = String(selectedMessage?.frame ?? selected ?? 1);
  $("gotoFrameRange").textContent = "Loaded frames: 1 – " + fmt(packets.length);
  $("gotoFrameError").textContent = "";
  $("gotoFrameDialog").showModal();
  input.focus();
  input.select();
}
$("gotoFrame").onclick = openGotoFrame;
$("gotoFrameCancel").onclick = () => $("gotoFrameDialog").close();
$("gotoFrameForm").onsubmit = (e) => {
  e.preventDefault();
  const n = Number($("gotoFrameNumber").value);
  if (!Number.isSafeInteger(n) || n < 1 || n > packets.length) {
    $("gotoFrameError").textContent = "Enter a loaded global frame number.";
    return;
  }
  $("gotoFrameDialog").close();
  jumpTimeline(n);
};
$("frameContextBadge").onclick = () => {
  if (!busy) {
    frameContextReturn();
  }
};
document.addEventListener("keydown", (e) => {
  if (
    (e.ctrlKey || e.metaKey) &&
    !e.altKey &&
    e.key.toLowerCase() === "g" &&
    !document.querySelector("dialog[open]")
  ) {
    e.preventDefault();
    openGotoFrame();
  }
});

$("timeline").onclick = () => tlOpen();
$("tlClose").onclick = () => $("timelineDialog").close();
$("timelineDialog").onclose = () => {
  tlObserver?.disconnect();
  tlSeries = [];
  $("tlRows").replaceChildren();
};
$("tlEdit").onclick = () => {
  $("timelineDialog").close();
  openSettings("timeline");
};
$("tlA").onclick = () => {
  tlActive = 0;
  tlDraw();
};
$("tlB").onclick = () => {
  tlActive = 1;
  tlDraw();
};
$("tlClear").onclick = () => {
  tlCursors = [null, null];
  tlDraw();
};
$("tlPrev").onclick = () => tlPan(-0.5);
$("tlNext").onclick = () => tlPan(0.5);
$("tlIn").onclick = () => tlZoom(0.5);
$("tlOut").onclick = () => tlZoom(2);
$("tlReset").onclick = () => {
  tlDomain = tlFull?.slice() || null;
  tlDraw();
};
$("tlApply").onclick = () => {
  if ($("tlFrom").value !== "" && $("tlTo").value !== "") {
    tlSet(Number($("tlFrom").value), Number($("tlTo").value));
  }
};

function renderTriggerEditor(body, p) {
  p.triggers ??= [];
  body.append(
    note(
      "Triggers per profile. Data: entire filtered view, not just the current page. Group by comma-separated fields, e.g. ip.src, ip.dst, trdp.comid. Each capture is separate. Timeout detects gaps between matching packets, not at capture end. Threshold and condition triggers report event starts."
    ),
    node(
      "div",
      { class: "settingTop" },
      button("＋ Trigger", () => {
        if (p.triggers.length < 100) {
          p.triggers.push(triggerDefault());
          renderSettings();
        }
      }),
      button("Use TRDP example triggers", () => {
        p.triggers = triggerDemo(knownFields(draft, luaFields));
        renderSettings();
      })
    )
  );
  for (const [i, r] of p.triggers.entries()) {
    const en = node("input", { type: "checkbox", checked: r.enabled });
    en.onchange = () => (r.enabled = en.checked);
    const mode = node(
      "select",
      { "aria-label": "Trigger type" },
      ...Object.entries(triggerModes).map(([k, v]) => new Option(v, k))
    );
    mode.value = r.mode;
    mode.onchange = () => {
      r.mode = mode.value;
      if (["condition", "match", "timeout"].includes(r.mode) && !r.expr) {
        r.expr = "frame";
      }
      renderSettings();
    };
    const field = node(
      "select",
      { "aria-label": "Signal field" },
      ...[...knownFields(draft, luaFields)]
        .filter(([k]) => !k.startsWith("filter.id."))
        .map(([k]) => new Option(k, k))
    );
    field.value = r.field;
    field.onchange = () => (r.field = field.value);
    const noField = ["condition", "match", "timeout"].includes(r.mode);
    field.disabled = noField;
    const threshold = editInput(
      r.threshold,
      (v) => (r.threshold = v === "" ? NaN : Number(v)),
      "Threshold / timeout (ms)",
      "",
      "number"
    );
    threshold.disabled = !["above", "below", "timeout"].includes(r.mode);
    const item = (name, el) => node("label", { class: "trItem" }, node("span", { text: name }), el);
    body.append(
      node(
        "section",
        { class: "trRule" },
        node(
          "div",
          { class: "trRuleHead" },
          en,
          editInput(r.name, (v) => (r.name = v), "Trigger name"),
          mode,
          rowActions(p.triggers, i)
        ),
        node(
          "div",
          { class: "trRuleFields" },
          item("Signal field", field),
          item(r.mode === "timeout" ? "Timeout (ms)" : "Threshold", threshold),
          item(
            "Pre-trigger (ms)",
            editInput(
              r.pre,
              (v) => (r.pre = v === "" ? NaN : Number(v)),
              "Pre-trigger",
              "",
              "number"
            )
          ),
          item(
            "Post-trigger (ms)",
            editInput(
              r.post,
              (v) => (r.post = v === "" ? NaN : Number(v)),
              "Post-trigger",
              "",
              "number"
            )
          ),
          item(
            "Condition / scope",
            editorExpression(r.expr, (v) => (r.expr = v), "e.g. trdp.comid == 1001")
          ),
          item(
            "Grouping (optional)",
            editInput(r.keys, (v) => (r.keys = v), "ip.src, ip.dst, trdp.comid")
          )
        )
      )
    );
  }
}
let eventGrid = null,
  eventRows = [],
  eventSelection = null,
  tlEvent = null;
function eventRules() {
  const p = profile();
  return p.triggers === undefined ? [] : p.triggers;
}
function eventSelect(e) {
  eventSelection = eventRows.find((r) => r.recid === Number(e.detail?.recid ?? e.recid)) || null;
  $("evTimeline").disabled = $("evPacket").disabled = !eventSelection;
}
function eventRender() {
  const q = $("evSearch").value.toLowerCase().trim().split(/\s+/).filter(Boolean),
    rows = eventRows.filter((e) =>
      q.every((t) =>
        [
          e.name,
          triggerModes[e.mode],
          e.field,
          e.group,
          e.description,
          e.id,
          e.time,
          captures[e.file]?.name,
          e.value,
        ]
          .join(" ")
          .toLowerCase()
          .includes(t)
      )
    );
  eventSelection = null;
  $("evTimeline").disabled = $("evPacket").disabled = true;
  eventGrid.selectNone();
  eventGrid.records = rows.map((e) => ({
    recid: e.recid,
    time: e.time.toFixed(6),
    name: escapeHtml(e.name),
    type: triggerModes[e.mode],
    value: escapeHtml(
      e.value == null
        ? "—"
        : typeof e.value === "number"
          ? Number(e.value.toPrecision(10))
          : e.value
    ),
    previous: escapeHtml(
      e.previous == null
        ? "—"
        : typeof e.previous === "number"
          ? Number(e.previous.toPrecision(10))
          : e.previous
    ),
    packet: e.id,
    capture: escapeHtml(captures[e.file]?.name || ""),
    group: escapeHtml(e.group),
    description: escapeHtml(e.description),
  }));
  eventGrid.total = rows.length;
  if (eventGrid.sortData?.length) {
    eventGrid.localSort?.(true, true);
  }
  eventGrid.refresh();
  $("evCount").textContent =
    fmt(rows.length) + " / " + fmt(eventRows.length) + " events · " + fmt(view.length) + " packets";
}
function eventOpen() {
  if (busy) {
    return;
  }
  try {
    eventRows = triggerScan(view, eventRules(), registry);
  } catch (e) {
    status("Trigger error: " + e.message);
    return;
  }
  $("eventTitle").textContent = "Trigger Events · " + profile().name;
  $("eventDialog").showModal();
  eventGrid = new W2Grid({
    name: "ps_events",
    recordHeight: 26,
    multiSelect: false,
    show: { toolbar: false, footer: false, columnHeaders: true },
    columns: [
      ["time", "Time (s)", 110],
      ["name", "Trigger", 180],
      ["type", "Type", 145],
      ["value", "Value", 100],
      ["previous", "Previous value", 95],
      ["packet", "Packet", 80],
      ["capture", "Capture", 140],
      ["group", "Group", 190],
      ["description", "Details", 0],
    ].map(([field, text, width]) => ({
      field,
      text,
      size: width ? width + "px" : "100%",
      resizable: true,
      sortable: true,
    })),
    records: [],
    onClick: eventSelect,
    onDblClick(e) {
      eventSelect(e);
      eventJump(true);
    },
  });
  eventGrid.render("#eventGrid");
  eventRender();
}
function eventJump(timeline) {
  const e = eventSelection;
  if (!e) {
    return;
  }
  $("eventDialog").close();
  if (!timeline) {
    jumpTimeline(e.id);
    return;
  }
  tlOpen(e);
}
$("events").onclick = eventOpen;
$("evSearch").oninput = () => {
  if (eventGrid) {
    eventRender();
  }
};
$("evTimeline").onclick = () => eventJump(true);
$("evPacket").onclick = () => eventJump(false);
$("evClose").onclick = () => $("eventDialog").close();
$("evEdit").onclick = () => {
  $("eventDialog").close();
  openSettings("triggers");
};
$("eventDialog").onclose = () => {
  if (!$("eventDialog").open && eventGrid) {
    eventGrid.destroy?.();
    eventGrid = null;
  }
};
