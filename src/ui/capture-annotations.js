// Annotations use original source frame numbers, never the transient grid ID.
const ANNOTATION_KEY = "PacketScope.annotations.v1";
let annotationDB = { captures: {}, reference: null };
try {
  const a = JSON.parse(localStorage.getItem(ANNOTATION_KEY) || "null");
  if (a && a.captures && typeof a.captures === "object") {
    annotationDB = a;
  }
} catch {}
let referenceFrame = null,
  commentTarget = null,
  annotationQueue = Promise.resolve();
function annotationFlush() {
  try {
    localStorage.setItem(ANNOTATION_KEY, JSON.stringify(annotationDB));
    return "";
  } catch (e) {
    return "Annotations are session-only: " + e.message;
  }
}
async function annotationIdentity(c) {
  if (c.annotationKey) {
    return c.annotationKey;
  }
  if (!globalThis.crypto?.subtle) {
    throw Error("WebCrypto unavailable");
  }
  if (!c.annotationHash) {
    c.annotationHash = captureFingerprint(c.source);
  }
  try {
    c.annotationKey = await c.annotationHash;
    return c.annotationKey;
  } catch (e) {
    c.annotationHash = null;
    throw e;
  }
}
async function annotationRestore(c) {
  if (wsAnnotationOverrides.has(c.source)) {
    c.workspaceAnnotations = wsAnnotationOverrides.get(c.source);
    return;
  }
  if (!Object.values(annotationDB.captures).some((x) => x?.size === c.source.size)) {
    return;
  }
  try {
    const key = await annotationIdentity(c),
      rec = annotationDB.captures[key];
    if (rec) {
      c.annotationRecord = rec;
    }
  } catch (e) {
    c.annotationWarning = "Annotations could not be restored: " + e.message;
  }
}
function annotationFields(p, c, nativeComment) {
  if (c.workspaceAnnotations) {
    const a = c.workspaceAnnotations.get(p.f["frame.source_number"]);
    if (a?.comment) {
      packetCommentText(p.f, a.comment);
    }
    if (a?.bookmark) {
      fieldSet(p.f, "frame.bookmarked", true);
    }
    return;
  }
  const rec = c.annotationRecord?.frames?.[p.f["frame.source_number"]];
  const text = rec && Object.hasOwn(rec, "comment") ? rec.comment : nativeComment;
  if (text) {
    packetCommentText(p.f, text);
  }
  if (rec?.bookmark) {
    fieldSet(p.f, "frame.bookmarked", true);
  }
}
function referenceBadge() {
  const b = $("referenceBadge");
  b.hidden = !referenceFrame;
  if (referenceFrame) {
    b.textContent =
      "Reference: #" + referenceFrame.id + " · " + annotationIso(referenceFrame) + " ×";
    b.title =
      "Active time reference · click to clear. Absolute timestamps and analysis intervals are unchanged.";
  }
}
function refreshReference() {
  for (const k of ["frame.ref_time", "frame.time_reference", "frame.time_reference_ms"]) {
    packetStores.fields.columns.get(k)?.reset();
  }
  if (referenceFrame) {
    for (const p of packets) {
      const d = referenceSeconds(p, referenceFrame);
      if (d !== null) {
        fieldSet(p.f, "frame.time_reference", d);
        fieldSet(p.f, "frame.time_reference_ms", d * 1000);
      }
    }
    fieldSet(referenceFrame.f, "frame.ref_time", true);
  }
  referenceBadge();
  packetSortCache = null;
  virtualDirty = true;
}
function restoreReference() {
  if (referenceFrame && packets[referenceFrame.id - 1] !== referenceFrame) {
    referenceFrame = null;
  }
  const r = annotationDB.reference;
  if (!referenceFrame && r && captures.some((c) => c.annotationKey === r.key)) {
    referenceFrame =
      packets.find(
        (p) =>
          captures[p.file].annotationKey === r.key &&
          p.f["frame.source_number"] === r.frame &&
          Number.isFinite(p.ts)
      ) || null;
  }
  if (referenceFrame) {
    refreshReference();
  } else {
    referenceBadge();
  }
}
function annotationJob(fn) {
  annotationQueue = annotationQueue
    .catch(() => {})
    .then(async () => {
      try {
        return await fn();
      } catch (e) {
        return "Annotations are session-only: " + e.message;
      }
    });
  return annotationQueue;
}
async function changeAnnotation(p, kind, value) {
  if (busy || packets[p.id - 1] !== p) {
    return;
  }
  const c = captures[p.file],
    source = p.f["frame.source_number"];
  if (c.workspaceAnnotations) {
    const a = c.workspaceAnnotations.get(source) || {
      source,
      comment: p.f["frame.comment"] || "",
      bookmark: !!p.f["frame.bookmarked"],
    };
    a[kind] = value;
    c.workspaceAnnotations.set(source, a);
  }
  if (kind === "comment") {
    packetCommentText(p.f, value);
  } else if (value) {
    fieldSet(p.f, "frame.bookmarked", true);
  } else {
    fieldDelete(p.f, "frame.bookmarked");
  }
  virtualDirty = true;
  packetSortCache = null;
  const saving = annotationJob(async () => {
    if (c.liveMeta) {
      return "Live annotations are retained in this session and workspace exports";
    }
    const key = await annotationIdentity(c);
    let rec = annotationDB.captures[key];
    if (!rec) {
      rec = annotationDB.captures[key] = {
        name: c.name,
        size: c.source.size,
        frames: {},
      };
    }
    c.annotationRecord = rec;
    const a = rec.frames[source] ?? (rec.frames[source] = {});
    a[kind] = value;
    if (!a.bookmark && !Object.hasOwn(a, "comment")) {
      delete rec.frames[source];
    }
    return annotationFlush();
  });
  await applyFilter(false, false);
  const warning = await saving;
  if (warning) {
    status(warning);
  }
}
async function setReference(p) {
  if (busy || (p && (!Number.isFinite(p.ts) || packets[p.id - 1] !== p))) {
    return;
  }
  const input = $("filter"),
    draftText = input.value,
    draftRevision = filterEditRevision,
    committed = profile().query,
    activeProfile = profile(),
    selection = [input.selectionStart, input.selectionEnd];
  referenceFrame = p;
  refreshReference();
  const c = p ? captures[p.file] : null,
    source = p?.f["frame.source_number"];
  const saving = annotationJob(async () => {
    if (!p) {
      annotationDB.reference = null;
      return annotationFlush();
    }
    if (c.liveMeta) {
      return "Live reference is retained in this session and workspace exports";
    }
    const key = await annotationIdentity(c);
    annotationDB.captures[key] ??= {
      name: c.name,
      size: c.source.size,
      frames: {},
    };
    annotationDB.reference = { key, frame: source };
    return annotationFlush();
  });
  await applyFilter(false, false, true, committed, true);
  if (
    filterEditRevision === draftRevision &&
    profile() === activeProfile &&
    profile().query === committed &&
    input.value !== draftText
  ) {
    input.value = draftText;
    input.setSelectionRange?.(...selection);
  }
  const recid = selectedMessage
    ? psMessageRecordId(selectedMessage.id) +
      (config.sduRows && selectedSduIndex !== null ? "_sdu_" + selectedSduIndex : "")
    : selected;
  if (recid && grid.get(recid)) {
    grid.select(recid);
  }
  const warning = await saving;
  if (warning) {
    status(warning);
  }
}
function bookmarkPacket(p) {
  return changeAnnotation(p, "bookmark", !p.f["frame.bookmarked"]);
}
function editPacketComment(p) {
  if (busy) {
    return;
  }
  commentTarget = p;
  $("packetCommentTitle").textContent = "Packet comment · #" + p.id;
  $("packetCommentMeta").textContent =
    captures[p.file].name +
    " · Source frame " +
    p.f["frame.source_number"] +
    " · " +
    annotationIso(p);
  $("packetCommentText").value = p.f["frame.comment"] || "";
  $("packetCommentRemove").disabled = !p.f["frame.comment"];
  $("packetCommentDialog").showModal();
  $("packetCommentText").focus();
}
function finishPacketComment(remove = false) {
  const p = commentTarget,
    v = remove ? "" : $("packetCommentText").value;
  if (!p) {
    return;
  }
  if (new TextEncoder().encode(v).length > 65535) {
    alert("Comment exceeds 65535 UTF-8 bytes");
    return;
  }
  $("packetCommentDialog").close();
  return changeAnnotation(p, "comment", v.trim() ? v : "");
}
$("packetCommentSave").onclick = () => finishPacketComment();
$("packetCommentRemove").onclick = () => finishPacketComment(true);
$("packetCommentCancel").onclick = () => $("packetCommentDialog").close();
$("packetCommentText").onkeydown = (e) => {
  if (e.ctrlKey && e.key === "Enter") {
    e.preventDefault();
    finishPacketComment();
  }
};
$("referenceBadge").onclick = () => setReference(null);
