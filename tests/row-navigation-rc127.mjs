import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8"),
  core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const worker = fs.readFileSync(
  new URL("../src/workers/index-and-decode.js", import.meta.url),
  "utf8"
);
const packetGrid = fs.readFileSync(new URL("../src/ui/packet-grid.js", import.meta.url), "utf8");
const frameNavigation = fs.readFileSync(
  new URL("../src/ui/frame-navigation.js", import.meta.url),
  "utf8"
);
const protocolFields = fs.readFileSync(
  new URL("../src/ui/protocol-fields.js", import.meta.url),
  "utf8"
);
const grab = (source, a, b) => {
  const i = source.indexOf(a),
    j = source.indexOf(b, i + 1);
  assert(i >= 0 && j > i, a);
  return source.slice(i, j);
};
vm.runInThisContext(core);
const reg = compileRegistry(defaultConfig(), new Map([["myproto.id", "ID"]]));
const p = {
    id: 1,
    file: 0,
    f: {
      tcp: true,
      "tcp.dstport": 4840,
      "reassembly.message": [1, 2],
      "pdu.myproto.id": 42,
      "myproto.id": 42,
    },
  },
  a = {
    id: 1,
    kind: "TCP PDU",
    protocol: "Custom",
    frame: 1,
    frames: [1],
    fields: { "myproto.id": 42 },
    appData: new TextEncoder().encode("yes:needle"),
  },
  b = {
    id: 2,
    kind: "TCP PDU",
    protocol: "Custom",
    frame: 1,
    frames: [1],
    fields: {},
    appData: new TextEncoder().encode("other"),
  };
assert.equal(psRegistryField(psMessageFieldView(a, p), "myproto.id", reg.known), 42);
assert.equal(psRegistryField(psMessageFieldView(b, p), "myproto.id", reg.known), undefined);
assert.equal(psRegistryField(psMessageFieldView(b, p), "tcp.dstport", reg.known), 4840);
const ctx = vm.createContext({
  captures: [],
  packets: [p],
  unifiedRows: [a, b],
  filterGeneration: 1,
  packetStores: { fields: {} },
  performance,
  tick: async () => {},
  console,
  bitmapCombine,
  bitmapNumericSource,
  bitmapNumericComparator,
  psMessageFieldView,
});
vm.runInContext(
  grab(worker, "const bitmapCache = new Map();", "function makeDecodeWorker(") +
    grab(packetGrid, "function psScopedRawMatch(", "function renderPage("),
  ctx
);
const q = reg.compileView('tcp.reassembled.data contains "needle"');
// Prime the old frame cache, then request exact per-message results. A warm
// frame bitmap must never substitute for the per-message reconstruction pass.
const metrics = () => ({ hits: 0, misses: 0, operations: 0 });
assert.equal((await ctx.evalBitmap(q.plan, 1, 1, metrics()))[0], 1);
const rowHits = new Set(),
  bits = await ctx.evalBitmap(q.plan, 1, 1, metrics(), 0, new Map(), false, rowHits);
assert.equal(bits[0], 1);
assert.deepEqual([...rowHits], [1]);
const frameMap = new Map([[q.plan, bits]]),
  messageMap = new Map([[q.plan, rowHits]]),
  raw = (leaf, fields, r) => ctx.psScopedRawMatch(frameMap, messageMap, p, leaf, r);
assert(uaSduMatches(q.plan, a, p, null, raw));
assert(!uaSduMatches(q.plan, b, p, null, raw));
assert(ctx.psScopedRawMatch(frameMap, messageMap, p, q.plan, null));
const mixed = reg.compileView('frame.virtual && tcp.reassembled.data contains "needle"');
const leaf = mixed.plan.b;
const typedRaw = (l, f, r) =>
  ctx.psScopedRawMatch(new Map([[leaf, bits]]), new Map([[leaf, rowHits]]), p, l, r);
assert.deepEqual(
  psTypedRows(p, [a, b], [a, b], psTypedRowPlans(mixed.plan), typedRaw, false, null, {
    pdu: true,
    sdu: true,
  }),
  ["msg_1"]
);
const inverse = reg.compileView('frame.virtual && not (tcp.reassembled.data contains "needle")');
const invLeaf = inverse.plan.b.a;
assert.deepEqual(
  psTypedRows(
    p,
    [a, b],
    [a, b],
    psTypedRowPlans(inverse.plan),
    (l, f, r) =>
      ctx.psScopedRawMatch(new Map([[invLeaf, bits]]), new Map([[invLeaf, rowHits]]), p, l, r),
    false,
    null,
    { pdu: true, sdu: true }
  ),
  ["msg_2"]
);
ctx.unifiedRows = [
  { ...a, kind: "IP Datagram", group: { data: a.appData } },
  { ...b, kind: "IP Datagram", group: { data: b.appData } },
];
ctx.fragmentPayload = async (g) => ({ data: g.data });
const ip = reg.compileView('ip.reassembled.data contains "needle"'),
  ipRows = new Set();
assert.equal((await ctx.evalBitmap(ip.plan, 1, 1, metrics(), 0, new Map(), false, ipRows))[0], 1);
assert.deepEqual([...ipRows], [1]);
console.log(
  "PASS RC127 exact TCP/IP raw-message hits, warm cache isolation, negation, sibling alias isolation"
);
// Actual RC105 OPC UA capture: two TCP wire PDUs complete in frame 4,
// but only one contains the text 99. Exercise production bitmap evaluation.
const file = fs.readFileSync(new URL("./fixtures/rc105/opcua-sdus.pcap", import.meta.url)),
  buf = file.buffer.slice(file.byteOffset, file.byteOffset + file.byteLength);
const realPackets = [...parseCapture(buf)].map((m, i) => ({
    ...m,
    ...decode(buf, m),
    id: i + 1,
    file: 0,
  })),
  network = transportIndex(true);
for (const p of realPackets) network.add(p);
const flow = [...network.flows.values()][0],
  stream = await streamParts(flow, [{ buf }], 0, true),
  wire = uaReassembledPDUs(stream, 50001, 4840).out;
const wireRows = wire.map((r, i) => ({
  kind: "TCP PDU",
  protocol: "OPC UA",
  id: i + 1,
  frame: r.ids.at(-1),
  frames: r.ids,
  fields: r.fields,
  appData: r.data,
}));
for (const p of realPackets)
  p.f["reassembly.message"] = wireRows.filter((r) => r.frames.includes(p.id)).map((r) => r.id);
assert.equal(wireRows.filter((r) => r.frame === 4).length, 2);
ctx.packets = realPackets;
ctx.unifiedRows = wireRows;
ctx.filterGeneration = 2;
ctx.invalidateBitmaps();
const realQuery = reg.compileView('tcp.reassembled.data contains "99"'),
  realHits = new Set();
await ctx.evalBitmap(
  realQuery.plan,
  realPackets.length,
  2,
  metrics(),
  1,
  new Map(),
  false,
  realHits
);
assert.deepEqual([...realHits], [1, 2, 3]);
assert.equal(wireRows[3].frame, 4);
assert(!realHits.has(4));
console.log("PASS RC127 real OPC UA PCAP: 3 exact wire PDU hits, sibling in frame 4 excluded");
// Actual production Go-to-frame path with a virtual-only result. Return restores
// that exact row, not the physical backing frame.
const nodes = new Map(),
  $ = (id) => {
    if (!nodes.has(id))
      nodes.set(id, {
        hidden: true,
        value: "",
        textContent: "",
        close() {},
        showModal() {},
        focus() {},
        select() {},
      });
    return nodes.get(id);
  };
const virtual = "msg_1_sdu_0",
  nav = vm.createContext({
    $,
    packets: [p],
    view: [p],
    page: 0,
    frameContext: null,
    selected: null,
    selectedMessage: a,
    selectedSduIndex: 0,
    busy: false,
    config: { navigation: { enabled: false } },
    applyFilter: { typedRows: new Map([[1, [virtual]]]) },
    psSelectionRecordId,
    psFrameRowVisible,
    document: {
      addEventListener() {},
      querySelector() {
        return null;
      },
    },
    fmt: String,
    status() {},
    packetDisplayView() {
      return nav.frameContext?.rows || nav.view;
    },
    renderPage() {
      nav.grid.records = (nav.frameContext ? [1] : [virtual]).map((recid) => ({ recid }));
    },
    grid: {
      records: [{ recid: virtual }],
      selectNone() {
        this.selection = null;
      },
      select(id) {
        assert(this.records.some((r) => r.recid === id));
        this.selection = id;
      },
      get(id) {
        return this.records.findIndex((r) => r.recid === id);
      },
      scrollIntoView() {},
    },
    selectPacket(id) {
      nav.selected = id;
      nav.selectedMessage = null;
      nav.selectedSduIndex = null;
    },
    onPacketGridClick(e) {
      assert.equal(e.recid, virtual);
      nav.selected = null;
      nav.selectedMessage = a;
      nav.selectedSduIndex = 0;
    },
  });
vm.runInContext(
  grab(frameNavigation, "function frameContextReturn() {", "function openGotoFrame("),
  nav
);
assert.equal(nav.jumpTimeline(1), true);
assert(nav.frameContext);
assert.equal(nav.grid.selection, 1);
assert.equal(nav.frameContext.record, virtual);
nav.frameContextReturn();
assert.equal(nav.frameContext, null);
assert.equal(nav.grid.selection, virtual);
assert.equal(nav.selectedMessage, a);
assert.equal(nav.selectedSduIndex, 0);
// Concurrent selections on the same physical frame must not overwrite newer detail.
const pending = [],
  details = [],
  scopes = [{ path: "A" }, { path: "B" }],
  detail = vm.createContext({
    $,
    packets: [p],
    selected: null,
    selectedSduIndex: null,
    detailRequest: 0,
    psPacketSdus: () => scopes,
    psSduDetailFields: (s) => [s.path],
    detailGroups: [],
    psSduContextGroups: () => [],
    psSduFieldView: () => ({}),
    setDetailGroups: (g) => details.push(g[0].name),
    mark() {},
    selectPacket(id) {
      detail.selected = id;
      detail.selectedSduIndex = null;
      detail.detailRequest++;
      return new Promise((resolve) => pending.push(resolve));
    },
  });
vm.runInContext(
  grab(protocolFields, "async function selectPhysicalSdu(", "function messageDetailGroups("),
  detail
);
const first = detail.selectPhysicalSdu(1, 0),
  second = detail.selectPhysicalSdu(1, 1);
pending[1]();
await second;
pending[0]();
await first;
assert.deepEqual(details, ["SDU · B"]);
assert.equal(detail.selectedSduIndex, 1);
assert.equal(psSelectionRecordId(1, null, 1), "sdu_1_1");
console.log("PASS RC127 virtual-only navigation and restore; same-frame concurrent SDU selection");
