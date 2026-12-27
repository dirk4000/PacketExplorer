## RC124 — Optional stateless live replay

A JavaScript plugin author may explicitly promise deterministic, side-effect-free final decoding:

```js
register({
    id: 'myproto',
    transport: 'tcp',
    ports: [32124],
    framing: {type: 'fixed', size: 4},
    stateless: true, // opt-in, default false
    fields: ['value'],
    decode(view, emit) {
        emit(0, view.getUint32(0));
    }
});
```

The promise means `decode` depends **only** on the bytes inside its DataView and the provided stage, frame, timestamp, ports and addresses. It must not depend on prior calls, mutable globals/closures, time/randomness, configuration read dynamically, I/O, backing-buffer offsets or bytes outside the view; it must not mutate the payload or metadata, retain decoder arguments, or rely on side effects (including counters or logging). PacketExplorer cannot prove this contract automatically. Use `stateless: false` or remove the property if in doubt. Plugin registration and framing/fragment callbacks are never cached.

The opt-in affects only live reanalysis of complete reconstructed TCP PDUs using fixed/length/custom framing, complete UDP application messages and IP datagrams. Native `desegment: true` routes remain uncached, as do Lua/Wasmoon, physical packets, selected-detail/debug, probes, log-enabled or profiling-enabled runs, rejected decodes and errors. Existing registrations (including `workerSafe: true`) do not opt in implicitly. All metadata and all visible bytes must match exactly, so identical payloads from distinct frames are not conflated. Successful emitted fields, repeated values, SDU scope records, comments, Expert Info and column values are copied and replayed; current message attribution and projections run normally.

Entries are in-memory only, with an estimated 8 MiB / 2,048-entry LRU limit per active project. Inputs over 64 KiB and estimated outputs over 256 KiB are not admitted. Plugin reload, disabling/editing routes, static reanalysis and capture close or replacement discard the cache. Settings → Plugins shows eligible routes as “stateless live replay”; analysis performance diagnostics include `jsReplayCache` hits, misses, decodes, entries, estimatedBytes, evictions and bypasses.

## RC71 — Log levels and checkpoint debugger

## RC88 — Reconstructed-message Expert Info and comments

Plugin-generated comments and Expert Info now work for accepted, fully reconstructed TCP PDUs, custom UDP application messages (Compiled IR/JavaScript), and reassembled IP datagrams with Lua/Wasmoon/JavaScript UDP decoders. Existing physical packet behavior is unchanged. Wasmoon still does not implement custom UDP application fragmentation.

The existing API is unchanged: Lua uses `pinfo:add_packet_comment(text)` and `tree:add_proto_expert_info(expert, text)`; JavaScript declares `comments: true, expert: true` and uses `meta.addPacketComment(text)`, `meta.addExpertInfo(...)` or `tree.addExpertInfo(...)`. The analysis controller selects the reconstructed stage internally. Probes, rejected/failed decodes, incomplete messages and selected-detail/debug replays do not commit generated entries.

Each successful message owns its comments/findings. Source frames remain linked; only the completion frame receives the aggregated comment and filter projection. Two messages completing in the same frame are counted as two occurrences, even for identical findings. Expert Overview distinguishes physical packets from reconstructed messages. Click Messages for occurrence IDs, Open message for the exact reassembled tree, or Go to frame for the completion frame without altering the display filter. Message IDs are specific to the current analysis snapshot; refresh after reindexing/live changes. CSV includes scope/message ID. The main virtual application rows show their own events rather than the sibling PDUs' events. Unified Reassembly has a dedicated readable plugin event section and its search includes event text.

Filters: `expert.plugin.severity == "WARN"`, `expert.reassembly.key`, `expert.reassembly.message`, `expert.packet.key`, `frame.plugin_comment.reassembled contains "Decoded"`, and combined `comment`. The completion frame aggregates physical and reconstructed findings, while the message row evaluates its own findings. On physical frames the engine-specific comment fields remain physical-only; the reconstructed comment field carries the generated message projection. Manual/imported comments are separate and unchanged. Timed PCAPNG export includes the combined comment on the completion frame; PCAPNG reimport treats it as an imported comment, not live message metadata.

Limits: up to 16 distinct expert findings per engine per message, existing 8-comment/4096-character (Wasmoon byte) limit per engine, 128 projected expert findings and 16,384 UTF-16 code units of projected reconstructed comments per completion frame. Additional events remain on their respective message rows; the UI signals projection limits. Reanalysis replaces previous projections and preserves physical/manual events. PCAPNG retains its 65,535 UTF-8 byte option limit. Lua-to-JS automatic conversion of comment API remains unsupported; the JavaScript examples are explicitly hand-extended from the existing example.

To test: load `examples/reassembly/media-tcp.pcap` with `media-tcp-events.lua` or `media-tcp-events.js` (enable only one decoder on port 32151). Both PDUs complete at frame 6 and yield two NOTE findings for “Media message reviewed”, with distinct reconstructed message IDs. For custom UDP use `media-udp-events.lua` or `media-udp-events.js` with `media-udp.pcap`. The Lua TCP example works in both IR and Wasmoon. The UDP application-fragment example requires IR or JS.


```js
psLog.info("Plugin registered");
psLog.debug("Sequence", sequence);
psLog.warn("Short packet", meta.frame);
psLog.error("Invalid message");
if (psLog.enabled("trace")) psLog.trace("Expensive detail", sequence);
if (psDebug.enabled) psDebug("Header decoded", {view, sequence});
```

All level names (trace/debug/info/warn/error) are lowercase in the API, or use the convenience methods. `psLog(level,...args)` also works. `psPrint` maps to INFO. Capture is off by default; logs include level, plugin, route, stage and frame where available, and are not indexed fields. Recording is capped at 500 entries, each at 2048 characters. The minimum level applies to future events; search filters displayed retained entries. Worker-safe bulk decode remains eligible with logging off. As before, standalone framing callbacks may lack packet context.

`psDebug(label, variables)` is a no-op in regular decode. Guard variable-object construction with `psDebug.enabled`. A separate replay worker starts from fresh plugin initialization and the selected payload, not the state after prior packets. The UI displays only explicitly supplied top-frame variables; caller frames provide names/source but no automatic caller locals. Scalar and DataView/typed array preview supported; payload-backed memory ranges are linked. The line number is inferred from JS stack/sourceURL. Browser native DevTools can set real breakpoints and inspect arbitrary JS locals; PacketExplorer cannot suspend arbitrary JS execution in its own UI. DOM-dependent plugins may not work in the replay worker. See `examples/js/power-debug.js`.

## RC58 — Protocol presence and filter names

A registered JS decoder with ID `myproto` is filterable using `myproto` or `js.myproto` once decoding succeeds (including `no_fields`). Its declared fields retain the `js.myproto.*` namespace: `js.myproto.field1 == 42` matches ordinary and reconstructed decoding. Existing `pdu.js.myproto.field1` and `reassembled.js.myproto.field1` filters remain stage-specific. Rejected, errored and awaiting-message decoder statuses do not establish application protocol presence.

## RC57 — Debug print

Registered JS plugin source now receives a synchronous `psPrint(...args)` function in addition to `register`. Use for initialization and decoder debug messages. Converts scalar arguments to tab-separated text (null/undefined as nil). Output is session-local and opt-in through Plugin diagnostics → Dissector print log. Log includes route context while inside a decode, including probes. Some direct framing callbacks lack a frame context. It is not a field emission and does not change packet indexing. Worker-safe JS plugins are routed to the main decode path while capture is enabled; when off, normal worker eligibility is retained. The API does not expose DOM or browser print dialogs; imported trusted JS still has the existing full page privileges.

## RC52: Native TCP desegment mode

To port a Wireshark-style TCP dissector without rewriting it as a separate framing callback, the generated registration uses desegment: true (TCP only, no framing, fragment or workerSafe). In this opt-in mode, the regular decode callback reads/writes meta.desegmentLen (additional bytes, not total length), meta.desegmentOffset (offset of incomplete message within current DataView) and meta.canDesegment; meta.savedCanDesegment exposes the initial value. Both length and offset start at zero. Numeric consumed-length returns or undefined are accepted; 0/false rejects. 0x0fffffff asks for the next TCP segment; 0x0ffffffe (until FIN) is not implemented. Probe output is discarded. tree.addProtocol(label,off,len) explicitly tags a top-level protocol root; disjoint contiguous roots covering the complete region mark separate messages, otherwise a consumed region remains one row. Existing standard JS decode return rules are unchanged outside this opt-in mode. Native requests use the same bounded TCP assembly as Lua; the JavaScript decoder is trusted code and is not sandboxed.

## RC51: Message rows and Lua parity

For reconstructed messages, `columns: true`, `meta.setColumn('protocol','MEDIA')` and `meta.appendColumn('info', value, ' | ')` now label the individual virtual message row in the main packet list. A TCP frame containing multiple completed PDUs retains its original transport row and receives one child row per message. Select the child for its separate chunk tree and binary hex view. Disabling **Messages** restores the earlier aggregated display. Frame indexing and exports remain capture-based. Equivalent Lua APIs are described in LUA-API.md.

The RC50 JS fragment and framing API below is unchanged; RC51 adds the equivalent Compiled IR Lua callbacks, not arbitrary Wireshark desegmentation-property migration.

## RC50: UDP application-message reassembly

UDP is datagram-oriented. Reassembly above UDP needs protocol-specific fragment metadata; concatenating all datagrams of a flow would silently bridge loss or mix independent messages. An opt-in **UDP-only** JS registration may now supply both synchronous functions:

```js
register({
    id:'media_udp', transport:'udp', ports:[32150],
    fragment(tvb, meta) {
        if (tvb.byteLength <= 8) return null;
        return {id:tvb.getUint32(0), offset:tvb.getUint32(4), dataOffset:8};
    },
    framing(tvb) { /* inspect contiguous message prefix; return length */ },
    fields: ['...'],
    decode(tvb, emit, meta, tree) { /* complete message only */ }
});
```

* `fragment(tvb,meta)` receives one UDP transport payload (after IP defragmentation if enabled). Return a nonempty fragment descriptor: safe-integer or bounded string `id`, nonnegative byte `offset` in the reconstructed message, and `dataOffset` within the UDP payload. All bytes after `dataOffset` constitute the fragment. Return null for an invalid fragment. Do not retain or mutate either argument. The same direction, capture, interface/VLAN, port route and ID define a logical message; IDs must not be reused in that scope. Mixed transports and workerSafe are not supported for this registration.
* `framing(tvb)` is the same custom framing function as TCP: return a positive integer equal to the exact complete message length (which may be smaller than the available TCP bytes), a positive integer greater than the available bytes to request at least that many bytes before retry, zero if more are needed with unknown minimum, or -1 for invalid. A positive value greater than available is a lower bound, not a declaration that the eventual whole message necessarily has that length.
* UDP framing receives only the contiguous prefix starting at offset zero. It is retried when that prefix reaches the prior requested minimum. Offsets and message ID grouping allow out-of-order datagrams, exact duplicate suppression and conflict detection. UDP messages must end at the last fragment byte; unlike TCP, trailing data after a completed message is invalid.
* Only complete, nonconflicting messages call `decode` with `meta.stage === "message"`. It uses the normal boolean/undefined return and TreeItem API. The exact complete message bytes appear in Unified Reassembly and can be exported. Fields use `reassembled.js.<id>.<field>` on the completion frame. `udp.reassembly.status`, `udp.reassembly.message_id` (string), and `udp.reassembly.reassembled_in` are available per fragment. A fragment that adds no bytes is not listed as a contributing frame.
* Application reassembly must be enabled. Limits: 4 MiB per reconstructed UDP message, 4,096 fragments per group, 50,000 groups and 250,000 fragment descriptors per flow, 64 MiB retained completed UDP message bytes and the existing unified message cap. A conflict or incomplete message is not decoded. Offline analysis/reanalysis, not incremental live fragment state. Captures containing reused IDs require separate capture/flow or a custom epoch in the descriptor ID. There is no generic Lua-mode reassembly or migration of arbitrary Wireshark desegment properties in RC50.

The fixed/length/custom TCP framing paths continue to work. Non-framed UDP routes do not execute the new assembly code. See the two self-contained media examples and reproducible PCAPs in `examples/reassembly/`.

## RC45: Column overrides and 64-bit integers

Set `columns: true` in the registration to enable `meta.getColumn(key)`, `setColumn(key, value)`, `appendColumn(key, value, separator?)`, `prependColumn(key, value, separator?)`, and `clearColumn(key)`. Keys are `info` and `protocol`; values reset each call. Append/prepend insert the separator only if existing text is nonempty. The default packet columns are replaced only if the dissector sets an override. Calls are synchronous. Columns work with worker-safe UDP and normal packet/PDU decoding. Plugins that do not request columns retain the old API.

`emit` accepts a native BigInt in the range −2^63 through 2^64−1. For example:

```js
register({id:'counter',transport:'udp',ports:[32146],workerSafe:true,
    fields:['counter','delta'],
    decode(v, emit) {
        if (v.byteLength < 16) return false;
        emit(0, v.getBigUint64(0, false), 0, 8);
        emit(1, v.getBigInt64(8, true), 8, 8);
    }
});
```

BigInt is retained during the decoder's calculations, then serialized as an exact decimal string at `emit` for the existing Column Store, JSON and Lua parity. No conversion to `Number` occurs for emitted 64-bit values. The `int64(field)` display-filter helper converts decimal storage back to an exact integer for filtering (also handles unsigned values). Use `int64(js.counter.counter) == 18446744073709551615` or exact quoted decimal equality. Generic numeric graphs, sorting and virtual arithmetic are not upgraded to BigInt by this release. Do not mix JS Number and BigInt in arithmetic without an explicit conversion.

## RC44: Optional lazy TreeItem API (backward compatible)

The fourth argument of `decode(view, emit, meta, tree)` is a root TreeItem **only** during selected-packet or selected-PDU detail decoding. It is `undefined` in the bulk import, worker, re-index and PDU indexing paths. Existing three-argument decoders keep working. `emit(id, value, offset=-1, length=0, parent=undefined)` always indexes the value, and returns a TreeItem only in the detail pass. Never conditionally emit a field on the presence of `tree`. `emit` accepts an optional sixth `visible=false` parameter to keep an indexed field out of the structured detail (e.g. redundant enum label). Offsets are relative to the DataView, not the capture file. `length=-1` denotes the remaining view, and `(-1,0)` denotes no associated bytes.

```js
register({
    id: 'samples', transport: 'udp', ports: [32144], workerSafe: true,
    fields: ['count', 'value', 'scaled'],
    decode(v, emit, meta, tree) {
        if (v.byteLength < 1) return false;
        const n = v.getUint8(0);
        if (v.byteLength !== 1 + 2*n) return false;
        const header = tree?.addSubtree('Header', 0, 1);
        emit(0, n, 0, 1, header);
        const samples = tree?.addSubtree('Samples', 1, 2*n);
        for (let i=0; i<n; i++) {
            const off = 1+2*i, raw = v.getInt16(off, true);
            const node = samples?.addSubtree('Sample ' + i, off, 2);
            emit(1, raw, off, 2, node);
            emit(2, raw*0.25, -1, 0, node)?.setGenerated();
        }
    }
});
```

TreeItem methods (return the item for chaining, except creation methods which return the child):

| Method | Meaning |
| --- | --- |
| `addSubtree(text, offset=-1, length=0)` | Create a nested presentation node. |
| `add(fieldId, value, offset=-1, length=0)` | Detail-only field insertion convenience. Do **not** substitute for unconditional `emit`; tree is absent during bulk indexing. |
| `addSubtree(text)` | Text-only node without byte range. |
| `setText(text)`, `appendText(text)`, `prependText(text)` | Modify presentation label without modifying field key. |
| `setGenerated(flag=true)` | Mark computed value. |
| `setHidden(flag=true)` | Hide node and descendants in structured detail; emitted values remain filterable. |
| `setLength(length)` | Change associated byte range; validated against the current view. |
| `addExpertInfo(message, group='', severity='')` | Display-only expert child. Emit a registered expert field separately when filtering is required. |

Do not retain a TreeItem after the synchronous callback. The detail collector is capped at 1,024 nodes, labels at 4,096 characters. The existing output limit of 4,096 emitted values applies to both passes. Detail-only decoding is not included in the cumulative import profiler. Code must be stateless and deterministic: reselecting a packet may invoke it again. The detail collector is never instantiated for bulk decoding; extra emit arguments and optional chaining are still executed, so benchmark your protocol.

The packet protocol grid uses an expandable tree and original-packet byte marking; `Unified Reassembly` lazily reconstructs the selected framed TCP PDU and displays its Lua/JS tree with independent PDU-relative byte ranges and a 4 KiB selected-range hex preview. No per-PDU byte copies or TreeItems are retained merely for display. Selecting a PDU can repeat stream reconstruction. IP datagram trees, complete Wireshark TreeItem parity, editable preferences, and Wasmoon detail support are not part of this extension. See `examples/integration/chunked-telemetry.{lua,js,pcap}` and `examples/js/telemetry.js`.

## RC43: Multi-transport registrations

Use `transports: {udp:[32000], tcp:[32000]}` instead of `transport` and `ports` when one stateless decoder serves both transports. A single protocol ID and catalog are shared. `workerSafe: true` applies only to UDP; TCP remains serial. This version supports `framing` only with a TCP-only registration. Mixed TCP/UDP routes decode TCP segments unless a separate framing-aware design is used.

# PacketExplorer JavaScript Dissector API v1 (RC38)

The high-performance path is ordinary synchronous JavaScript executed by the browser's JS engine. It does not go through the Lua IR or Wasmoon and has no Lua instruction budget. It is an extension API for **trusted, reviewed code only**, not a sandbox. A script has the privileges of the PacketExplorer page; it can access files already loaded into the page, read/modify application state, use network APIs or hang the UI. Do not use an unknown plugin. A trusted plugin may remain enabled after reloading the application; ZIP/workspace imports always disable JavaScript plugins until explicitly enabled again.

## Start

1. Settings → Plugins → Import trusted JS dissectors; select a `.js` file.
2. Enable the file, accepting the explicit trust confirmation. Stop any live reception before changing plugins.
3. Check Plugin Registration Status and Registered Decoder Routes. Existing captures are re-indexed. Enable application reassembly for framed TCP.
4. Open `examples/js/dissectors.pcap` and enable `telemetry.js`, `length-framed.js`, `custom-framing.js`.

```js
register({
    id: 'sensor',
    transport: 'udp',
    ports: [32000],
    fields: ['sequence', 'speed'],
    decode(v, emit, meta) {
        if (v.byteLength < 6) return false;
        emit(0, v.getUint32(0));       // big-endian by default
        emit(1, v.getInt16(4, true) * 0.1); // little-endian
    }
});
```

Filters: `js.sensor.sequence == 42`, `js.sensor.speed > 50`. Fields are also available as columns and in the protocol detail pane. A `.js` file is a plain script, not an ES module; it can call `register` more than once at initialization, declare helpers and create constants once. Source is compiled with the browser's `Function` constructor, not interpreted by PacketExplorer. No npm dependency, imports, or asynchronous plugin callbacks are part of the API.

## Registration contract

| Property | Contract |
| --- | --- |
| `id` | Unique lowercase identifier (`[a-z][a-z0-9_]{0,47}`) |
| `transport` | `udp` or `tcp` |
| `ports` | 1–256 integer ports, 0–65535; either source or destination matches. If distinct rules match, destination wins. One JS decoder per transport/port. |
| `fields` | Ordered array (max 256) of field name strings or `{name, description}`; dots in a name create a hierarchical field path. `status` and `error` reserved. |
| `decode(view, emit, meta)` | Synchronous. Return `false` for invalid payload; `true` or no return for accepted. Exceptions are reported per frame/PDU. |
| `framing` | Optional TCP PDU framing, or custom UDP message framing with the RC50 fragment callback. Without TCP framing, TCP decode receives individual segment payloads. |
| `fragment` | Optional UDP application-fragment descriptor callback; requires custom framing (RC50). |
| `workerSafe` | Optional `true` for stateless UDP registrations. Allows decoding in existing parallel file-import workers; defaults to false. |

Names are prefixed with `js.<id>.`; all registrations occur once during activation, never in the packet loop. Duplicate route/ID or invalid initialization rejects the whole file's registration. Native, Lua and JS decoders can coexist; JS framing overrides automatic/native and Protocol Designer framing on its selected TCP route. Port assignments are currently declared in JS, not in the native Decode As selector.

## Hot-path contract

- Parameter names are not part of the API: `decode(tvb, emit, meta, tree)` and `decode(view, emit, meta, tree)` receive exactly the same arguments. RC49-generated migrations preserve the original Lua buffer name when it is safe, otherwise use `view`.
- `view` is a standard `DataView` with its own offset and length. Offset 0 is the first **payload** byte (not Ethernet/IP/TCP header). `getUint8`, `getInt16`, `getUint32`, `getFloat32`, etc. access the bytes directly. Validate lengths before reads. Endianness follows the JS DataView API (`true` = little endian).
- View is **read-only by contract**. Never call set methods, mutate `view.buffer`, or retain the view/buffer; it may reference a whole cached file block. If a temporary byte view is needed, use `new Uint8Array(view.buffer, view.byteOffset, view.byteLength)` (no copy) only for the duration of this call.
- `emit(fieldId, value)`: numeric zero-based index into `fields`, finite Number, Boolean or string (max 65,536 chars). Emit a field multiple times to produce multiple values. Max 4,096 emitted values per call. Only fields emitted by a successful decode are committed; a false return or exception discards partial results. Use strings for exact 64-bit values outside `Number.MAX_SAFE_INTEGER`; BigInt is not a supported field value in v1. The column store retains values, not the view.
- `meta` is a temporary reusable object: `stage` (`packet`, `datagram`, `pdu`, `message`), `frame` (1-based completion/current frame), `srcPort`, `dstPort`, `src`, `dst`, `timestamp` (seconds since Unix epoch or null). Do not mutate/retain it. Do not rely on call order or persistent state; reanalysis/append may invoke the decoder again.
- `decode` must be synchronous and bounded. No promises, I/O, UI or per-packet logging. Prefer fixed numeric field IDs, numeric loops, precomputed dictionaries and stateless parsing. Avoid allocating packet objects, JSON, `Array.from`, hex strings, or intermediate arrays. TextDecoder may be constructed once at registration for genuinely textual fields.
- `js.<id>.status`: `decoded`, `no_fields`, `rejected`, `error`, `awaiting_pdu`, `awaiting_message`, `awaiting_datagram`, `no_payload` (framed TCP). `js.<id>.error` contains exception text. PDU counterparts have `pdu.` prefix; reassembled IP datagrams use `reassembled.`. Framing errors and incomplete stream tails appear in Unified Reassembly notes. The diagnostics table counts frames (not PDUs) for TCP. Multiple PDUs in a completion frame aggregate field values; use the Unified Reassembly view to see each PDU separately.

## TCP reassembly

Enable Settings → Performance & Storage → Application reassembly (and IP reassembly if required). PacketExplorer assembles directions independently with sequence ordering, overlap checks and gap handling. Plugin framing gets a contiguous stream view (offset zero at the next candidate PDU); decoder gets exactly one complete PDU including its header. `framing` is not a decoder and must not emit fields.

```js
register({
    id: 'control', transport: 'tcp', ports: [32071],
    framing: {type:'length', offset:0, bits:16, endian:'be', add:2},
    fields: ['type', 'request_id'],
    decode(v, emit) {
        if (v.byteLength < 7) return false;
        emit(0, v.getUint8(2));
        emit(1, v.getUint32(3));
    }
});
```

Length framing: `bits` 8/16/32, zero-based `offset`, `endian` `be`/`le`, `add` signed adjustment (e.g. +2 if the length excludes a two-byte prefix). Fixed framing: `{type:'fixed',size:8}`. Custom framing: `framing(view) { ... }` returns positive complete PDU length, zero if header/incomplete, or -1 for invalid. A positive length greater than available bytes is treated as incomplete. Do not scan arbitrarily far. Example `custom-framing.js` handles optional timestamp in a variable header.

Filter `pdu.js.control.request_id == 7`. Fields appear on the completion frame, not all contributing segments. Unified Reassembly lists frame references and allows PDU export. Existing limits apply: 32 MiB per direction, 20,000 PDUs per direction and app-wide caps; gaps, invalid headers or conflicting overlaps stop automatic parsing. TCP PDU path uses existing stream assembly buffers and is not end-to-end zero-copy. UDP IP-fragment completion uses the existing reconstructed datagram path (not separately browser-tested in RC34). No arbitrary stream-state API or TCP application transaction correlation API in v1.

## Examples and benchmarks

- `telemetry.js`: UDP fixed header, enum, mixed endian, repeated samples; fields `js.telemetry.speed`, `js.telemetry.sample`.
- `length-framed.js`: TCP length prefix, multiple values, request/response ID; `pdu.js.control.request_id == 7`.
- `custom-framing.js`: TCP with variable header; `pdu.js.variable.timestamp == 123`.
- `dissectors.pcap`: 12 synthetic packets including both UDP directions, malformed UDP, multiple TCP PDUs in one segment and fragmented PDUs across TCP segments; import the three plugins above.
- `benchmark.js`: four numeric values per matching UDP payload. `python tests/js-benchmark.py` generates 380,000 packets (199,880,024 bytes), compares import with plugin off/on and validates all 1.52 million data field values and a filter. Requires Playwright Chromium; W2UI testdouble, not real W2UI. Results in `tests/results/js-benchmark.json`.

RC34 measurements remain a historical baseline. RC36 measures 3.257 s without a plugin, 4.564 s with main-thread JavaScript, 3.895 s with worker JavaScript. Identical 380,000 packets, four numeric fields, two workers, W2UI testdouble. File-reader bytes fall from 399,782,074 to 199,891,754. The remaining JS indexing scan (44.2 ms in worker mode) skips existing worker results, compared with 698.2 ms in main-thread mode. This is not a measurement of the isolated worker decoder time. See `tests/results/js-worker-import.json`.

## RC36 worker-safe UDP contract

```js
register({
    id: 'sensor', transport: 'udp', ports: [32000],
    workerSafe: true,
    fields: ['sequence', 'speed'],
    decode(v, emit, meta) {
        if (v.byteLength < 6) return false;
        emit(0, v.getUint32(0));
        emit(1, v.getInt16(4, true) * 0.1);
    }
});
```

Opt in only if the entire plugin source initializes in a Worker (no DOM, window, storage or UI dependencies), and decode is deterministic, synchronous, bounded and independent of packet order and mutable cross-packet state. Each worker initializes its own project. Never mutate or retain DataViews or metadata. Worker output is merged in capture order; `meta.frame` is the global PacketExplorer frame number, including appended captures. Destination-port precedence remains unchanged even if the destination decoder is main-thread only. The compiler-generated UDP migrations opt in; review before enabling.

Parallel processing applies to file-import batches when at least two decode workers are configured and the capture is at least 512 KiB. Smaller captures, single-worker configurations, re-indexing after plugin changes, framed TCP and IP fragment completion use the existing paths. No change to native/lua decode or existing filter namespaces. A failed worker is terminated and native decoding continues; affected worker-safe routes are marked `error`, without automatic main-thread plugin retry for that batch. The existing worker batch timeout is 60 s. This is **not a security sandbox or a universal watchdog**: initial activation and re-indexing still execute trusted code in the page. Worker-safe flags are assertions by the author, not static verification. Per-plugin timings, real W2UI, and large TCP/live benchmarks remain open.

## RC37 profiling

Enable Settings → Plugins → Dissector performance before decoding. The report separates main-thread, worker and PDU calls and is cumulative until reset. With profiling off there are no per-call timer reads or profiling counter updates. The API contract is unchanged.

## RC38 background re-index and TCP reconstruction

`workerSafe: true` remains an explicit stateless UDP opt-in. The existing registration works for initial imports and re-indexing already loaded captures with at least 1,024 frames. Worker metadata use the original global frame number, source/destination and timestamp. The application preserves packet order when committing columns. Worker execution errors during re-index are exposed through `.status` and `.error`; no rerun of an affected worker batch on the page. If pool allocation itself fails before processing, the previous serial path remains available, with a warning in performance diagnostics.

TCP uses whole stream directions as the work unit. Static fixed/length framing and native application decoding are supported in the worker; dynamic framing functions and registered JS PDU decode callbacks execute on the page, preserving existing state semantics. HTTP duplex and reconstructed-IP payloads remain on the page. `workerSafe` does not newly apply to TCP plugins. Existing caps apply, and a direction over 100,000 packets uses serial reconstruction. The worker pool is not a security sandbox.

## RC42 integrated migration example

See `examples/integration/chunked-telemetry.js` (unmodified conversion output) and its original Lua and test PCAP. Static length-field framing is inferred from the canonical Wireshark wrapper; the existing JS API and namespace are unchanged.

## RC84: generated packet comments

Set `comments: true` in the registration object, then call `meta.addPacketComment(text)` during synchronous decode. Worker-safe UDP routes support it too.
RC88 permits accepted physical packet and confirmed reconstructed-message callbacks to publish comments. Other stages and speculative probes do not publish. Up to 8 distinct nonblank strings, max 2048 UTF-16 code units (IR/JS) or UTF-8 bytes (Wasmoon) each and 4096 joined total. Limit/type violations fail the callback. Decode rejection/error does not publish comments. Generated comments are separate from manual/imported comments; filter `frame.plugin_comment`, `frame.plugin_comment.lua`, `frame.plugin_comment.js` or combined `comment`. Reindexing replaces generated values; disabling removes the affected engine's generated values. Timed PCAPNG export includes combined comments; reimport treats them as imported comments. Debug replay does not commit comments. No automatic Lua-to-JS migration of this API.

Expert classification is available in selected details; global Expert overview does not yet aggregate all plugin experts.

## RC85: Expert overview

Register with `expert: true` to index diagnostics. Call `meta.addExpertInfo(message, group, severity[, fieldIndex])` or `tree.addExpertInfo(message, group, severity[, fieldIndex])`. Opted-in physical and reconstructed callbacks receive a tree for the expert path, including worker-safe UDP. Non-opted-in tree API stays detail-only.
Accepted physical packets and reconstructed messages are indexed (RC88). Up to 16 distinct events per engine per packet; message text clipped to 512 characters and metadata bounded. Message events are projected onto the completion frame, within the RC88 limits. Filter `expert.plugin` or `expert.plugin.severity == "WARN"`; group, protocol, message, engine are also available. Exact group filter from Expert overview binds one finding tuple. Individual multi-valued fields match independently. Built-in flags retain original filter names. Expert records are generated on indexing, not saved in PCAPNG or persisted as manual annotations.

## SDU-aware repeated structures (RC107)

Opt in with `sdus: true` in the registration object. On indexed decodes,
the tree is then also available to the decoder; use `tree.addSDU(label, offset, length)`
and put each instance's fields inside that node with `node.add(field, value, offset, length)`.
Offsets are relative to the dissected payload. Nested SDUs inherit their enclosing
fields; sibling instances do not contribute fields to each other. An ordinary
`addSubtree` is a display group, not a scope (an explicit `SDU: ...` label is also accepted).
Only the leaf SDUs are virtual rows. See `examples/js/sdu-demo.js` and
`examples/sdu-demo.pcap`. `js.sdujs.id == 1 && js.sdujs.value == 1` selects
frame 2, not frame 1. Registration without the opt-in retains the existing decode path.
