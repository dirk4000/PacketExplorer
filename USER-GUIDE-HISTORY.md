# PacketExplorer user guide history

For current workflows, see the [user guide](USER-GUIDE.md) and [practical training](TRAINING.md).

## RC127: physical frames, PDU and SDU rows

`frame.virtual` selects enabled virtual rows only; `frame.type == "sdu"` selects SDUs specifically. `frame.type == "pdu"` selects enabled PDU rows, and `not frame.virtual` selects physical frames. With SDU scope enabled, correlated OPC UA NodeID/Value conditions must match the same SDU. The optional legacy packet-wide scope remains available. Virtual rows never override the configured row visibility.

`tcp.reassembled.data` and `ip.reassembled.data` use the individual wire PDU or reconstructed IP datagram for virtual-row matching. `frame.bytes` and transport payload fields still describe physical source-frame bytes. Use `opcua.value.bytes` for exact decoded OPC UA Variant bytes within an SDU. A physical-frame jump from a virtual-only result opens temporary unfiltered context. Click the context return button to restore the previous filter and selected row.

## RC119: OPC UA wire chunks versus service rows

An OPC UA TCP PDU is a reconstructed wire chunk. An OPC UA Message is a decoded service body and can contain several SDUs. Both are PDU rows, but wire chunks show only their own decoded fields and cannot match a NodeID or Variant value taken from the physical completion frame. The NodeID and Variant byte fields on a decoded service or its SDUs refer to those rows only. For a strict list of matching service items, combine your filter with `frame.type == "sdu"`.

## RC117: filter virtual rows

Use the main display filter:
- `frame.virtual` or `frame.virtual == true`: only **enabled** virtual PDU and SDU rows.
- `frame.virtual == false` or `not frame.virtual`: only captured frames.
- `frame.type == "pdu"`: only enabled reconstructed application messages.
- `frame.type == "sdu"`: only enabled individual OPC UA / plugin SDUs.
- `frame.type == "physical"`: only captured frames.
- Combine with protocol fields, e.g. `opcua.node_id contains "ABC" && frame.type == "sdu"`.

Row-type filters now respect both visibility settings: the PDU/message rows toolbar toggle and Settings → General → Show individual SDU rows. They never add a disabled row type. Each visible SDU uses its own fields; if PDU rows are also enabled, they may match because one of their contained SDUs matches, while the parent can display several NodeIDs. Use the SDU type for an exact list of matching service items. Changing visibility reapplies the committed typed filter. Clearing the row-type condition restores standard filtering. Both fields are in autocomplete and available as packet-list columns. Capture export and other frame-based analysis still use unique physical backing frames.

## RC105: OPC UA SDU filtering

Settings → General → OPC UA service data units (SDUs):
- **Match conditions within the same SDU** (default on): a packet matches if at least one complete OPC UA top-level structured service array item satisfies the entire expression. NOT is applied to an individual item. Disable to use packet-wide alias semantics.
- **Show individual SDU rows** (default off): show matching service items as Mx.Sy below their frame; select one to display its fields and highlight its encoded range in reconstructed message bytes. Original frames are retained, and capture export never duplicates frames.
- Example: `opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02")`. For raw binary use `opcua.value.bytes contains 0x0102`.
- Explicit indexed paths without alias conditions still address the chosen indices. Native/plugin nested arrays, analysis tools other than the main display filter, and more granular SDU projection are not independently split by RC105.

## RC104: legacy Lua globals

Settings → Plugins → General → Source → Check syntax reports implicit globals as Warning rows. Double-click to jump to the assignment. Apply is not blocked by these warnings. The compiled interpreter supports the common legacy pattern of temporaries assigned without `local`, including in helpers and loops. They are isolated per source file and per packet; no accidental previous-packet values are retained. For truly stateful global code select Wasmoon. In Wasmoon the editor lint is best-effort for syntax supported by the IR parser, and the native runtime remains unchanged.

## RC103: Protocol Fields data and clipboard

The Value column renders a short preview for large values. The underlying W2UI record retains the complete decoder value, including original numeric arrays, strings and binary objects. Select a row and use Ctrl+C (Cmd+C on macOS), the Copy button or Copy selection / subtree in the context menu. All paths use the same complete source value, including collapsed parent trees and multiple selected rows. A binary buffer is copied as colon-separated hexadecimal text; numeric arrays as comma-separated values, with brackets when part of a hierarchy. Value search and byte marking still use original fields and byte spans. A short renderer preview is not a decoder limit; data unavailable because of capture truncation, encryption or unsupported decoding is not fabricated.

## RC102: Plugin editor and persistent runtime trust

Open Settings → Plugins → General → Source. Lua, JavaScript and TRDP XML sources open in a dedicated editor. Use **Check syntax**, then **Apply** (Ctrl+S) to save. Ctrl+G opens Go to line. Double-click or press Enter on a diagnostic with a valid source location to jump there. Refresh diagnostics collects existing registration errors and up to 20 distinct packet errors. Close prompts before discarding changes. Existing plugin activation is preserved unless you change Enabled after Apply. Invalid static syntax does not overwrite the installed source; a registration failure after saving is shown in Output. Wasmoon uses native runtime validation when an enabled plugin is applied, not the Compiled IR parser.

Settings → Security offers separate choices for Direct JavaScript and Wasmoon:

| Policy | Meaning |
|---|---|
| Yes | Trust sources for this runtime; skip individual runtime consent prompts. |
| No | Block this runtime, disable active affected plugins; Wasmoon falls back to IR. |
| Ask (default) | Ask when enabling a plugin, selecting Wasmoon or changing an enabled source. |

Save & apply persists the decision in browser localStorage for this page/origin. Settings and workspace imports cannot grant trust. A browser reset, private session or a different file URL/origin may lose or separate the choice. Previously explicitly enabled plugins remain enabled under Ask; No deactivates them. Yes does not enable newly imported plugins automatically. Direct JS has full page privileges; Wasmoon is not a hardened sandbox. Authenticity confirmation for user-supplied runtime assets remains separate.

## RC101: OPC UA value-specific search and byte highlighting

| Display filter | Search area |
|---|---|
| `opcua.value contains 04:00:00` | Actual encoded Variant value bytes, unquoted hex |
| `opcua.value.bytes contains 04:00:00:02` | Explicit alias for byte search |
| `opcua.value.bytes matches "04:00:00:[0-9a-f]{2}"` | Regex on normalized colon-separated hex |
| `opcua.value contains "Temperature"` | Existing decoded-value text search |
| `opcua.value == 42.5` | Existing decoded numeric comparison |
| `frame.bytes contains 04:00:00` | Whole physical frame, including unrelated fields |

A byte match never joins different Variant values. Primitive-array values are searched as one contiguous encoded array payload, excluding the array count; string/ByteString values exclude their length prefix. Other complex values use their encoded value span. Search results are attributed to the frame completing the decoded OPC UA message (including when the pattern appeared in an earlier TCP segment). This requires an accepted, retained decoded message; encrypted/undecoded content is not searched.

Select an original frame to highlight only the field bytes actually present in that frame. Select the corresponding reconstructed OPC UA Message to highlight the complete field, even when it spans several segments/chunks. Generated values or ranges without verified physical provenance get no fabricated highlight. Physical IP-fragment mapping is not implemented here.

Long arrays show their first elements and ellipsis; ByteStrings display their first hex bytes and byte count. Copy returns the full decoded value. Expansion/collapse retains scroll position (subject to normal end-of-list clamping), also with Protocol Fields Regex active.

## RC100: searching captured bytes and inspecting OPC UA batches

Use the main display filter (above the packet list), not the Protocol Fields search:

| Filter | Meaning |
|---|---|
| `frame.bytes contains 04:00:00:02` | Exact consecutive bytes anywhere in the captured frame, including headers |
| `frame.bytes contains 4:0:0:02` | Equivalent short hex notation |
| `frame.bytes matches "04:00:00:[0-9a-f]{2}"` | Case-insensitive regular expression over colon-separated two-digit hex bytes |
| `frame.bytes contains "ERROR"` | Exact UTF-8 bytes |
| `frame.bytes[12:2] == 08:00` | Two bytes at zero-based offset 12 (EtherType for an untagged Ethernet frame) |
| `opcua && frame.bytes contains 04:00:00:02` | Combine protocol and bytes |
| `frame.bytes matches "^04:00"` | Starts with these bytes |

Only captured bytes are searched: PCAP record headers, omitted bytes and reconstructed application messages are not part of this operand. For byte-oriented text regex, use the existing `frame matches "ERROR.*"` or `tcp.payload matches "ERROR.*"`. Regex can cost more than an exact binary search, particularly for large captures; prefer `contains` where possible.

In Protocol Fields, matching fields and ancestors are initially expanded when entering/changing a search. Collapse and reopen any matching subtree while the filter remains active; clearing the filter restores the previous tree state. Each OPC UA Read/Write item is a separate subtree, with canonical index paths used for display filters. Arrays retain their own collapsible value groups. Selecting a parent marks its encoded byte range where known; implicit values do not receive invented byte ranges.

# RC96 — Lua engine selection
In Settings → Plugins, enable only reviewed plugins. Select **Trusted Wasmoon** for the embedded Lua 5.4 interpreter or **Compiled IR** for the restricted optimized subset. Standard TCP desegmentation now activates in Wasmoon through this dialog; custom PacketExplorer framing/fragment callbacks still require IR. Stop live reception and let pending analysis complete before changing the engine, runtime assets, budget or installed plugins. Read the [plugin validation matrix](PLUGIN-VALIDATION.md) and [security guidance](SECURITY.md).

# PacketExplorer – detailed user guide and release history

Current documentation baseline: RC91. Start with [README.md](README.md) or [the illustrated project page](docs/index.html).

Open index.html in your browser. The standard build loads w2ui 2.0.0 from jsDelivr. Existing plugin, settings and annotation storage keys, workspace identifiers and Lua extension names remain compatible. Browsers can isolate storage by origin or local file path. For a move, export settings and plugin bundles in the previous version first.

- On screens up to 700 CSS pixels wide, use **Protocol fields** and **Packet bytes** to switch between the two detail panes. Selecting a field keeps its highlighting when you switch to the bytes. A reconstructed payload uses **Message bytes**. Wider screens keep both panes side by side; drag the divider (or focus it and use Left/Right) to adjust widths.
- The packet hex view and debugger Memory Watch use 8 bytes per row in narrow panes and 16 when space allows. Memory Watch keeps the same 512-byte page and offset scheme.
- Settings and Help topic lists scroll horizontally on small screens. In short landscape windows, scroll vertically to reach the lower panes.
- Settings groups the navigation by purpose and keeps plugin imports, runtime, diagnostics and debugging separate.
- Select a packet or reconstructed message and open **Settings → Plugins → Debug → Debug selection**. The w2ui Watch grid filters live across name, type, value and scope. Combine words, click column headings to sort, and press Escape inside the search box to clear. Click a linked buffer to inspect its bytes.
- Click a Call Stack frame to read its source and pre-statement variables. The next step follows the executing frame. The trace uses Compiled IR and the existing statement and variable limits.
- Drag a dialog title to move it. Double-click the title or use the maximize control to maximize and restore. Drag the lower-right corner to resize. Double-click that corner to forget a saved size. With the grip focused, use arrow keys to resize, Shift for larger steps and Home to reset. Normal sizes are saved per dialog when local storage is available. Positions are temporary.

## RC90 — Interactive low-latency live capture

In **File → Open WebSocket**, enable **Live append** and select an **Update interval** before connecting: 50 ms (Ultra low latency), 100 ms (Low latency, new default), 250 ms (Balanced), 1 s (Standard), 2 s, 5 s (High throughput), or 10 s. These are batch scheduling targets, not maximum display latencies. Backlogged ingestion remains bounded and sequential; a busy browser or open blocking dialog can delay publication. Browser background-tab timer throttling can also increase latency. Capture caps and original PCAP/PCAPNG timestamps are unchanged.

With Adaptive analysis at 50–250 ms, the first physical packet batch is published without waiting for a full IP/unified pass. The initial analysis becomes due 250–500 ms after that first append (depending on interval); subsequent full passes have that minimum gap plus the existing adaptive cooldown for expensive work. A due full pass can run on a later append or alone while idle. Full analysis can still block physical appends while running, and derived fields (including transactions, reconstructed PDUs, TCP expert findings and application protocol projections) may temporarily be incomplete or stale. Use **Every batch** to require the full snapshot before the grid update; stop receiving to drain all pending data and finish analysis. No packet timestamp or response-time calculation is changed.

In deferred append passes only, a stable filter snapshot allows incremental predicate evaluation for a restricted allowlist of physical Frame, Ethernet, IP/IPv6, TCP and UDP header fields and boolean combinations. Raw payload, virtual, application, expert and dynamic analysis predicates fall back to the full evaluation path. Query/profile/file changes, full analysis passes, and frame-context transitions also use the full path. The default/no-custom-virtuals path reuses immutable physical and displayed time-delta state where the previous snapshot matches; existing plain grid row objects are reused when sorting, paging, color rules and reconstructed message rows are absent. W2UI still refreshes (including visible cell values), and complex views may rebuild the complete grid. This is not a fully incremental TCP/IP/application analysis engine.

**Live latency** in the connection dialog shows the last batch, rolling mean, P95, P99 and maximum of the most recent 256 successful append batches. Each sample is the age of that batch's oldest complete record from browser WebSocket receive-event entry to packet-grid submission after follow-scroll / queued filter work. It includes filtered-out packets and is not per-packet or per-visible-row statistics; it is not actual display paint, TCP RTT, source-to-browser latency or derived-analysis freshness. The panel also reports pending record count, oldest pending receive age, last queue/processing times, filter evaluation and grid times, and last explicit Apply/Enter latency including time queued during an append. These metrics use the browser monotonic clock, never capture timestamps. Upper-bounded receipt tracking merges timestamps conservatively if more than 4,096 receipt groups are outstanding and labels that condition. The live badge shows the most recent browser grid latency; clicking it opens detailed statistics. For remote capture use tcpdump `-U`, a binary-safe pipe and a foreground browser; the capture timestamp itself remains authoritative for protocol response-time analysis.

**Reproducible tests:** `node tests/live-latency-rc90.mjs` verifies rolling statistics, cadence, incremental/full filter and delta equivalence, row reuse/fallback and draft preservation. `python tests/websocket-latency-rc90-browser.py` uses a real loopback WebSocket and W2UI test double; the full-W2UI foreground benchmark on real hardware is still a release gate. To measure it, start a live capture with 50/100/250/1000 ms, commit the intended filter, generate repeated known traffic, compare browser grid P95 with application timing from capture timestamps, then repeat with 100k+ accumulated records, active plugins, reassembly-dependent filters, pause/resume and background/foreground transitions. Target under 100 ms P95 in sparse/low-load sessions and under 250 ms in typical sessions, not guaranteed or measured targets. For source-to-browser latency synchronized host clocks or an independent timing reference are required.

## RC89 — Bounded live ingestion and adaptive analysis

RC89 keeps one logical capture and original frame numbering. Live append now drains a queued burst in bounded record-aligned batches (target at most 8,192 records or 8 MiB per pass). Sparse boundaries are recorded every 4,096 records or 4 MiB; a large indivisible PCAP record or PCAPNG block/checkpoint group may exceed the byte target. With a substantial backlog the next pass is scheduled after 50 ms instead of waiting the full display interval. No records are silently dropped to catch up.

**Analysis → Adaptive** (default for new live connections) separates physical packet ingestion from IP/application reassembly and dependent stream analyses. The first active pass runs immediately. When the measured IP + unified analysis takes at least 250 ms, subsequent full passes are spaced by three times the measured time (1–15 seconds after completion); lightweight analyses below the threshold still run every batch. When a socket closes during a large backlog, Adaptive mode drains all bounded batches and performs a full analysis at the final batch; if exactly caught up in bytes but analysis is pending, it runs a final analysis-only pass. Analysis starts at the earliest deferred packet and handles IP fragments spanning deferred chunks. The Live badge says “analysis pending” when the current packet list is ahead of the last completed analysis. Reassembly, expert projection, stream statistics and analysis-dependent fields/filters refer to the displayed snapshot until the next pass. Physical packet decode and Lua/JS physical callbacks still run per batch. **Every batch** preserves the previous analysis behavior with no intentional analysis delay. Existing display-filter drafts/committed filters, pause, scrolling and file import behavior are retained. The final pass can wait for an open blocking dialog or active processing to finish; stop receiving and close other dialogs if necessary.

The controller reports appended/received packets, analyzed/appended packets, full passes, deferred batches, committed raw bytes and allocated receive-array storage (the latter is not total browser RAM). The immutable imported File still owns all committed bytes; fully committed redundant blocks are released. The original byte/packet ceilings remain 64/256/512 MiB and 100k/500k/1M packets per connection. There is no rolling capture, infinite storage, automatic reconnect, or WebSocket application-level flow control. A paused or overloaded receiver can still consume the configured receive limit; reception stops and the complete prefix can be saved. If a binary message exceeds the remaining total byte limit, the entire final message is rejected (not partial acceptance). Browser Blob storage, field dictionaries, decoded packets and analysis state may use additional RAM. Repeated captures add memory. Use the existing caps or save/close old captures.

The file reader now invalidates an old partial cache window when a newer immutable source is installed, and a pending old window read cannot replace the new append cache. PCAPNG reception validates interface references, captured lengths, Simple Packet Blocks and IDB option bounds before advancing the complete prefix, in addition to block header/footer checks. Invalid blocks stop reception while previously complete valid records remain available. Full offline analysis remains unchanged.

To try it: File → Open WebSocket, choose Live append, Analysis: Adaptive, and connect to a binary capture stream. Change to Every batch when immediate derived fields are more important than throughput. Save capture exports the received complete prefix; it is not truncated to the currently analyzed snapshot.

## RC88 — Reconstructed-message Expert Info and comments

Plugin-generated comments and Expert Info now work for accepted, fully reconstructed TCP PDUs, custom UDP application messages (Compiled IR/JavaScript), and reassembled IP datagrams with Lua/Wasmoon/JavaScript UDP decoders. Existing physical packet behavior is unchanged. Wasmoon still does not implement custom UDP application fragmentation.

The existing API is unchanged: Lua uses `pinfo:add_packet_comment(text)` and `tree:add_proto_expert_info(expert, text)`; JavaScript declares `comments: true, expert: true` and uses `meta.addPacketComment(text)`, `meta.addExpertInfo(...)` or `tree.addExpertInfo(...)`. The analysis controller selects the reconstructed stage internally. Probes, rejected/failed decodes, incomplete messages and selected-detail/debug replays do not commit generated entries.

Each successful message owns its comments/findings. Source frames remain linked; only the completion frame receives the aggregated comment and filter projection. Two messages completing in the same frame are counted as two occurrences, even for identical findings. Expert Overview distinguishes physical packets from reconstructed messages. Click Messages for occurrence IDs, Open message for the exact reassembled tree, or Go to frame for the completion frame without altering the display filter. Message IDs are specific to the current analysis snapshot; refresh after reindexing/live changes. CSV includes scope/message ID. The main virtual application rows show their own events rather than the sibling PDUs' events. Unified Reassembly has a dedicated readable plugin event section and its search includes event text.

Filters: `expert.plugin.severity == "WARN"`, `expert.reassembly.key`, `expert.reassembly.message`, `expert.packet.key`, `frame.plugin_comment.reassembled contains "Decoded"`, and combined `comment`. The completion frame aggregates physical and reconstructed findings, while the message row evaluates its own findings. On physical frames the engine-specific comment fields remain physical-only; the reconstructed comment field carries the generated message projection. Manual/imported comments are separate and unchanged. Timed PCAPNG export includes the combined comment on the completion frame; PCAPNG reimport treats it as an imported comment, not live message metadata.

Limits: up to 16 distinct expert findings per engine per message, existing 8-comment/4096-character (Wasmoon byte) limit per engine, 128 projected expert findings and 16,384 UTF-16 code units of projected reconstructed comments per completion frame. Additional events remain on their respective message rows; the UI signals projection limits. Reanalysis replaces previous projections and preserves physical/manual events. PCAPNG retains its 65,535 UTF-8 byte option limit. Lua-to-JS automatic conversion of comment API remains unsupported; the JavaScript examples are explicitly hand-extended from the existing example.

To test: load `examples/reassembly/media-tcp.pcap` with `media-tcp-events.lua` or `media-tcp-events.js` (enable only one decoder on port 32151). Both PDUs complete at frame 6 and yield two NOTE findings for “Media message reviewed”, with distinct reconstructed message IDs. For custom UDP use `media-udp-events.lua` or `media-udp-events.js` with `media-udp.pcap`. The Lua TCP example works in both IR and Wasmoon. The UDP application-fragment example requires IR or JS.

## RC87 — Wasmoon TCP desegmentation

The bundled Wasmoon/Lua 5.4 interpreter now supports native TCP desegmentation for replayable Lua dissectors registered via DissectorTable.get('tcp.port'):add(port, proto). With Application Reassembly enabled, the engine handles pinfo.can_desegment, pinfo.saved_can_desegment, pinfo.desegment_offset, pinfo.desegment_len, positive additional byte counts, DESEGMENT_ONE_MORE_SEGMENT, and dissect_tcp_pdus(tvb, tree, minimum_header, get_length, dissect_pdu). TVB captured/reported length helpers are supported. Completed PDUs appear in Unified Reassembly, with original frame references, repeated fields and exact byte ranges. TCP segments are not decoded separately for framed routes.

Route detection scans the registered Lua function's bytecode and bounded local closure/table dependencies (128 objects, depth 8, 2048 table entries). For dynamically resolved functions or false detection, explicitly set proto.packetscope_desegment=true or false before registering the port. No changes are needed for the provided media-tcp.lua example. Ordinary TCP dissectors retain packet decoding. Destination port takes precedence.

Try examples/reassembly/media-tcp.lua with media-tcp.pcap: import and enable the Lua plugin, choose Wasmoon, load the capture, open Unified Reassembly and select a TCP PDU. Two messages (148 and 140 bytes) complete at frame 6; the first spans frames 4–6. Filter pdu.media_tcp.snd.sample == -1000. The Compiled IR example works unchanged.

Limits: speculative probes execute ordinary Lua code; arbitrary mutable Lua module/closure state cannot be rolled back, so use deterministic replayable dissectors. A positive request means additional bytes, and exact top-level protocol root spans determine multiple PDU boundaries (otherwise the consumed range is one row). No FIN-based completion, arbitrary midstream resync, custom PacketExplorer UDP fragmentation/framing callbacks in Wasmoon, or full Wireshark emulation. Per-direction limits: 32 MiB contiguous TCP bytes, 20,000 probes and messages, 128 MiB cumulative probe bytes; existing tree and field limits apply. TCP gaps and conflicting overlaps are not bridged. RC88 adds message-owned expert events and comments projected onto completion frames. Start with offline PCAP files; real browser and live capture performance remain to be verified.

## RC86 — Additional Lua ProtoFields and add_packet_field

Both Compiled IR and actual Wasmoon support the following wire field types:

- `ProtoField.oid` / `ftypes.OID`: ASN.1 BER OID **content bytes**, dotted numeric arcs. `ProtoField.rel_oid` / `ftypes.REL_OID`: relative OID. No BER tag/length parser or MIB name resolution. Reject malformed, truncated or nonminimal arcs and arcs above 2^53−1.
- `ProtoField.eui64` / `ftypes.EUI64`: eight-byte identifier, colon-separated hexadecimal, reversed for little endian.
- `ProtoField.new(label, abbr, ftypes.UINT_BYTES)` (also PacketExplorer convenience constructor `ProtoField.uint_bytes`): range specifies the 1–4-byte unsigned length prefix, followed by that many bytes within the parent TVB. Maximum payload 2048 bytes. The entire prefix + payload is selected; value is hex in the indexed field.
- `tree:add_packet_field(f, range, encoding, ...labels)`: returns TreeItem, typed value, and next offset relative to the parent TVB. Binary big/little endian and ASCII hex to bytes using `ENC_STR_HEX` with `ENC_SEP_*` are supported. Bytes/OID/relative OID/UINT_BYTES return ByteArray. OID display is dotted; EUI64/GUID return canonical strings (PacketExplorer representation). Stringz consumes through NUL within the provided range. Invalid hex returns nil value/offset; invalid binary ranges report decode errors. Wasmoon now provides TvbRange:offset().
- ASCII hex requires full range to contain valid pairs and allowed separators; maximum 4096 input characters. `ENC_UTF_8` may be combined with ASCII hex flags; general Unicode string/time conversion and range-less fields are not supported. New APIs aren't automatically ported to JS. Limits and exact Wireshark differences are in LUA-API.md.

Test `examples/plugins/packet-fields.lua` with `examples/plugins/packet-fields.pcap`. Frame 1 includes OIDs, EUI64, endian lengths, a NUL-terminated string and hex bytes. Frame 2 truncates a length-prefixed field; frame 3 has a malformed OID; frame 4 has invalid text hex.

Official references: [Lua ProtoField](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html) and [TreeItem](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tree).

## RC85 — Unified Expert overview

Open Expert overview from the analysis menu. Existing built-in diagnostic rules and physical packet plugin findings are grouped by capture, severity, group, source, protocol and message. Search/filter by severity, category, source and capture. Use **Frames** to list occurrences, **Go to frame** or double-click to navigate without changing the display filter, **Apply filter** to explicitly restrict the view, or **Export CSV** for current groups or the selected group's frames. Results are a snapshot; Refresh after capture/live/plugin changes. Pagination displays 200 rows per page.

Lua: use registered `ProtoExpert.new` and `tree:add_proto_expert_info` as before; indexed automatically in generic, optimized, native fixed-layout and Wasmoon engines. JavaScript: declare `expert: true`, then call `meta.addExpertInfo(message, group, severity[, fieldIndex])` or `tree.addExpertInfo(message, group, severity[, fieldIndex])`. The latter gets a tree during packet indexing when opted in. Worker-safe UDP is supported. Existing JavaScript registration without expert opt-in remains detail-only.

Highlight: `expert.plugin.severity == "WARN"`, `expert.plugin.severity == "ERROR"`, `expert.plugin.group == "MALFORMED"`, or `expert.plugin`. These fields represent plugin events only; built-in rules retain their established filters. Multiple fields match independently; use the overview's exact grouped filter to select a single combination. Categories come from the plugin (native rule categories are heuristic). Severity/Group values use uppercase; Lua protocol name is inferred from the registered expert field prefix. Per engine and packet, up to 16 distinct bounded events; messages clipped to 512 characters. Rejected/failed decodes and reconstructed messages do not contribute. No expert metadata is persisted in PCAPNG; generated packet comments still export as in RC84.

Test using `examples/plugins/packet-comments.lua` or `examples/js/packet-comments.js` with `examples/plugins/telemetry.pcap`. Frame 8 has the malformed warning and comment. Enable both examples to see separate Lua and JavaScript sources.

## RC84 — Plugin packet comments and expert info

Enable `examples/plugins/packet-comments.lua` in either Lua engine or `examples/js/packet-comments.js`, then open `examples/plugins/telemetry.pcap`. Disable conflicting decoders for UDP 32000. Good packets receive a sequence comment; the short packet receives a malformed comment and Expert warning.

Lua: `pinfo:add_packet_comment("Check packet")`. JS: register with `comments: true`, call `meta.addPacketComment("Check packet")`. Comments are generated per accepted physical packet, separate from manual comments. They appear in Info, packet annotations, Bookmarks & Comments and timed PCAPNG export. Filter `comment contains "Malformed"` or `frame.plugin_comment`. Wasmoon Expert details now carry group/severity. At RC84, Global Expert overview still covered built-in analysis rather than all plugin experts; RC85 adds physical plugin findings.

## RC83 — Exact UInt64 and Int64 objects

Both Compiled IR and real Wasmoon/Lua 5.4 now support `UInt64` and `Int64` objects. Constructors: `new(value[,highword])` or callable class, `min()`, `max()`, `fromhex(hex)`, `decode(bytes[,littleEndian])`; TVB range uint64/int64 and little-endian counterparts return typed objects. Provide exact signed/unsigned decimal strings for large constructor values; high/low word constructors and explicit object conversions preserve the 64-bit pattern.

- Exact arithmetic +, -, *, / (integer truncation toward zero), %, ^ (bounded repeated squaring modulo 2^64), unary minus, equality and ordering. UInt64 negation returns the original unsigned value. Arithmetic wraps at 64 bits; division by zero reports a packet error. Lua 5.4 floor division // and native bit operators are supported as extensions. Mixed signed/unsigned arithmetic requires explicit conversion; equality compares values of the same class. Bit methods accept either class and exact integers.
- Methods: `bnot`, `band`, `bor`, `bxor` (including multiple arguments), `lshift`, `rshift`, `arshift`, `rol`, `ror` (0..63), `bswap`, `higher`, `lower`, `tohex` (signed nibble count -16..-1 or 1..16), binary `encode` and `decode` (true little-endian, false big-endian, omitted defaults to little-endian). Decimal `tostring` is exact; only explicit `tonumber()` may round. This is a compatibility implementation, not actual Wireshark userdata.
- UInt64/Int64 ProtoField masks now support full-width values as UInt64/Int64, exact integers or decimal/0x hex strings. Implicit binary extraction applies the bitmask and shifts right to its least-significant set bit, sign-extending signed values. Explicit values are already decoded. The original source byte range is retained. Typed values are serialized as exact decimal strings in fields, Watch, detail and export; filter quoted equality. Large typed numeric range filters and full 64-bit enum key mappings are still not supported.
- Existing direct wide-value Lua-to-JS migration remains tested. New class-based arithmetic/masks/operations are not automatically migrated to JS; unsupported conversion is rejected. Previously, Compiled IR TVB uint64/int64 returned strings. Use `tostring(value)` for string operations.

Example: enable examples/plugins/wide-integers.lua, then open examples/plugins/wide-integers.pcap. Frame 1 uses 9007199254740993 and -9223372036854775808, frame 2 is truncated. Filter `wideint.unsigned == "9007199254740993"`. Debug frame 1 in either Lua engine. Filter and Watch retain the exact integer.

Reference: [Wireshark Int64 and UInt64](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Int64.html).

## RC82 — Lua Address objects

Both Compiled IR and real Wasmoon/Lua 5.4 support literal `Address.ip()`, `Address.ipv6()`, `Address.ether()`, value equality/inequality and byte-order comparisons, read-only `type`, `type_name`, `length`, and `tostring()`. IPv6 compression and embedded IPv4 forms normalize by bytes. No DNS/hostname resolution, zone identifiers or other address families. Implemented as engine-native compatibility objects rather than actual Wireshark userdata.

`TvbRange:ipv4()`, `le_ipv4()`, `ipv6()` and `ether()` return Address objects; address ProtoFields and explicit strings retain canonical text in indexed fields and details. Selected native FieldInfo address values (ip.src/dst/addr, ipv6.src/dst/addr, eth.src/dst/addr) also return objects. `pinfo.src/dst/net_src/net_dst` use the known transport endpoints; `dl_src/dl_dst` use actual physical Ethernet metadata only when available, otherwise AT_NONE (type 0, length 0). No fabricated link addresses for reassembled messages. Both debugger Watches show Address values.

Compatibility change: scripts that previously compared address values with text must use `tostring(pinfo.src)` or `pinfo.src == Address.ip("192.168.0.1")`. A String ProtoField accepts an Address value as text for migration convenience. Address class migration to JS is not yet supported; existing JS APIs and the PacketExplorer-specific packetscope_fragment callback metadata remain string-valued. Use explicit conversion for string operations.

Example: enable examples/plugins/address-fields.lua; open examples/plugins/address-fields.pcap (UDP 32091). Frame 1 contains IPv4, IPv6, Ethernet and reversed IPv4 values; frame 2 is truncated. Filter `addressdemo.ip == 192.168.0.1` or `addressdemo.same == true`. Debug frame 1 in either engine.

Reference: [Wireshark Address and Pinfo](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Pinfo.html).

## RC81 — Exact Lua time values

Both Compiled IR and Wasmoon/Lua 5.4 now support `NSTime.new(seconds,nanoseconds)` / `NSTime(...)`, writable `secs` and `nsecs`, normalized signed arithmetic (+, -, unary -), equality and order comparisons, `tostring` and explicit approximate `tonumber()`. Seconds are bounded to the exact JavaScript integer range. Values use normalized signed seconds and nanoseconds. Compiled IR does not allow modifying persistent load-time NSTime objects during callbacks; create a packet-local object instead.

`ProtoField.absolute_time(abbr,name,base,description)`, `ProtoField.relative_time(abbr,name,description)` and the corresponding `ProtoField.new` / `ftypes` constructors work with explicit NSTime values or implicit binary ranges. `TvbRange:nstime()` returns time and bytes used; `le_nstime()` returns time. Supported binary format: unsigned 32-bit seconds, optionally followed by unsigned 32-bit nanoseconds, in the selected byte order. Invalid widths or nanoseconds >= 1e9 are rejected. Only default/ENC_BIG_ENDIAN and ENC_LITTLE_ENDIAN are supported. Explicit values keep the provided byte selection; generated values have no byte range.

Time fields serialize as signed decimal seconds with nine fractional digits, not floats. Use **quoted exact equality** in display filters. LOCAL/UTC/DOY_UTC are accepted for registration, but all display as exact decimal seconds; Wireshark date-style display and date/range filter semantics are not implemented. Existing pinfo.abs_ts and frame.time_epoch remain numeric and are not made nanosecond-exact. Automatic Lua-to-JS migration of NSTime is intentionally rejected. Both debuggers show NSTime in Watch.

Example: enable examples/plugins/time-fields.lua and open examples/plugins/time-fields.pcap (UDP 32090). Frame 1 has epoch 1700000000.123456789 and delta -0.000000001; frame 2 is truncated, frame 3 has invalid nanoseconds. Filter `timedemo.epoch == "1700000000.123456789"`. Debug frame 1 in either engine.

Reference: [Wireshark NSTime](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Pinfo.html), [ProtoField](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html), [TvbRange](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tvb.html).

## RC80 — Local Lua projects in real Wasmoon/Lua 5.4

- The trusted Wasmoon engine now imports the same relative Lua project paths as Compiled IR: alarming/operational.lua, alarming.operational.lua or alarming/operational/init.lua all resolve with require("alarming.operational"). Choose one spelling per module. Enable Module files before enabling the Entry.
- All enabled module sources are compiled/preloaded before entry initialization; unused modules are not executed. Native Lua require caches a successful module once per worker activation. Missing, invalid, duplicate, reserved and cyclic modules give explicit errors; a false export is rejected. Nil exports follow Lua's true/package.loaded behavior. A project may use standard loaded Lua libraries; no default path or C-loader fallback is performed by its require resolver. New modules cannot start during packet dissection; already cached ones can be accessed. Wasmoon is a trusted-code runtime, not a sandbox.
- Named entry and module chunks retain the imported filenames and original source lines in the real Wasmoon debugger, including nested calls and call stack. Plugin registration diagnostics distinguish active/unused modules and export load-time dependencies; packet/route counters for Wasmoon remain aggregate. Activation failures clear the previous Lua runtime and values rather than partially activating a project.
- Import **examples/plugins/folder-wasmoon-demo** with Lua folder…; enable alarming/binary.lua, alarming/operational/init.lua, then main.lua. Open examples/plugins/telemetry.pcap (UDP 32000), filter psdemo.seq == 104, inspect Debug selection. Both engines can run this example. Do not enable another telemetry plugin on the same port.
- At RC80, Wasmoon TCP desegmentation was not supported; RC87 adds native TCP desegmentation. Custom PacketExplorer application framing still requires Compiled IR. Real Wasmoon project/trace/error tests and browser smoke test are included.

## RC79 — Lua FieldInfo and additional field types

- Compiled IR and trusted Wasmoon: create load-time Field.new("ip.src") / Field("udp.dstport") extractors for already-indexed native physical header attributes. Extract all available values, call FieldInfo or read .value, use tostring, .name, .label and .display. Missing fields return no values. Native address values are strings, not full Address userdata. No fabricated ranges/offsets.
- Supported scopes: selected frame identity/length/epoch, Ethernet/VLAN/IP/IPv6/TCP/UDP header fields, original stream IDs and selected native TRDP PD/MD header data. Excludes later analysis/reassembly/payload and arbitrary plugin fields. Reconstructed messages lack physical header extraction context in RC79. No Field extractor conversion to JS yet; incomplete migration is guarded.
- ProtoField.framenum and ProtoField.new(ftypes.FRAMENUM) accept base.NONE and supported frametype options, store frame number as numeric uint32; automatic hyperlink navigation not implemented. Compiled IR, Wasmoon and supported Lua-to-JS translation.
- ProtoField.guid and ProtoField.new(ftypes.GUID): 16-byte canonical string with correct big-endian and little-endian first 4/2/2 components, exact byte range; IR and Wasmoon, not automatic JS migration. Wasmoon additionally supports IPv6/CHAR and matching ftypes aliases.
- Try **examples/plugins/field-extract.lua** with **examples/plugins/telemetry.pcap** (disable competing plugins on UDP 32000). Filter fielddemo.port == 32000; inspect generated fields and both Lua debuggers.
- See LUA-API.md for limits. Real runtime and production indexer tests are included; browser/W2UI gate remains pending.

## RC78 — Release audit and workflow refinements

- See [RELEASE-AUDIT.md](RELEASE-AUDIT.md) for Wireshark Lua API comparison, native protocol scope, gaps and prioritized release gates.
- Settings → Plugins → General → Lua folder… preserves relative paths and supports dotted require and package/init.lua in Compiled IR and Lua-to-JS migration. Example: examples/plugins/folder-demo. Imports start disabled; enable libraries before entry. At RC78 Wasmoon did not support local modules; RC80 adds them. RC87 adds native TCP desegmentation to Wasmoon.
- Follow TCP/UDP Stream applies the stream ID display filter before opening, keeps it on close, and offers Copy preview and Export preview (.txt) in the current format/direction. Raw exports are unchanged; profile/capture scope remains active in packet list.
- Protocol fields: Shift-click selects a contiguous range; Ctrl/Cmd-click adds or removes individual rows. Click the triangle to expand/collapse, or click the row to select. Copy or Ctrl/Cmd+C copies a single value or selected subtrees with their attributes, even when collapsed; overlapping selections are not duplicated. Large primitive OPC UA Variant arrays and structured TRDP arrays are grouped and the parent highlights its complete encoded range (within the 16 KiB hex window). Use the .* button for case-insensitive regular expressions over the layer, key or value, e.g. `node_id|attribute_id`, `^opcua[.]parameters` or `value\[999\]$`. Invalid regex is indicated; this search is independent of the display filter. Context menu also offers key/value/key=value. Setting/clearing time reference preserves committed query, scroll and selection where the record remains visible.

## RC77 — Live WebSocket filter editing and SSH capture example

Live append uses the last successfully applied profile filter, not the current editor text. Incoming batches do not overwrite or automatically apply a valid or invalid draft. Enter/Apply/Reset remain available during live indexing: the latest submitted expression is evaluated after the batch. Explicit invalid submissions retain their text while the last valid filter remains active. A failed background filter can fall back to an unfiltered view without editing the input. The existing refresh interval and capture receive behavior are unchanged.

**Help → WebSocket live append** includes the SSH example below. Run from the extracted release directory using Windows Command Prompt (or another binary-safe shell); install `py -m pip install "websockets>=15,<17"` first.

```cmd
ssh -T root@192.168.0.100 "tcpdump -O -i any -s 0 -U -w - 'tcp port 80'" | py examples/websocket_capture_server.py --host 127.0.0.1 --port 8088 -
```

Connect to `ws://127.0.0.1:8088/capture` with Live append enabled. The server is local and only listens on loopback. Restart the pipeline to reconnect. Use an authorized capture account and avoid shells that convert binary pipe data into text.

## RC76 — OPC UA password visibility and packet layer order

- **Settings → Security → Show unencrypted OPC UA passwords** is off by default. When enabled, a complete ActivateSessionRequest with a UserNameIdentityToken, None channel policy and no declared token encryption algorithm shows the UTF-8 password in the selected packet/message details. Click the password to highlight its captured bytes (excluding the ByteString length prefix). Missing channel policy or manual None assumption is explicitly an unverified candidate, not confirmed plaintext; encrypted, malformed, truncated and oversized tokens are not displayed as passwords. A single fully mapped chunk can display the value in original packet details; multi-chunk messages display it in the reconstructed message. No password text is indexed or automatically emitted into logs; the PCAP and raw byte view still contain the original bytes. Filter on the separate diagnostic `opcua.user_token.password_unencrypted == 1` for observed None policy and a nonempty password with no declared encryption algorithm.
- Example: `examples/opcua-password-demo.pcap`. Synthetic-only credentials: demo-user / Demo-Passwörd!; frame 5 single-chunk request, frames 6–7 multi-chunk request, frame 8 separate token encryption algorithm.
- **Settings → General → Packet details → Show reassembly reference groups** (on by default) hides supplementary reference/metadata groups from the detail tree when switched off. Reassembly, message rows, indexed/user-defined fields, filters and configurable columns are unaffected.
- Packet detail groups preserve the native decoder order of physical layers and application subtrees, move decoded application extensions ahead of raw Payload, and place the PRP trailer, Decode As, reassembly references, expert annotations and virtual fields afterwards. No sorting of attributes within a protocol layer or change to field byte spans.
- Specification: OPC 10000-4 §7.40.4 (https://reference.opcfoundation.org/specs/OPC-10000-4/7.40.4).

## RC75 — Dialog usability and TCP Performance

Open **TCP Performance** from the analysis menu. Search by stream, endpoint or capture; choose All streams or Current view, and optionally restrict to Retransmissions, Window problems or Partial captures. The stream table shows totals for the matching rows. Select a stream, direction and chart; direction statistics include traffic, RTT percentiles, in-flight bytes, retransmissions and window diagnostics. The chart fills the available panel, with a separate legend and measurement notes. Click a time-axis measurement and choose **Go to frame** to navigate without altering the display filter. **Filter stream** is the separate explicit filtering action. Export CSV continues to export the selected stream's full samples. Narrow windows stack the chart and statistics.

Shared dialog controls use consistent spacing, wrapping, keyboard focus and accessible titles; generic analysis grids resize with their hosts. Existing dialog-specific layouts and saved geometry are kept. Stream search is debounced, keeps the grid instance and preserves selection/zoom when the selected stream still matches. The packet decoder and TCP metric algorithms are unchanged; no capture throughput claim is made.

## RC74 — Searchable Columns editor

Open **Settings → Columns**. The Available fields list shows the field key and description; choose a protocol/category or search by any words in the key, description or category. The list includes packet overview columns, built-in protocols, registered Lua/JS/Designer/XML fields, named filters, virtual fields and indexed UA/other structured fields discovered in a capture. Saved indexed columns remain editable even when their fields are absent from the current capture. A selected field shows its full key and a sample value if one exists among the first 100 packets.

Choose a field, adjust the title and width (0 = automatic), and click **Add column**. Select a current column to edit it; **Update column** changes that entry, not a second column. **New column** returns to add mode. Move up/down, remove, or drag and resize preview headers; double-click a preview header to edit. The preview updates immediately and search persists while editing. Settings remain a draft until Save; Cancel preserves the previous profile. Search results are paged in groups of 200 to avoid a massive DOM list; use the previous/next buttons to browse all results. Down/Enter from search focuses the list, Enter in the available field list adds or updates. Native list controls are usable without knowing any field key.

## RC73 — Exact protocol field highlighting and legacy Lua bytes

- OPC UA Read/Write and other supported UA Binary services now compute byte ranges during on-demand detail decoding, including the request/response headers, indexed NodeIds, attributes, Variant values, nested ExtensionObjects and explicit StatusCodes. Click the reconstructed OPC UA Message row for service-body bytes; an original packet also highlights the service fields when the complete single chunk can be uniquely matched to that frame. Otherwise it points to the reconstructed message. Implicit values and ambiguous aggregate aliases have no invented ranges.
- TRDP PD raw dataset bytes and XML dataset fields (including scaled/raw values and detail-only individual numeric array elements) have checked offsets. Native TRDP gets a message row for a reconstructed IP datagram, with byte ranges in the UDP payload; the original-frame hex is never substituted. TRDP MD exposes the raw captured dataset but no guessed schema. Verified Modbus TCP PDU details; native OPC UA chunks, MQTT, SOME/IP, DNS and HTTP TCP PDUs now replay existing native decoder ranges, not additional full protocol coverage.
- Legacy `ProtoField.bytes(abbrev,label,base,description)` and `ProtoField.new(label,abbrev,ftypes.BYTES,...)` work in the Lua-to-JS converter; raw ranges and explicit ByteArrays become lowercase hex and preserve captured offsets. Wasmoon now recognizes common byte display bases, Proto.new and ProtoField.new without valuestring mapping. The Compiled IR already supported these bytes forms and is covered by parity tests. Display bases are accepted but values remain canonical hex.
- Example: examples/plugins/legacy-bytes.lua. Lua is case-sensitive: use ProtoField.bytes, not Protofield.bytes. Large field values remain subject to runtime output limits. No complete compatibility with all Wireshark Lua APIs is claimed.

## RC72 — Frame navigation and midstream OPC UA

- **Go to frame** (toolbar or Ctrl+G) jumps to the global loaded frame number. Existing sorting and paging remain in effect if the frame is visible. If it is excluded by a filter or scope, a temporary overview shows up to 500 preceding and 500 following loaded frames in frame order. **Return to filtered view** restores the original view. The display filter itself is not changed.
- **Analyze → Event Correlation:** evidence links jump to the packet in the overview and close the dialog; double-click a group to jump to its first frame. Group rows show first/last frame and reference-relative seconds when a time reference is set. Evidence links always show frame number and group-relative milliseconds, plus reference-relative seconds when available. CSV also includes first/last frame and reference metadata. Explicit group filtering remains a separate action.
- OPC UA/TCP now tries bounded header recovery when a capture begins at an invalid boundary or after a TCP gap. Complete chunks are checked for valid type, flag, length and adjacent boundaries. No chunk is assembled across missing TCP bytes; the search is capped at 1 MiB per invalid area and 2 MiB per direction, with the existing 32 MiB/20,000-message limits.
- If OPN/security policy was missed, a supported service body that decodes structurally and consumes all bytes can be shown as an **unverified plaintext candidate**. This is heuristic, not decryption or verified security mode. Known secured policies remain excluded; unverified candidates are not used in automatic OPC UA transaction matching. Recovery diagnostics are filterable via opcua.tcp.resynchronized, opcua.tcp.skipped_bytes, opcua.tcp.gap_before and opcua.message.unverified_plaintext. Other TCP protocol recovery rules are unchanged.
- See examples/opcua-midstream.pcap for a synthetic capture without SYN/OPN, including a partial leading message, split header and TCP gap. Actual user capture validation remains open.

## RC71 — Multi-engine plugin debugging and leveled logging

Select a packet or reconstructed application message and open **Settings → Plugins → Debug**. **Debug Lua selection** uses the actively selected Lua engine. Compiled IR works as before; Wasmoon now records native Lua line hooks in a fresh dedicated worker, with source, local variables, upvalues, call stack and capture-backed Memory Watch. Auxiliary buffers have previews. Step into/over/out/back, restart and breakpoints navigate the recorded trace, not a suspended running VM.

**Debug JavaScript selection** executes a new plugin instance in a dedicated worker and records explicit `psDebug("label", {variables})` checkpoints. Source, checkpoint values, parent function names, payload-backed DataView/TypedArray ranges, reached breakpoints and navigation share the same UI. Only explicit checkpoint variables are available; automatic arbitrary JavaScript stepping/locals require the browser's native developer tools. Checkpoint replay assumes worker-compatible code, not DOM-dependent JS plugins. No mutation of the app index or existing plugin instance.

**Dissector log** adds TRACE, DEBUG, INFO, WARN and ERROR, minimum recording level and text search. JS plugins receive `psLog.trace/debug/info/warn/error(...args)`, `psLog(level,...args)`, and `psLog.enabled(level)` for expensive formatting. Existing `psPrint(...args)` and Lua `print` are INFO. Logging is opt-in and session-local, first 500 accepted events; capture metadata and plugin identity appear with each routed decode log. When logging is off, the existing worker-safe fast path remains eligible. Logging on uses the main decoding path as before.

Try `examples/js/power-debug.js` with `examples/plugins/telemetry.pcap`. Enable only one JS decoder on UDP port 32000. Enable capture log output, choose DEBUG, select frame 1, re-decode selection, and open the JS debugger. The two checkpoints display sequence 100, then value 10. For Wasmoon use `examples/plugins/telemetry.lua` with the same capture.

Replay starts with fresh plugin state; state accumulated from preceding packets is not reproduced. Trusted plugin code is not sandboxed. Debug worker time limit 10 seconds per request, payload limit 2 MiB, 1024 trace points, Wasmoon instruction and variable limits. Real browser test remains open; real Wasmoon and JS replay controller exercised under Node with worker/DOM adapters.

## RC70 — Verified WebAssembly Lua runtime

Open **Settings → Plugins → General → Lua runtime**. Select **Lua 5.4 / WebAssembly (trusted Wasmoon)** and accept the trust prompt. The application automatically runs an isolated synthetic UDP dissector (even without installed plugins). **Test WebAssembly Lua** runs the same check manually, without changing the selected runtime, plugins or capture. A PASS means actual Lua evaluation, field and UDP route registration, bit operations, JS bridging and byte-range reporting succeeded; it is not a guarantee of compatibility with any particular user plugin.

- The standard single HTML embeds the exact upstream Wasmoon 1.16.0 JS and WASM assets by default; no external request is needed for Wasmoon. W2UI remains CDN-loaded. The advanced selector supports local authentic assets or the pinned CDN, and resets the test status when the source changes.
- Runtime failure prevents plugin activation; diagnostics identify the failed stage. No silent fallback to IR. Select Compiled IR explicitly to return to the default backend.
- Try importing and enabling `examples/plugins/telemetry.lua`, then opening `examples/plugins/telemetry.pcap`. Filter `psdemo.seq == 104` (one matching packet); nine valid sequence values and one intentionally short message are expected.
- Wasmoon is a trusted legacy compatibility backend, not a sandbox or the full Wireshark Lua API. RC80 adds Wasmoon local modules; RC87 adds native TCP desegmentation to Wasmoon; custom application framing remains specific to Compiled IR. The engines have separate debugger implementations. The separately generated restricted offline edition still disables and strips the embedded Wasmoon assets.
- Actual Wasmoon WebAssembly tests run in Node with a browser-shaped worker/DOM adapter; real Chromium test configured but not executed locally (missing browser executable). Browser policies may still block Blob workers or WASM; check the diagnostic.

## RC69 — Industrial Timing Analysis

Open **examples/industrial-timing.pcap**, then **Analyze → Industrial Timing**. Set a default cycle (try 1 ms) and tolerance (10%), select a stream, and inspect its statistics, time series or histogram. Select a point or histogram bin to inspect observations; double-click a sample or use Go to packet. Export observations or stream summaries as CSV.

- Streams are grouped by capture, interface and VLAN, plus TRDP PD endpoints/ports/ComID, PROFINET RT class 1/2 MAC endpoints/FrameID, or EtherCAT MAC endpoints and ordered datagram command/address/length patterns.
- Arrival intervals and signed jitter use original capture timestamps in capture order. The analysis separately reports forward counter-consecutive cycle statistics, TRDP modular sequence gaps and late recovery, and PROFINET modular cycle ticks (31.25 µs). Reassembled TRDP datagrams use completion time.
- Nominal cycle: explicit default or per-stream override, unambiguous TRDP XML, or unset. The measured median can be adopted explicitly. PROFINET gap counting requires an appropriate configured tick multiple; ambiguous counter spans are not interpreted as loss.
- EtherCAT WKC is not a sequence counter. Identical MAC/datagram patterns may mix outbound and return observations; no physical direction or loss inference is made. Unobserved sequence positions or nominal slots are hints, not proof of wire loss.
- Filters are available after a scan: `timing.stream == 1`, `timing.late`, `timing.gap_unobserved > 0`, `timing.jitter_ms > 0.1`. Reindex/import invalidates the snapshot. Stop live capture before scanning. The current-view option selects complete streams represented in the view.
- On-demand scan is separate from packet import. Limits: 500,000 observations, 4,096 streams, 10,000 gap ranges per stream; sample grid displays at most 10,000 rows. Truncation is indicated. Overrides are session/snapshot scoped, not persisted.

## RC68 — QUIC v1 and HTTP/3 (initial implementation)

- UDP port 443: long-header QUIC identification (version, packet type, connection IDs, Initial token length and protected length). QUIC v1 coalesced packets are split during unified application analysis. Other UDP traffic, including short-header packets without verified connection context, is not heuristically labeled decrypted QUIC.
- Public v1 Initial secrets derived from the first observed client Initial DCID allow packet-protection verification without a key log. CRYPTO stream fragments are reassembled into TLS ClientHello, ServerHello and later Handshake messages; SNI and ALPN appear in the TLS handshake detail. Public Initial keys do **not** authenticate peer identity or provide secrecy.
- Analyze → Unified Reassembly → **TLS / QUIC keys…** accepts the existing SSLKEYLOGFILE format. AES-128/256-GCM and AES header protection for QUIC v1 Handshake and 1-RTT key phase 0, with packet number reconstruction per direction and number space. Wrong keys, changed protected bytes or unsupported contexts never produce unverified plaintext. No TLS certificate/transcript verification.
- Authenticated QUIC Packet rows expose STREAM, CRYPTO, ACK, reset, close, flow-control, connection-ID, PATH and other common frame structures with plaintext offsets. A bounded offset-based STREAM reassembler handles out-of-order data, retransmitted/overlapping ranges, gaps, conflicting bytes and FIN. An unsupported frame stops parsing that packet beyond the recognized prefix.
- HTTP/3 parsing only when the server's authenticated EncryptedExtensions selects ALPN h3. Request/response stream IDs, SETTINGS, DATA, HEADERS, raw control/uni streams, QPACK static table (99 entries), literal strings, name references and Huffman coding. Dynamic table references are explicitly reported unsupported, not guessed. QPACK header highlighting refers to the compressed representation. FIN-complete DATA bodies are separated by stream and direction. Transactions match decoded request and final response HEADERS by stream ID.
- Try **examples/quic68.pcap** (10 synthetic UDP frames), then import **examples/quic68-test.keys** (public test-only secrets). Public Initial rows are available without keys; secret-derived rows disappear after clearing. The fixture uses independent Python cryptography packet generation and synthetic TLS handshake messages, not an actual end-to-end TLS/QUIC session.
- Filters: `quic`, `quic.packet_number == 1`, `quic.stream_id == 4`, `quic.authenticated == true`, `http3`, `http3.headers.path == "/alpha"`, `http3.body`, `http3.qpack_error`, `transaction.protocol == "HTTP/3"`. View virtual message rows for per-packet/stream fields; physical long-header rows describe the first protected packet.
- Limitations: one QUIC connection per UDP 5-tuple on port 443; starts with complete client Initial context, current CIDs from Initial exchange, no CID rotation, migration, Retry, v2 decryption, 0-RTT, key updates, ChaCha20, full QUIC transport/HTTP/3 validation, dynamic QPACK or server push. Not a complete HTTP/3 decoder for all real-world captures. Bounded: 32 MiB/20k input packets per flow, 32 MiB plaintext, 20k rows, 1024 streams, 8 MiB per stream; shared global application storage cap. No large QUIC capture performance or real-browser interoperability measurement yet.

## RC67 — PROFINET RT/DCP and EtherCAT

- Native, passive Ethernet dissectors for EtherTypes 0x8892 and 0x88A4, including existing VLAN/HSR/PRP encapsulation handling. No device connection, write or scan is performed.
- PROFINET RT class 1/2: FrameID, raw cyclic data, APDU cycle counter (31.25 µs ticks, modulo 65536), DataStatus and TransferStatus with validity, primary state, provider-run and problem-indicator flags. Captured raw cyclic bytes may include padding; no IOCR/GSDML interpretation. Known Alarm FrameIDs are distinguished but their bodies, IRT and other frame classes remain raw.
- Expanded DCP Identify/Get/Set/Hello: named service/type, XID, station name, device type/IDs/role, MAC/IP parameters, indexed option/block fields, block qualifier and Set-response block error. Fields have byte ranges and are filterable. Unknown blocks retain raw bytes.
- EtherCAT type 1: length, command name/code, datagram index, raw/position/register/logical address, IRQ, M/C flags, data length/raw hex and working counter; separate indexed fields for every complete datagram. WKC is a wire value, not expected WKC. Outgoing requests can legitimately have WKC=0; the decoder exposes the zero indicator without treating it automatically as an error. Frame length excludes Ethernet padding; malformed chains/truncation are distinguished.
- Analyze → Basic Network Analysis → Industrial observations includes PN-RT and EtherCAT; protocol hierarchy includes both. Expert Overview flags invalid RT data status, nonzero TransferStatus, DCP block errors, malformed structures and truncation (as observed, not a PLC diagnosis).
- Open **examples/industrial-rc67.pcap** (20 synthetic frames). Try `pn_rt`, `pn_rt.frame_id == 0xc001`, `pn_rt.ds_valid == false`, `pn_dcp.vendor_id == 0x1234`, `ecat` (or `ethercat`), `ecat.command_name == "LRW"`, `ecat.datagrams[1].wkc == 3`, `ecat.wkc_zero == true`. Array-valued aliases match any member by default; use indexed fields to refer to one datagram.
- Limits: RT trailer is interpreted only for non-snaplen-truncated captures, assuming Ethernet FCS and any external capture trailers have been removed (normal capture format). RT class 3/IRT, UDP-encapsulated PROFINET, DCE/RPC connection setup, GSDML mapping, CoE/SDO/mailboxes, PDO semantic mapping, EtherCAT-over-UDP, expected WKC and automatic EtherCAT request/return matching are not included. No hardware/TSN timing certification or throughput benchmark on large industrial traces yet.

## RC66 — Native HTTP/2 and HPACK

- HTTP/2 prior-knowledge TCP sessions on ports 80/8080 or via Settings → Decode As → HTTP2. Authenticated TLS application records are routed to HTTP/2 when ALPN negotiated h2 and the required sequence context is available.
- Separate reconstructed HTTP/2 Preface, Frame, Headers and Body rows. DATA, HEADERS, CONTINUATION, SETTINGS, PRIORITY, RST_STREAM, PUSH_PROMISE, PING, WINDOW_UPDATE and GOAWAY; unknown extension frames remain inspectable. Source frame links survive segmentation and TLS record boundaries.
- HPACK static/dynamic tables, integer and Huffman decoding, indexed and literal field representations. Header details highlight their compressed representation, not imaginary uncompressed wire offsets. Invalid compression context is not silently reused.
- Stream-specific bodies and headers, including padded DATA and trailers, and Analyze → Transactions request/final-response matching by stream ID. Interim responses and push promises are not matched as final responses; reset requests can remain pending or time out.
- Try **examples/http2.pcap**, a 108-frame synthetic capture with multiplexed cleartext and encrypted TLS 1.3 sessions. First load the PCAP, then Analyze → Unified Reassembly → TLS keys… and select **examples/http2-test.keys** (public test-only secrets). Clearing keys removes the TLS-derived rows, not the cleartext ones.
- Filters: `http2`, `http2.streamid == 3`, `http2.headers.path == "/alpha"`, `http2.body`, `http2.over_tls`, `transaction.protocol == "HTTP/2"`.
- Limits: requires client preface and initial SETTINGS in both directions; not HTTP/1.1 h2c Upgrade, HTTP/3/QUIC, gRPC or content decompression. No full stream state, SETTINGS ACK ordering, negotiated frame-size or flow-control conformance validation. Bounded analysis (32 MiB/direction, 8 MiB/body, 256 KiB header list, 64 KiB HPACK table, 1 MiB header block, 20,000 frames per direction). Partial or unsupported sessions may only expose raw TCP/TLS bytes.

## RC65 — TLS session analysis and authenticated decryption

- TLS record content type, size/version and capture completeness; Client/Server Hello, SNI, ALPN, offered and selected ciphers, supported/negotiated versions, groups, signature algorithms, key shares and HelloRetryRequest recognition. TLS 1.3 legacy record/Hello version is distinct from the negotiated version.
- Reconstructed handshake messages have positioned protocol fields and exact original contributing frame links. TLS 1.2 plaintext certificate chain: serial, subject, issuer, validity and DNS SAN when supported by the bounded DER reader. This is inspection, **not certificate trust/chain/hostname validation**.
- Analyze → Transactions → TLS Hello: request/response matching, ClientHello-to-ServerHello latency (not full handshake duration), server name, version, selected ALPN and cipher. Details include session record/byte counts, certificate metadata, authenticated Finished directions and alerts where available.
- Analyze → Unified Reassembly → **TLS keys…**: explicitly load an SSLKEYLOGFILE for authorized captures. TLS 1.2 AES-128/256-GCM using CLIENT_RANDOM master secrets; TLS 1.3 AES-128/256-GCM using CLIENT/SERVER_HANDSHAKE_TRAFFIC_SECRET and CLIENT/SERVER_TRAFFIC_SECRET_0. Uses Web Crypto AES-GCM with authenticated records only. Requires complete captured Hello/handshake and sequence context. Unsupported algorithms, wrong keys, missing data or unsupported epochs stop decryption in the affected direction, with diagnostics. No guessing counters or unauthenticated output.
- Authenticated TLS Plaintext records and reconstructed TLS Handshake rows retain source frame links and a plaintext hex view. Decrypted TLS 1.3 Encrypted Extensions, certificate and Finished can be inspected; authenticated Alert messages include descriptions. RC65 initially exposed decrypted application payloads as raw bytes; RC66 adds HTTP/2 for eligible ALPN h2 sessions. HTTP/3 and automatic decrypted HTTP/1 analysis remain deferred.
- Keys are tab-memory only, not saved in setting/profile/workspace bundles. Clear keys & plaintext removes the decryption results by reindexing. Capture bytes are preserved; normal packet exports remain encrypted capture data, but explicit decrypted message exports can contain sensitive plaintext. Browser memory clearing is best effort, not secure erasure. Use trusted plugins and a secure Web Crypto origin (file:// or localhost as allowed by browser).
- Try **examples/tls65.pcap** (24 frames) and **examples/tls65-test.keys** (public test-only secrets for locally generated OpenSSL TLS 1.2 and 1.3 fixtures, not production credentials). Open capture first, then import the keys in Unified Reassembly. Without keys only visible metadata is decoded.
- Filters: tls; tls.handshake.extensions_server_name == "packetexplorer.test"; tls.handshake.alpn == "h2"; tls.handshake.negotiated_version == 0x0304; tls.decrypted; tls.decrypted.content_type == 23; tls.alert.name == "close_notify"; transaction.protocol == "TLS Hello".
- Limits: no TLS CBC/CCM/ChaCha20, SSLv2, DTLS, QUIC or renegotiation. TLS 1.3 decryption skips 0-RTT/HelloRetryRequest sessions and stops at KeyUpdate. Initial handshakes and available keys are required, not arbitrary midstream resynchronization. TLS 1.2 plaintext alerts can be recognized before ChangeCipherSpec in an established direction; other alert content requires authenticated keys.

## RC64 — Native classic S7comm, TPKT and COTP

- TCP port 102 and alternate ports via Settings → Decode As → S7COMM. No PLC connection or active operation is performed.
- TPKT version/length; COTP class-0 connect request/confirm, references, TSAPs, TPDU size, data/EOT. TCP segmentation, coalesced PDUs, overlap/gap handling reuse the existing reconstruction engine. Contiguous COTP data TPDUs ending in EOT produce a separate S7 Message row if fragmented; TPKT rows remain available with original TCP bytes. COTP assembly is limited to 1 MiB / 4,096 fragments and never bridges a TCP gap.
- Classic S7 header, Job / Ack / Ack Data / Userdata recognition, PDU reference, setup communication, Read Var / Write Var with S7ANY area, DB, bit/byte address, count, transport size, indexed item data and return/header errors. Unsupported services or variable addressing syntaxes are explicitly partial. Raw hex with numeric wire interpretations, not a PLC symbol table or automatic semantic type inference.
- **Analyze → Transactions**: protocol S7comm; request/response matching by PDU reference within a TCP flow and opposite directions, service/result columns, response latency, timeout/orphan. Header/item errors remain distinct from successful transport matching; concurrent reuse is marked ambiguous. Completion-frame aliases s7comm.response_in, s7comm.response_to, s7comm.response_time (seconds).
- Try examples/s7comm.pcap (16 synthetic frames): setup, a split TCP read, two requests in one segment, a COTP-fragmented response, header error, missing response and orphan response. Select the virtual message to inspect exact byte ranges. Filters: s7comm; tpkt; cotp; s7comm.db == 100; s7comm.function == 4; s7comm.data_items[0].uint16 == 4660; reassembled.s7comm; transaction.protocol == "S7comm".
- Not S7comm Plus; no programming/block download, SZL/userdata body decoding, PLC symbols, encryption, or arbitrary COTP transport classes. Capture starting mid-TSDU can lack segmentation context. Packet-level recognition is first complete TPKT only; use reassembled rows for authoritative stream-level decoding. No native PLC interoperability test yet.

## RC61 — Lua debugger Memory Watch

The selected-payload Lua debugger now has an expandable **Memory Watch** below the source and variables. It starts with the entire payload actually passed to the dissector, including complete IP-reassembled UDP datagrams, application-level UDP messages and TCP PDUs. Offset zero is the first byte of that Lua TVB, not the link-layer or original fragment offset.

- Hexadecimal and ASCII, 16 bytes per line; 512-byte pages with previous/next navigation and decimal or `0x` hexadecimal offset jumps.
- Click any hex/ASCII byte to inspect its exact offset, hexadecimal and decimal value. Click an underlined Tvb, TvbRange or ByteArray variable name (or choose it in Watch) to highlight its byte span and jump to it.
- Packet-backed ranges share the initial payload view; independent ByteArrays and their subranges have their own buffer view. The selected variable follows the current lexical snapshot through stepping and Step back. If it is out of scope or no longer a buffer, the watch explicitly reports that state rather than showing stale bytes.
- Read-only. The debugger copies the selected input once, not once per step. Auxiliary snapshots share one copy per backing array (at most 2 MiB / 1,024 auxiliary buffers). The displayed hex page is bounded, but the complete initial payload remains navigable. No capture index or normal decoder hot path is changed.

Try `examples/debugger/memory-watch.lua` and `memory-watch.pcap` (UDP 32081, 1,301 bytes), also with the original debugger and MEDIA examples. Debugging remains Compiled IR only.

## RC60 — Fix bare Lua protocol catalog entries in Settings

RC58/RC59 registered names such as `cTelemetry` as protocol-presence predicates but the persisted settings validator still required a dot in every Lua catalog key. RC60 recognizes exactly the generated `Protocol: <name>` entry for a valid, non-reserved protocol name. Ordinary ProtoFields continue to require a namespace. No change to Lua source, the protocol's capitalization, decoder or framing is required.

Existing unmodified RC58/RC59 settings JSON, LocalStorage and workspace manifests with these protocol markers can now be validated and loaded. If an earlier failed startup already replaced the saved configuration with defaults, import an earlier settings/workspace backup; RC60 cannot reconstruct overwritten profiles. Settings export also merges the current plugin catalog when the dialog was opened before plugin activation.

## RC59 — Source-level Lua debugger (recorded trace)

Select a regular UDP/TCP packet or its completed virtual application message, then open **Settings → Plugins → Debug → Debug selection**. The debugger automatically uses the active Compiled IR plugins and the exact binary payload of that row (packet, IP datagram, UDP message or TCP PDU).

- Original Lua source and line numbers, including local modules/called helpers. No generated JavaScript variable names are shown.
- Click a line number to toggle a session-local breakpoint, or jump to its line by number. **Continue**, **Step into**, **Step over**, **Step out**, **Step back**, **Restart** and **Clear breakpoints**.
- Local variables and captured/file variables before the current statement. The nearest lexically visible value wins for same-name declarations. Tvb/ByteArray previews show offsets, lengths and up to 24 bytes; tables and long values are summarized.
- At most 1,024 statement snapshots and 48 variables per snapshot; truncation and the original decode error/result are visible. Breakpoint count includes how many source locations were actually reached in the recorded trace.

The debugger runs a separate, bounded IR instance for the selected payload, not a suspended Lua VM. Navigation does not re-execute Lua, modify captured bytes or index fields. The normal compiler creates no trace hooks; fixed-layout indexing remains enabled. During this debug run the generic/optimized IR executes even for fixed-layout protocols. There is no live variable editing, arbitrary expression evaluation, native Wasmoon debugging or converted-JS source mapping in RC59. It does not trace IP/TCP/UDP reconstruction framing probes, only the selected final decode.

Try `examples/debugger/debug.pcap` with `debug.lua` and `dbg.helper.lua`: a helper, scoped variable shadowing, loop steps, false/zero/nil, and an intentional short-payload error. See the example README for exact lines. The IP-fragmented UDP and MEDIA fixtures also work directly.

## RC58 — Protocol filters and reconstructed field aliases

Settings → Plugins now has three tabs: **General** for plugin imports, management, runtime options and bundles; **Status** for registration, routes, compiler errors and profiling; **Debug** for the print log, selected-message re-decode, compiler IR export and diagnostic reports. Tab switching does not recompile or modify plugins. The log remains enabled independently of tab selection. A source-level breakpoint/step debugger is not included in this release.

- Use the ordinary field name independent of reassembly: `media_udp.bmp.width == 2` (Lua) or `js.media_udp.bmp.width == 2` (JS).
- The existing stage-specific names remain valid: `reassembled.media_udp.bmp.width` for reconstructed UDP / IP datagrams and `pdu.media_tcp.bmp.width` for TCP PDUs.
- Filter by protocol abbreviation alone: `media_udp`, `media_tcp`, `udp`, `tcp`, etc. Registered JS and Protocol Designer IDs also support the bare ID and qualified names such as `js.media_udp` and `custom.myproto`. Autocomplete includes the protocol names.
- A protocol matches after successful decoding, not merely because the port is registered. A decoded false or zero field value still counts as present; an incomplete or rejected message does not count as a successfully decoded application protocol.
- Canonical application fields prefer completed reconstruction results on the completion frame, falling back to ordinary decoded values. Physical header fields prefer the captured packet. Virtual message rows use their own fields, not sibling PDU aggregates. Stage-specific names still read exactly their respective reconstruction index. No duplicate copies of reconstructed application fields are written into the original packet columns. Raw-byte predicates are unchanged.

### UDP application message rows and byte selection

Completed IP-fragmented UDP datagrams accepted by Lua or JavaScript now get the same virtual application row as TCP PDUs and reassembled application-level UDP messages. The row opens the reconstructed application payload, re-decodes a structured protocol tree, and makes each actual TvbRange/DataView field select its correct bytes. The IP reassembly entry and its original full-IP export remain intact. Ordinary, unfragmented UDP packets stay one physical row; their Protocol Fields prefer the positioned tree over duplicate unpositioned values. Selecting a field beyond the first 16 KiB jumps the bounded hex window to that field. Generated/calculated fields without an original byte range remain unmarked.

Try `examples/reassembly/ip-fragmented-udp.pcap` with `ip-fragmented-udp.lua` or its exact generated `ip-fragmented-udp.js`. The application row below frame 3 shows **MYPROTO**, and the nested Spanning field marks bytes 6–9, crossing the original IP fragment boundary.


## RC57 — Dissector print log

Settings → Plugins → Debug → Dissector print log. Enable Capture print output, then select/decode packets or reconstructed messages, or use Re-decode selection. Recompile & re-decode to record initialization output. Lua `print(...)` statements work in the Compiled IR and legacy Wasmoon compatibility bridge; the migration generates `psPrint(...)` using the JS plugin API. Custom JS dissectors can call the same injected function.

The log is opt-in and session-local, with the engine, file/protocol, frame and stage where available (including labeled TCP probes). It keeps the first 500 entries, each at most 2,048 characters, and counts omitted entries. Clear log to start again. Print output is not saved in the capture, field index, settings or diagnostics JSON. While capture is enabled, JS dissector work runs on the main thread to preserve the debug log; turn it off for normal high-throughput analysis. Re-decoding a selection does not modify the indexed fields.

Example: examples/debug-print/ (Lua, exact generated JavaScript, and four-frame UDP PCAP).

## RC56 — Tvb bytes / ByteArray hex and Proto metadata

- Lua-to-JS migration now handles `tvb:bytes()`, `tvb:bytes(offset, length)`, `tvb(offset,length):bytes()`, read-only ByteArray aliases, `tohex([lowercase],[separator])`, `toHex` (PacketExplorer compatibility alias), `tostring`, length and raw reads on direct/materialized ByteArrays. Generated code works on DataView slices and does not copy payload bytes just to format them.
- `proto.name` yields the uppercase protocol short name; `proto.description` yields the description. Both work in load-time expressions and in packet decoding, including `proto.name:lower()` for building field identifiers. Metadata is read-only. Compiled IR and the Wasmoon shim support the same expressions.
- Example: examples/tvb-bytes/ with original Lua, actual generated JS and four-frame UDP PCAP. Reconvert existing Lua plugins. All 54 Node regression commands passed, including RC52–55 reassembly and migration tests.

## RC55 — Readable Lua-to-JS migration

- Numeric for-loops keep source variable names, use familiar JavaScript loop syntax (including ++ and --) and avoid temporary bounds when the upper/lower-direction end expression is a literal or a provably unchanged numeric expression. If a bound may change or has a call, it is evaluated once and stored under a descriptive name. The existing numeric loop guard is shared and omitted for safe constant bounds.
- Operator precedence is preserved without unnecessary nested parentheses. Independent branches and loop scopes may reuse names; actual binding conflicts and reserved identifiers still receive unique names.
- Reconvert existing Lua plugins to see the new code. The screenshot-derived standalone example is in examples/readable-loop (Lua, unmodified generated JS, seven-frame UDP PCAP).
- RC54 lexical/TreeItem handling, classic return values and RC52/53 reassembly remain supported.

## RC54 — Lua-to-JS lexical bindings, TvbRange and classic returns

- Preserve safe Lua identifiers in generated JavaScript. Repeated names within a generated function (including conservative separation of disjoint scopes), JS reserved names, support symbols and root/metadata/tree conflicts receive unique identifiers. A later Lua local does not change an earlier binding captured by a helper. Top-level static bindings retain lexical identity; parameter reassignment cannot replace the original root DataView used for detail offsets.
- A bound TVB is callable; range variables, sub-TVBs, aliases, range methods, relative reads and TreeItem additions/chains now resolve according to the actual receiver binding. No data bytes are copied for a materialized DataView slice. Invalid or unsupported declarations give a primary line-numbered diagnostic; dependent operations are marked skipped instead of reporting misleading TreeItem errors. Real unsupported APIs still block registration.
- Classic `return 0` maps to JS rejection, and the Compiled IR discards fields on a zero result. Nil/return-without-value remains normal completion. Valid positive byte-count returns remain accepted in ordinary segment mode; they do not imply reassembly. Classic TCP without a framing/reassembly API in the original code produces a nonblocking review note, not a blocking migration issue. Native TCP desegmentation retains numeric return values and actual byte requests.
- Added a classic TCP fixture containing short, unrelated and valid payloads, local and static closure shadowing, and TvbRange aliases: examples/classic-scope/.
- RC53 virtual message rows and RC52 native desegmentation remain intact. Existing generated media JS was regenerated and validated.

## RC53 — Message selection and Protocol Fields

- Click a virtual MEDIA message in the main packet list: its indexed application fields appear immediately in Protocol Fields, even before the message bytes have been reread. The structured BMP/SND/END tree replaces the flat fallback after successful detail decoding; its byte ranges refer to the reconstructed message, not to the physical TCP/UDP frame.
- Application fields are shown first. Selecting a different message clears the previous Protocol Fields search and collapsed layer state. Physical frames retain their own TCP/UDP protocol and original packet hex.
- Synthetic W2UI record IDs are now namespaced (`msg_1`, etc.; the displayed number is still `↳ M1`). The click handler, column rendering and context menu recognize the namespace.
- TCP message detail/export reads the indexed byte range from the contiguous stream without rerunning the framing dissector; retrieval or detail errors preserve the indexed fields and show diagnostic rows instead of clearing the panel.
- The Lua/native desegmentation interface, generated JS and PCAP examples are unchanged from RC52. The Node integration runs real PCAP bytes through the app click handler and the actual Protocol Fields record/hex rendering functions in Lua, JS and converted modes. Real W2UI browser gates are included but could not be executed in this environment.

## RC52 — Lua migration and native Wireshark TCP desegmentation

- The RC51 media Lua examples had eight blocking conversion issues each. RC52 translates both custom framing/fragment callbacks, numeric return values, nested helper returns, modulo and numeric math.min/max. The provided JS files are now actual converter output, not manual equivalents.
- Native Wireshark-style TCP Lua conventions are supported for direct Compiled IR dissectors and their generated JS: pinfo.desegment_len, pinfo.desegment_offset, pinfo.can_desegment, read-only pinfo.saved_can_desegment, DESEGMENT_ONE_MORE_SEGMENT, tvb:reported_len() and tvb:reported_length_remaining(offset). Additional-byte requests are relative to the supplied TVB, not total message length. The explicit dissect_tcp_pdus wrapper and RC51 custom callbacks are retained.
- The main TCP media Lua example now uses native desegment properties. The UDP example continues to use its explicit application-fragment header and custom callbacks. The original TCP custom-framing example is retained under examples/reassembly/variants/. Enable only one decoder per port. All shipped media JS files are reproducible converter outputs.
- The native adapter uses contiguous sequence-ordered TCP data and original segment boundaries after overlap normalization. It requests exact missing bytes or the next segment, discards uncommitted probe fields, and splits completed regions when top-level protocol tree byte spans form a complete contiguous partition. Without unambiguous spans or explicit consumed lengths, it keeps one consumed-region row rather than guessing message boundaries.
- Limits: offline analysis, no automatic midstream resync after rejection/gap, no DESEGMENT_UNTIL_FIN execution (reported as unsupported), no full Wireshark environment emulation or generic UDP desegmentation. Compiled IR and translated JS are supported; RC87 also supports native Lua TCP desegmentation in Wasmoon.

## RC51 — Reconstructed application messages in the packet list, including Lua

- The **Messages** checkbox in the filter bar is enabled by default. Each completed application message appears as an indented virtual row immediately after its completion frame, shows its own Protocol, Info and message-byte length and opens its own tree and message hex. Original capture frames and statistics are unchanged; multiple PDUs in one segment remain separate. IP datagrams are not application-message rows.
- Lua Compiled IR plugins can register a dynamic TCP or UDP framing callback with `Proto.packetscope_framing`; UDP adds `Proto.packetscope_fragment`. Both examples in `examples/reassembly/` are now available in JavaScript and Lua, with identical media PCAPs, protocol columns, nested chunks and reconstructed bytes.
- The Lua APIs are PacketExplorer extensions, not standard Wireshark desegmentation properties. Existing static `dissect_tcp_pdus` support remains. Select only one engine per example port. See LUA-API.md, JS-DISSECTOR-API.md and the example README.
- Physical frame counts, pagination, CSV/PCAP export, statistics and capture identities remain frame-based. Message rows follow visible completion frames and message-specific field filters; filters requiring raw frame payload inherit the parent result. Message export is available separately. Message IDs are assigned during reassembly and may change after reindexing.

## RC50 — UDP application fragments and chunked TCP examples

- New opt-in JavaScript UDP application-fragment API: `fragment(tvb,meta)` identifies a message ID, offset and payload start; `framing(tvb)` requests more contiguous bytes or identifies the exact complete message.
- Unified Reassembly reconstructs only contiguous, nonconflicting messages. Duplicate fragments do not create extra messages. Completion fields use `reassembled.js.*`, and the selected-message tree and binary export work for UDP.
- Two generated PCAPs in `examples/reassembly/` carry actual BMP and WAV chunks, including interleaved/out-of-order UDP messages, losses/conflicts, TCP split magic, multiple messages in one TCP segment and retransmission. Read the included example README.
- Scope: offline/reanalysis JavaScript route; no Lua desegmentation-property migration or incremental live UDP message cache. Existing RC49 behavior is unchanged for ordinary UDP and TCP plugins.

## RC49 — Consistent buffer identifiers in generated JS

- Lua's original buffer parameter is preserved when it can be used safely as a JavaScript identifier. Example: `tvb(0, 4):uint()` becomes `tvb.getUint32(0, false)` inside `decode(tvb, emit, meta, tree)`. Here `tvb` is a native DataView, not a Lua wrapper.
- A colliding/reserved identifier uses `view`, consistently for direct numeric/text reads, length and range checks and specialized helper calls. This is decided during code generation, not by rewriting generated text. No packet-time adapter or alias.
- The shipped generated JS examples are updated; convert previously migrated Lua scripts again if you want the new naming. Existing JS plugins remain compatible.

## RC48 — Persisted plugin startup and diagnostics

- Fix an application initialization-order error when starting with enabled persisted plugins. The startup reload now runs after all analyzer state is initialized; previously it could call `resetCorrelation()` before `coGroups` existed through `indexUnified()` / `resetUnified()` / `resetAnomalies()`.
- Plugin diagnostics include the application release, error phase, and JavaScript plugin source line/column when the engine reports a stack location. The same source attribution is available from the decode worker. No stack inspection or new allocation on the successful per-packet path. See docs/qualification/history/TEST-REPORT.md for the RC47 reproduction and regression tests.

## RC47 — Native JS string code generation

- Static Lua patterns are analyzed during conversion. The generated Syslog plugin now uses native replaceAll, slice and matchAll, regex literals outside decode, and no pattern parser or generic matcher. Complex static patterns emit prepared descriptors with a bounded matcher; genuinely dynamic patterns retain a runtime parser only if needed.
- The supplied Syslog JS is 5,368 bytes versus 11,350 in RC46 (including original Lua comments). In a synthetic 100,000-packet test through the actual JS worker decode path, median time was 2.336 s versus 0.737 s. This is a decoder/column-batch measurement, not full browser import timing.
- Updated original examples, CLI and tests. See LUA-TO-JS.md and docs/qualification/history/TEST-REPORT.md. Existing converted scripts must be regenerated to benefit.

## RC46 — Lua String methods and Syslog text migration

- Fix conversion of the screenshot pattern: tvb raw bytes → tab replacement → chained newline replacement and substring for Info → generated TreeItem → trim helper in an attribute loop. Original Lua and generated JS are in examples/integration/syslog-text.*, with an eight-packet capture and README-syslog-text.md.
- Add bounded byte-oriented Lua pattern operations for converted plugins, including gsub/sub, gmatch captures and scalar match/find. The simple delimiter fast path remains. Existing binary and TCP framing examples are unchanged.
- 208 packet comparisons, 3,292 detail nodes, 18 golden string results, real worker decoding of eight PCAP frames and three filters, native Lua 5.4 cross-check. The local browser executable was missing; browser regression is included for CI, not reported as passed. See docs/qualification/history/TEST-REPORT.md for details and limits.

## RC45 — Native 64-bit fields, column overrides and dynamic field registration

- `examples/integration/attribute-message.lua` registers 64 numbered attributes plus three fields via a global constant and `string.format`. It demonstrates `pinfo.cols.info`, column methods, dynamically selected TreeItems, generated fields and aliases. The `.js` is automatically generated.
- `examples/integration/wide-values.lua` / `.js` / `.pcap`: native `DataView.getBigUint64` / `getBigInt64` reads, both byte orders, exact 64-bit values, generated field, enum and column. The JS API accepts BigInt, stores exact decimal strings (same as Lua IR), and the display filter `int64(js.widevalues.count) == 18446744073709551615` avoids float rounding.
- `examples/integration/attribute-wide.pcap` combines both fixtures. Import the original Lua plugins, enable them, load the capture, convert each from Settings → Plugins, disable Lua, then import and enable the unchanged JS drafts. See `examples/integration/README-attribute-wide.md` and docs/qualification/history/TEST-REPORT.md. Arbitrary static Lua calls, 64-bit masks and general UInt64 operations are not fully supported.

## RC44 — Lazy JavaScript TreeItem API

- Optional `decode(v, emit, meta, tree)` parameter: create nested TreeItems only when a packet or framed TCP PDU is selected. `emit(id, value, offset, length, parent)` keeps the numeric bulk-indexing API and can return a detail item. Existing plugins still work.
- Common Lua/JS tree presentation with nested nodes, range selection, generated/hidden fields, custom labels and expert information. Packet selection marks the original hex view; Unified Reassembly uses a separate PDU-relative byte preview.
- Updated Lua migration and original Chunked Telemetry example (generated JS unchanged after conversion). 116 tree nodes across five PDUs matched the Lua IR for labels, depths, keys, values, ranges, flags and expert metadata. Browser tests exercise PDU selection, collapse, byte ranges, export and UDP packet hex highlighting.
- 15 targeted Node and four browser tests passed (W2UI testdouble). One paired 200 MB worker benchmark verified 1.52 million values per version; the environment was much slower than RC39 and the second pair timed out. No reliable performance conclusion from one pair. See docs/qualification/history/TEST-REPORT.md and JS-DISSECTOR-API.md.

## RC43 — Modular Lua migration and actionable TCP PDU diagnostics

- Convert `telemetry-modular.lua` with `lib.binary.lua` imported: the static local module is resolved, cached and incorporated in the generated JS. Its original source is preserved in comments. Libraries with an explicit table return are recognized on normal Lua import when they do not declare a dissector. Convert the entry, not the library alone.
- `telemetry.lua` and `telemetry-modular.lua` both migrate with TCP and UDP port 32000 under one protocol ID (`js.psdemo`). They are alternatives: do not activate both at once. The older examples decode individual TCP segments; unlike `chunked-telemetry.lua`, they do not implement TCP PDU framing.
- Chunked Telemetry requires Compiled IR and enabled Application Reassembly. The Lua status now reports TCP frames routed to reassembly and counts decoded PDUs and PDU errors, instead of just reporting zero packet-level calls. An unsupported Wasmoon selection is diagnosed explicitly. Use `pdu.ctelemetry.txid` for Lua and `pdu.js.ctelemetry.txid` for JS.
- New full browser integration tests: modular Lua → UI conversion → unmodified JS with 20 TCP/UDP frames; chunked Lua activated after capture loading with 4,096 steps; unsupported-engine and disabled-reassembly recovery. See docs/qualification/history/TEST-REPORT.md.

## RC42 — End-to-end chunked TCP Lua → JavaScript integration

- The canonical Wireshark `dissect_tcp_pdus` wrapper now automatically registers supported fixed/length-field framing in both Compiled IR and the migration assistant. Decode callbacks receive complete PDUs, not raw TCP segments. Repeated fields are preserved for framed Lua PDUs; legacy unframed Lua behavior remains unchanged.
- Added `examples/integration/chunked-telemetry.lua`, unmodified generated JS, synthetic PCAP, independent golden values/bytes and a detailed protocol/tutorial README. The example registers 17 filter fields (including enum labels and an expert-message field), decodes nested variable-length TLV chunks and signed little-endian samples, and checks malformed lengths.
- Full browser integration: actual plugin import, real capture parser, Lua reassembly, conversion UI/export, JS import/enable and re-decode, display filters, registry/diagnostics and byte-exact binary exports. 15 frames, five PDUs, 75 field entries / 109 scalar occurrences per engine; all values and source frame numbers matched. Fixed the busy-state gap during plugin changes. Framed Lua diagnostics count completion frames, not individual PDUs; the profiler counts PDU calls.
- 40 Node correctness scripts and three targeted browser tests passed (W2UI testdouble). No new 200 MB performance benchmark, no TShark/Wireshark executable, no Wasmoon or real W2UI test. Module conversion and arbitrary desegmentation remain open.

# RC41 — ASCII fields, field arrays and named Lua functions

The migration assistant now accepts ASCII string fields and named callback assignments (`p.dissector = myfunc`), procedural helper calls with scalar or supported static/TVB/tree arguments, and direct static port aliases / local Dissector handles. Existing field-list assignments such as `abc = {a,b,c}` followed by `p.fields = abc` work when fields were successfully declared. TCP framing still requires manual review; raw Lua functions are not valid `DissectorTable:add` targets. See `examples/plugins/port-ascii.lua`, `examples/js/ported-ascii.js`, `tests/lua-port-rc41.mjs`. No changes to the native bulk import path.

# RC40 — Migration compatibility and plugin list layout

The Lua-to-JS migration assistant now handles common initialization blocks, statically populated field tables, pure local helpers, multiple assignments, static `pairs`/`ipairs`, bounded loops, tab-delimited `gmatch`, selected TreeItem operations and dense packet-local table operations. Presentation-only limits are reported separately from blocking TODOs. Expert message fields are retained. The original source and incomplete-draft guard remain. 11/15 original entry examples migrate without blocking issues (RC39: 1/15). `tests/lua-port-rc40.mjs` checks 6,600 cases. Settings → Plugins has an aligned, tabular-numeric character-count column and responsive action area. Tested at 1360, 1000 and 665 CSS pixels. No import hot-path changes; RC39 performance has not been remeasured. See LUA-TO-JS.md and docs/qualification/history/TEST-REPORT.md.

# RC39 — Performance-only release

Active JS-worker benchmark: five 380,000-frame imports, four numeric fields per frame, profiling off; 3.313 / 2.926 / 2.953 / 2.848 / 2.944 s (median 2.944 s). All 1,520,000 values per run verified, zero fallbacks or JS errors. Different synthetic UDP payload/port from the Syslog-only comparison; do not infer direct plugin overhead. Results: `tests/results/rc39-js-import.json`; reproduce with `python tests/rc39-js-import.py`.

No new user-visible features. All standard analysis settings remain unchanged. The anomaly analyzer now inspects the column store once to determine which diagnostic and timing fields can exist. It avoids full packet passes when there is no corresponding input, and skips capture-tail indexing when no TRDP streams exist. TCP/UDP reassembly stream IDs are written directly to the existing column, avoiding temporary per-packet arrays and repeated column lookups. Fragment completion still publishes IDs to every contributing frame.

Five alternating 199,880,024-byte / 380,000-UDP-packet imports per release: RC38 median 3.840 s, RC39 2.873 s (25.2% less). Analysis median 1,058.3 → 191.1 ms; anomaly/correlation median 835.9 → 10.5 ms. Real W2Grid and user hardware are not represented. See PERFORMANCE.md and docs/qualification/history/TEST-REPORT.md; reproducible measurements in `tests/rc39-import.py` and `tests/results/rc39-import.json`.

# RC38 — Parallel re-indexing and TCP reconstruction

Existing stateless UDP JavaScript plugins (`workerSafe: true`) now also use decode workers when enabled/changed after a capture is loaded (>=1,024 loaded frames, more than one configured worker). No need to reload the capture or change the plugin API. Packet frame numbers, direction matching and repeated values are preserved. Other plugin engines keep their existing execution path.

TCP reconstruction runs in a bounded pool (maximum four workers), with an entire direction in each job, not arbitrary batches of TCP packets. Native and static-framed PDUs are parsed in the worker; dynamic JS framing, JS/Lua extra decoding, ordered message publication, HTTP duplex parsing and reconstructed IP fragments retain their previous main-thread paths. A direction with more than 100,000 packets is not sent to a worker; the existing 32 MiB direction and PDU count limits remain. One worker selects the original serial path. Performance & Storage diagnostics expose `jsReindex` and `analysis.tcpWorkers` (jobs, completed PDUs, fallbacks and summed worker elapsed time).

Benchmarks and reproducible tests: `tests/rc38-browser.py`, `tests/rc38-reindex.py`, `tests/rc38-tcp.py`. The measurements do not establish a uniform speedup; see PERFORMANCE.md. Real W2Grid, long-running live capture and production TCP recordings have not been retested.

# RC37 — Optional per-dissector performance profiling

Settings → Plugins → Dissector performance. Enable profiling **before** import or re-decode; it is off by default and session-local. The table and JSON report show actual calls, decoded/no-field/rejected/error outcomes, Lua IR budget failures, cumulative time, average µs/call and maximum observed duration, grouped by plugin, protocol, engine and stage. Worker batch deltas are merged without double-counting. TCP PDU calls are counted individually; repeated re-indexing counts again. Reset explicitly between comparisons. Wasmoon is a separate aggregate RPC measurement, not per-plugin CPU time. Failed/aborted worker batches are not timed; use the existing diagnostics for those errors. No file IO, framing or native network decoder time is included. JavaScript timings include field emission; Lua timings end before field-store insertion. Timer granularity, scheduling and profiling overhead limit interpretation. See PERFORMANCE.md and docs/qualification/history/TEST-REPORT.md.

# RC36 — Parallel JavaScript dissectors

- Opt-in `workerSafe: true` on stateless UDP registrations: direct DataView/emit decode in the existing capture workers, transferred column blocks, global frame metadata, source/destination route precedence preserved. No second payload read for successfully worker-decoded packets. Existing JS plugins default to main-thread execution; small captures (<512 KiB), one-worker settings and plugin re-indexing retain the old path. Framed TCP and IP fragment completion retain the existing reassembly path.
- Worker registration/transfer/timeout failures preserve native packet decoding, mark eligible JS routes with `status=error` and a reason, and do not automatically retry those packets in the main thread. The failed worker is terminated. Existing 60 s batch timeout is not a universal plugin watchdog; trusted code only.
- Generated UDP migrations and telemetry/benchmark examples opt in. Performance & Storage load report includes `parallel.jsPackets`. Route registry shows eligibility. Per-plugin profiling and worker-based TCP reassembly remain future work.
- Measured with 380,000 UDP packets (199,880,024 bytes), four numeric values per packet: no plugin 3.257 s, main-thread JS 4.564 s, worker JS 3.895 s. Reader bytes 399,782,074 → 199,891,754. Worker run verified all 1,520,000 values and 380,000 worker calls, no fallbacks. Single-run Chromium/W2UI testdouble, two workers; no guarantee for real hardware.

# RC35 — Lua-to-JavaScript migration

Settings → Plugins → Convert to JS … produces editable JavaScript API v1 drafts from existing Lua files. Unresolved Lua is retained in TODO comments and incomplete drafts cannot register until manually resolved. See [LUA-TO-JS.md](LUA-TO-JS.md) for supported subset, batch CLI, examples, validation and limitations.

# PacketExplorer

## RC34 — High-performance JavaScript dissectors

- Trusted `.js` plugin API v1: direct synchronous browser JavaScript, DataView, numeric field IDs, zero-copy cached packet views, reusable metadata and scratch slots, indexed `js.<id>.*` fields; registration, diagnostics and per-frame status. Import disabled by default; enable after trust confirmation. JS always disabled on bundle/workspace import. No Lua budget or sandbox.
- TCP fixed/length/custom PDU framing uses existing stream reassembly; complete messages exposed as `pdu.js.<id>.*`. Multiple PDUs per segment and split messages supported. JS routes match source or destination, destination wins conflicts. Existing capture/reassembly limits apply.
- See [JS-DISSECTOR-API.md](JS-DISSECTOR-API.md) and examples in `examples/js/` (UDP telemetry, length-framed TCP, variable framing, benchmark, 12-packet PCAP).
- 380,000 packet / 199,880,024 byte synthetic benchmark: 3.121 s disabled, 4.671 s enabled, 0.715 s JS indexing, four numeric fields on every packet. Chromium/W2UI testdouble, two decode workers, optional syslog/checksum disabled. Single runs; not a real-grid or user-hardware benchmark. Separate cached-file pass, not worker-integrated.

## RC33 — IR budget and Wasmoon loading

- Settings → Plugins → IR steps / call: 4,096 (strict), 32,768 (new UI default), 131,072 or 262,144. The budget applies independently to each packet/PDU/detail call; fixed-layout plans bypass it during ordinary indexing. Existing direct compiler API default stays 4,096, load-time budget stays 100,000. Higher limits can increase main-thread stalls; do not use untrusted plugins.
- Registered Decoder Routes identifies Native fixed layout vs Generic/optimized IR. IR export includes the selected budget; runtime diagnostics include the first failing frame and budget phase.
- Wasmoon 1.16.0: the online edition can use the existing pinned CDN or a user-selected authentic upstream `index.js` and `glue.wasm` pair (current session only). Load errors distinguish JS, WASM, shim and plugin initialization. Offline build remains IR-only. No automatic fallback; Wasmoon is a trusted-only compatibility backend with a partial Wireshark shim.
- Actual Wasmoon runtime and real W2UI remain unverified in this environment. No new 200 MB performance measurement.


## RC32 — Generated Lua TreeItems

- Compiled IR supports `TreeItem:set_generated([bool])`, returning the same item for chaining. Omitted or nil argument sets the flag; false clears it. Generated values stay filterable and are displayed with brackets in packet details. A field without a source byte range does not highlight bytes.
- `tree:add(field, nil, value)` and `add_le` now accept explicit computed values without a TvbRange. Nil itself is not a filter value. No changes to packet-time global variable rules or the legacy Lua engine.
- Example: `examples/plugins/compat-generated.lua` and `compat-generated.pcap` on UDP 32007. Filter `generateddemo.derived == 42`.


## RC31 — Syslog and decoder registration diagnostics

- Explicit UDP Decode As Syslog accepts readable log text without a valid PRI; no synthetic facility/severity is assigned. `syslog.msg.nonconformant` and `decode_as.reason` explain fallback. Binary/non-readable payloads remain rejected, empty payloads are reported separately. Standard automatic Syslog detection remains strict and optional.
- RFC 5424 Structured Data: preserve raw `syslog.structured_data`, index `syslog.sd.elements[N].id`, `.param_count`, `.params[M].name` and `.value`, with aggregate `syslog.sd.id`, `syslog.sd.param.name`, `syslog.sd.param.value` and `syslog.sd.count`. Supports multiple adjacent elements, repeated parameters, escaped quotes/backslashes/brackets, NILVALUE, absent MSG, UTF-8 BOM and parse warnings. Values remain strings. Bounded to 16 KiB, 256 elements and 512 parameters; not a full RFC validator. UDP only.
- Settings → Plugins shows registration status for every Lua file, active native/Lua TCP/UDP routes and on-demand per-route counts (matched, decoded, no fields, rejected/errors, other/pending, warnings, first reason/frame). JSON diagnostic export. Counts describe packet-stage decoding, not reassembled PDUs; legacy engine reports aggregate registrations. Native and Lua can both decode the same packet.
- Examples: `examples/syslog-9999.pcap`, `examples/syslog-structured.pcap`, `examples/plugins/diagnostics-9999.lua`. Set UDP 9999 → Syslog in Settings → Decode As.

## RC30 — Lua gmatch and generic iterators

- Support `for value in (payload .. "\t"):gmatch("(.-)\t") do ... end`, `string.gmatch`, method calls on strings, multiple captures and optional starting position. Uses the existing bounded Lua-pattern engine, with lazy iteration (no precomputed match array), empty-match progress and literal leading caret for gmatch.
- Generic `for` accepts supported iterator functions and optional state/control values; existing direct pairs/ipairs remain supported. Lua 5.4 closing values and the built-in `next` remain unsupported. Iterators created during initialization cannot be reused during packet decoding. This is not a full Lua interpreter.
- Example: `examples/plugins/compat-gmatch.lua` and `compat-gmatch.pcap`, UDP 32006. Filters: `tabdemo.count == 3`, `tabdemo.text == "[x][y]"`.


**v0.13.0-rc.33 — release candidate; public release gates still open**

> No installation of a capture analyzer is required for file analysis. The current online edition requires its UI dependency; the offline candidate must pass the real-library gates before distribution. The project license is pending owner approval.

PacketExplorer is a browser-based packet capture analyzer focused on industrial and embedded Ethernet communication. It complements packet inspection with signal analysis, time correlation, multi-capture comparison and declarative binary protocol definitions.

## Highlights

- Analyze PCAP/PCAPNG and continuous binary capture streams via WebSocket.
- Investigate industrial Ethernet, TRDP, TCP, OPC UA and custom binary protocols.
- Compare captures, align clocks, correlate anomalies and inspect signal timelines.
- Extend the analyzer using declarative definitions and a restricted Lua compiler with static native decoder plans.
- Save a reproducible analysis workspace with capture data and annotations.

## RC29 — Lua buffers and standard constructor compatibility

- Support `Proto.new`, pre-initialized `proto.fields`, load-time `set_plugin_info` metadata (included in the IR export), and `ProtoField.new(name, abbr, ftypes.TYPE, valuestring, base, mask)` for existing types plus IPv6 and CHAR (numeric). Retain numeric values and enum labels; accept standard string/bytes constructor description positions. Display-base formatting is not reproduced exactly.
- Support ordinary multi-assignment and function multiple return values, including swap, nil padding, pre-evaluated table indices, and final-call expansion in argument lists. This is still a Lua subset, not a fully general multiple-return implementation (e.g. table constructors, varargs).
- `TvbRange:bytes()`, `raw()`, `offset()`, length/position properties, remaining length `-1`, read-only ByteArray views, `ByteArray.new` hex/raw, `len`, `get_index`, `subset`, `raw`, `tohex`, signed/unsigned integer reads, `tvb`, equality. No capture data mutation; synthetic byte arrays do not highlight unrelated bytes in the original capture. No extra data-source tab, mutating ByteArray operations or arbitrary encodings.
- `Dissector.get` and transport-table `get_dissector`/`try` for registered Lua protocols; `Dissector.get("data")` renders a raw-data detail node without extra indexed raw fields. Other built-in Wireshark/native dissectors, Field extractors and TCP `pinfo.desegment_*` remain unsupported. Reported/captured length distinctions and exact nested-Tvb offset semantics remain open.
- Try `examples/plugins/compat-buffers.lua` with `compat-buffers.pcap` on UDP 17777. Filter `bufferdemo.counter == 4660` or `bufferchild.first == 52`. These are synthetic fixtures using Wireshark API syntax. The original Wiki Trivial Protocol remains an external regression; broader real-world dissector parity is not established.

## RC28 — Compatibility with ordinary Wireshark Lua dissectors

- Load-time global assignments in each plugin/module chunk (e.g. `my_proto = Proto(...)`, `udp_table = DissectorTable.get(...)`), with isolation between source files. Persistent globals and tables remain read-only during packet decoding; unknown identifiers and host APIs remain blocked.
- `tree:add(proto, range, text)`, `tree:add(range, text)`, text-only nodes and `set_text`, `append_text`, `prepend_text`. Text/tree rows and their byte ranges are collected on demand when selecting a packet, not stored for every packet. The detail grid renders a flattened indented representation, not a fully interactive Wireshark tree. Registered field values remain independent of text decoration.
- `pinfo.cols` / `pinfo.columns`: protocol and info assignment, `set`, `append`, `prepend`, `clear`, and `tostring`. The fixed-layout path retains direct assignments.
- `tree:add_packet_field(field, range, ENC_BIG_ENDIAN / ENC_LITTLE_ENDIAN)` for existing scalar field types, returning item, decoded value and next offset in the supplied payload. Other encodings and full Tvb subview semantics are not implemented. `captured_len()` is an alias of `len()` for available payload bytes.
- Import `examples/plugins/compat-simple.lua` and `compat-simple.pcap`; first two frames decode with the same registration from either UDP endpoint. Test `compatdemo.counter == 4660` and inspect the first packet's Lua tree text. The fourth frame is for the original Wireshark Wiki Trivial Protocol example (UDP 7777), tested unmodified locally; retrieve the source from https://wiki.wireshark.org/lua/dissectors. `node tests/lua-compat.mjs /path/to/trivial.lua` and `python tests/lua-compat-browser.py /path/to/trivial.lua` optionally test that original example. The Wiki source is not redistributed.
- At that release still restricted (see RC104 above): packet-time global writes, cross-file global sharing, bare protocol presence filters for Lua protocols, `reported_len()` for truncated captures, Field extractors/postdissectors, nested/native dissector calls, TCP `pinfo.desegment_*` API, full Wireshark encodings and tree presentation. This is not a full Lua/Wireshark runtime.

## RC27 — Lua IR enum value mappings

Numeric `ProtoField.uint8/16/24/32/64` and `ProtoField.int8/16/24/32/64` now accept the Wireshark `valuestring` argument in the fourth position. The compiler snapshots the table at field registration into a JavaScript Map. Raw numeric values remain unchanged; `<field>.label` is registered and emitted separately (unknown values use the constant `Unknown`). Boolean `ProtoField.bool` accepts `{trueLabel, falseLabel}` in the fourth position. Masks are applied before looking up the decoded value. Explicit values, little-endian reads, native fixed-layout and generic IR paths use the same emission logic. The original Lua table remains usable for direct `mapping[value]` lookups; packet-time writes to captured tables are still rejected.

Example: `local states = {[0]="Idle", [1]="Running", [255]="Fault"}` followed by `ProtoField.uint8("enumdemo.state", "State", base.DEC, states)`. Filters: `enumdemo.state == 1` or `enumdemo.state.label == "Running"`. Import `examples/plugins/enum-mapping.lua`, enable it and open `examples/plugins/enum-mapping.pcap` (UDP 32008).

Limits: max 256 table entries, exact JS-safe integer keys, string labels up to 4096 characters; 64-bit raw values remain decimal strings and only safe integer keys are mapped. The generated `.label` name counts toward the field limit and cannot collide with another field. Range/unit/special valuestring variants, arbitrary wide integer keys, display-base formatting and the legacy Wasmoon backend are not extended by this change.

## RC26 — TRDP PD application PDU fields

Complete UDP TRDP PD messages expose their native header and XML dataset fields in both `trdp.*` and `pdu.trdp.*`. For example, `pdu.trdp.data.c1001.speed` and `trdp.data.c1001.speed` match the same unfragmented PD frames; the `.raw` suffix also works. A reassembled fragmented UDP PD exposes PDU fields on its completion frame only (IP reassembly enabled). Truncated datagrams do not publish PDU fields. XML changes rebuild the PDU fields. This is specific to TRDP PD, not a generic UDP PDU implementation.

## RC25 — Decode As correction

A mapping matches `srcport == port OR dstport == port`. Explicit mappings select the native decoder; original port fields are unchanged. Diagnostic filters: `decode_as`, `decode_as.side == "source"`, `decode_as.status == "rejected"`. `awaiting reassembly` is a packet-level state. The example `examples/decode-as-bidirectional.pcap` contains source-only, destination-only, both, invalid and unmatched UDP frames; configure UDP 32000 → TRDP PD.

## RC24 — Decode As

- Settings → Decode As: add, enable, disable, reorder or remove native TCP/UDP protocol-to-port rules. Both directions match; first enabled matching rule wins. Duplicate enabled transport/port rules are rejected. Up to 256 rules, ports 0–65535.
- Example: TCP 14840 → OPC UA, TCP 1502 → MODBUS, UDP 15353 → DNS. The actual source/destination ports remain available for display filters and stream keys; standard mappings remain enabled elsewhere. Explicit Data suppresses the native application decoder. Independent Lua/custom decoders remain active, and custom TCP framing takes priority.
- Includes worker and fallback decoder, packet details, IP reconstruction and existing TCP application framing. TCP TRDP MD remains packet-level. Explicit UDP Syslog mapping enables its text decoder on that port regardless of the automatic Syslog setting. Encrypted payloads still cannot be decrypted.
- Global mappings are persisted in the existing settings JSON and workspace; Save re-imports loaded sources using their existing capture scopes and restores annotations, reference and clock models if counts agree. Stop live reception before changing mappings. An import error is reported; filters with hardcoded port numbers are not rewritten.
- Tests: see `tests/decode-as.mjs`, `tests/decode-as-browser.py` and `examples/decode-as.pcap` (DNS/Modbus/OPC UA on alternate ports).

## RC23 — Stability and bounded live reception

- Feature freeze: no new protocol or filter semantics. Live capture retains an immutable imported File and releases redundant fully committed receive blocks (except the first block and partial tail). Raw export remains byte-exact. The browser may retain additional internal Blob storage and decoded packet metadata; this is not a fixed-RAM ring buffer.
- WebSocket controls now have a per-connection packet limit (100,000 / 500,000 default / 1,000,000) in addition to the existing total byte limit (64 / 256 default / 512 MiB). Reception stops at a limit; valid complete records are drained even when the last message is rejected. A byte-limit rejection discards the entire over-limit message; partial records are excluded from export. No automatic reconnect or rolling eviction. Repeated sessions and captures can still increase total memory; close captures or reload when appropriate.
- On POSIX, the Python stdin wrapper detects disconnect while an idle pipe is open, then terminates the single-consumer server; restart the tcpdump pipeline to reconnect. Windows stdin uses the previous blocking fallback. File replay remains repeatable. Install `python -m pip install "websockets>=15,<17"`.
- Tests and release gates: see TEST-REPORT and RELEASE-CHECKLIST. Real W2UI, sustained multi-hour/WSS and real reference-machine tests remain outstanding.

## RC22 — Filter reference and expert overview

- **Fields …** next to the main filter opens the registered field catalog. Select a protocol, search names/descriptions, navigate all results in pages of 100, insert a field or apply an example. Includes registered Lua, virtual and discovered fields; not an exhaustive Wireshark catalog. Fields may be absent from individual packets or depend on analysis settings.
- Main-filter autocomplete preserves prefix matching and falls back to substring/description search if there are no prefix matches. Existing Ctrl+Space and keyboard selection remain.
- **Analyze → Expert overview …** scans all loaded packets on demand using 54 built-in display-filter rules. Groups by capture, severity and finding; search/filter groups or right-click and Apply filter. Same predicate is used for counting and display filtering; active profile and file filter still apply to the displayed results. Refresh explicitly after live changes. Counts are packet/finding matches, not unique packet counts. Severity is a local classification, not a standardized Wireshark expert severity. Coverage is limited to existing fields and enabled analyses; not a new loss or fault proof.
- Test: `python tests/rc22-browser.py`. See TEST-REPORT for measured checks, limitations and the blocked real-W2UI gate.

## RC21 — TCP expert analysis and MRP / TRDP correlation

- TCP keep-alive and matching ACK, suspected spurious retransmission, observed handshake RTT, elapsed time since prior overlapping pending send (`tcp.analysis.rto`, not the sender's timer), `rto_frame`, and new SYN on previously observed tuple with changed initial sequence (`reused_ports`). These are capture-based heuristics, not exhaustive Wireshark equivalence.
- Native HSR/PRP supervision: EtherType 0x88fb with supervision multicast destination, common v0/v1 TLVs, node and RedBox MAC, indexed TLVs. No supervision timeout or complete legacy/profile coverage.
- Network Analysis → MRP / TRDP Cycle Correlation: use all loaded packets, same capture/section/interface, periodic PD only, configured cycle from manual setting/XML or local override; tolerance from TRDP settings, editable event window. Reports observed excessive arrival gaps, nearest MRP transition and frame navigation. Gap minus nominal is not a proven outage duration or causal relationship. Capture scope and observation limits still apply.
- New fixture: `examples/communication-analysis.pcap` (17 frames), `node tests/rc21.mjs`, `python tests/rc21-browser.py`.

## RC20 — On-demand industrial communication analysis

- Network Analysis → PRP / HSR Redundancy: group observations by capture, PCAPNG section, source/destination MAC, protocol, HSR network ID and 16-bit sequence counter. PRP LAN nibble 10/11 and HSR lane ID 0/1 identify A/B; editable default pairing window 100 ms. Show both frame numbers, first observed B−A in milliseconds, observation counts, size mismatch, repeated observations and 16-bit modular gap candidates (including wraparound). The related-frame button navigates to the first observed counterpart. No payload-equivalence check, cross-capture pairing, automatic frame removal, supervision decoding or proof of packet loss. Gaps are per observed source/destination/lane and may be explained by capture filtering, traffic to other destinations, reset, reordering or a missing capture point. Unpaired events only get “Counterpart not observed” when the other lane has observations spanning the window. Compare timestamps only when capture points share a clock.
- PTP Correlation: correlate Sync / Follow_Up and Delay_Req / Delay_Resp within one capture section/interface, PTP domain, transport-specific nibble, sequence ID and source/requesting port identity. Default pairing window 2,000 ms, editable. Distinguish one-step Sync, missing or ambiguous observations. Display capture delta, protocol timestamp and sum of Sync/Follow_Up correction fields for matched two-step Sync, or Sync correction for one-step. Timestamp is a decimal seconds/nanoseconds string. Capture delta is neither path delay nor clock offset; receiver-side hardware timestamps are not inferred. No peer-delay correlation, profile-specific processing or absolute offset reconstruction.
- MRP Ring State Changes: record first observed state and transitions per capture interface, domain UUID and sender, with time since previous observed change and transition counter. This is not a measured traffic outage/recovery duration.
- LLDP Observed Topology: group latest advertisement by capture interface, chassis and advertised port; show system name, address, TTL, advertisement count and TTL=0 withdrawals. The diagram shows capture point to observed advertising port (first 20 visible rows), not physical links. No active topology discovery or TTL-based live expiry. No inferred receiving switch port.
- TCP Expert Info now includes existing fast retransmission, zero-window probe, window full/update, ACK-unseen, ambiguous RTT and analysis limit indicators. This is expanded presentation of existing analysis, not new keep-alive or spurious-retransmission detection.
- All four new modes are computed only when opened; support filtered/all capture scope, text search, bulk grid population and packet navigation. Analysis is bounded to the first 250,000 relevant observations in capture order and 50,000 output rows per invocation; omitted counts are displayed. No change to UDP bulk-decoder hot path. `examples/industrial-analysis.pcap` includes 20 synthetic packets. See TEST-REPORT for tests and limitations.

## RC19 — Industrial network observations and native decoders

- STP/RSTP/MSTP common BPDU fields, MST configuration and bounded MSTI records; LACP actor/partner and state bits.
- PRP-1 trailer detection (complete Ethernet frames without captured FCS, matching LAN nibble, suffix and LSDU size), HSR tag and encapsulated IP/transport decode. Frames are retained, not deduplicated. HSR/PRP supervision and legacy PRP-0 are not implemented.
- PROFINET MRP common/test/topology-change/link-up/down TLVs; raw unknown TLVs, and DCP header, Get selectors, station name and IPv4 parameters for supported blocks. No active device configuration; no exhaustive MRP/DCP options or full cyclic PROFINET IO.
- Modbus/TCP port 502: MBAP, function codes 1–6, 15/16, exception codes, register arrays, TCP PDU reassembly and transaction matching. Direction is inferred from server port. Other functions expose raw data. Native single-frame decoding reads the first complete PDU; use `pdu.modbus.*` for reassembled messages. No automatic register scaling or Modbus RTU.
- SNMP UDP 161/162: v1/v2c common request/response PDUs and bounded ASN.1 BER VarBinds with numeric OIDs, values and types. SNMPv3 and v1 Trap only recognized, not fully decoded; no MIB name resolution or decryption. Capture may expose community strings. Indexed paths such as `snmp.varbinds[0].value` and `modbus.registers[1].value` are filterable.
- PTPv2 message timestamp, requesting identity, Announce grandmaster/clock quality/steps fields; no new precision offset/delay algorithm.
- Network Analysis → Industrial Network Observations shows observed control frames and permits packet navigation. It is generated on demand, not a physical topology graph. Bulk grid path unchanged.
- `examples/industrial.pcap` includes thirteen synthetic frames and split Modbus TCP request. Run `node tests/industrial.mjs` and `python tests/industrial-browser.py`. See TEST-REPORT for measured checks and limitations.
- Field names are Wireshark-inspired, with selected exact aliases; not a full compatible dissector implementation. References: https://www.wireshark.org/docs/dfref/ and https://www.wireshark.org/docs/dfref/p/prp.html.

## RC18 — Standard header fields and stream timing

- Native Ethernet address pairs/OUI/group/local bits, VLAN priority/DEI/encapsulated EtherType, IPv4 version/header length/flags/DSCP/ECN/checksum, IPv6 version/hop limit/payload length/traffic class/flow label.
- TCP PSH/URG/ECE/CWR/AE/reserved flags, header length, checksum, urgent pointer, raw sequence/ACK aliases, next raw sequence (includes SYN/FIN and declared IP length), advertised window scaled only after observed negotiation; existing `tcp.seq`/`tcp.ack` remain raw. `tcp.flags.str` is a PacketExplorer flag-name summary, not the exact Wireshark rendering.
- UDP checksum and bad-length indicator. `tcp.time_delta`, `udp.time_delta`, `*.time_relative`, and `*.stream.pnum` follow the existing bidirectional per-capture stream IDs in capture order, with time in seconds and first timed frame delta zero. These timings are based on original timestamps, not clock-corrected timestamps. Basic stream IDs continue to group by endpoint pair, not by PCAPNG interface or VLAN.
- `frame.protocols` describes native packet dissection, not subsequently derived Lua, optional Syslog or reassembled application fields. `frame.interface_id`, `frame.interface_name` (when IDB if_name present) and 1-based `frame.section_number` available for PCAPNG; `frame.link_type` uses file LINKTYPE, not the Wireshark internal `frame.encap_type` enumeration. PCAPNG persistent indexes use a name sidecar; existing indexes without a sidecar are regenerated when first opened. Sidecar cache path not independently browser-tested.
- Optional IPv4/TCP/UDP checksum validation in Settings → Performance & Storage → analysis controls. 0 bad, 1 good, 2 unverified, 3 not present (IPv4 UDP zero). Raw values always available; validation disabled by default (including migrated profiles); reanalysis updates loaded captures. Transport validation skips incomplete datagrams, fragments, IPv4 options, IPv6 routing and jumbograms; IPv4 header itself can still be verified. No FCS verification or offload/partial checksum inference. Bad checksums do not exclude packets from reassembly. See https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums.html.
- Fixture: `examples/standard-headers.pcapng`; generator `tests/generate_headers_fixture.py`, core and browser tests `tests/standard-headers.mjs` and `tests/standard-headers-browser.py`.
- References: https://www.wireshark.org/docs/dfref/t/tcp.html, https://www.wireshark.org/docs/dfref/i/ip.html, https://www.wireshark.org/docs/dfref/f/frame.html.

## RC17 — Advanced display filters

- Raw bytes: `frame`, `eth`, `ip`, `ipv6`, `udp`, `tcp` with `contains` or byte slices; `data.data`, `udp.payload`, `tcp.payload`, `tcp.reassembled.data`, `ip.reassembled.data`. Reassembled TCP matches completed supported application PDUs (not arbitrary TCP streams); IP matches completed fragment payloads. Captured bytes only. Raw fields are read lazily from cached file windows; no extra per-packet data at import. Multiple reassembled PDUs on a completion frame are tested individually.
- Slices `[offset:length]`, `[offset]`, `[offset:]`, including negative offsets; invalid/out-of-bounds slices do not match. Structured OPC UA and DNS array paths remain independent.
- IPv4/IPv6 CIDR, `in {53, 514, 32000..32010}`, integer `&` bit masks, field-to-field scalar/array comparisons, `len`, `count`, `lower`, `upper`, `string`, textual comparison aliases, `any`/`all`, `===` and `!==`. Case-sensitive string equality/contains; `matches` remains case-insensitive JavaScript regex. Boolean/numeric comparisons allow `true == 1` and `false == 0`. Existing case-insensitive string filters may need explicit `lower()`.
- Raw filters can be used in named display filters and color rules, with asynchronous bitmap evaluation before bulk grid refresh. Raw predicates are not available in virtual fields or synchronous analysis contexts. Raw-to-raw comparisons, arbitrary disjoint slices, PCRE2, general arithmetic and complete Wireshark type semantics are not implemented. Set members require commas; only literal members/ranges/CIDR are supported.
- Reference: https://www.wireshark.org/docs/man-pages/wireshark-filter.html
- Tests: `tests/filter-rc17.mjs`, `tests/filter-rc17-browser.py`.

## RC16 — Native basic network protocols

- DNS: UDP and TCP PDU reassembly, compressed names with bounds/cycle guards, flags/counts, indexed Questions/Answers/Authority/Additional. Common A, AAAA, NS, CNAME, PTR, DNAME, MX, SRV, TXT, SOA and basic EDNS fields; other RRs retain bounded raw hex. Wireshark-style summary filters remain separate from indexed detail rows. DNS transaction links `dns.response_in`, `dns.response_to`, `dns.time` (seconds) on unambiguous matched unicast requests/responses. mDNS (UDP 5353) and LLMNR (5355) reuse DNS parsing and have protocol flags. No full DNSSEC/EDNS option parsing or multicast transaction correlation. DNS record decoding bounded to 256 total records.
- DHCPv4: BOOTP header, type and transaction ID, address fields, common subnet/router/DNS/NTP/hostname/domain/broadcast/lease/renew/rebind/vendor/client/parameter options, option overload, indexed TLVs and unknown raw options. DHCPv6: message header, DUID raw, IA_NA/IA_PD, IAADDR/IAPREFIX, DNS, ORO/status, bounded nested options and raw fallback; relay headers but nested relay message remains raw. DHCP indexed option limit 256.
- ARP: hardware/protocol fields, address probe, announcement and gratuitous indicators (Ethernet/IPv4); no duplicate-IP or response-time analysis yet. IGMP: versions, query response code/time, QQIC, QRV, suppress, checksums (raw), indexed v3 group records/sources. Existing multicast analysis aliases retained. MLDv1/v2 basic queries/reports and indexed sources. ICMP/ICMPv6: checksums (raw), embedded IP addresses on common errors, MTU, Neighbor/Router Discovery and bounded ND options. LLDP: ID subtype/value, capabilities and management address. Not full protocol coverage; no checksum validation in this release.
- Syslog: optional native UDP port 514 text decoder (common RFC3164/5424 headers and priority/facility/level, text, RFC5424 structured data). Enable in Settings → Performance & Storage → Syslog text decoding. Disabled by default, including migrated profiles; All on explicitly enables it. Reanalysis updates loaded captures, disabling removes derived fields. 16 KiB text limit per datagram; no TCP Syslog framing. Protocol column remains UDP; fields and packet detail identify Syslog. No extra payload reads in the default import path.
- Structured field names preserve zero-based array association, e.g. `dns.answers[1].address`, `dhcp.options[6].type`, `igmp.group_records[1].sources[0]`; discovered paths participate in main-filter autocomplete. Indexed basic fields use sparse storage to avoid large typed allocations for rare deep fields. Existing common IPv4/UDP Bulk path and native Lua compiler unchanged apart from field storage dispatch and excluding new native-protocol ports.
- New examples `examples/basic-network.pcap` and `examples/basic-syslog.pcap`, with deterministic generator in `tests/generate_basics_fixture.py`.

## RC15 highlights

- Compiled IR: `&`, `|`, `~` (binary XOR/unary NOT), `<<`, `>>`, and existing `//` with exact wide integer division. Lua operator precedence, signed 64-bit results, logical right shift, reversed negative shift counts and zero for shift magnitudes >=64. Wide integers use BigInt internally and serialize to decimal strings in emitted fields; IR JSON represents wide integer literals as `{int64: "..."}`. No deprecated bit/bit32 libraries added. General Lua integer compatibility is not complete (e.g. wide Tvb reads, pack/unpack, some library functions, floating/integer distinction, numeric table keys and loop bounds).
- Main display filter: `udp.payload`, `tcp.payload`, `contains`, `==`, `!=`, `matches`; quoted literals are case-sensitive UTF-8 bytes, hex literals use `01:02:ff` or `0x0102ff`. Regex uses case-insensitive byte-oriented text. Only nonempty captured segment/datagram payload is matched; no reassembled data or Ethernet padding. Payload is read on demand via cached file windows; no payload text copies during import; per-filter bitmaps cached. Named display filters supported; raw-byte filters are not supported in synchronous analysis, color rules, virtual fields or payload columns. Packet details show up to 4096 bytes of hex and support exact filters for complete previews.
- OPC UA: zero-based array paths preserve each structure's members; e.g. `opcua.parameters.nodes_to_write[0].node_id`, `opcua.parameters.nodes_to_write[0].data_value.value.value`, `opcua.parameters.results[0].status_code`. Nested arrays preserved; complete decoded JSON remains visible in Unified Reassembly. When multiple messages complete in a frame, indexed `opcua.messages[n].parameters...` paths distinguish them; short structured paths refer to the first message. The convenience aliases `opcua.value`, `opcua.node_id` and status summaries remain aggregate filters. Old flattened detailed paths are replaced by indexed paths. Indexing limited to first 256 elements per array, 4096 structured fields per message and 8192 catalog entries; original nested decoded object remains available subject to existing UA decode limits. No change to encrypted UA support.

## Quick start

1. Open `index.html` in a recent Chromium-based desktop browser (Chrome or Edge).
2. Open a PCAP or PCAPNG file, or load `examples/demo-bundle.zip` using Open.
3. Choose the import time range and optional model filter.
4. Use the Analyze menu for TRDP, TCP, transactions, topology, communication timeline, anomalies, reassembly and time synchronization. F1 opens the integrated English help.
5. Load custom protocol definitions in Protocol Designer; manage Lua and XML plugins in Settings → Plugins.

A local HTTP server provides a consistent browser origin for persistence: `python -m http.server 8000`, then open `http://localhost:8000/`. Do not expose this development server to the Internet. Capture decoding is local in the browser. The app currently loads pinned W2UI 2.0.0 from jsDelivr; The default restricted Compiled IR Lua backend runs locally without Wasmoon; the explicitly selected trusted legacy backend uses Wasmoon 1.16.0 from jsDelivr. Consequently the HTML is **not fully offline**. Do not execute untrusted Lua or import untrusted definitions. Capture metadata, annotations and configuration may be stored locally. ZIP exports may contain the full original capture, not just displayed packets.

## RC.2 release validation and offline build

RC.1 adds capture-record validation, bounded Lua source/AST complexity, stricter ZIP directory/local-header validation and explicit plugin import limits. See [SECURITY.md](SECURITY.md) for what these checks do and do not guarantee. Treat captures, plugin packages and workspaces as potentially sensitive; only import content you trust in this candidate.

The downloadable `index.html` still uses the pinned W2UI CDN. The new offline build script embeds locally supplied **authentic W2UI 2.0.0** ES module and CSS assets and their license text into a separate single HTML file. The legacy Wasmoon backend is disabled in this edition, while compiled IR/native Lua decoders remain available. No download is performed by the builder. Obtain the exact distribution files from the upstream release or npm package, verify their licenses and checksums, then run:

```sh
python tools/build_offline.py --js /path/to/w2ui-2.0.es6.min.js --css /path/to/w2ui-2.0.min.css --license /path/to/LICENSE --out PacketExplorer-offline.html
python tests/w2ui-real.py --offline-html PacketExplorer-offline.html
```

The builder rejects unresolved CSS resources and records SHA-256 hashes of the supplied assets. These hashes are provenance records, not verification against an independently trusted reference hash. Actual offline W2UI rendering must still be verified, including `file://` on Windows. The offline builder itself passed a 17-packet import using a W2UI test double and blocked external HTTP(S) requests. No test-double build is distributed as a usable offline release.

To prepare an offline candidate directly from the pinned npm release (network access required):

```sh
python tools/fetch_w2ui.py --assets upstream-w2ui --out PacketExplorer-offline.html
python tests/w2ui-real.py --origin localhost --offline-html PacketExplorer-offline.html
python tests/w2ui-real.py --origin file --offline-html PacketExplorer-offline.html
```

Use the manual `release-integration.yml` workflow to validate the real dependency on Linux Chromium and Windows Chrome/Edge. See [RELEASE-GUIDE.md](RELEASE-GUIDE.md). The workflow has not yet been executed on GitHub.

## WebSocket capture source

Use **File → Open WebSocket**. The server sends binary messages containing an ordinary PCAP or PCAPNG byte stream, starting at its header. Message boundaries are independent of record boundaries. Stop and import, save a complete prefix, or analyze a snapshot while the connection continues. The existing time explorer, model filter and analysis engine are reused. Snapshots are separate captures and can overlap. A 64/256/512 MiB receive-buffer limit stops reception rather than overwriting old packets; a message that would exceed the limit is rejected in its entirety. Incomplete trailing records or blocks are omitted. Automatic clean-close import applies only while the source dialog is open. Enable **Live append (skip time explorer)** before connecting to append new complete records at a configurable 1/2/5/10 second interval (default 1 s). The common `loadCaptureFiles(files, {skipTimeFilter: true, preserveView: true, appendToCapture: liveCaptureId, live: true})` entry uses the existing capture loader without metadata preview or model filtering; the display filter remains active. The first update creates one logical capture; subsequent updates extend its original bytes and resume metadata parsing at the last complete boundary. Source frame numbers, raw offsets, PCAPNG section/interface IDs and stream identity remain stable. TCP and IP fragment reassembly and TRDP analysis span chunk boundaries. Global analyses are still rebuilt after appends; only new raw packets are decoded. Loads are serialized, and the final complete chunk is flushed on disconnect even when display updates were paused. Follow live advances the packet page and follows the newest chart time; Pause display updates keeps receiving without loading. The status badge opens the live controls. Communication Timeline, Signal Timeline and Dashboard have live pause/follow controls and redraw after appends; other modal dialogs defer appends. Live annotations and reference frames are retained in the session and exported workspace; automatic fingerprint-based annotation persistence is disabled for growing captures. Stop reception before replacing or closing captures. Save capture exports the complete original byte stream; the workspace contains the imported complete prefix. The receive buffer remains bounded; no ring buffer, disk spooling or automatic reconnect yet. The 1/2/5/10 second intervals are scheduling targets, not guaranteed update latencies.

Example (loopback only by default; no authentication or TLS):

```sh
python -m pip install websockets
python examples/websocket_capture_server.py tests/fixtures/preview-http.pcap
```

Connect to `ws://127.0.0.1:8765/capture`. For a live source on Linux, pipe a continuous PCAP stream from `tcpdump -i eth0 -U -w -` to `python examples/websocket_capture_server.py -`. This stdin demo supports one connection and must be restarted for a new capture. Use WSS for HTTPS deployments; the browser's network policies apply. Capture data can be sensitive; do not expose the demo server publicly.

## Capture performance

RC.3 adds **Settings → Performance & Storage → Automatic capture analysis** with individual switches for IP, application and SOME/IP-TP reassembly, TCP performance, transactions, TRDP, anomaly detection and correlation. Fast mode disables all eight optional passes; basic decoding and stream IDs remain available. Save & apply refreshes existing results. **Open** and drag-and-drop replace the current captures when the time dialog is confirmed; **File → Append** retains them. Live ingestion still appends.

Preview.9 bulk-clears displayed-only columns, binds destination columns once per transferred worker block, skips the XML scan when no XML decoder is active, and collects timeline track rows in one pass when the track limit permits. Performance Lab exposes per-analysis wall-clock timings. Run `python tests/performance.py --counts 10000 100000 --output result.json` (after installing the browser test dependencies) or opt in to a million-packet run with `--counts 1000000`. The test uses synthetic UDP traffic, two actual decode workers and a W2UI stub; it is not a full GUI or Wireshark benchmark. See [PERFORMANCE.md](PERFORMANCE.md) and the raw reports in `tests/results/`.

## Compiled Lua and local modules

Settings → Plugins defaults to the restricted Compiled IR backend. It parses supported Lua and lowers the AST to prebuilt JavaScript closures, using binary DataView reads instead of hexadecimal conversion or a Lua/WASM bridge. Import helper files as Lua modules and entry files separately. Enable modules first, then entries. `require("lib.binary")` resolves the local enabled file `lib.binary.lua`; supported `math` and `string` subsets are built in. Local modules are cached per activation. The module namespace is shared by enabled plugins. No automatic legacy fallback occurs. Preview.7 specializes fixed numeric ranges and eliminates temporary TvbRange objects on the direct read path. Preview.8 additionally recognizes bounded fixed-layout dissectors, binds fields after module initialization and runs a specialized binary decoder without per-packet Lua environments. Run `node tests/lua-native.mjs` for a three-path differential test and benchmark; `node tests/lua-opt.mjs` separately compares the two IR paths. See [LUA-IR.md](LUA-IR.md) for limitations and the security model.

Try `examples/lua-modular-demo.zip` using Open files, explicitly enable Lua if you trust the included example, then load the capture.

## Analysis workspace and linked time views

Use the Communication, Signals and Dashboard navigation buttons to transfer the visible time range, original/corrected clock and measurement cursors. The linked range remains available after closing a plot. Signals → Clear linked range resets this navigation state without changing the model or packet filter. Dashboard displays transferred cursors; use the Communication or Signal Timeline to edit them. A new range can be selected in each plot. Plot-specific data limits still apply.

File → Analysis workspace (ZIP) saves a ZIP containing the full original capture files, model scopes, profiles/columns/named filters/virtuals, plugin sources and protocol definitions, annotations, reference and selected source frame, clock models, timeline tracks, linked range and TRDP/transaction/anomaly/correlation settings. The workspace contains full packet data, including any data excluded by a model filter. Do not share confidential captures inadvertently.

To restore, stop live capture, open the workspace ZIP via Open files, keep all entries selected and confirm replacement of current captures, profiles and decoder definitions. Lua remains disabled unless explicitly enabled for trusted scripts. Captures are re-decoded; the restore checks file metadata and packet counts before applying clock models. Original frame numbers within the embedded capture order identify annotations. Saved comments are available in the restored session; re-export the workspace to preserve subsequent changes. Existing plugin-only bundles remain supported. The existing ZIP import/export limit is 256 MiB. This is not a transactional rollback of the entire application if a capture fails to load, nor a snapshot of every individual analysis dialog.

## Example filters

```text
udp && trdp.comid == 1001
trdp.analysis.gap_unresolved > 0
anomaly && !comment
comment matches "connection broken"
tcp.flags.syn && !tcp.flags.ack && tcp.srcport == 50000
ntp && ntp.mode == 3
ptp && ptp.message_type == 0
someip.tp.status == "Incomplete"
transaction.multicast
reassembled.http.body.length > 0
reassembled.websocket.opcode == 1
reassembled.opcua.message.service_name == "ReadRequest"
igmp
```

## New in preview.3

- HTTP/1.1 duplex framing on recognized HTTP ports: ordered request/response matching, bodyless HEAD and status responses, Content-Length and chunked body extraction, separate wire message and body exports. Remaining transfer/content compression is reported, not decompressed. Response-only captures retain the older limited framing fallback.
- Cleartext WebSocket decoding after a verified Upgrade request/101 response (including the RFC 6455 accept token). Client unmasking, text/binary messages, continuation and interleaved control frames, strict UTF-8 checks and bounded output. No WSS decryption, negotiated extensions or arbitrary-port discovery; incomplete or ambiguous streams are not fully reconstructed.
- Analyze → Multicast observations: one entry per observed IGMPv3 group record, preserving each source list; IGMPv1/v2 reports, leaves and queries, UTC timestamps, search, frame filter and CSV. This is observation history, not inferred current membership. IGMPv3 query source lists and MLD are not included.
- RC6 decodes common OPC UA service bodies, request/response headers, NodeIds, Variants, DataValues, StatusCodes, subscription notifications and selected standard ExtensionObjects. Captured OPN SecurityPolicy#None enables decoding automatically; manual None assumption is available for plaintext midstream captures.

## Earlier preview integrations

- Automatic synchronization source ranking for NTP, PTP, TRDP and TCP. Matching is conservative: duplicate keys and differing captured payloads are excluded. Alignment is a proposal, never silently applied.
- PTPv2 Ethernet/UDP headers and observed NTP/PTP periodicity monitor. Alignment is not a measurement of absolute clock accuracy or one-way network latency.
- Signal comparison with corrected UTC and transfer of the visible communication-timeline range and measurement cursors to signal plots. Dashboard receives the time range; this is not yet a multi-window live synchronization mechanism.
- SOME/IP-TP assembly with gap/overlap/size detection, HTTP chunked wire-message framing, TLS plaintext handshake reassembly and OPC UA OPN/MSG/CLO chunk assembly with observed SecurityPolicy#None or explicit plaintext assumption.
- Basic DHCPv4, LLDP, IGMP and additional ARP/ICMP/SACK fields.
- UDP TRDP MD multicast matching of observed distinct replier IPs. The configured expected number of repliers is not inferred.

## Verification

Node.js 22+:

```sh
node tests/core.mjs
node tests/multicast.mjs
node tests/http-websocket.mjs
```

Optional browser smoke tests (Python 3, Playwright):

```sh
python -m pip install -r tests/requirements.txt
python -m playwright install chromium
python tests/browser.py
python tests/websocket-source.py
python tests/websocket-append.py
python tests/workspace.py
```

The tests use synthetic captures in `tests/fixtures`, a W2UI test double and simulated LocalStorage. They do not prove compatibility with actual W2UI or native browser UI; RC70 separately tests the actual Wasmoon runtime in Node. The fixture generators are included. See `docs/qualification/history/TEST-REPORT.md` and `RELEASE-CHECKLIST.md` before publication.

## Status / license

Project licensing and redistribution of third-party components must be decided/reviewed before publishing. No project license is assigned by this preparation package. See `THIRD-PARTY.md` for dependency URLs and `RELEASE-CHECKLIST.md` for remaining release gates.

## Lua dissectors (preview.5)

See [LUA-API.md](LUA-API.md) for the supported Wireshark-style subset, limitations, and telemetry example. The legacy API is retained. RC70 verifies the real Wasmoon runtime with a Node worker adapter; real browser integration remains open.

### RC.4 direct import
Use File → Open without preview to bypass the preliminary time scan, or Append without preview to retain loaded captures. For the fastest optional-analysis configuration, use Fast mode in Performance & Storage.

### RC5 live controls
The Live LED is green only while the WebSocket is connected. Auto-scroll: off keeps the packet-grid scroll position as new records are appended; it also disables Follow live in analysis plots. Open and Apply retain the internal busy lock during live imports without flashing. The Python wrapper is also included at the ZIP root.

### RC6 OPC UA service decoder

Use the main Info column or Analysis → Unified Reassembly to inspect the decoded service and structured parameters. Filter examples:

```text
opcua.service_name == "WriteRequest"
opcua.node_id == "ns=2;s=Temperature"
opcua.value == 42.5
opcua.result_status_code == 0x80340000
opcua.subscription_id == 7
```

Supported service families: Discovery (FindServers/GetEndpoints), SecureChannel, Session, Browse/BrowseNext/TranslateBrowsePaths, RegisterNodes, Read/Write, Call, monitored items and subscriptions including Publish and Republish. History services currently expose service name/header only. Status name coverage is selected; numeric codes are retained. Unknown ExtensionObjects retain a bounded raw preview; credentials are redacted in indexed fields; RC76 optionally reveals unencrypted username-token passwords in packet details only. Signed/encrypted messages are not decoded. UA TCP reconstruction limits from RC5 still apply.

The synthetic `tests/fixtures/opcua-services.pcap` exercises OPN and a split WriteRequest/Response.

## RC7 — Plugin diagnostics

Settings → Plugins → Debug → Plugin diagnostics / debugging shows active and rejected Lua entries, dependencies, registered TCP/UDP ports, fields, matched/decoded/no-field/error/not-indexed counts, per-field emitted/indexed counts and up to five sample/error frame numbers. Refresh diagnostics recomputes from the current packet index; JSON export excludes raw payloads and decoded values. Recompile & re-decode retries all enabled plugins. Compiled IR isolates failing entries if the combined compilation fails; earlier accepted entries win conflicts. Wasmoon provides aggregate counters only. Counters are for packet-stage decoding, not reconstructed PDUs; no interactive Lua breakpoint debugger is included.

## RC8 — Numeric Lua for loops

Compiled IR now supports `for i = first, last [, step] do ... end`, nested loops and `break`. Safe integer bounds/steps only; zero step is a runtime error. Existing packet (4096) and load (100000) instruction budgets apply to each iteration, including empty loops. Fixed-layout decoders retain their native path; loop-bearing dissectors use the existing bounded IR. In RC8, generic `for ... in`, `while` and `repeat` were not yet supported; see newer sections below. Repeated writes to the same field retain the last value (multi-value field indexing is not implemented here).

Example: import and enable `examples/plugins/samples-loop.lua`, then load `examples/plugins/samples-loop.pcap` (UDP 32001). Filter `samples.mean > 10` finds one packet; `samples.short` finds the intentionally truncated packet.

### RC9: Indexed ProtoField arrays

Import and enable `examples/plugins/field-array.lua`, then load `examples/plugins/field-array.pcap`. Use `fieldtest.text2 == "1234"` (one match). Three unique string fields are created in a load-time numeric loop and decoded in a packet-time loop.

### `ipairs` (RC.10)

Import `examples/plugins/field-ipairs.lua` and load `examples/plugins/field-ipairs.pcap`. Disable `field-array.lua` and any other plugin using port 32002 first. Filter `fieldtest.second == "1234"`. Direct `for i, v in ipairs(fields) do` is supported at registration and decode time; numeric keys start at 1 and iteration stops at the first nil. `pairs` and arbitrary iterator functions remain unsupported.


## RC11 — Conditional Lua loops

`while condition do ... end` checks the condition before each iteration. `repeat ... until condition` runs at least once and evaluates the condition in the same scope as the body, including its local variables. Both support nesting, `break`, and `return`, and are available during plugin initialization and packet decoding. Even empty infinite loops consume the existing instruction budget (100000 load-time, 4096 per packet). Only `false` and `nil` are false. Loop-bearing dissectors use the bounded IR; the native fixed-layout and bulk import paths are unchanged.

Import `examples/plugins/field-while-repeat.lua` and load `examples/plugins/field-while-repeat.pcap` (UDP 32003). The plugin registers fields with `while` and decodes them with `repeat`. Filter `loopfields.second == "1234"`. Run `node tests/lua-while-repeat.mjs` for regression tests.

## RC14 — Compiled IR string library

- `string.upper`, `string.lower` (ASCII/C locale), `string.format`, `string.find`, `string.match`, `string.gsub`, `string.pack`, `string.unpack`.
- Patterns are byte-oriented Lua patterns, not JS regex: character classes, sets, anchors, greedy/minimal quantifiers, captures, capture references, balanced and frontier patterns. `find` supports plain search. `gsub` accepts string/number, function or table replacement and optional maximum count. Matching consumes the existing instruction budget. Pattern limit 256 bytes, 32 captures, output limit 8192 bytes.
- Format supports common `%s`, `%c`, `%q`, `%d`, `%i`, `%u`, `%o`, `%x`, `%X`, `%f`, `%e`, `%E`, `%g`, `%G`, `%%` and bounded width/precision. Floating formatting uses JS rounding, not exact C printf parity. No `%a`/`%A` or locale-specific conversion.
- Binary pack/unpack supports explicit `<`/`>`/`=` endian, `bBhHlLjJTi[n]I[n]`, `f/d/n`, `cN`, `s[n]`, `z`, `x`, `!n` alignment. Defined native ABI: little endian; C int 4 bytes, long/Lua integer/size_t 8 bytes; default alignment 1. No `X` alignment-only directive or `packsize` yet. Unpacked integers must be JS-safe exact integers; nonfinite floats rejected. Use explicit endian and width for portable protocols. Decimal and hex byte escapes in source now supported.
- Local multi-assignment supports `local first,last = string.find(...)`, capture results, `local replaced,count = string.gsub(...)`, and `local id,value,pos = string.unpack(...)`. Only local declarations and these built-in multiple-return values are supported; arbitrary multi-return Lua functions, general multi-assignment, method syntax on strings, `gmatch` and argument-list expansion remained open at RC14 (see later RC sections). The next unpack position is 1-based. Parenthesized calls suppress extra returns.
- Existing packet-time persistent state restrictions and fixed-layout native decoder unchanged. The core packet decoder and bulk grid path are untouched. Trusted plugins only.
- Example: `examples/plugins/field-string.lua` / `field-string.pcap`, UDP 32006: two valid mixed-endian binary+text messages and one short packet. Filters: `strdemo.value > 0`, `strdemo.name == "PRESSURE"`.

## Service data units (SDUs)

Settings → General → Service data units (SDUs). Same-SDU condition matching
is enabled by default; optional virtual SDU rows show the matching individual
instances. Disabling same-SDU matching restores legacy packet-wide semantics.
RC107 supports nested structured OPC UA arrays (including monitored items in
PublishResponse), plus explicitly marked nested SDU trees from JS and Lua
plugins. It does not split primitive Variant arrays or automatically infer SDUs
from arbitrary existing plugin trees. The Analysis tools and packet color rules
continue to operate on their existing packet/message model.
