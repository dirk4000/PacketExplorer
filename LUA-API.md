## RC128: Optional result caching (no source changes)

In Settings → Plugins → Lua runtime, enable **Cache Lua results (stateless)** if your active Lua dissectors are independent of previous calls. This setting is local to PacketExplorer and off by default. It neither edits Lua source nor transforms it to JavaScript. Compiled IR runs the restricted Lua model using JavaScript; Wasmoon runs Lua 5.4 in WebAssembly. Both can reuse eligible final decoded results during repeated live reconstruction. The current input bytes and exposed metadata must match exactly. Native TCP desegment, probes, ordinary packet indexing, logging and profiling are uncached; Wasmoon replay is limited to final reconstructed UDP/IP datagrams. If the dissector relies on state across calls, leave the option disabled. Lua output including details, comments and Expert Info is copied independently. The six-way replay budget remains bounded; clearing or disabling cache never discards captured packets.

## RC104: legacy implicit globals

Missing `local` on assignments is a compatibility warning rather than a compilation error. Compiled IR preserves same-file global visibility during each packet; packet-time assignments reset between packets. State that must persist across packets requires Wasmoon. Unknown/unsupported identifiers and host APIs still fail validation. See LUA-IR.md for scope and lifetime.

# RC96 — Wasmoon activation correction
The RC87 native TCP feature is now reachable from normal Settings → Plugins activation. Standard `pinfo.desegment_len`, offset and `dissect_tcp_pdus` are no longer rejected by the old UI/controller gate. PacketExplorer-specific `packetscope_framing` and `packetscope_fragment` remain IR-only, checked conservatively in enabled entry and module sources. Switching engines while live reception or deferred analysis is active is blocked. See [plugin validation](PLUGIN-VALIDATION.md) for what was actually tested.

## RC83 — Exact UInt64 and Int64 objects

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

## RC80 — Wasmoon local modules

Settings → Plugins → General → Lua folder…; select the parent of **alarming**. A file named alarming/operational.lua, alarming.operational.lua, or alarming/operational/init.lua resolves to the same module:

```lua
local op = require("alarming.operational")
local again = require("alarming.operational")
-- op and again refer to the same cached table.
```

- Compiled IR and trusted Wasmoon both resolve enabled, explicitly marked Module files. All enabled entries share one project namespace. Enable the library Module files before the Entry. Folder import auto-detects common library returns; use the Entry/Module toggle if automatic role detection is incorrect, especially for full Lua syntax outside IR.
- Wasmoon uses Lua 5.4 package.preload and the native package.loaded cache. Modules are compiled/preloaded in a first pass; entry chunks then run in installation order. Only dependencies actually required are initialized. Dynamic load-time names work in Wasmoon; Compiled IR still requires literal names. Nil-return modules follow native Lua behavior; false returns, cyclic imports, duplicate normalized names, collisions with existing built-ins, invalid paths and missing modules fail explicitly. Already cached modules can be required in packet callbacks; first-time module initialization there is prohibited because decoder registration has already finished. Enabled but unused modules are compiled, not run; even an unused module with a syntax error blocks activation.
- No filesystem/network/C-loader fallback is used by normal project require resolution. The code is passed to the embedded Lua engine as imported text, not read from host paths. Wasmoon is still trusted code with native Lua capabilities and is not a hardened sandbox. Plugin activation remains whole-project for Wasmoon; failure clears the previous runtime/indexed Lua values.
- Debugger replay sends the same enabled entry/module manifest; source chunks use actual relative names and original line numbers, including modules. Fresh initialization and selected payload do not reproduce persistent state from earlier packets. Load-time dependency graph and active/unused module status are visible in plugin diagnostics. Packet/route counters are still aggregate.
- As of RC87 the Wasmoon backend supports native TCP desegmentation and dissect_tcp_pdus; custom PacketExplorer application framing is not implemented. The IR subset is unaffected. Older historical RC sections below may describe superseded limitations.

Official behavior references: https://www.lua.org/manual/5.4/manual.html#pdf-require and https://www.wireshark.org/docs/wsdg_html_chunked/wslua_require_example.html.

## RC79 — Native header Field / FieldInfo and additional ProtoField constructors

```lua
local source = Field.new("ip.src")
local endpoints = Field("ip.addr")
local comid = Field.new("trdp.comid")
-- In a registered UDP/TCP dissector callback, on a physical frame:
local f = source()
if f then
    print(f.value, tostring(f), f.name)
end
local src, dst = endpoints()
```

- Register at plugin load time; both engines support Field.new and callable Field. Call the extractor inside the packet callback. Missing native values are nil/no results; repeated fields return individual FieldInfo objects, at most 256 occurrences. 128 distinct extractor names per project, strings bounded to 4096 characters.
- Scope is selected existing indexed native physical packet values only: frame number/source_number/capture_id/length/cap_len/time_epoch/interface_id/section_number/link_type, Ethernet/VLAN/IP(v4/v6)/TCP/UDP fields, stream IDs, and native TRDP sequence/version/msgtype/ComID/dataset_length plus selected MD header fields. Native TRDP fields are supplied only for native TRDP packet decodes. Late analysis, reassembly, raw payload, custom plugin fields and arbitrary cross-protocol extraction are not supported. Field names outside the supported families are rejected at initialization. A supported but absent field returns no values. Header address values are textual, not Address userdata.
- FieldInfo.value and FieldInfo() return scalar; name, label/display (simple value text), tostring are supported. Field.name/display expose abbreviation. Native indexed values do not carry exact typed Wireshark FieldInfo.source/range/offset/len/type/generated/hidden flags: they are nil. No invented highlighting, no current-Lua-tree extraction, no tap or postdissector lifecycle. Reassembled PDU/fragment callbacks deliberately have no native physical value snapshot. Converted JS does not yet support Field extractors and fails closed.
- The indexer only snapshots requested keys, not all packet attributes. The selected detail pass, print re-decode and debugger use the same physical-frame scope. No reset of earlier indexed columns or broad payload extraction.
- ProtoField.framenum and ftypes.FRAMENUM support numeric references with base.NONE and frametype.NONE/REQUEST/RESPONSE/ACK/DUP_ACK, mask zero: numeric value and optional exact 4-byte range, not a clickable frame relation. Supported JS migration maps to uint32.
- GUID fields support canonical string values via 16-byte ranges, including add_le byte order (first 4/2/2 components little-endian) and ProtoField.new(ftypes.GUID). JS migration reports unsupported. Wasmoon also gains IPv6 and CHAR (including IPv4/IPv6 and CHAR ftypes aliases).
- Official references: https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Field.html and https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html. This is a deliberately bounded compatibility subset.
- Try examples/plugins/field-extract.lua with telemetry.pcap. Run node tests/lua-fields-rc79.mjs and node tests/wasmoon-real.mjs; actual browser smoke tests/lua-fields-rc79-browser.py requires working Chromium and W2UI.

## RC78 — Directory-based Lua modules and compatibility audit

Choose Lua folder… and select the parent of alarming/operational.lua. The stored relative path resolves via require("alarming.operational"). Package forms alarming/operational/init.lua also work in Compiled IR and Lua-to-JS migration. Duplicate normalized module names are rejected. Imports are disabled by default; enable library files first and verify Entry/Module roles. No host filesystem access or arbitrary package.path. Wasmoon does not yet support local modules or native TCP desegmentation. See RELEASE-AUDIT.md for current API coverage; older RC entries below are historical and may describe superseded limitations.

## RC71 — Wasmoon debugger
The Lua debugger now supports Wasmoon 1.16.0 via real Lua 5.4 debug.sethook line tracing in a separate worker. Named source chunks preserve file/line positions. Local variables, upvalues, call stack, original payload and capture-backed variable ranges are available. Auxiliary buffers have bounded previews, not full memory snapshots. Step/breakpoint navigation uses the recorded execution, not VM suspension. Fresh initialization plus the selected payload cannot recreate state accumulated from preceding frames. Trace limits: 1024 points, 48 variables/frame, up to 16 user frames, approximately 24000 variable snapshots, 1 million Lua VM instruction checks, 10 s worker request timeout and 2 MiB payload. Trusted plugins may interfere with hooks; timeout remains a separate worker bound. No Wasmoon local-module/framing support added. Node tests use the actual embedded runtime; browser execution still needs verification.

## RC58 — Protocol presence and filter names

For a Lua `Proto('myproto', ...)` with field `myproto.field1`, use `myproto` to match successful dissection, and `myproto.field1 == 42` irrespective of whether the data needed reconstruction. `pdu.myproto.field1` and `reassembled.myproto.field1` remain available for stage-specific matching. The root abbreviation is offered in autocomplete; it is not just a transport-port match. Ordinary fields are not overwritten or reset by the reconstruction index. A successful IP-reassembled UDP Proto appears on a virtual application row. Select it to view the reconstructed UDP payload; `tree:add(field, tvb(offset, length))` retains byte ranges in both compiled IR and selected legacy Lua details. Derived/generated values without a source range cannot be highlighted reliably.

## RC57 — Debug output

Lua `print(...)` works in the Compiled IR and the legacy Wasmoon print bridge. In Settings → Plugins → Debug, enable Capture print output and use Re-decode selection (packet or reconstructed application message). Recompile & re-decode records initialization and bulk decode events. A disabled log does not collect output; arguments are still evaluated. Clear log removes all entries and omitted-count statistics. Up to 500 entries of up to 2,048 characters each are retained in memory, not exported with the diagnostics report. TCP probes are tagged separately. Legacy Wasmoon identifies the aggregate plugin rather than each source file. Buffer arguments in the IR are represented by summaries; explicit `tvb:bytes():tohex()` displays the bytes within the existing hex bound.

## RC52: Native Wireshark-style TCP desegmentation

Compiled IR now detects pinfo.desegment_len / pinfo.desegment_offset use in the registered TCP dissector or detectable static helpers and routes it through the TCP reassembly engine. The same source can be converted to JS. Do not mix this approach with the custom framing property or dissect_tcp_pdus, and do not register it for UDP.

```lua
-- Inside a TCP dissector loop at the beginning of a message:
local remaining = tvb:len() - offset
if remaining < 2 then
    pinfo.desegment_offset = offset
    pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
    return
end
local total = 2 + tvb(offset, 2):uint()
if remaining < total then
    pinfo.desegment_offset = offset
    pinfo.desegment_len = total - remaining
    return tvb:len()
end
-- Now decode a complete message and advance offset by total.
```

- desegment_len: additional bytes needed, or DESEGMENT_ONE_MORE_SEGMENT for unknown total length; desegment_offset: start of the incomplete message relative to the current TVB. Properties start at zero each invocation. can_desegment starts at 2 in native desegment mode, and saved_can_desegment exposes the original value. tvb:reported_len() and tvb:reported_length_remaining(offset) report the supplied contiguous TVB's length (not unavailable wire bytes).
- Return nil or the TVB length (the common Wireshark contract) when requesting data; 0 rejects and must not be combined with a request. A negative numeric return together with a request is also accepted; a positive consumed-byte return can identify a shorter region for PacketExplorer. Positive lengths remain additional byte counts, not absolute message lengths.
- When a decoder loops over multiple complete messages, use one top-level tree:add(p, tvb(offset, length)) per message. If these Proto root ranges partition the consumed region exactly, PacketExplorer can reconstruct each message independently and give it a distinct row. Otherwise the consumed region is kept as a single row; non-protocol chunk ranges are never assumed to be message boundaries.
- The native adapter calls the ordinary dissector against the contiguous segment ranges; speculative fields are never published. Final complete regions are decoded again to index fields and display trees. Limits are 32 MiB/20,000 completed messages per direction, 100,000 native probe calls per direction, and the normal IR/tree/output budgets. Analysis stops at gaps, rejected headers and conflicting overlaps. DESEGMENT_UNTIL_FIN is recognized as unsupported, not treated as an ordinary byte count.
- This is support for the documented Wireshark-style TCP desegmentation constructs, not a complete Wireshark Lua implementation. UDP multi-datagram application fragments use the explicit PacketExplorer callbacks below, since UDP does not offer a TCP-style byte stream. RC87 adds native TCP routes to Wasmoon; custom UDP fragmentation remains specific to Compiled IR.

Official semantic reference: [Wireshark Lua dissectors](https://wiki.wireshark.org/Lua/Dissectors/) and [Pinfo API](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Pinfo).

## RC51: Dynamic application framing and UDP fragments (Compiled IR)

These **PacketExplorer-specific** Proto properties are supported in the bounded Compiled IR runtime; they are not Wireshark APIs and are not implemented in the legacy Wasmoon engine.

```lua
local p = Proto('media_udp', 'Media chunks')
local function message_length(tvb)
    -- Same message framing for TCP and UDP; see examples/reassembly.
    if tvb:len() < 8 then return 8 end
    -- Read chunk magic + length until END; return exact complete length.
    -- The complete implementation is in media-udp.lua / media-tcp.lua.
    return 0
end
p.packetscope_framing = message_length

function p.packetscope_fragment(tvb, pinfo)
    if tvb:len() <= 8 then return nil end
    return {id=tvb(0,4):uint(), offset=tvb(4,4):uint(), dataOffset=8}
end
DissectorTable.get('udp.port'):add(32150,p)
```

- The framing callback is pure, synchronous and receives a contiguous TVB prefix. Return an exact positive message length (may be shorter than the TCP prefix), a positive minimum larger than the current TVB length to request more bytes, 0 to request more without a known minimum, or -1 to reject invalid framing. Do not retain buffers or mutate persistent state.
- For UDP only, the fragment callback returns a table with `id` (integer or string), `offset` (zero-based offset in the logical message), and `dataOffset` (zero-based offset in the datagram where fragment bytes start); return nil to reject. It receives TVB and pinfo with frame and endpoint metadata. All subsequent bytes belong to that fragment. Message ID must not be reused within the capture/flow/direction/route scope. Both properties are mandatory for a fragmented UDP route; TCP uses only `packetscope_framing`.
- Once complete, the normal `p.dissector(tvb,pinfo,tree)` receives just one reconstructed message, not the segment/datagram, at the internal `pdu` (TCP) or `message` (UDP) stage. Use `tree:add` to create chunk subtrees and `pinfo.cols.protocol = 'MEDIA'`, `pinfo.cols.info:append('...', ' | ')` to label the virtual message row. Use normal Lua field names; completed values are indexed as `pdu.<field>` or `reassembled.<field>`. Multiple repeated values are retained.
- Framing is separated from decoding, so incomplete messages are not passed into the full dissector. UDP rejects trailing bytes, conflicting overlaps and gaps. Limits and exact semantics match the JS API. Existing supported static `dissect_tcp_pdus` remains unchanged; do not combine static and custom framing in one route.
- Enable Application reassembly and the relevant plugin. Do not enable the equivalent JS plugin simultaneously on the same port. The Wireshark native desegment API above is TCP-only; RC52 automatically converts the supported custom callbacks to JS. See LUA-TO-JS.md.

> RC29: Standard Proto/ProtoField constructors, multiple assignments/returns, read-only ByteArray, IPv6 and Lua-only subdissector dispatch are now available in Compiled IR. See [LUA-IR.md](LUA-IR.md). Legacy Wasmoon is unchanged.

## RC33 — IR budget and Wasmoon loading

- Settings → Plugins → IR steps / call: 4,096 (strict), 32,768 (new UI default), 131,072 or 262,144. The budget applies independently to each packet/PDU/detail call; fixed-layout plans bypass it during ordinary indexing. Existing direct compiler API default stays 4,096, load-time budget stays 100,000. Higher limits can increase main-thread stalls; do not use untrusted plugins.
- Registered Decoder Routes identifies Native fixed layout vs Generic/optimized IR. IR export includes the selected budget; runtime diagnostics include the first failing frame and budget phase.
- Wasmoon 1.16.0: the online edition can use the existing pinned CDN or a user-selected authentic upstream `index.js` and `glue.wasm` pair (current session only). Load errors distinguish JS, WASM, shim and plugin initialization. Offline build remains IR-only. No automatic fallback; Wasmoon is a trusted-only compatibility backend with a partial Wireshark shim.
- Actual Wasmoon runtime and real W2UI remain unverified in this environment. No new 200 MB performance measurement.


## RC32 — Generated Lua TreeItems

- Compiled IR supports `TreeItem:set_generated([bool])`, returning the same item for chaining. Omitted or nil argument sets the flag; false clears it. Generated values stay filterable and are displayed with brackets in packet details. A field without a source byte range does not highlight bytes.
- `tree:add(field, nil, value)` and `add_le` now accept explicit computed values without a TvbRange. Nil itself is not a filter value. No changes to packet-time global variable rules or the legacy Lua engine.
- Example: `examples/plugins/compat-generated.lua` and `compat-generated.pcap` on UDP 32007. Filter `generateddemo.derived == 42`.


## RC30 — Lua gmatch and generic iterators

- Support `for value in (payload .. "\t"):gmatch("(.-)\t") do ... end`, `string.gmatch`, method calls on strings, multiple captures and optional starting position. Uses the existing bounded Lua-pattern engine, with lazy iteration (no precomputed match array), empty-match progress and literal leading caret for gmatch.
- Generic `for` accepts supported iterator functions and optional state/control values; existing direct pairs/ipairs remain supported. Lua 5.4 closing values and the built-in `next` remain unsupported. Iterators created during initialization cannot be reused during packet decoding. This is not a full Lua interpreter.
- Example: `examples/plugins/compat-gmatch.lua` and `compat-gmatch.pcap`, UDP 32006. Filters: `tabdemo.count == 3`, `tabdemo.text == "[x][y]"`.


> RC28: Compiled IR now supports per-file load-time globals, text/subtree presentation on demand, protocol/info column methods and a limited `add_packet_field` implementation. See [LUA-IR.md](LUA-IR.md) for precise limits. Legacy Wasmoon is unchanged.

> RC27: Compiled IR now supports numeric and boolean ProtoField enum valuestring tables and separate `.label` fields; see [LUA-IR.md](LUA-IR.md). This does not change legacy Wasmoon.

> Preview.6 defaults to the restricted Compiled IR backend. This document describes the broader **trusted Wasmoon compatibility backend**; not every listed API is implemented by Compiled IR. See [LUA-IR.md](LUA-IR.md) for the current compiled subset.

# PacketExplorer Lua compatibility (preview.5)

This is a deliberately limited compatibility layer, not a Wireshark runtime. The legacy `register_field(name, description)` and `register_dissector('udp'|'tcp', port, fn)` continue to work. Enable only trusted Lua in Settings → Plugins. Since RC70, Wasmoon 1.16.0 is embedded in the standard HTML by default; local files and pinned CDN remain optional.

## Quick start

Import `examples/plugins/telemetry.lua` in Settings → Plugins and enable it. Load `examples/plugins/telemetry.pcap` (10 UDP frames, port 32000, including one intentionally short message). Expected: nine `psdemo.seq` values (100–106, 108–109), values 10–14.5 excluding 13.5, and one `psdemo.short` expert message. Example filters: `psdemo.ready == true`, `psdemo.seq == 104`, `psdemo.short`. The capture has synthetic IPv4 headers without checksums. These are fixture expectations, not a real Wasmoon integration test.

## API matrix

| API | Status / limits |
|---|---|
| `Proto`, `ProtoField` | Subset: uint/int 8/16/24/32/64, float/double, bool, string/stringz, bytes, ipv4, ether. Numeric masks up to 32 bits. Labels registered; value-string tables and display-base rendering not implemented. |
| `Tvb`, `TvbRange` | `len`, `raw`, `range`, call syntax, `tvb`, integer/float reads, LE variants, `bitfield` (1–32 bits), string/stringz, bytes, IPv4, MAC. Strict bounds. No alternate encodings. |
| `ByteArray` | hex/raw constructor, raw, len, tohex, subset, get/set_index, append/prepend, concatenation, tvb. |
| 64-bit integers | Typed UInt64/Int64 objects with arithmetic, bit methods, masks and binary codec (RC83). Field values use decimal strings to preserve all bits; see RC83 limits. `tonumber()` may lose precision at the JS boundary. Use quoted equality filters. |
| `tree:add`, `tree:add_le` | Scalar field extraction, explicit values, masks. Flattened result, last value wins; no byte highlight, subtree or presentation fidelity. |
| `Dissector`, `DissectorTable` | UDP/TCP numeric port tables and custom numeric tables. Nested calls to registered Lua Proto objects only. Destination-port callbacks take precedence, source is fallback. No built-in Wireshark dissector delegation. |
| `pinfo` | number, src/dst strings, src_port/dst_port, abs_ts (original epoch seconds), private, visited=false, protocol/info columns with assignment and set/append/prepend/clear. Not a complete Pinfo object. |
| `ProtoExpert` | Named filterable message, not Wireshark severity/category UI or anomaly scoring. |
| `Pref` | bool/uint/string/enum defaults; no GUI preference editing, validation or change callbacks. |
| TCP PDU / reconstructed IP | Called for existing Unified Reassembly paths; `pinfo.packetscope_stage` is `packet`, `pdu` or `datagram`. The same Lua decoder may be called more than once for the same frame; avoid side effects, guard by stage. Fields use `pdu.` or `reassembled.` prefixes. Lua cannot request TCP desegmentation. Define framing using Protocol Designer or use an existing supported framing. HTTP duplex, application-level TLS/OPC UA messages, HTTP bodies and WebSocket messages do not dispatch to this generic PDU hook. |
| Unsupported | `Field.new`, postdissectors, heuristic dissectors, taps/listeners, GUI and file APIs, full tree/column semantics, built-in dissector dispatch, stateful Wireshark lifecycle and TCP desegmentation. |

## Testing

`python tests/lua-shim.py` extracts the exact embedded compatibility layer and executes it using native Lua 5.4 (`liblua5.4-0` on Debian/Ubuntu). `node tests/lua-worker.mjs` uses a fake engine to test the JavaScript message bridge. Neither validates real Wasmoon/WASM interoperability. The previous browser tests still use a W2UI test double. Do not equate this subset with general Wireshark plugin compatibility.

Reference: [Wireshark Developer’s Guide — protocol API](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html), [packet data](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tvb.html), [tree](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tree.html).

RC70: `node tests/wasmoon-real.mjs` executes the real bundled Wasmoon/WASM with a browser-shaped worker adapter, tests the self-test, actual telemetry fixture and engine selection controller. `python tests/wasmoon-live.py` exercises the browser UI with real bundled Wasmoon, network blocked and a W2UI test double. The latter remains unexecuted locally due to missing Chromium.

## RC7 — Plugin diagnostics

Settings → Plugins → Debug → Plugin diagnostics / debugging shows active and rejected Lua entries, dependencies, registered TCP/UDP ports, fields, matched/decoded/no-field/error/not-indexed counts, per-field emitted/indexed counts and up to five sample/error frame numbers. Refresh diagnostics recomputes from the current packet index; JSON export excludes raw payloads and decoded values. Recompile & re-decode retries all enabled plugins. Compiled IR isolates failing entries if the combined compilation fails; earlier accepted entries win conflicts. Wasmoon provides aggregate counters only. Counters are for packet-stage decoding, not reconstructed PDUs; no interactive Lua breakpoint debugger is included.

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


### RC15 native Lua bit operators

- Compiled IR: `&`, `|`, `~` (binary XOR/unary NOT), `<<`, `>>`, and existing `//` with exact wide integer division. Lua operator precedence, signed 64-bit results, logical right shift, reversed negative shift counts and zero for shift magnitudes >=64. Wide integers use BigInt internally and serialize to decimal strings in emitted fields; IR JSON represents wide integer literals as `{int64: "..."}`. No deprecated bit/bit32 libraries added. General Lua integer compatibility is not complete (e.g. wide Tvb reads, pack/unpack, some library functions, floating/integer distinction, numeric table keys and loop bounds).

```lua
local flags = buf(0, 4):uint()
local ready = (flags & 1) ~= 0
local mode = (flags >> 4) & 0x0f
```

## RC42 TCP integration

The supported canonical `dissect_tcp_pdus(tvb, tree, min, get_len, decode_pdu)` pattern uses PacketExplorer TCP reassembly directly in Compiled IR. See `examples/integration/README.md` for the precise subset and complete example. Wasmoon is unchanged.

## RC84: generated packet comments

Both Compiled IR and Wasmoon support the PacketExplorer-specific extension `pinfo:add_packet_comment(text)`. It is not a portable Wireshark Lua API. Example: `pinfo:add_packet_comment("Unexpected sequence")`.
RC88 permits accepted physical packet and confirmed reconstructed-message callbacks to publish comments. Other stages and speculative probes do not publish. Up to 8 distinct nonblank strings, max 2048 UTF-16 code units (IR/JS) or UTF-8 bytes (Wasmoon) each and 4096 joined total. Limit/type violations fail the callback. Decode rejection/error does not publish comments. Generated comments are separate from manual/imported comments; filter `frame.plugin_comment`, `frame.plugin_comment.lua`, `frame.plugin_comment.js` or combined `comment`. Reindexing replaces generated values; disabling removes the affected engine's generated values. Timed PCAPNG export includes combined comments; reimport treats them as imported comments. Debug replay does not commit comments. No automatic Lua-to-JS migration of this API.

Expert classification is available in selected details; global Expert overview does not yet aggregate all plugin experts.

## RC85: Expert overview

Existing registered `ProtoExpert.new` and `tree:add_proto_expert_info` now automatically produce indexed events in both Lua engines, including native fixed-layout IR. Expert protocol is inferred from the field prefix.
Accepted physical packets and reconstructed messages are indexed (RC88). Up to 16 distinct events per engine per packet; message text clipped to 512 characters and metadata bounded. Message events are projected onto the completion frame, within the RC88 limits. Filter `expert.plugin` or `expert.plugin.severity == "WARN"`; group, protocol, message, engine are also available. Exact group filter from Expert overview binds one finding tuple. Individual multi-valued fields match independently. Built-in flags retain original filter names. Expert records are generated on indexing, not saved in PCAPNG or persisted as manual annotations.

## RC86: additional field types and add_packet_field
Supported in Compiled IR, optimized/native where applicable, and real Wasmoon. Constructor spellings: `ProtoField.oid`, `ProtoField.rel_oid`, `ProtoField.eui64`, `ProtoField.uint_bytes` (PacketExplorer convenience), or `ProtoField.new(label,abbr,ftypes.OID/REL_OID/EUI64/UINT_BYTES)` with individual ftypes. No masks or enum valuestrings for these kinds. Use raw BER OID content (no tag/length), max 1024 wire bytes; arcs of 0..9007199254740991, minimal base-128 encoding, absolute first combined arc decoded into roots 0/1/2. Display/filter dotted decimal, return raw ByteArray from add_packet_field. EUI64 stored and returned as colon-separated lower-case hex; little endian reverses bytes. UINT_BYTES uses prefix width (1–4) as the supplied range; reads length bytes within parent TVB up to 2048; selected span includes prefix and data, indexed hex excludes prefix, returned ByteArray excludes prefix. Zero length allowed. `TvbRange:offset()` relative to the parent TVB; absolute source span used for highlighting. Nested :tvb() does not read past its bounds.

`local node,value,offset = tree:add_packet_field(field, range, ENC_BIG_ENDIAN, "label")`. Required range and encoding; numeric/float/boolean/address/64-bit/time values use existing typed representations, bytes/OID/rel_oid/uint_bytes return ByteArray, GUID/EUI64 return canonical strings. For STRINGZ next offset consumes through NUL within range; no terminator is an error. For text hex BYTES use `ENC_ASCII + ENC_STR_HEX + ENC_SEP_NONE` or permitted separator flags (COLON, DASH, DOT, SPACE). ENC_UTF_8 accepted in ASCII-only hex mode. Strict full-range pairs, no leading/trailing separators; malformed hex returns child, nil, nil and does not index a field. Unsupported encoding combinations explicitly error. Other text/time encodings, range-less fields, systemid/protocol/none, arbitrary OID arc sizes, Wireshark display-name databases and automatic JS migration remain unsupported. Not a full Wireshark implementation.

Official references: https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html and https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tree.

## SDU-aware repeated structures (RC107)

Use a tree item with an explicit label beginning `SDU:`, for example
`local item = parent:add(tvb(off, 2), "SDU: Item "..i)` and
`item:add(f_id, tvb(off, 1))`. The enabled Lua project opts into detail-tree
indexing when its source contains an explicit `SDU:` marker. Keep it literal
in the source. Both compiled IR and Wasmoon support the marker. Nested scopes
inherit ancestor fields; fields from sibling SDUs are excluded. For example
load `examples/plugins/sdu-demo.lua` with `examples/sdu-demo.pcap`;
`sdulua.id == 1 && sdulua.value == 1` matches frame 4, not frame 3.
No automatic inference from arbitrary legacy tree groups is attempted.

RC109: Lua IR dissectors whose source contains a literal `SDU:` marker
(or imports a marked literal module) retain all indexed field occurrences
in packet-wide/legacy mode, like an already-supported framed Lua decoder.
The scope mode continues to match individual SDUs. Non-SDU unframed IR
plugins retain their existing last-write-wins behavior. Marked routes use
the generic/optimized IR path to avoid losing repeated values in fixed
layout extraction. The existing per-packet 4096 output-value limit applies.
