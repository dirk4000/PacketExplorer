## RC104: implicit globals (compatibility)

Assignments without `local` are accepted in supported Lua source. The compiler scans lexical scope, including function parameters and nested blocks, and reports implicit global assignments as warnings with file and source line. Within one decode, helpers in the same source file see the same implicit global values. Names are isolated between plugin/module files.

For deterministic random access, reassembly probes and parallel decoding, packet-time assignments create an isolated overlay: uninitialized known global names begin as nil, load-time values are the initial values, and the overlay is discarded after every decode/framing invocation (also after errors). Mutable state cannot survive packet boundaries in Compiled IR. Existing frozen tables and captured local bindings cannot be modified persistently; assigning a new temporary table to a global is allowed. Use Wasmoon for real persistent Lua state or cross-file globals. Truly unknown identifiers (not assigned anywhere in the file), unsupported APIs and invalid operations remain errors.

> RC80 update: local module paths and init.lua also resolve in trusted Wasmoon (see LUA-API.md); IR's bounded literal require resolver and conversion rules are unchanged. Historical RC sections describe their original capabilities.

## RC62 — Call Stack and Watch

Each traced Lua invocation records a function name where available, a source file and the current statement. Call Stack lists the executing frame first. Caller frames reference the snapshot taken before the calling statement, so a partially evaluated expression or later changes to captured variables may be absent from that caller view. A frame switch updates the source, variable filter results and memory bindings without advancing the trace. Native operations have no Lua source frames. Wasmoon and converted JS tracing remain unsupported.

## RC61: debugger memory watch

The selected-payload debugger owns one compact copy of the exact input TVB. Trace variables that are ranges or ByteArrays include a buffer ID, relative offset and length. Within the supported IR subset, range/ByteArray backing bytes are immutable during execution. Auxiliary backing arrays are copied once (deduplicated by identity, capped at 2 MiB and 1,024 buffers); aliases and subranges retain their actual backing-array identity. If the limit is reached, the variable preview remains available but its complete auxiliary memory is explicitly unavailable.

Memory Watch shows 512-byte windows of a read-only buffer. Packet-backed variables highlight their spans within the initial payload; independent buffers use their own address zero. During Step into/over/out/back or Continue, the pinned variable follows the currently visible lexical binding. A missing or non-buffer binding is shown as unavailable. No trace-time memory edits, native addresses, or Wasmoon/converted-JS debugging are supported.

## RC59: selected-payload source debugger

The debug panel uses an independent compile of the active IR entries and modules, then wraps statement sites with a source-file/line/depth trace hook. Hooks are emitted only in that compile, after optimization; normal decoded packets have no per-statement debug check. Native fixed-layout execution is disabled only for the trace instance.

A trace point precedes the statement and contains bounded summaries of the currently visible lexical bindings. Captured/file names are shown; a shadowed outer binding does not overwrite the visible inner binding. Values are captured, not references into the Lua environment. Continue and stepping are navigation through the recorded sequence, not a live pause or VM stack modification. A statement inside a nested function has its original module/file and call depth. A loop header is an IR statement; reevaluations of its condition are not separate trace points. Each executed body statement is separately recorded.

See README and examples/debugger for UI steps and limits. Debugging does not attach to Wasmoon, migrated JavaScript, or the reassembly framing probes.

## RC56 compatibility additions

Full TVB and TvbRange ByteArray views can be obtained with `tvb:bytes()`, `tvb:bytes(offset,length)`, and `tvb(offset,length):bytes()`. TvbRange encoded bytes arguments remain outside the supported subset. Native lowercase `tohex` and PacketExplorer alias `toHex` preserve hex case and literal separators. `Proto.name` (uppercase short name) and `Proto.description` are read-only. The Wasmoon compatibility shim was updated as well; existing Lua IR buffer and string limits remain.

## RC52 native TCP desegment and conversion

Support the native Wireshark-style TCP pinfo.desegment_len, desegment_offset, can_desegment, and DESEGMENT_ONE_MORE_SEGMENT route. The compiler detects supported direct or resolvable static helper use and adds a native request adapter. Actual complete PDU root partitions are retained as individual message rows. Native probes use the existing bounded IR with private packet-local output. See LUA-API.md for limits and unsupported FIN requests. The RC51 custom callbacks are also now supported by the source translator.

## RC51 dynamic framing

Compiled IR supports the PacketExplorer Proto extensions `packetscope_framing` and `packetscope_fragment` documented in LUA-API.md. Callbacks run under existing IR instruction and call-depth limits on a TVB view; reassembly uses the same bounded TCP/UDP engine as JS. The normal dissector runs on complete reconstructed bytes and per-message column overrides and trees are retained. The dynamic callbacks are not part of legacy Wasmoon. RC52 adds their automatic Lua-to-JS translation.

# Compiled Lua IR (Preview.8)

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
- At RC18 still restricted (see RC104 above for current globals support): packet-time global writes, cross-file global sharing, bare protocol presence filters for Lua protocols, `reported_len()` for truncated captures, Field extractors/postdissectors, nested/native dissector calls, TCP `pinfo.desegment_*` API, full Wireshark encodings and tree presentation. This is not a full Lua/Wireshark runtime.

## RC27 — Lua IR enum value mappings

Numeric `ProtoField.uint8/16/24/32/64` and `ProtoField.int8/16/24/32/64` now accept the Wireshark `valuestring` argument in the fourth position. The compiler snapshots the table at field registration into a JavaScript Map. Raw numeric values remain unchanged; `<field>.label` is registered and emitted separately (unknown values use the constant `Unknown`). Boolean `ProtoField.bool` accepts `{trueLabel, falseLabel}` in the fourth position. Masks are applied before looking up the decoded value. Explicit values, little-endian reads, native fixed-layout and generic IR paths use the same emission logic. The original Lua table remains usable for direct `mapping[value]` lookups; packet-time writes to captured tables are still rejected.

Example: `local states = {[0]="Idle", [1]="Running", [255]="Fault"}` followed by `ProtoField.uint8("enumdemo.state", "State", base.DEC, states)`. Filters: `enumdemo.state == 1` or `enumdemo.state.label == "Running"`. Import `examples/plugins/enum-mapping.lua`, enable it and open `examples/plugins/enum-mapping.pcap` (UDP 32008).

Limits: max 256 table entries, exact JS-safe integer keys, string labels up to 4096 characters; 64-bit raw values remain decimal strings and only safe integer keys are mapped. The generated `.label` name counts toward the field limit and cannot collide with another field. Range/unit/special valuestring variants, arbitrary wide integer keys, display-base formatting and the legacy Wasmoon backend are not extended by this change.

## Design

Lua source → lexer/parser → AST → lexical validation and literal dependency graph → bounded JavaScript closure plan → direct binary decoder. The compiler constructs closures from known operations; it does not evaluate arbitrary JavaScript or generate executable source text. The JSON IR export is a diagnostic AST, field/port registry and dependency graph, not an executable cache. The export includes optimization-site counts. The browser can optimize the closures, but this is not yet a full Lua-to-JS JIT compiler or a general native protocol-definition generator.

## Fixed-range optimization (Preview.7)

The default compiler specializes literal integer offset/length calls in `tree:add`, `tree:add_le`, and numeric TvbRange reads. Runtime tags guard against aliasing and shadowing. A shared DataView is reused on the source range; supported integer widths (1–4 bytes) and floats use direct reads. Other field kinds use the existing extraction logic. Fixed field widths, masks, errors and logical instruction/call budgets are preserved. Binary operations on literal operands are folded only when valid under existing IR semantics. No executable source text is generated. Dynamic ranges and non-Tvb calls fall back to the generic IR implementation. `psLuaCompile(entries,{optimize:false})` is an internal regression/benchmark switch, not a separate user execution mode. Preview.8 implements a restricted native plan and selected helper inlining; general function inlining, bounds-check hoisting and persistent compiler cache remain open.

Run `node tests/lua-opt.mjs` for differential tests and the alternating-round benchmark. The reported counts refer to compiled sites, not executed packets.

## Native fixed-layout plan (Preview.8)

After module initialization and persistent-state freeze, registered three-argument dissectors are inspected. The compiler binds captured field descriptors and literal offsets, then builds a bounded specialized closure plan. Supported shapes include tree aliases, fixed reads, short-packet `buf:len() < N` guards, literal expert messages, protocol/info assignment with selected expressions, and trivial single-return module helpers that read a fixed numeric range. The existing field width, range, mask, finite-number and string checks remain active. The native plan is limited to 128 recognized nodes and has no arbitrary loops, recursion or generic calls; unsupported or larger functions use the existing IR budgeted path. Native plans bypass the generic instruction counter because their accepted operation graph is statically bounded. There is no generated executable JS, no automatic Wasmoon fallback, and no new host access.

The exported `nativeInfo` lists each protocol, its selected engine and recognized field/guard operations. It is a diagnostic layout, not a complete serialization of executable behavior or a Protocol Designer schema. Conditional expert/field entries indicate operations inside a short-length branch. Module and field references are resolved at activation; no persistent compiled cache. `psLuaCompile(entries,{native:false})` disables only native plans for tests; `optimize:false` disables both native and direct IR specialization. The Plugin Manager continues to offer Compiled IR as the restricted default.

Run `node tests/lua-native.mjs` for three-way comparisons and benchmark. This validates equivalence to the supported IR subset, not complete Lua 5.4 semantics or a security audit. Direct conversion into editable Protocol Designer definitions is not implemented.

## Modules

Import `lib.binary.lua` using **Import Lua modules**. Enable it before enabling `telemetry-modular.lua` as an entry. Use `local binary = require("lib.binary")`. Modules are explicitly marked (Entry/Module button); their role persists in local storage and bundle manifests. Enabled files share one module namespace. Module names are restricted identifiers separated by dots; no URLs, filesystem lookup or path traversal. A module is initialized once per compilation and cached. The `math` and `string` subsets are built-ins, not external files. Missing and cyclic dependencies, nonliteral requires, duplicate module names, requires inside functions and duplicate registered fields or routes fail compilation. `require` may not be aliased or shadowed. Exported modules must return a truthy value (nil is represented as true). No automatic WASM fallback. Wasmoon is a separate, explicitly selected trusted compatibility mode; module resolution is not supported there yet.

## Supported language and APIs

- ASCII Lua source strings with common escapes, decimal/hex exact numeric literals, local variables/functions, function declarations on fixed table members, conditionals, return, arithmetic/comparisons, Lua truthiness, basic tables, computed and literal member access/assignment and function calls. Numeric integer `for` loops (inclusive limit, optional signed step, nested loops, `break` and `return`) are supported. Bounds and step are evaluated once, and every iteration consumes the existing instruction budget, including empty bodies. Loop variables are scoped to the body. Direct `for i, v in ipairs(t) do ... end` (or index only) works at load time and packet time. It evaluates the table expression once, reads consecutive numeric keys starting at 1, stops at the first nil, includes false, and uses the existing instruction budget. Conditional `while ... do ... end` and `repeat ... until` loops are supported at load and packet time. Repeat conditions share the loop body scope. Other generic iterators (`pairs`, `next`, custom iterators), anonymous functions, multiple assignments/returns, metatables, varargs, Lua bitwise operators or full 64-bit Lua arithmetic. 64-bit extracted fields are represented as decimal strings; exact large-integer arithmetic is not implemented. These remaining features are not supported. Numeric calculations must remain finite and within the safe integer range where applicable.
- Proto, common ProtoField types, base constants, Pref default values, ProtoExpert and expert messages, TCP/UDP port registration, TvbRange length/subranges, common integer, float, string and address extraction, bitfields and endian selection, tree:add / add_le, basic pinfo metadata and protocol/info column assignment. Fixed-width fields require the matching captured width. Nested registered dissectors, ByteArray, packet-time persistent state and legacy register_dissector are not implemented in the compiled path. See the later RC sections for supported column and standard-library methods. Unsupported global names are diagnosed at compile time; some unsupported API operations and value-type errors are diagnosed only when the relevant packet path executes.
- Internal `math`: floor, ceil, abs, sqrt, min, max. Internal `string`: len, sub, single-result byte, char, rep. No generic Lua standard-library resolver.

## Safety boundaries

No eval/new Function, DOM, filesystem, network or host-object member access is exposed to Lua. The runtime exposes only internal tagged values and known operations. Binary reads are bounds checked. Source size (128 KiB per file), token count (12,000 per file), enabled file count (64), field count (4096), table size (256 entries), call depth (32), packet instruction budget (4096 statement/call/method steps), string lengths and load-time instruction budget are limited. Load-time tables and captured locals cannot be mutated at packet time. The IR executes on the main JS thread with time slicing during indexing; these bounds are not a formal sandbox proof or a hard wall-clock/memory quota. Continue to load trusted scripts only. A security review, isolated worker execution and stronger resource accounting remain open.

## Reproduction

`node tests/lua-ir.mjs` runs unit and isolated decoder timing tests. `python tests/lua-ir-browser.py` uses Chromium and a W2UI test double to exercise the actual plugin manager, module roles, nine valid packets and one short packet, filtering, IR and bundle export, missing-module cleanup and re-enable. No Wasmoon requests occur in that test. `python tests/lua-shim.py` exercises the existing Wasmoon-compatible shim with native Lua 5.4. This is not a full differential test or a Wasmoon speed comparison. Real W2UI and Wasmoon browser integration remain release blockers.

## RC8 — Numeric Lua for loops

Compiled IR now supports `for i = first, last [, step] do ... end`, nested loops and `break`. Safe integer bounds/steps only; zero step is a runtime error. Existing packet (4096) and load (100000) instruction budgets apply to each iteration, including empty loops. Fixed-layout decoders retain their native path; loop-bearing dissectors use the existing bounded IR. In RC8, generic `for ... in`, `while` and `repeat` were not yet supported; see newer sections below. Repeated writes to the same field retain the last value (multi-value field indexing is not implemented here).

Example: import and enable `examples/plugins/samples-loop.lua`, then load `examples/plugins/samples-loop.pcap` (UDP 32001). Filter `samples.mean > 10` finds one packet; `samples.short` finds the intentionally truncated packet.

## RC9 — Dynamic table assignment

Computed string/numeric table keys may now be assigned, including `fields[i] = ProtoField.string("demo.text" .. i, "Text " .. i)` at initialization. `p.fields = fields` and `tree:add(fields[i], range)` work. Each registered field name must be unique. ProtoField constructors are case-sensitive and load-time only. Tables remain limited to 256 entries and load-time tables cannot be modified during packet decoding. Table length (`#table`) remains unsupported.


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


- Compiled IR: `&`, `|`, `~` (binary XOR/unary NOT), `<<`, `>>`, and existing `//` with exact wide integer division. Lua operator precedence, signed 64-bit results, logical right shift, reversed negative shift counts and zero for shift magnitudes >=64. Wide integers use BigInt internally and serialize to decimal strings in emitted fields; IR JSON represents wide integer literals as `{int64: "..."}`. No deprecated bit/bit32 libraries added. General Lua integer compatibility is not complete (e.g. wide Tvb reads, pack/unpack, some library functions, floating/integer distinction, numeric table keys and loop bounds).

Run `node tests/lua-bitops.mjs` for bit/integer regression tests.

## RC86
Additional field types OID/REL_OID/EUI64/UINT_BYTES and variable-length packet field extraction are implemented in IR and compatible native fixed-layout plans, with bounds checked against the parent TVB. add_packet_field returns typed raw ByteArray for binary byte-array types, a scalar or prior typed object for other supported kinds, and parent-relative next offset. Field values and byte spans preserve normalized indexed representations. See LUA-API.md for limits and encodings.
