## RC73: legacy byte fields
`ProtoField.bytes` and `ProtoField.new(..., ftypes.BYTES, ...)` translate direct TvbRange reads or explicit ByteArray values to canonical lowercase hex with original range metadata. Common byte display bases (COLON, DASH, DOT, SPACE, NONE) and optional descriptions are accepted. No change in endian order or separator formatting. See examples/plugins/legacy-bytes.lua.

## RC57 — Print statements

```lua
print("frame", pinfo.number, "length", tvb:len())
print(string.format("offset=0x%04X", offset))
```

Generate `psPrint("frame", meta.frame, ...)` and `psPrint(psPortFormat(...))` respectively. The injected synchronous JS API writes to the opt-in Dissector print log, not browser window.print or an unconditional console call. Use RC57 or later when running converted plugins containing print. Simple scalar initialization statements, helper/decoder statements, multiple scalar arguments, empty calls and supported formatting are translated. TVB and ByteArray arguments in generated JavaScript and IR are represented by bounded buffer summaries; to see hex bytes explicitly, print the result of `tohex()`. Complex Lua objects and arbitrary multi-return forwarding are still outside the full migration subset. Explicit print arguments are evaluated as normal Lua expressions even with capture off; print may prevent native fixed-layout optimization.

## RC56 — ByteArray hex and Proto properties

Supported source expressions include:

```lua
local hex = tvb:bytes():tohex()
local lower = tvb:bytes(2, 4):tohex(true, ":")
local other = tvb(2, 4):bytes():tohex()
pinfo.cols.protocol = proto.name
local description = proto.description
```

The documented Wireshark method is lowercase `tohex`. PacketExplorer also accepts `toHex` as a compatibility alias. The converter emits a JavaScript hex helper reading a DataView or a checked subview, retaining uppercase default, optional lowercase, literal separators and byte offsets. ByteArray variables and aliases may be formatted directly; `tostring` also emits uppercase hex. Direct or materialized ByteArray values support length and raw reads. The generated view is read-only by convention; ByteArray mutation and TvbRange encoded-string bytes extraction are not added by this release. Existing bounded hex output (8,192 intermediate bytes/characters, separator length <= 16) and indexed string-field limits remain. Invalid range requests are rejected rather than reading unrelated bytes.

`proto.name` resolves to the protocol's uppercase short name rather than the internal lowercase filter identifier. `proto.description` resolves to the long description. They may also be used in static field expressions, e.g. `proto.name:lower() .. ".hex"`. Both properties are read-only.

Example: examples/tvb-bytes/; regression: tests/lua-port-rc56.mjs.

## RC55 — Readable JavaScript

The converter preserves source identifiers whenever possible. Separate blocks and loop bodies can reuse identifiers; same-scope redeclarations, enclosing binding conflicts and reserved/internal names still require distinct bindings. This is intentionally conservative rather than guessing that a shadowed name is safe.

For example, the screenshot-derived Lua loop emits:

```js
let offset = 32;
if (!psPortValidLoop(0, chunk_count - 1, 1)) return false;
for (let i = 0; i <= chunk_count - 1; i++) {
    if (offset + 12 > length) {
        break;
    }
    offset = offset + 12;
}
```

Lua evaluates a numeric loop's endpoints once. When the source may assign to a bound or the expression is not known to be invariant, its initial value is preserved in a descriptive temporary such as i_end. The guard checks the supported numeric range and existing migration loop limit in a separate helper; compile-time safe constant loops do not need this check. Arithmetic and comparison parentheses are reduced only when grouping/precedence remains equivalent. The converter keeps its existing bounded subset and does not guarantee that all Lua programs can be migrated.

Example: examples/readable-loop/readable-loop.lua, its exact generated .js and matching .pcap. Test: node tests/lua-port-rc55.mjs.

## RC54 — Lexical names and classic return values

The converter uses separate lexical bindings, not text substitution. Initializers are translated before creating the new local binding: `local tvb = tvb(2):tvb()` reads the earlier `tvb`, then creates a different local. It does not report that valid shadowing as an unsupported call. Aliases, TvbRange values, sub-TVBs, receiver-specific bounds and original-buffer-relative tree positions are supported. JavaScript names are preserved when safe; reserved names, generated/internal symbols and repeated names in the generated function use unique suffixes. The allocator conservatively avoids reusing names even in disjoint generated blocks. Helper closures keep the binding they actually captured (including assignments to that binding); a later declaration of the same name is a new binding. Reassigning a Lua parameter uses a separate mutable binding while preserving the original root DataView for offsets.

Classic `return 0` maps to `return false`, meaning rejection. A bare return or nil maps to normal completion. A nonnegative integer count within the given bytes maps to acceptance if nonzero, without inventing framing; partial acceptance in ordinary segment mode does not request more bytes. A greater-than-given or invalid count in this mode is rejected with a runtime diagnostic. Use the native desegment properties or the explicit PacketExplorer framing callback to request more bytes. Native desegment callbacks retain the numeric return and offset/length metadata. The classic TCP converter preserves the original segment mode and emits a review note rather than blocking a valid converter output. This is not a claim that the source protocol is segment aligned.

If a declaration uses an unsupported method, its binding remains explicitly unresolved in the draft and subsequent dependent statements are marked skipped. This avoids cascades of unrelated "unsupported TreeItem method add" messages, while the actual unsupported operation remains a blocking TODO. Full arbitrary Lua types, dynamic persistent state, arbitrary subdissectors and all Wireshark TreeItem overloads are not claimed. RC54 is tested against Compiled IR and a native Lua 5.4 compatibility-shim fixture; legacy Wasmoon execution itself and the actual W2UI conversion dialog were not verified in the local environment.

See examples/classic-scope/ and tests/lua-port-rc54.mjs.

## RC52 dynamic and native desegment migration

Both original RC51 media Lua examples convert with zero unresolved issues. Proto.packetscope_framing generates a named native JS function and Proto.packetscope_fragment generates a descriptor function; no Lua interpreter or per-packet wrapper is required. Fragment routes are never marked workerSafe. Numeric returns for dynamic framing are retained. The complete-message dissector's zero return maps to rejection and discards partial fields; the normal consumed-length return maps to success. Helpers can now return from nested loops. Numeric modulo preserves the sign of the divisor; math.min/max map to Math.min/max. The automatic translator still guards unsupported syntax.

Native Wireshark-style TCP property access translates to desegment: true registration and meta.desegmentLen, meta.desegmentOffset, meta.canDesegment, meta.savedCanDesegment. Native dissector numeric consumed-byte returns are preserved. The next-segment constant is emitted as a numeric literal. A Proto-level tree branch becomes tree.addProtocol to retain explicit message byte boundaries. Unclear multi-message partitions are not guessed. See LUA-API.md and JS-DISSECTOR-API.md. The main TCP media example is now native-style; the original callback variant remains in examples/reassembly/variants/. The shipped JS files are exact generator output and are compared byte-for-byte in tests.

## RC49 — Buffer symbol naming

The source buffer name is stored in the generation environment before expressions are emitted. The generated decoder takes that named DataView parameter directly; length accesses, numeric/BigInt getters, text helpers and TreeItem range checks use the same binding, even for a specialized Lua helper with a different positional parameter name. In framed TCP decoders the parameter comes from the actual PDU callback. JavaScript reserved identifiers and names that could collide with generated support symbols or locals use `view` as a safe fallback. The generated support functions themselves use local `view` parameters. No post-generation search/replace or packet-time Lua TVB emulation is involved. Other Lua locals retain the existing unique-name policy.

## RC47 — Compile-time specialization of string patterns

Conversion parses Lua source into its AST, and parses statically known Lua patterns once at conversion time. Simple literal replacements use native replaceAll, safe class patterns use a registration-scope regex literal, and fixed Lua substring indices use slice with the corresponding JS bounds. Safe nonempty gmatch patterns use matchAll. The converter handles Lua byte classes, exact end anchoring, percent escapes and literal JS dollar replacement semantics; it does not treat arbitrary Lua patterns as JavaScript regexes. A pure single-argument string-chain helper on a named local can be inlined.

For other static patterns the output contains only prepared predicate tokens and the bounded matcher (262,144 steps per decode), not the pattern parser. Dynamic gsub or conditionally plain find may include a parser at runtime, because the packet can determine the pattern. match/find with general captures continue to use the prepared matcher, and dynamically typed capture patterns remain unsupported. Dynamic substring indices and complex replacements retain bounded helpers. Runtime string.format is unchanged in RC47. Length/range checks remain; native replacement for large growing outputs is not selected. Native string operations keep Lua's 8-bit semantics, not general Unicode transformations.

The standalone generated Syslog code contains no Lua parser or generic pattern interpreter at all. The original source remains in comments for review; this is not executed. Convert existing plugins again to obtain the optimized code. Tests: lua-port-rc47.mjs and rc47-string-benchmark.mjs.

## RC46 — String receivers, byte patterns and chained methods

- Supported method and library forms: string.gsub, string.sub, string.len, string.upper/lower, string.match/find, and for-loops using string.gmatch. Byte string indices follow Lua (1-based, inclusive end, negative positions). gsub supports string/numeric replacement, optional maximum count, Lua pattern classes/captures, %0, %1…%9 and %%; the scalar context takes the first return. A local multi-assignment such as local text, count = string.gsub(...) preserves both results. Chained methods and helpers returning normalized strings work.
- gmatch accepts literal or statically resolved patterns with up to 32 captures, including position captures. The simple single-literal-delimiter fast path is retained. match/find also require a static pattern for capture-type inference (plain find with literal true can accept a dynamic string). Optional scalar results can use explicit nil fallback; general nullable flow inference and arbitrary multi-return forwarding are still limited.
- Replacements using tables/functions, dynamically typed match/gmatch captures, arbitrary Lua string API calls (e.g. pack/unpack), or other unsupported constructs remain blocking TODOs. Generated pattern operations use the existing bounded byte matcher, not a JS RegExp approximation; string/pattern limits 8192/256 bytes, 262144 matcher steps per decode, existing raw TVB read limit 4096 bytes. No change to Lua IR's configurable budget.
- Example: examples/integration/syslog-text.lua and the unmodified generated .js. Both independently decode the supplied .pcap. Compare selected detail trees and Info text. Unframed Lua field indexing retains the last occurrence, JS preserves repeated values; this is an existing difference, not a new migration effect.

## RC45 — Columns, dynamic fields and UINT64 / INT64

- `pinfo.cols.info` and `pinfo.cols.protocol`, reads, assignments and supported set/append/prepend/clear methods map to `meta.*Column`; optional append/prepend separators are preserved. Registration opts in with `columns: true`.
- Global constants such as `MAX_ATTR = 64`, bounded initialization loops and supported static `string.format` calls work for numbered field tables. Static `tostring`, `tonumber` and simple pure helper calls are also supported. Arbitrary static calls are not evaluated. Packet-local dynamic registered field selection can return the real lazy TreeItem; its aliases and `set_generated()` remain valid. Generated local identifiers retain the Lua name where possible, with unique suffixes to avoid collisions.
- `ProtoField.uint64` / `int64`, `tree:add`, `tree:add_le`, and fixed-width `tvb(...):uint64()`, `int64()`, `le_uint64()`, `le_int64()` map to native DataView BigInt reads. Values remain exact on output. `tostring` and concatenation are supported for these values. Wide masks and general UInt64 constructors/arithmetic, arbitrary lengths and arbitrary static Lua calls are not fully supported; remaining TODOs still block registration.
- `examples/integration/attribute-message.lua` and `wide-values.lua` are validated through actual UI conversion, unchanged JS import, packet fields, column overrides, exact display filters, and selected-detail trees. Tests: `tests/lua-port-rc45.mjs`, `tests/lua-port-wide.mjs`, `tests/attribute-wide-browser.py`.

## RC44 — Preserve structured detail in migrated JavaScript

The migration assistant now translates supported `tree:add`, `tree:add_le`, protocol/text subtrees, statically resolvable local TreeItem aliases and helper arguments, and scalar `add_packet_field` result items into the optional JS TreeItem API. It preserves byte ranges, nested parents, text modifications (`set_text`, `append_text`, `prepend_text`), `set_generated`, `set_hidden`, `set_len`, and registered expert messages with group/severity. Enum labels are indexed without adding duplicate detail nodes. Numeric field emission remains unconditional, while presentation is lazy. Non-supported calls still produce guarded TODOs. Column texts and arbitrary TreeItem overloads remain outside the supported subset; converter and IR still have separate semantic implementations.

The automatically regenerated Chunked Telemetry JS was imported unmodified through the UI and tested against the original Lua implementation. Five reassembled PDUs, 116 tree nodes in a differential test, 17 registered filter fields, and five byte-exact PDU exports. See `tests/js-tree.mjs`, `tests/chunked-tree-browser.py` and `tests/js-tree-browser.py`.

## RC43: Local module migration

Import `examples/plugins/lib.binary.lua` and `telemetry-modular.lua`, then Convert to JS on the entry. Imported libraries are resolved for literal `require("lib.binary")`; the resulting JS is self-contained, and original dependency sources remain commented. No separate JS library registration is needed. A library is not a standalone dissector. Module-only CLI conversion is intentionally rejected. CLI: `node tools/lua-to-js.mjs --out-dir converted examples/plugins/telemetry-modular.lua examples/plugins/lib.binary.lua`.

The supported module subset is static local initialization, named helpers and a single returned table. Dynamic requires, global side effects, arbitrary module initialization, missing/cyclic modules and unsupported helpers need manual review. Preferences retain scalar defaults; column presentation is not generated. Mixed TCP/UDP registrations use `transports: {udp:[32000],tcp:[32000]}`. The original telemetry examples are packet/segment decoders, not framed PDU decoders. Use the chunked example for automatic reassembly.

# Lua → JavaScript migration assistant (RC42)

The assistant emits ordinary source code for the RC34 JavaScript Dissector API v1. It is an **offline, conservative source migration tool**, not a full Lua compiler and not an execution mode. It uses PacketExplorer's Lua parser, not text substitution. It statically evaluates a bounded subset of initialization AST nodes; it never executes the original Lua or generated JavaScript. No runtime or external service is needed. The Lua original is never modified.

## Browser workflow

1. Settings → Plugins. Import your existing Lua file, or paste it into Edit Lua source. It can remain disabled.
2. Select **Convert to JS …** on the plugin row, or **Convert editor to JS …** in the Lua editor.
3. Review the editable JavaScript draft. A line-numbered summary lists unresolved migration issues separately from presentation notes. Download the draft. The original source is also included in full as JavaScript line comments (`//` followed by the original Lua).
4. Review the field types, offsets, numerical semantics, filters, and TCP framing. Resolve TODOs; remove the registration guard only after resolving them. Test the output with known data.
5. Import the reviewed file using **Import trusted JS dissectors**. It starts disabled. Explicitly enable trusted code; disable the corresponding Lua entry to avoid running both. The assistant does not import, enable or execute the result automatically.

## Batch migration

From the release directory, with Node.js installed:

```sh
node tools/lua-to-js.mjs --out-dir converted examples/plugins/enum-mapping.lua examples/plugins/compat-gmatch.lua
```

Exit code 0 = no known unresolved issues, 2 = one or more incomplete drafts, 1 = input/output error. The tool does not overwrite existing output. It does not execute plugin code. Dependencies across files (`require`, shared modules) are not resolved.

## Example

Lua:

```lua
local p=Proto('speed','Speed')
local f=ProtoField.int16('speed.value','Speed')
p.fields={f}
function p.dissector(buf,pinfo,tree)
    if buf:len()<2 then return end
    tree:add_le(f,buf(0,2))
end
DissectorTable.get('udp.port'):add(32000,p)
```

Emitted decoder (format shortened):

```js
register({
    id: 'speed', transport: 'udp', ports: [32000],
    fields: [{name:'value',description:'Speed'}],
    decode(v, emit, meta) {
        if (v.byteLength < 2) return;
        emit(0, v.getInt16(0,true));
    }
});
```

Filter changes from `speed.value` to `js.speed.value`. For framed TCP the JS API also exposes `pdu.js.*`; framing must be chosen by the author. Existing named filters, virtual fields, columns and profiles are not rewritten.

## Supported subset and review requirements

- Static `Proto`/`Proto.new`, `ProtoField` scalar types, `ProtoField.new`, field tables, static registration on TCP or UDP, aliases, globals at initialization. Numeric fields: 8/16/32-bit signed/unsigned, float32/64; explicit scalar values, boolean fields and explicit strings. Static numeric widths and direct DataView reads with big/little endian. Field names must be compatible with the JS API and use the protocol prefix.
- Static numeric/string dictionaries of homogeneous scalar values, integer and boolean valuestring mappings, supported 32-bit bitmasks, `.label` emission, Lua nil fallback (`dict[key] or 'Unknown'`). Static dictionaries become JavaScript Maps initialized once, not on each packet.
- Simple locals, assignment to same-type locals, numeric arithmetic/comparisons, typed conditions, `if`/`elseif`/`else`, numeric `for` with constant nonzero step, break, bare return. Dynamic offsets checked for integral nonnegative values. Numeric loops are capped at 65,536 iterations; JS API has its own output limit. `pinfo.src_port`, `dst_port`, `number` map to metadata. Basic protocol subtree wrappers flatten into JS API fields.
- RC40 adds bounded static initialization (`if`, numeric `for`, `pairs`/`ipairs`, `while`, field-array assignments, dense `table.insert`/`sort`), pure scalar initialization helpers, direct runtime helpers (`local function`, scalar or multiple returns), typed local multi-assignment and local swaps. Runtime `pairs`/`ipairs` over static field tables are expanded into ordinary JS blocks; dynamic field-table lookup uses a switch. Bounded `while`/`repeat` are supported. Packet-local dense homogeneous lists support `table.insert`, `sort` (default/ascending/descending), `remove`, `concat` and length. Arbitrary mutable dictionaries and iterator mutation semantics still require review.
- RC46 extends the string migration subset described above; simple delimiter gmatch still uses indexOf/slice. String unpacking, arbitrary multi-return library calls, ByteArray fields and subdissectors require manual port. See newer release sections for module and framing support.
- Presentation calls (`pinfo.cols`, custom tree text, `set_generated`) and expert group/severity are emitted as `PORT NOTE` comments when their field logic can be preserved; filterable expert messages are emitted. Supported scalar `add_packet_field` returns value and next offset. Presentation metadata and byte highlights are not reproduced. Unsupported data/logic is a blocking `TODO`. TCP registrations deliberately require manual review of framing; a protocol registered for both TCP and UDP also requires manual review.

Example blocking TODO:

```js
// TODO Lua line 8: Unsupported generic iterator
// for value in custom_iterator() do
//     count = count + 1
// end
```

An incomplete draft begins with `throw new Error("Incomplete Lua migration: …")` and cannot register any decoder. The guard prevents silently incomplete results. Resolve all TODOs and verify behavior before removing it. Presentation-only limitations are instead visible as nonblocking `PORT NOTE` comments and a warning count. The original Lua is retained even when conversion is complete. `complete` means no *known* unresolved construct, not proof of equivalent behavior.

JavaScript Number arithmetic is used, not Lua 64-bit integer wrapping or all Lua coercions. Review precision, overflow, length guards, invalid inputs and numeric loop bounds. JS repeated field emits retain multiple values, unlike the current Lua IR result object, which keeps the last value. JS v1 does not preserve Lua tree presentation/byte range metadata. Code has full page privileges once explicitly imported and enabled; use only reviewed trusted code. The converter does not sandbox or run either source. See SECURITY.md and JS-DISSECTOR-API.md.

## Reproducible tests

`node tests/lua-port.mjs`: 2,560 differential field comparisons (five input dissectors, 256 payloads, both port directions) and six incomplete-draft checks. The fixed, numeric-loop, enum and dictionary generated examples are in `examples/js/ported-*.js`. These are generated drafts and need review before use. `python tests/lua-port-browser.py` tests the real migration UI, download, explicit JS enable, filter and invalid-source retention using Chromium and the W2UI testdouble.

RC40 adds `node tests/lua-port-rc40.mjs` (6,600 differential cases across eleven original entry plugins plus a helper fixture, both UDP directions, malformed inputs and six expected error cases) and `python tests/plugin-layout-rc40.py` (size alignment at three viewport widths and actual migrated gmatch PCAP/filter). Eleven of the fifteen original entry plugins migrate without blocking issues, compared with one in RC39. The separate module is excluded from that count. Generated examples are in `examples/js/ported-*.js`.

The RC34 engine benchmark remains a historical baseline, not a new RC35 measurement. RC36 automatically marks the generated UDP decoder `workerSafe: true`, because the supported translation subset uses only local values and read-only initialization constants. Review the generated code before enabling; TCP framing and per-plugin profiling remain separate work.

## RC41 additions

- `ProtoField.string` and `stringz` accept `base.ASCII`; string and stringz fields use byte-wise extraction (zero termination for stringz). Unicode display is not automatically translated.
- Global field arrays and local aliases can be assigned to `Proto.fields`. Named functions can be assigned to `Proto.dissector`. Named procedural helpers are specialized at call sites; supported arguments include scalar values, the root TVB/tree and static field descriptors. Recursion, mutable global state, arbitrary helper return types and unsupported APIs remain guarded.
- `DissectorTable.get("tcp.port")` / `udp.port` aliases and `Dissector.get` of a locally declared Proto can be registered using `add`. A naked Lua function is not a valid Wireshark registration target. TCP PDU framing still requires review.
- Regression: `node tests/lua-port-rc41.mjs` (2,048 comparisons); `examples/plugins/port-ascii.lua` and `examples/js/ported-ascii.js`.

## RC42: TCP integration

The canonical `dissect_tcp_pdus` wrapper can now be translated automatically when the named length callback returns a literal fixed size or an unsigned fixed-offset length field plus a literal constant. The minimum header must end at the length field. The named PDU decoder is translated using the existing high-performance JS API. Nested text subtrees, scalar-return helpers that emit fields and use bounded loops, repeated fields and `return tvb:len()` in the PDU callback are covered by the new integration example. Arbitrary length callbacks and module resolution remain outside this subset. See `examples/integration/README.md`.
