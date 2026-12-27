# RC96 plugin matrix and trust scope
RC96 removes a stale Wasmoon activation check for standard native TCP desegmentation, previously contradicting RC87's runtime capability. A conservative source-text check for custom PacketExplorer framing/fragment callback identifiers remains (including supported modules); it can flag a mere reference to those identifiers. Actual runtime tests use the authentic embedded WebAssembly engine with a browser-shaped Node adapter; the controller's DOM and worker transport are adapted, not genuine W2UI. Existing independent synthetic packet, reassembly, debugger, comment and expert tests cover all three engines within documented subsets. Shared reserved-field validation prevents Lua from claiming js.* names. Live-change guards, persisted source limits and trust confirmation have deterministic tests. No arbitrary legacy plugin acceptance, hardened sandbox, full Wireshark Lua API parity, long-duration browser run or security certification is implied. See PLUGIN-VALIDATION.md.

# RC95 performance scope
The new optimization is confined to eligible scalar numerical bitmap leaves over contiguous physical packet columns. Existing general semantics, missing-field handling, aliases, cache invalidation and cancellation are retained through guarded fallback. The benchmark compares the same evaluator with its optimization disabled/enabled, excludes grid/rendering and is not an end-to-end benchmark. Explicit filter interaction timing ends at grid return or a subsequent foreground rendering opportunity, not hardware paint. Actual WebSocket/WSS reference-machine throughput, multi-hour stability and real W2UI UI acceptance remain pending.

# RC94 independent wire checks and reference scope

The local validator is intentionally bounded to physical header comparison and independent wire positions for a limited Ethernet/IPv4 protocol set, with optional local tshark field comparisons. It does not claim complete protocol conformance or compare arbitrary application PDUs with tshark. The test corpus is synthetic, and actual external comparison is a pending gate. The transport-header fix aligns OPC UA packet-level plausibility checks with the reassembler; valid header recognition is not proof of plaintext payload or successful service decoding.

# RC93 analysis dialog polish

The second UI pass reorganizes high-use analysis results into scrollable panels with fixed dialog titles, readable status strips, chart/detail columns and native selection-dependent Copy actions. Expert Info retains its findings, occurrence navigation, filters and original context menu; the finding table scrolls within the dialog. Transaction-chart width is taken from its displayed canvas. Narrow windows stack the columns; real W2UI viewport checks and screenshot candidates are pending. Decoder, packet filtering and live analysis logic are unchanged. RC93 does not constitute a real-reference protocol-conformance result; no authorized external PCAP corpus or tshark was available locally.

# RC92 visual/UX scope

This is the first professional UI pass, not a fully visually accepted redesign. CSS is scoped to the existing shell, controls, dialog titles and surfaces; packet row coloring and render/data pipelines are unchanged. The Analyze menu groups all existing 18 action IDs into four task-oriented sets, with a two-column desktop presentation and narrow single-column fallback. Keyboard resizing reuses the pointer clamp and both W2UI resize calls. The actual browser UI must still be inspected with genuine W2UI on desktop/mobile and screenshots must be reviewed before publication. No performance or Windows 7 compatibility claim was added.

# RC91 documentation and public positioning

The project introduction now describes a browser-based cross-platform alternative to desktop packet analyzers, especially for industrial Ethernet and custom protocol development. Browser compatibility is a separate release claim from native operating system support; Windows 7 is motivation, not an asserted supported platform. Historic test results identify the version and test conditions and are not comparative claims against Wireshark. The new topology figures are native graph exports from the actual production renderer and deterministic synthetic traffic, not full UI screenshots. The separate real dependency screenshot workflow is a pending gate. Documentation staging does not publish to GitHub or change the project's licensing status.

# RC90 live latency
RC90 adds a configurable 50/100/250 ms low-latency capture scheduler, defaults to 100 ms, and retains standard and throughput modes. The fast Adaptive path publishes physical packets before its first full analysis; later full analysis passes remain serialized. Derived-field filters can lag physical captures. Safe deferred header predicates use incremental evaluation and the plain-grid path reuses row objects; complex/derived filters and all full-analysis passes use complete reevaluation. No change to original timestamps or raw capture integrity. Browser receive-event to grid submission is measured with a monotonic clock, not a remote timestamp; timing includes complete records regardless of filter visibility, and recent percentiles are oldest-record-per-batch samples. No paint, remote capture latency or real-world performance guarantee. Refer to README and PERFORMANCE.md for precise scope; real Chromium unavailable locally.

# RC89 live stability

RC89 keeps one logical capture and original frame numbering. Live append now drains a queued burst in bounded record-aligned batches (target at most 8,192 records or 8 MiB per pass). Sparse boundaries are recorded every 4,096 records or 4 MiB; a large indivisible PCAP record or PCAPNG block/checkpoint group may exceed the byte target. With a substantial backlog the next pass is scheduled after 50 ms instead of waiting the full display interval. No records are silently dropped to catch up.

**Analysis → Adaptive** (default for new live connections) separates physical packet ingestion from IP/application reassembly and dependent stream analyses. The first active pass runs immediately. When the measured IP + unified analysis takes at least 250 ms, subsequent full passes are spaced by three times the measured time (1–15 seconds after completion); lightweight analyses below the threshold still run every batch. When a socket closes during a large backlog, Adaptive mode drains all bounded batches and performs a full analysis at the final batch; if exactly caught up in bytes but analysis is pending, it runs a final analysis-only pass. Analysis starts at the earliest deferred packet and handles IP fragments spanning deferred chunks. The Live badge says “analysis pending” when the current packet list is ahead of the last completed analysis. Reassembly, expert projection, stream statistics and analysis-dependent fields/filters refer to the displayed snapshot until the next pass. Physical packet decode and Lua/JS physical callbacks still run per batch. **Every batch** preserves the previous analysis behavior with no intentional analysis delay. Existing display-filter drafts/committed filters, pause, scrolling and file import behavior are retained. The final pass can wait for an open blocking dialog or active processing to finish; stop receiving and close other dialogs if necessary.

The controller reports appended/received packets, analyzed/appended packets, full passes, deferred batches, committed raw bytes and allocated receive-array storage (the latter is not total browser RAM). The immutable imported File still owns all committed bytes; fully committed redundant blocks are released. The original byte/packet ceilings remain 64/256/512 MiB and 100k/500k/1M packets per connection. There is no rolling capture, infinite storage, automatic reconnect, or WebSocket application-level flow control. A paused or overloaded receiver can still consume the configured receive limit; reception stops and the complete prefix can be saved. If a binary message exceeds the remaining total byte limit, the entire final message is rejected (not partial acceptance). Browser Blob storage, field dictionaries, decoded packets and analysis state may use additional RAM. Repeated captures add memory. Use the existing caps or save/close old captures.

The file reader now invalidates an old partial cache window when a newer immutable source is installed, and a pending old window read cannot replace the new append cache. PCAPNG reception validates interface references, captured lengths, Simple Packet Blocks and IDB option bounds before advancing the complete prefix, in addition to block header/footer checks. Invalid blocks stop reception while previously complete valid records remain available. Full offline analysis remains unchanged.

To try it: File → Open WebSocket, choose Live append, Analysis: Adaptive, and connect to a binary capture stream. Change to Every batch when immediate derived fields are more important than throughput. Save capture exports the received complete prefix; it is not truncated to the currently analyzed snapshot.

# RC88 reconstructed-message events

Plugin-generated comments and Expert Info now work for accepted, fully reconstructed TCP PDUs, custom UDP application messages (Compiled IR/JavaScript), and reassembled IP datagrams with Lua/Wasmoon/JavaScript UDP decoders. Existing physical packet behavior is unchanged. Wasmoon still does not implement custom UDP application fragmentation.

The existing API is unchanged: Lua uses `pinfo:add_packet_comment(text)` and `tree:add_proto_expert_info(expert, text)`; JavaScript declares `comments: true, expert: true` and uses `meta.addPacketComment(text)`, `meta.addExpertInfo(...)` or `tree.addExpertInfo(...)`. The analysis controller selects the reconstructed stage internally. Probes, rejected/failed decodes, incomplete messages and selected-detail/debug replays do not commit generated entries.

Each successful message owns its comments/findings. Source frames remain linked; only the completion frame receives the aggregated comment and filter projection. Two messages completing in the same frame are counted as two occurrences, even for identical findings. Expert Overview distinguishes physical packets from reconstructed messages. Click Messages for occurrence IDs, Open message for the exact reassembled tree, or Go to frame for the completion frame without altering the display filter. Message IDs are specific to the current analysis snapshot; refresh after reindexing/live changes. CSV includes scope/message ID. The main virtual application rows show their own events rather than the sibling PDUs' events. Unified Reassembly has a dedicated readable plugin event section and its search includes event text.

Filters: `expert.plugin.severity == "WARN"`, `expert.reassembly.key`, `expert.reassembly.message`, `expert.packet.key`, `frame.plugin_comment.reassembled contains "Decoded"`, and combined `comment`. The completion frame aggregates physical and reconstructed findings, while the message row evaluates its own findings. On physical frames the engine-specific comment fields remain physical-only; the reconstructed comment field carries the generated message projection. Manual/imported comments are separate and unchanged. Timed PCAPNG export includes the combined comment on the completion frame; PCAPNG reimport treats it as an imported comment, not live message metadata.

Limits: up to 16 distinct expert findings per engine per message, existing 8-comment/4096-character (Wasmoon byte) limit per engine, 128 projected expert findings and 16,384 UTF-16 code units of projected reconstructed comments per completion frame. Additional events remain on their respective message rows; the UI signals projection limits. Reanalysis replaces previous projections and preserves physical/manual events. PCAPNG retains its 65,535 UTF-8 byte option limit. Lua-to-JS automatic conversion of comment API remains unsupported; the JavaScript examples are explicitly hand-extended from the existing example.

To test: load `examples/reassembly/media-tcp.pcap` with `media-tcp-events.lua` or `media-tcp-events.js` (enable only one decoder on port 32151). Both PDUs complete at frame 6 and yield two NOTE findings for “Media message reviewed”, with distinct reconstructed message IDs. For custom UDP use `media-udp-events.lua` or `media-udp-events.js` with `media-udp.pcap`. The Lua TCP example works in both IR and Wasmoon. The UDP application-fragment example requires IR or JS.

# RC87 Wasmoon TCP desegmentation

The bundled Wasmoon/Lua 5.4 interpreter now supports native TCP desegmentation for replayable Lua dissectors registered via DissectorTable.get('tcp.port'):add(port, proto). With Application Reassembly enabled, the engine handles pinfo.can_desegment, pinfo.saved_can_desegment, pinfo.desegment_offset, pinfo.desegment_len, positive additional byte counts, DESEGMENT_ONE_MORE_SEGMENT, and dissect_tcp_pdus(tvb, tree, minimum_header, get_length, dissect_pdu). TVB captured/reported length helpers are supported. Completed PDUs appear in Unified Reassembly, with original frame references, repeated fields and exact byte ranges. TCP segments are not decoded separately for framed routes.

Route detection scans the registered Lua function's bytecode and bounded local closure/table dependencies (128 objects, depth 8, 2048 table entries). For dynamically resolved functions or false detection, explicitly set proto.packetscope_desegment=true or false before registering the port. No changes are needed for the provided media-tcp.lua example. Ordinary TCP dissectors retain packet decoding. Destination port takes precedence.

Try examples/reassembly/media-tcp.lua with media-tcp.pcap: import and enable the Lua plugin, choose Wasmoon, load the capture, open Unified Reassembly and select a TCP PDU. Two messages (148 and 140 bytes) complete at frame 6; the first spans frames 4–6. Filter pdu.media_tcp.snd.sample == -1000. The Compiled IR example works unchanged.

Limits: speculative probes execute ordinary Lua code; arbitrary mutable Lua module/closure state cannot be rolled back, so use deterministic replayable dissectors. A positive request means additional bytes, and exact top-level protocol root spans determine multiple PDU boundaries (otherwise the consumed range is one row). No FIN-based completion, arbitrary midstream resync, custom PacketExplorer UDP fragmentation/framing callbacks in Wasmoon, or full Wireshark emulation. Per-direction limits: 32 MiB contiguous TCP bytes, 20,000 probes and messages, 128 MiB cumulative probe bytes; existing tree and field limits apply. TCP gaps and conflicting overlaps are not bridged. Packet comments/expert events on reconstructed messages are still not indexed as physical-frame annotations. Start with offline PCAP files; real browser and live capture performance remain to be verified.

# RC86 addendum — Lua packet fields
OID, REL_OID, EUI64 and UINT_BYTES supported for documented wire forms in IR/native and Wasmoon. add_packet_field supports required range, typed values, binary endian, strict ASCII text hex and stringz consumed length. No full Wireshark text/time encodings, missing range, other field types, MIB resolution or JS migration. See LUA-API.md.

# RC85 addendum — Expert overview
The existing built-in Expert overview aggregates physical-packet Lua/Wasmoon/JS findings with category, severity and source. Group occurrence lists, exact tuple filters, CSV, filter-preserving frame navigation, bounded plugin event fields. Native rules retain their individual filter fields; generic plugin severity does not include built-in rules. Reassembled-message expert aggregation remains open. Browser UI verification pending.

# RC84 addendum — packet annotations and Expert Info
Both Lua engines and JS generate bounded comments on accepted physical packet callbacks. User/imported comments remain separate, combined filter and export available. Wasmoon Expert details retain group and severity. Global plugin Expert aggregation, reconstructed-message annotations, wider ProtoField types and migration remain incomplete.

# RC83 addendum — exact wide integers
Typed UInt64/Int64 now supported in both engines for documented arithmetic, bit methods, conversion, binary codec and implicit field masks. Numeric time/64-bit range filters, full 64-bit enum mappings, actual Wireshark userdata and JS class migration remain incomplete. Earlier audit is historical.

# RC82 addendum — Lua Address
IPv4/IPv6/Ethernet literal Address constructors, typed range and selected native FieldInfo values, Pinfo physical/reconstructed network context and debugger now supported by both Lua engines. DNS, additional address kinds, actual userdata, full Wireshark APIs and JS Address migration remain unsupported. Earlier audit is historical.

# RC81 addendum — Lua timestamps
NSTime and absolute/relative time ProtoFields now supported in both engines for documented binary subset and explicit values; exact decimal filter equality and Watch. Date formatting, typed date/range filtering, additional ENC encodings, capture timestamp precision and migration remain incomplete. Earlier RC78 audit table is historical, not current for these APIs.

# RC80 addendum — Wasmoon modules
Local directory modules are supported in both engines. Wasmoon project loader preloads sources, uses Lua native cache, checks names/cycles/missing imports, permits cached calls after initialization and preserves source filenames for actual debug-hook traces. Active file/dependency diagnostics added; existing route and packet counters remain aggregate. Real runtime tests cover nested project on supplied PCAP; real browser blocked by environment. Wasmoon native desegment, time types/NSTime, full FieldInfo and protocol parity remain open. Prior P0 release gates are unchanged.

# RC79 addendum — Lua compatibility progress
RC78 audit below remains the protocol baseline. RC79 changes: Field.new/FieldInfo are **partial** in both IR and real Wasmoon for selected native physical header fields (including selected TRDP headers). Repeated/absent values, FieldInfo.value/call/text, same input in packet indexing and selected debugger. No byte provenance yet for native indexed values, arbitrary protocol fields, postdissectors/taps or native fields in reconstructed PDU callbacks. No Field-to-JS converter support. ProtoField.framenum is numeric (IR/Wasmoon/converter); GUID is canonical 16-byte string with exact offset and endianness (IR/Wasmoon); Wasmoon gains IPv6 and CHAR. Full NSTime and other types remain open. Prior P0 release gates are unchanged. See LUA-API.md.

# PacketExplorer 0.13.0 RC78 — release audit
2026-12-19 · Source and existing fixture review, not a claim of exhaustive Wireshark conformance.

## Executive decision
**Release candidate / technical preview: yes, after browser smoke tests. Full Wireshark-compatible replacement: no.**
The industrial analysis, portable UI, plugin workflows and reassembly are valuable. Do not equate protocol recognition with a complete dissector, or a supported Lua spelling with identical semantics. Prioritize trustworthiness, usability and differential testing before more protocol breadth.

## Lua compatibility against the official Wireshark Developer's Guide
Sources (official API reference):
- https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html
- https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Pinfo.html
- https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tvb.html
- https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tree.html
- https://www.wireshark.org/docs/wsdg_html_chunked/wslua_require_example.html
- https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Listener.html
- https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Utility.html

| API | Compiled IR | Trusted Wasmoon 1.16.0 |
|---|---|---|
| Proto, Proto.new, fields, experts, name/description | Supported subset | Shim subset |
| ProtoField integers 8/16/24/32/64, float/double, bool, string/stringz, bytes, IPv4, Ether; new | Supported, masks and supported value mappings | Supported subset; enum mappings not equivalent, 64-bit masks limited |
| IPv6, CHAR | Supported IR type/alias | Not exposed in shim |
| Other ProtoField types | Missing e.g. framenum, absolute_time, relative_time, guid, oid, relative_oid, uint_bytes, none, protocol, additional integer widths; precise display bases, encodings and full valuestring variants missing | Also missing |
| Tvb / TvbRange / ByteArray | Common reads, subranges, bytes/raw/hex, bitfields, read-only ByteArray; captured vs reported length mismatch for truncated packets, not every encoding | Common reads and mutable bytearray operations; partial offset/range behavior and encodings |
| TreeItem | add/add_le, nesting, text, expert, generated, selected detail ranges; full add_packet_field/encoding and complete Wireshark tree behavior absent | Partial shim, detail tree and byte ranges |
| Pinfo | Frame number, endpoints, ports, time and column subset; native TCP desegment_len, desegment_offset, can_desegment, saved_can_desegment; DESEGMENT_ONE_MORE_SEGMENT | Metadata and cols subset; no native TCP reassembly adapter |
| TCP dissect_tcp_pdus | Canonical static fixed/length wrapper; native desegment can use supported dynamic helpers; DESEGMENT_UNTIL_FIN unsupported | Not supported |
| UDP arbitrary application fragmentation | PacketExplorer callbacks, not a Wireshark equivalent | Not supported |
| require | RC78 directory import; literal dotted modules, slash path or package/init.lua, cached, dependency/cycle checking, one namespace, no OS access | Local module integration not supported; explicit error on module-enabled project |
| Dissector / DissectorTable | TCP/UDP port tables, registered Lua subdissector dispatch, raw data; incomplete native calls, other tables, heuristic/postdissector registration | Limited registration shim, not arbitrary native dispatch |
| Pref / ProtoExpert | Defaults/basic expert messages, not a complete preference editor or callback lifecycle | Defaults/basic experts |
| Field.new / FieldInfo, Listener/taps, postdissectors | Missing full cross-protocol extraction and tap lifecycle | Missing |
| Address, NSTime, UInt64/Int64 | Partial value/range support; not all constructors, operators and class methods | Partial compatibility |
| Dir/FileHandler/Dumper, GUI menus/dialog functions, OS/C modules | Not provided; browser permission model differs | Not provided as Wireshark APIs |
| Debugger | Recorded per-selection trace, locals, stack, breakpoints, memory previews; not live VM suspension or complete historical state | Real Lua debug hook trace, bounded, fresh VM history; module caveat above |

### RC78 folder example
Settings → Plugins → General → Lua folder…; select **examples/plugins/folder-demo**, not its alarming child. Import keeps main.lua and alarming/operational.lua. Enable the library first, then main.lua; switch Entry/Module if auto-detection was wrong. Open examples/plugins/telemetry.pcap (UDP 32000). Do not enable conflicting telemetry plugins simultaneously. Filter psdemo.seq == 100 (or choose observed value). Can convert the main entry to JS. Both alarming/operational.lua and alarming/operational/init.lua map to alarming.operational; importing both as modules is rejected. Imported scripts start disabled. Folder pick requires browser support; individual files with dotted names are a fallback. No package.path, arbitrary host-directory access, dynamic require or arbitrary module side effects in IR.

## Built-in protocol coverage
Status denotes implemented scope, not full RFC coverage. Most have deterministic synthetic regression fixtures; verified endpoint capture comparisons are a separate gate.
| Area | Usable capabilities | Important gaps |
|---|---|---|
| Capture/core | PCAP/PCAPNG, multi-file, Ethernet/VLAN, IPv4/IPv6, TCP/UDP, raw fields, checksums optional, TCP/IP fragment reconstruction | More link types, encapsulations/tunnels, truncated/overlap/fragment corner cases, comparison against tshark for sequence/stream identity & TCP analysis; stream identity differs from Wireshark in edge cases |
| Network basics | ARP, ICMP/v6, IGMP/MLD, LLDP, DNS/mDNS/LLMNR, DHCP/v6, PTPv2/NTP observations | DNSSEC and full EDNS, nested DHCPv6 relay, uncommon TLVs/options, broader NTP modes/extensions; packet-level checksum and experts beyond known cases |
| TCP performance | Follow, reconstruction, timing, retransmission/duplicate ACK/window indicators, transaction correlation | Independent real corpus: loss vs capture loss, midstream, reuse, asymmetric traces, offload, SACK, out-of-order/overlap; not identical Wireshark expert heuristics |
| TRDP | PD/MD, sequence/timing, ComID filters, XML datasets, transaction correlation; raw data and exact known offsets | Full standard edge cases, independently validated XML schemas/types, malformed telegrams, redundancy/session/MD multi-reply corpus |
| OPC UA | UA TCP OPN/MSG/CLO framing; None policy service families, Read/Write, Browse, subscriptions and transactions; optional unencrypted credential detail; cautious midstream recovery | Signed/encrypted messages, history service bodies, unknown ExtensionObjects and variants, complete StatusCode/service mapping, channel/session/token lifecycle, certificate/security coverage; real interrupted capture test |
| PROFINET / MRP | RT/DCP, cyclic raw data, trailer/status, selected DCP and MRP TLVs | GSDML/IOCR, full IRT/alarms, DCE/RPC setup, obscure options |
| EtherCAT | Ethernet datagram headers, raw data, command and WKC | CoE/SDO/mailbox, PDO meaning, expected WKC/topology, EtherCAT-over-UDP |
| Industrial control protocols | Modbus/TCP common functions and register arrays; S7 classic Read/Write/Setup, TPKT/COTP reassembly; HSR/PRP, STP/LACP | Modbus uncommon function/RTU; S7plus, SZL, block programming, symbol/type mapping; redundancy corner cases |
| SOME/IP / MQTT | Recognized native messages, supported TCP PDU framing and SOME/IP-TP assembly | Exhaustive SOME/IP-SD options/E2E profiles and payload schema; MQTT v5 properties, session state, QoS exchanges; independent capture fixtures for each |
| SNMP / Syslog | v1/v2c common request/response BER; optional UDP Syslog text | SNMPv3 and Trap bodies, MIBs; TCP Syslog framing, full RFC 5424 corner cases |
| HTTP/1 / WebSocket | HTTP framing, request/response, HEAD, content length/chunked, upgraded WS frames | Content encodings, close-delimited body/interim and upgrade edge cases; HTTP TLS auto decoding not generally provided |
| HTTP/2 | Preface, SETTINGS, common frames, HPACK static/dynamic/Huffman, stream bodies, request/response; cleartext and selected authenticated TLS | h2c upgrade, missing initial state, flow-control/state-machine/full conformance, gRPC and content compression |
| TLS | Hello/ALPN/SNI, record/handshake, selected certificates; keylog AES-GCM TLS 1.2/1.3 with captured context | CBC/CCM/ChaCha20, DTLS, 0-RTT, KeyUpdate, renegotiation, arbitrary midstream, certificate trust verification |
| QUIC v1 / HTTP/3 | Protected Initial, selected Handshake/1-RTT AES-GCM, offset stream reconstruction, HTTP/3 static/literal QPACK | Dynamic QPACK, migration/CID rotation, Retry, v2, ChaCha20, 0-RTT, key updates, full stream/transport validation; not production-complete |

## RC78 usability implementation
- Follow TCP/UDP auto-filters the list by stream ID; the existing title displays the stream number. Closing the window keeps the filter. Preview reconstructs the full stream independent of the existing profile base or capture selector; those scopes remain active in the packet list. Text copy/export uses the displayed ASCII/UTF-8/hex preview, direction and gap markers with preview limit; full observed raw directional export is unchanged.
- Protocol property grid: dedicated copy-value icon and Ctrl/Cmd+C when grid has focus; preserve existing native text selection and context menu for key/value/key=value. Clipboard fallback works inside an open modal. Clipboard and exported stream data can contain sensitive data; only explicit copy/export is performed.
- Set/Clear reference preserves current page/scroll, selected record if still present, active filter and filtered-out frame context. A filter/sort using reference-relative time may genuinely change results/order; a removed record cannot stay selected.
- Folder import retains paths and role; bundle manifest preserves names while ZIP members use safe names.
- Existing browser asset and runtime security warnings retained.

## Release gates, in priority order
1. P0: Real W2UI + Chromium/Edge/Firefox and Android smoke tests; local file and HTTP(S) deployment; live typing/filter/scroll, module folder picker, copy inside modal, stream modal open/close, reference from full and filtered frame context. Run all browser tests in GitHub CI. Real UI has not been verified by Node adapters.
2. P0: Compare actual permitted/sanitized real captures against tshark/official specs: TRDP, OPC UA (midstream, split/coalesced, failures), TCP (retransmit, loss, reordering), S7, PN/EtherCAT. Compare data values, field offsets, completion/source frame links, timing and transaction results. Add anonymized negative fixture corpus. No claims of complete conformance.
3. P0: Robustness/performance: multi-gigabyte capture, 200 MB/380k workload repeat, peak memory, cancellation, sustained WebSocket live capture, malformed/fuzzed capture, bounded plugins and key memory. Verify unplug/reconnect and settings migration. CI include real Wasmoon self-test and debug trace.
4. P0: Owner license decision and full transitive notices for embedded Wasmoon/W2UI and example assets; verify offline build/source provenance, package checksums, security/trusted code warnings, and public repository content. See RELEASE-GUIDE.md and LICENSE-DECISION.md. Do not release unreviewed private PCAPs or TLS keys.
5. P1: Lua portability: Field.new/FieldInfo (built-in fields), add_packet_field, framenum/time/address types, wider ProtoField types/encodings, more subdissector tables and Pref lifecycle; document engine-specific limitations; Wasmoon modules/framing only after true worker and browser tests.
6. P1: Complete the existing industrial dissectors before growing protocol count; improve OPC UA variants/arrays/ExtensionObjects, S7 services, TCP analysis and PN/EtherCAT semantic mapping. TLS/HTTP2/HTTP3 expansion as separate tiers.
7. P2: Optional Wireshark-inspired interfaces such as richer packet/field copy formats, statistics and extensible taps. Avoid exact proprietary UI copies; keep PacketExplorer's own workflow.

## Regression
See tests/results/rc78-regression.txt and tests/release-audit-rc78.mjs. Test adapter runs real IR and converter and extracted production controllers; not a substitute for W2UI/browser tests.
