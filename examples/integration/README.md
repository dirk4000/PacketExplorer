## RC44 — Structured Chunked Telemetry

The same original Lua source now generates the complete JS detail tree: protocol → chunks → sensor samples → individual values, with generated flags and expert notes. Import either Lua (Compiled IR) or the generated JS, enable Application Reassembly, open `chunked-telemetry.pcap`, and select a TCP PDU in Unified Reassembly. Expand/collapse tree branches and select a range button to see exactly the bytes from the reconstructed PDU. The packet hex view is not modified by PDU-relative offsets. `tests/js-tree.mjs` verifies 116 tree nodes across all five PDUs. `tests/chunked-tree-browser.py` exercises the entire workflow and byte-exact exports.

**RC43 note:** Select Compiled IR, enable Application Reassembly, and disable the JS alternative when testing Lua. The status should show `Lua PDU results: 5/5 decoded, 0 errors`. PDU fields are indexed on completion frames. Wasmoon is not supported for this helper in RC43.

# Chunked Telemetry Protocol — end-to-end migration example

This intentionally more substantial example is a complete TCP application protocol, not a single-field compiler test. The original Lua plugin uses the Wireshark `dissect_tcp_pdus` API. PacketExplorer RC42 recognizes the standard wrapper with a fixed-width, unsigned PDU length field. The generated JS uses the ordinary high-performance Dissector API and automatic TCP framing. No Lua runtime is involved when the JavaScript plugin is active.

## Files

- `chunked-telemetry.lua`: original Lua source, including field registration, TCP framing, nested TLV chunks, a helper with a return value, enums, mixed byte order, computed values and error checks.
- `chunked-telemetry.js`: unmodified output of PacketExplorer's migration assistant. The original Lua remains in comments. Presentation notes are not missing decoding logic.
- `chunked-telemetry.pcap`: deterministic synthetic TCP capture, 15 frames, two independent connections and both directions, five complete PDUs (one malformed), and one incomplete PDU.
- `expected.json`: independently specified expected fields, source frame numbers, lengths and exact reconstructed PDU bytes.

## Wire format (TCP port 32142)

PDU header (10 bytes):

| Offset | Type | Field |
|---:|---|---|
| 0 | uint16 BE | Body length, excluding these first two bytes |
| 2 | uint8 | Version |
| 3 | uint8 | Message type, 1 Request / 2 Response |
| 4 | uint32 BE | Transaction ID |
| 8 | uint16 BE | Number of chunks |

Each chunk has a uint8 type and uint16 BE data length, followed by that many bytes. Type 1 contains a uint8 sample count followed by that many 3-byte samples (uint8 sensor ID, int16 LE raw value); the engineering value is raw × 0.25. Type 2 contains an ASCII label. Unknown chunks are skipped by length but their type, length and index remain visible. Malformed chunk lengths and inconsistent sample counts produce a registered error-message field.

The PDU length function is called with an offset relative to the TCP buffer, not necessarily zero. The converter recognizes the standard `dissect_tcp_pdus(tvb, tree, 2, pdu_length, decode_pdu)` wrapper and derives `{type:'length', offset:0, bits:16, endian:'be', add:2}`. Reassembly happens before the application decoder is called. No manual Protocol Designer setup is necessary.

## Try in PacketExplorer

1. Settings → Plugins → import `chunked-telemetry.lua`, enable it with Compiled IR selected.
2. Enable Application Reassembly under Performance & Storage (normally enabled).
3. Load `chunked-telemetry.pcap`. Open Analyze → Unified Reassembly. Inspect messages and export any reconstructed PDU as binary.
4. Return to Settings → Plugins → Convert to JS … on the Lua row. There should be no blocking TODOs. Export the generated file, or use the supplied identical JS.
5. Disable Lua and import/enable the trusted JS. The already-loaded capture is re-decoded. Compare the five PDU records and filters.

Lua filters:

```
pdu.ctelemetry.txid == 1001
pdu.ctelemetry.sample.raw == -12
pdu.ctelemetry.malformed
```

JavaScript filters:

```
pdu.js.ctelemetry.txid == 1001
pdu.js.ctelemetry.sample.raw == -12
pdu.js.ctelemetry.sample.value >= 100
pdu.js.ctelemetry.chunk.type.label == "Samples"
pdu.js.ctelemetry.malformed
```

`sample.raw == -12` finds frame 6; `sample.value >= 100` finds frame 15; `malformed` finds frame 10. Transaction 9999 is incomplete and produces no PDU. Two PDUs complete on frame 6; frame 7 is an exact retransmission and must not generate another PDU. Frame 15 completes an out-of-order PDU crossing a 32-bit sequence wrap. PDU fields are indexed on the completion frame, not every contributing segment. Multiple values retain their order within each PDU; a frame can contain more than one PDU. Field-wise matches across repeated values do not enforce same-chunk/same-sample association; inspect the individual PDU record.

## Reproduce the integration test

From the release root (Node.js, Python, Playwright and Chromium):

```sh
python tests/generate_chunked_integration.py
node tests/lua-port-rc42.mjs
python tests/chunked-integration-browser.py
```

The browser test imports the original Lua using the actual plugin UI, loads the capture, compares golden results, converts via the UI, downloads the exact generated source, disables Lua, imports and enables JS on the existing capture, compares all fields, verifies filters and field registration, and exports every reconstructed PDU byte-for-byte. The integration uses Chromium with a W2UI testdouble, not a real W2Grid. See `tests/results/rc42-chunked-integration.json`.

For an independent check on a machine with Wireshark/TShark installed:

```sh
tshark -r examples/integration/chunked-telemetry.pcap -X lua_script:examples/integration/chunked-telemetry.lua -Y ctelemetry -T fields -e frame.number -e ctelemetry.txid -e ctelemetry.sample.raw
```

TShark was not available in the RC42 build environment, so this command is provided for independent verification, not reported as a passed test. Different completion-frame conventions for out-of-order segments are possible.

## Scope and limits

The new auto-framing subset supports a direct wrapper calling named callbacks, fixed lengths or unsigned 8/16/32-bit BE/LE lengths at a literal offset from the PDU start plus a literal constant. For a length field, the minimum header size must end at that field. Other `dissect_tcp_pdus` patterns and arbitrary `pinfo.desegment_len` logic require review. Compiled IR is supported; Wasmoon was not extended. JS API v1 preserves decoded values and field names, but not the original nested Lua TreeItem presentation, generated markers, byte highlights or expert severity; these are documented as nonblocking `PORT NOTE`s. The malformed message text is retained as a field. The module/require migration gaps in the older telemetry-modular example remain open. No new throughput claim is made for this small functional test.
