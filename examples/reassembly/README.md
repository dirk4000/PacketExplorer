## RC88 diagnostic examples

load `examples/reassembly/media-tcp.pcap` with `media-tcp-events.lua` or `media-tcp-events.js` (enable only one decoder on port 32151). Both PDUs complete at frame 6 and yield two NOTE findings for “Media message reviewed”, with distinct reconstructed message IDs. For custom UDP use `media-udp-events.lua` or `media-udp-events.js` with `media-udp.pcap`. The Lua TCP example works in both IR and Wasmoon. The UDP application-fragment example requires IR or JS.


# Media chunks — UDP and TCP application reassembly (RC54)

These are deterministic generated **Ethernet/IPv4 PCAP files**, not recordings from a production network. They carry valid BMP and 16-bit mono PCM WAV files, not dummy strings.

## Run

1. Open PacketExplorer RC54. In Settings → Performance & Storage enable Application reassembly (and IP reassembly if required).
2. In Settings → Plugins import and explicitly enable the trusted Lua or JavaScript file matching the capture: `media-udp.lua` / `media-udp.js` or `media-tcp.lua` / `media-tcp.js`. Use the default Compiled IR engine for Lua. Enable **one** implementation per port, never both.
3. Open its PCAP. In the main grid keep **Messages** checked. Select an indented MEDIA row following its completion frame. The Protocol Fields panel shows the application group first, with BMP, SND and END subtrees. Select a child field to highlight its message-byte range; if structured decoding fails, indexed values and a diagnostic remain visible. Inspect byte ranges or use the message-row context menu to export the reconstructed bytes. Analyze → Unified Reassembly continues to offer the dedicated reassembly view.
4. Captures can also be opened together; then global PacketExplorer frame IDs depend on import order.

## Wire format

Each message starts directly with a chunk magic, with no total-message length field. Every chunk begins with a 4-byte magic (`BMP\0`, `SND\0` or `END\0`) and a 4-byte unsigned big-endian body length. The body of a BMP chunk is a full 24-bit BMP; SND contains a canonical little-endian 16-bit mono PCM WAV. END has a zero-length body. It marks the message boundary. The sequence can contain multiple BMP/SND chunks. The two tiny media files also accompany the capture for independent inspection.

### UDP 32150

A datagram carries **exactly one** message fragment. Its first eight bytes are two big-endian uint32 values: Message ID and byte offset into the complete application message. All remaining bytes belong to that fragment; the header is stripped during reassembly. IDs must be unique within each direction of a capture flow. The UDP application layer may deliver fragments out of order or interleave messages.

| Message ID | Capture frames | Expected result |
|---|---|---|
| 101 | 1,3,4,7 | 148 bytes, completed in 7; frame 5 repeats frame 3 |
| 102 | 2,6 | 140 bytes, completed in 6; last-offset fragment arrives first |
| 103 | 8,9 | incomplete; bytes 20–29 missing |
| 104 | 10,11 | conflict; overlapping data disagree |

When message 101 arrives, the framing callback sees contiguous lengths 3, 40 and 148. It returns 8, 78 and 148 respectively. The missing region prevents speculative parsing of later bytes. Complete decode is called only when framing finds END; neither incomplete nor conflicting messages emit decoded fields.

Filters:
```
udp.reassembly.message_id == "101"
udp.reassembly.status == "incomplete"
udp.reassembly.status == "conflict"
reassembled.js.media_udp.bmp.width == 2
reassembled.js.media_udp.snd.sample == -1000
```

### TCP 32151

No extra UDP fragmentation header is present. The main TCP Lua file uses native Wireshark-style desegmentation, scanning chunk magic until END; the converted JS uses its native request adapter. Frames 1–3 are the handshake. Frame 4 splits the first chunk magic; frame 5 includes only part of the BMP; frame 6 completes message A (148 bytes) and contains the entirety of B (140 bytes). Frame 7 retransmits frame 6; frame 8 is an incomplete tail. Expect exactly two TCP PDU rows, both completed on frame 6, with source frames 4–6 and 6.

Filters:
```
pdu.js.media_tcp.bmp.width == 2
pdu.js.media_tcp.snd.rate == 8000
pdu.js.media_tcp.snd.sample == -1000
```

Both decode actual image and audio header values and up to 32 individual PCM sample values per SND chunk. `expected.json` contains byte-exact message data and expected individual frame IDs (when each capture is opened alone). Reproduce the capture with `python tests/generate_media_reassembly.py` from the full release. Run `node tests/media-reassembly.mjs`, `node tests/message-rows.mjs js` and `node tests/message-rows.mjs lua`, `node tests/message-rows.mjs converted`, `node tests/lua-port-rc52.mjs` and `node tests/native-desegment.mjs` to verify the actual indexing and reconstruction engine, per-message column renderers, detail trees, frame and sibling message filters, and byte-exact reconstruction.

## Native TCP Lua interface (RC52)

media-tcp.lua now uses the standard Wireshark-style pattern:

```lua
if message_end > tvb:len() then
    if pinfo.can_desegment > 0 then
        pinfo.desegment_offset = start
        pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
        return tvb:len()
    end
    return 0
end
```

The example scans for the END chunk; a total length is unknown until then. For fixed or length-prefixed protocols, set pinfo.desegment_len = total_message_bytes - available_message_bytes instead. It uses one top-level tree:add(p,tvb(start,message_end-start)) per complete message, so both messages in the last TCP segment can be independently displayed. No PacketExplorer-specific registration property is needed for this TCP file. The previous explicit framing API example is kept in variants/media-tcp-framing.lua and its converted counterpart; enable only one TCP implementation at a time.

All three JavaScript files are unmodified output from **Convert to JS …** (or the CLI), not hand-written equivalents. Both of the original RC51 Lua example sources and the adapted native TCP source have zero unresolved conversion issues with RC52.

## UDP / optional custom TCP framing interface

`p.packetscope_framing = message_length` registers the framing callback, which receives a contiguous TVB prefix and returns an exact message length or a larger minimum required length. 0 requests more bytes with an unknown minimum; -1 rejects bad framing. UDP also defines `p.packetscope_fragment(tvb,pinfo)` returning `{id,offset,dataOffset}`. With the custom framing API the actual `p.dissector` receives just the completed message, and `pinfo.cols.protocol` / `pinfo.cols.info` set the message columns. Both engines build the same nested BMP, SND and END chunk tree. Lua field names omit the JS namespace, e.g.:

```
reassembled.media_udp.bmp.width == 2
pdu.media_tcp.snd.rate == 8000
pdu.media_tcp.snd.sample == -1000
```

## Message display

Opening only the TCP capture shows original frame #6 followed by two distinct MEDIA rows (148 and 140 bytes). Each reconstructs and shows only its own bytes and chunks. With both captures open the completion frame is global #17. Virtual rows do not add actual capture frames or affect packet-level stats or exports. Filtering by individual PDU fields also filters siblings; a message row is only displayed if its completion frame is visible. Raw-byte filters inherit the original frame result. Toggle **Messages** off for the RC50 view.

## Scope

UDP application message reassembly is opt-in in JS and Lua Compiled IR. This is separate from network-level IP fragmentation. The implementation is capture-analysis oriented, rebuilding when analysis is re-run; there is no incremental streaming UDP reassembly state or message ID reuse/timestamp timeout heuristic. The built-in native TCP desegmentation subset and custom callbacks run in Compiled IR and convert automatically to JS in RC52. Legacy Wasmoon, arbitrary Wireshark subdissector behavior and FIN-based desegmentation are not supported. The UDP fragment header is still protocol-specific. Original ordinary UDP/TCP plugins remain compatible.

## RC58 — IP fragmentation and UDP application tree

Import and enable **one** of `ip-fragmented-udp.lua` (Compiled IR) or `ip-fragmented-udp.js` (exact generated conversion). Load `ip-fragmented-udp.pcap`, enable IP reassembly in Performance & Storage, and leave **Messages** checked. This example contains real raw IPv4/UDP wire-format packets generated deterministically for testing, not production network traffic.

- Frames 2 and 3 are the two IP fragments of one UDP datagram, captured out of order. Frame 3 completes reconstruction.
- Below frame 3, select the indented **MYPROTO** application message. Protocol Fields shows the subtree **Spanning chunk** with a 32-bit field `myproto.span` / `js.myproto.span`.
- Clicking that field selects bytes **11 22 33 44** at application offset 6 through 9 (the field is split across the original IP fragments). Message hex shows the 24-byte UDP application payload, not the physical fragment or synthesized IPv4/UDP header. The Unified Reassembly export remains the full reconstructed IP datagram.
- Frame 1 is an ordinary unfragmented UDP datagram: clicking its Spanning field marks bytes at frame offsets 34–37. It needs no additional reconstructed row.
- Filter by `myproto`, `myproto.span == 0x11223344` (Lua) or `js.myproto.span == 0x11223344` (JS); prefixing the field with `reassembled.` restricts the result to frame 3's reassembled datagram. Frame 5 is incomplete and has no decoded app message. Frame 4 is rejected deliberately.

