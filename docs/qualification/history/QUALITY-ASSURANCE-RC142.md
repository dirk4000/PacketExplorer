# RC142 – S7 physical multi-PDU detail and reference validation

Base: verified PacketExplorer-RC141.zip. The independently supplied RC141 reference archive matches both the original index and suite SHA-256. tshark 4.6.3, six captures, 123 frames, no frame-count mismatch and no wire issue.

## Fixed
Physical frame 9 of tests/fixtures/s7comm.pcap (TCP payload 80 bytes) contains two complete TPKTs. The first is a Write Var request, ref 3 (TPKT length 37); the second is a Read Var request, ref 4 (TPKT length 43). Previously only the first physical S7 header was emitted. Both groups now appear separately in Protocol Fields; PDU ref values are at physical byte offsets 65 and 102 (two bytes each). Packet-scoped values are [3,4], while the virtual TCP PDU views are individually scoped. Parsing uses declared TPKT boundaries and never searches partial payloads for a guessed next header. Single-PDU decoding retains its fast path. Reassembly behavior remains unchanged.

The independent wire oracle now validates both complete headers and ordered occurrence comparison checks all four S7 header field lists. Reversed, missing, duplicated, extra, or invalid list entries are not accepted. The local test suite contains a physical/virtual scope regression and the browser test checks the actual Protocol Fields model and virtual detail byte positions.

## Not changed / reference disagreement still open
- TRDP: all 63 discrepancies in the RC141 report are tshark 0x0000 vs PacketExplorer 0x0100. Independent raw wire extraction confirms bytes 01 00 at offsets 46–47 for all 63. No decoder change and no special-case acceptance. Cause of tshark value requires further investigation.
- OPC UA midstream: reported PacketExplorer-only headers on frames 3 and 4 have correct complete wire message sizes 64 and 99 (40 00 00 00 and 63 00 00 00 in little-endian). No invented session state, and no removal of those physical fields.
- S7 frame 12: tshark reports ref 4, ROSCTR 3, parameter length 2, data length 11 on COTP completion. PacketExplorer's physical frame contains only the last COTP fragment; its separate reassembled message spans frames 11–12. The physical comparison still reports these differences; a physical packet and a reassembled message are not equivalent.
- No external reference PASS is claimed until new independent tshark evidence is supplied; remaining disagreements are not waived.

## User test
1. Open index.html and import tests/fixtures/s7comm.pcap.
2. Select physical frame 9. Under Protocol Fields verify two S7comm sections: ref 3 / Write Var and ref 4 / Read Var. When selecting each reference the correct two bytes must be highlighted.
3. Enable the existing virtual PDU rows setting. The two PDU rows for frame 9 must remain separate. Use `frame.virtual AND s7comm.pdu_ref == 4` (parentheses optional); the virtual row for ref 3 must not match.
4. Run tests/Run-Reference-Tests.cmd and send the generated reference-results ZIP from reports/, even on FAIL/INCOMPLETE.

Local qualification: 164 PASS. New browser regression is included but has not been executed in this environment. A full RC142 browser run and final independent reference review remain required before release.
