# RC143 qualification / review notes

## Prior release conversation

Wireshark 4.6.3 reports `trdp.ver` as zero despite a version displayed as 1.0; the wire bytes `01 00` represent 256. The display is now readable while retaining the numeric model. The future `trdp.protocolversion` FT_BYTES catalog is supported without assuming that a 5.x binary has been tested.

The OPC UA midstream fixture has complete MSG/F headers in frames 3 and 4 (64 and 99 bytes). Wireshark 4.6.3 omitted fields while PacketExplorer and the wire oracle decoded them. Do not suppress valid decoding. S7 frame 9 contains WriteVar (ref 3) and ReadVar (ref 4); frame 12 is a COTP completion, not a physical S7 header. The generic multi-PDU helper now uses existing length rules for six framed protocols; it is not an assertion of support for every protocol or third-party plugin. The regression checks ordered instances, separate virtual contexts and incomplete tails.

## Evidence

Exact-build local qualification: 164/164 PASS, Node 24.24.0, 95 capture files, 42,601 frames, 380,441 raw wire field checks, zero wire issues. The qualification JSON is included. Historical replay (not a fresh tshark comparison) of six RC141 reports against original bytes: 63 TRDP zero-value mismatches, eight OPC UA midstream omitted fields and four S7 reassembly-scope differences explained, with original counts retained. Four historical S7 frame 9 ambiguous fields remain in the old report; the new ordered comparison and decoder tests cover those fields. A fresh comparison is required to confirm closure. Unrecognized differences remain unresolved. No exact-build Chromium or fresh tshark run available in the build environment.

## Mobile acceptance (real Android device)

1. Open `index.html`, load a PCAP. The mobile toolbar collapses, the loaded-files strip and initial Protocol Fields/Bytes area are hidden; the packet list gets priority. The top Menu, Files and Details buttons remain reachable.
2. Toggle each panel; select a packet to show details. Hide details again. Check field values, byte selections and both orientations. Check desktop behavior remains unchanged.
3. Zoom a chart in the dashboard, signal timeline and communication timeline. Drag horizontally on the chart or move the visible pan slider; check the entire original time range remains reachable. Vertical swipes should scroll the page/pane instead of accidentally zooming the chart. Desktop mouse drag still zooms. Verify reset and repeated zoom/pan cycles.
4. Open the S7 example and inspect frame 9; verify both WriteVar and ReadVar, separate virtual PDU rows where enabled, and ref-specific filtering. Inspect OPC UA midstream frames 3/4. Verify TRDP Protocol Fields display and numeric filter/copy value.
5. Run `tests/Run-Chromium-Tests.cmd` (or `tests/Run-Chromium-Mobile.cmd` for focused mobile checks) and `tests/Run-Reference-Tests.cmd`. The full release qualification is `tests/Run-Release-Qualification.cmd`. Return fresh result ZIPs for review. No public release authorized until all required gates pass.
