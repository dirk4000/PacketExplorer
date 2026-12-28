# RC144 — message order and S7 return-code display

The included `s7comm.pcap` reproduces both reported problems. RC143 published all messages in one TCP direction and then the other; frame 8 was M10, frame 9 M4 and M5. RC144 orders message IDs by physical completion-frame number (not by TCP sequence or timestamps), retaining decoder order for messages on the same frame. The source-frame reference list and expert/comment projections are remapped to the same IDs. IDs remain snapshot-local and can change on reanalysis if earlier frames newly become decodable; live selection continues to rebind by immutable row identity instead of ID. A user-selected alternative sort order or filter may still show gaps or nonascending M numbers.

S7 aliases (`db`, `area`, `address`, `byte_address`, `bit_address`, `return_code`) emitted a running aggregate into the detail callback at every iteration. The final index was correct but Protocol Fields received intermediate values. The aliases now emit once per PDU with the final scalar or array. The canonical indexed items keep their original byte offsets; no fabricated contiguous range is assigned to aggregate values. Partial decoding retains aliases for the successfully decoded items. No data or filter value changes were intended.

## Acceptance on the phone

1. Load `examples/s7comm.pcap` and use the default frame ordering. With virtual rows enabled, frame 8 should show M6 and frame 9 M7/M8 in the full unfiltered example; filtered views may have gaps.
2. Select M6: `s7comm.data_items[0].return_code = 255` at message byte 21 and `s7comm.data_items[1].return_code = 255` at byte 27; `s7comm.return_code = [255, 255]` once only. No intermediate `s7comm.return_code = 255` row. Both items still return their independent bytes. Inspect physical frame 8 and the reassembled S7 message at frame 12 too.
3. Test `s7comm.return_code == 255` and individual item filters; ensure virtual/physical scoping still works. Check frame 9 has refs 3 and 4, and that Go to frame and selected-message detail still work.
4. Exact-build Chromium and fresh external tshark results remain required for release qualification. No actual Android test was run locally.
