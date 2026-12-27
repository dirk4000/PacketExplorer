# Lua debugger example (RC62)

1. Under Settings → Plugins → General import `debug.lua` as a Lua entry and `dbg.helper.lua` as a Lua module. Enable both; use **Compiled IR**.
2. Open `debug.pcap` (three raw IPv4/UDP frames, destination port 32080).
3. Select frame 1. Its decoded field `dbgproto.value` is 9320 (0x2468).
4. Open Settings → Plugins → Debug → **Debug selection**.
5. The first statement is line 6. Step into line 7: `offset` is 0. Continue stepping to line 10: `value` is 4660, `flags` contains 0 and false, `buf` is a two-byte TvbRange at offset 1.
6. Step into line 10's call: the debugger switches to `dbg.helper.lua`. Step until line 5: `doubled` is 9320. Step out returns to `debug.lua`.
7. Set a breakpoint at line 13 of `debug.lua`, then Continue. The inner `value` is 99. At line 15 the outer `value` is again 4660. Set a breakpoint on line 17 to see loop iterations `i=0,1,2`.
8. Frame 2 deliberately triggers a Tvb bounds error at line 7 (one-byte UDP payload). Frame 3 has a zero value.

Debugging records a bounded trace of a separate IR execution. Variables represent values **before** the highlighted statement. No original packet or field is modified. Continue moves to the next recorded breakpoint, and Step back is available. Print logging remains independent. These exact steps describe the Compiled IR example; newer versions also support a separate Wasmoon hook trace and JavaScript checkpoint debugging. See the current Lua and JS API guides for scope and limitations.

See also `../reassembly/ip-fragmented-udp.pcap` and the MEDIA examples for debugging complete, reconstructed messages rather than individual segments.

## Memory Watch (RC61)

Enable `memory-watch.lua` (separate UDP port 32081), then open `memory-watch.pcap`.
The selected frame contains a 1,301-byte UDP payload. Open the Lua Debugger and use the Memory Watch panel.

- At entry the full initial TVB is available. Enter `0x200` or `512` in Offset; the hex/ASCII cursor selects byte 512, value `3C`.
- Step to line 6. Click variable `r` or choose it in Watch; offsets 510–515 are highlighted: `41 26 3C 3E 00 FF`.
- At line 7, `ba` aliases the same packet-backed bytes. At line 8, `aux` is an independently allocated six-byte ByteArray with the same values; `sub` and `other` (lines 9–10) point to a subset of that independent buffer.
- Watch `moving` across loop iterations. Its offset updates when its binding changes. At line 16 a different local `r` shadows the outer range and Step back restores the earlier view.
- Use the page buttons to browse the rest of the payload and click any byte for its numeric value.

The previous three-frame example works too: choose `buf` after line 9 of `debug.lua` to highlight its two bytes. For reconstructed UDP/TCP messages the watch displays exactly the complete application message passed to Lua, with payload-relative offsets.

## Call Stack and Watch

Step to line 4 of dbg.helper.lua, then click p.dissector at debug.lua line 10 in Call Stack. The caller has offset 0 while the helper has offset 2. Enter "buf tvb" in Watch to isolate the caller's TvbRange. Click buf to inspect the two bytes at offsets 1 and 2. Switch frames, clear the filter with Escape and step out.
