# Classic TCP / Lua lexical-binding regression (RC54)

This is a deterministic Ethernet/IPv4/TCP capture on port 32455 with an ordinary **segment** dissector, intentionally without an application framing API. It is not a TCP message-reassembly demonstration; use the media examples for that.

1. In PacketExplorer RC54 import `classic-scope.lua` under Settings → Plugins.
2. Select Convert to JS. Expect zero unresolved issues and one review note that segment decoding is preserved. The generated JS must match `classic-scope.js` exactly.
3. Enable **one** of the Lua (Compiled IR) or generated JS plugins, not both. Open `classic-scope.pcap`.
4. The TCP handshake is in frames 1–3. Frame 4's payload is too short and frame 5 has the wrong magic: both return zero, with no decoded application fields. Frame 6 contains `a5 11 00 22 00 33` and is valid.

| Field suffix | Expected value | Byte range within payload |
|---|---:|---|
| magic | 0xa511 | 0–1 |
| first | 34 | 2–3 |
| last | 51 | 4–5 |
| captured | 7 | generated |
| current | 99 | generated |

The repeated `local tvb`, `local tree`, and `local value` declarations have separate lexical bindings. The helper reading the first value captures the old `value`, even after its name is reused. The static helper captures the original `constant`, including its assignment to 7, not the later local with value 99.

This fixture is checked through the Compiled IR and the exact generated JS using real PCAP bytes. Its field values are independently verified through native Lua 5.4 with PacketExplorer's compatibility shim. The latter is not Wireshark itself. The browser test is included but has not been run successfully in the release build environment.
