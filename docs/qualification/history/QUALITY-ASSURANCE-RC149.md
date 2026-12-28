# RC149 — File menu cleanup

The main Open files picker already handles PCAP/PCAPNG/CAP, PacketExplorer bundle/workspace ZIP, Lua/XML/JS plugins and protocol definitions JSON. File > Import bundle was a duplicate shortcut to the same inspected bundle import. Remove only that File entry; keep Plugins Settings > Import bundle for contextual import. Existing confirmation, manifest validation, trust and workspace restore rules are unchanged.

File menu order: Capture files (Append files, Open without preview, Append without preview), Live capture (Open WebSocket), Export (Packets PCAPNG, Packet list CSV, Plugins/definitions ZIP, Analysis workspace ZIP). The primary Open files toolbar button is the ordinary replacing open workflow. Clear linked range now appears under Signals; it affects only linked timeline navigation.

Ordinary Open and Append capture files scan metadata and show the Time Explorer import scope, allowing time and model filtering before decoding. Direct variants skip that preliminary scan, load all original packets and keep existing replace/append semantics. They do not disable protocol decoding or analysis. Opening a ZIP still uses its own validation/confirmation; direct mode only affects ordinary capture files. Model filtering during import is distinct from a later display filter.

Acceptance: test Open files with a capture and one bundle ZIP; Settings > Plugins > Import bundle remains available. Append with preview retains prior captures; Append without preview retains prior captures without scope dialog; Open without preview asks before replacing loaded files. Verify export items and Signals > Clear linked range. Exact-build Chromium, external tshark and actual mobile UI review remain pending.
