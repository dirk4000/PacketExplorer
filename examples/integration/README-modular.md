# Modular telemetry — Lua-to-JS integration (RC43)

Import `../plugins/lib.binary.lua` and `../plugins/telemetry-modular.lua` in Settings → Plugins. The first is a library, the second is an entry. Enable both with Compiled IR. Load `telemetry-modular.pcap` (10 UDP and 10 TCP frames, including short payloads). Convert the entry via Convert to JS …, export, disable Lua, then import and enable `../js/ported-telemetry-modular.js`. The generated file already contains the library logic; do not convert the library separately. The nonmodular `telemetry.lua` is an alternative with the same protocol and ports and must not be enabled at the same time.

Lua filter: `psdemo.seq == 100`. JS filter: `js.psdemo.seq == 100`. Expected matches: frames 1 and 11. These older examples decode TCP by segment; use the separate chunked telemetry example for PDU reassembly.

Run `node tests/lua-port-rc43.mjs` and `python tests/telemetry-modular-integration-browser.py` from the release root. Results: `tests/results/rc43-modular-integration.json`.
