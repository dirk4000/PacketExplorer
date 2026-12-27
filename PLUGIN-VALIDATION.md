# Plugin validation — RC96

This is a release-candidate evidence matrix, not a claim of full Wireshark API or browser compatibility. Tests use bundled synthetic captures and actual production functions. Wasmoon tests execute the embedded Lua 5.4 WebAssembly runtime, using a Node VM adapter for browser-shaped worker communication. Compiled IR tests use production interpreter/native optimizations; JavaScript tests use the production JavaScript decoder, including its worker-safe mode. Browser UI checks are separate.

| Area | Compiled Lua IR | Wasmoon Lua 5.4 | Direct JavaScript |
|---|---|---|---|
| Physical UDP packet and fields | Tested | Tested, actual WASM | Tested |
| Standard TCP desegmentation / framed TCP | Tested | Tested, RC96 fixes activation gate | JS framing API tested |
| Custom UDP application fragmentation | Tested | Not supported | Tested |
| Reconstructed IP datagrams | Tested | Tested | Tested |
| ProtoField.bytes, Field/FieldInfo, addresses and exact wide values | Selected APIs tested | Selected APIs tested, actual WASM | JS-specific typed API, not Lua API |
| Lua folder/dotted require, module failures | Tested | Tested, actual WASM | Not Lua module API |
| Debugger | IR source/step/watch, stack and memory | Lua debug hook, locals/upvalues, stack, memory | Explicit psDebug checkpoints, not a full VM debugger |
| Logging | Lua print | Lua print | psLog levels and psPrint |
| Packet comments and Expert Info | Physical and reconstructed | Physical and TCP/IP reconstructed | Physical and reconstructed |
| Failure, probe, repeated indexing | Scoped tests including budget, malformed payload | Scoped tests including runtime initialization and invalid modules; not a hard instruction watchdog | Scoped errors/rejection; no hard watchdog |
| PCAPNG comments and Expert CSV | Tested | Tested in reconstructed-event suite | Tested |

## Reproduce selected tests
Run these commands from the extracted project root with Node 22 or later:

        node tests/wasmoon-real.mjs
        node tests/wasmoon-modules-rc80.mjs
        node tests/plugin-hardening-rc96.mjs
        node tests/reconstructed-events-rc88.mjs
        node tests/plugin-comments-rc84.mjs
        node tests/expert-rc85.mjs
        node tests/js-debug-rc71.mjs
        node tests/lua-debugger-rc59.mjs
        node tests/lua-memory-watch-rc61.mjs
        node tests/lua-stack-rc62.mjs
        node tests/lua-budget.mjs
        node tests/input-hardening.mjs
        node tests/opcua-password-rc76.mjs

Full result: [Node regression report](tests/results/rc96-regression.txt) (101/101 passed) and [native Lua 5.4 report](tests/results/rc96-native-lua.txt) (two scripts passed).
The real W2UI/browser TCP engine switching test is already defined in CI:
`python tests/wasmoon-desegment-rc87-browser.py`. Local launch [failed](tests/results/rc96-browser.txt) because the installed Chromium wrapper could not find its executable. Consequently actual browser grid, dialogs, debugger actions and user-PCAP performance remain unverified.

## Scope of the RC96 fix
Wasmoon supported native desegmentation from RC87 at the runtime level, but its settings controller still rejected those plugins. RC96 allows normal activation for native TCP and checks only custom PacketExplorer framing/fragment callback identifiers (conservative source check). Tests exercise the actual engine controller with an adapted DOM and the selected project with the actual embedded runtime; the separate existing tests verify partitioning, byte offsets and provenance across TCP segments. Custom Wasmoon UDP application fragmentation is still unsupported. The runtime cannot guarantee rollback of arbitrary Lua state during probe replay. JavaScript logging and checkpoint debugging remain separate from Lua.

Trust and resource checks are not isolation. Use reviewed plugins and authorized captures only. Full browser execution, older user-specific project compatibility, prolonged live latency, independent security audit and platform support are outstanding release gates. See [SECURITY.md](SECURITY.md) and [RELEASE-ROADMAP.md](RELEASE-ROADMAP.md).
