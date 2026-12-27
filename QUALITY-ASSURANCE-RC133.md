# Quality assurance — RC133

## Incident and root cause

The original bundled TRDP Analysis Demo failed in the lower-left Protocol Fields pane because entry pairs were treated as field objects in the byte-range projection. The error was caught inside packet selection, so a pageerror-only check did not detect it. The code pattern was present at least as early as RC104. The dedicated RC132 regression failed on RC130 and RC131, then passed after correction.

## Coverage matrix

| Boundary | Required evidence | Limitation |
|---|---|---|
| Capture inventory | All 95 shipped PCAP/PCAPNG entries, both example ZIPs and test fixtures | Baseline is versioned, changed inventory fails until reviewed |
| Native decoder | Decode every frame; compare fixed per-capture packet/protocol counts | Existing baseline is not independent wire conformance |
| Physical detail selection | Every frame in captures of at most 128 packets; first/middle/last for each indexed field shape on larger traces, with all eight PDU/SDU/reference display combinations | Uses production detail code and a grid double locally |
| Lower-left Protocol Fields | Native layer and value parity, live detail search, byte bounds against captured bytes | Local field values compared with the decoder; protocol-specific expected values remain in existing tests |
| Error path | Count captured detail exceptions per page session; injected detail failure must increment even if handled and later selection recovers | Known malformed input may legitimately produce diagnostics; healthy-path QA treats caught unexpected failures as failures |
| Real browser | Import all corpus captures in batches; select per capture/protocol representative packet; select representatives of each reconstructed message kind/protocol and available SDUs; verify actual W2UI and no caught detail errors | Must run externally because local Chromium is unavailable |
| Plugin/reassembly/virtual correctness | Dedicated existing actual-W2UI and differential tests (TRDP XML, Lua/JS, OPC UA, raw row scoping, TCP/IP, native protocols) | Not every plugin on every capture; unsupported or untested protocols are not implied qualified |

## Enforced gate

`node tests/qa-detail-corpus-rc133.mjs` must emit structured coverage evidence. The qualifier checks the inventory and eight-setting matrix and rejects a missing negative test. `python tests/qa-gate-rc133.py` tests rejection of incomplete or caught-error evidence. The exact-build full Quick report must also include the real-W2UI corpus result and matching counts with zero detail faults. This is a structural report check, not signed third-party certification.

No publication without the exact final-build reports, independent reference validation, real hardware/load, dependency and owner rights/notice approvals. A count of green tests alone is not a release decision.
