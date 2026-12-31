# PacketExplorer v0.14.0 - Community source preview

This release prepares PacketExplorer's internal source structure for community contributions. The portable single-file application remains the supported build: `src/` holds ordered application fragments and `node tools/build.mjs` assembles `index.html` deterministically. This release adds contributor build documentation and an illustrated, 11-lab training course with real browser screenshots. It also prevents the Delete shortcut from opening a deletion prompt in the read-only Protocol Fields grid, preserving its rows and selected byte ranges.

## Validation

The exact v0.14.0 commit `ef01594b8c2e9fe287ed5663025b9e5dce1e4f59` passed the 101-command normal Chromium suite and the 101-command instrumented suite. Both included real W2UI, file and localhost workflows, the 45-second live soak, and QA detail, analysis and live corpora. GitHub Actions passed the smoke suite, real dependency checks on Linux Chromium and Windows Chrome/Edge, Pages review build and link validation, and six-capture TShark reference validation with zero unresolved differences. The local Pages build validated 71 pages and their links.

The deterministic source package contains 1,048 files and passed manifest verification. The portable HTML SHA-256 is `69a2cfc3d442fd2318177eee3de8b14f83eb63ab011aeeb25cff399cc7cc6275`. The release asset checksum file records the final package and HTML hashes.

## Scope and limits

This release exposes the existing application structure to contributors while retaining the single-file distribution workflow. It does not claim complete protocol coverage or Wireshark parity. The hosted demo uses the bundled synthetic capture. Review [the user guide](USER-GUIDE.md), [training course](TRAINING.md), [community source guide](docs/COMMUNITY-SOURCE.md), [security notes](SECURITY.md), and [third-party notices](THIRD-PARTY.md).

## v0.13.1 - Development preview

This follow-up organizes qualification evidence under `docs/qualification/`, adds `dist/PacketExplorer-v0.13.1.html` as a directly downloadable single-file application, moves Windows test launchers into `tests/` and adds Bash equivalents, and prepares an interactive GitHub Pages demo that opens the bundled synthetic topology capture. It does not provide live network capture from the hosted page; live capture still requires a user-configured WebSocket source. The exact build passed 101/101 normal Chromium commands and 101/101 instrumented commands. All six TShark 4.6.4 reference captures passed with 1,210 matched comparisons, 71 documented adjudications and zero unresolved differences. The static synthetic-capture demo is live at https://dirk4000.github.io/PacketExplorer/.

## v0.13.0

The exact v0.13.0 build passed 165 local checks, 100/100 normal and 100/100 instrumented Chromium commands, 95 captures and 42,601 decoded frames in the real W2UI corpus, and all six TShark 4.6.4 reference captures with 1,210 matched comparisons, 71 documented adjudications and zero unresolved differences. Coverage recorded 65.3% statements, 63.3% functions and 53.8% explicit branch arms. v0.13.0 was later published as a development preview.

## Highlights

- PCAP/PCAPNG and multi-capture analysis, filters, annotations and packet export.
- TCP/IP and supported application-layer reassembly with linked PDU/SDU rows.
- Industrial protocols including TRDP and supported OPC UA services, communication timing and topology.
- Custom decoding with Compiled Lua IR, trusted Wasmoon and JavaScript; optional stateless result caching.
- Responsive mobile interface, touch-resizable tables and splitter, focus mode, virtual message rows, interactive topology with directional packet counts, pinch zoom and pan.
- Live WebSocket capture with bounded buffering and configurable updates.

## Getting started

Extract the source/review ZIP and open `index.html` in a modern desktop browser with access to the pinned W2UI CDN. Load `examples/topology-demo.pcap`, or consult the [user guide](USER-GUIDE.md). For local HTTP, serve the directory on localhost with Python.

## Known limits

Development preview, not full protocol coverage or Wireshark parity. Only use trusted scripts and authorized captures. See [security](SECURITY.md), [protocol audit](RELEASE-AUDIT.md), [performance](PERFORMANCE.md) and [third-party notices](THIRD-PARTY.md). The optional offline builder disables Wasmoon; no offline build is asserted verified in this package. Communication Unit Testing is deferred.

## Validation status

The exact v0.13.0 build passed 165 local checks and the independently revalidated external review: 100/100 normal and 100/100 instrumented Chromium commands, 95 captures and 42,601 decoded frames in the real W2UI corpus with zero caught faults, 22,500 exact live frames in 45 seconds, six tshark 4.6.3 reference captures, 1,206 matched field comparisons and no unresolved differences after 75 documented adjudications.

Observed Chromium main-page coverage: 65.2% statements, 63.3% functions, 53.8% explicit branch arms. Workers, popups and missing navigation scripts are not credited. Coverage is not a correctness guarantee.

Sanitized summaries are QUALIFICATION-v0.13.0.json (historical local check) and RELEASE-REVIEW-v0.13.0.json (verified external review). The local report's PENDING browser flag reflects its earlier execution; the separate exact-build review now passes that automated gate. No raw user logs are included.

MIT, Copyright (c) 2026 Dirk Heinrich. See [LICENSE.txt](LICENSE.txt), [third-party review](THIRD-PARTY.md) and [publication checklist](RELEASE-CHECKLIST.md). Private CI, dependency provenance, genuine W2UI screenshot review, sustained WSS soak and Debian 13 WSL2 live loopback capture are complete. The owner accepts WSL2 as sufficient; physical-adapter and industrial-device testing are not publication gates for this preview. The owner confirms the application and included synthetic example/test data were generated for this project with GPT 6.2 SOL; third-party dependency notices are documented. No unresolved distribution-rights item is identified.
