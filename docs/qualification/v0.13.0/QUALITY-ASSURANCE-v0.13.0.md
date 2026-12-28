# PacketExplorer v0.13.0 release assurance

## Exact-build automated evidence

The qualified application SHA-256 is `2bc14cd5aad52fe586413bf73456f774cf74a4b6630c4c6aaa7163959dcaa17f`; the test-suite SHA-256 is `2bc4c33c5787a899ddec59db556a0c16c7058cc61cbfdbcd79fb0e9292642b99`.

- 165 local checks passed.
- The complete normal and instrumented Chromium runs each passed 100/100 commands. The actual W2UI corpus covered 95 captures and 42,601 decoded frames with zero caught faults. The 45-second live regression received 22,500 byte-exact frames with zero faults.
- Instrumented main-page coverage: 65.3% statements, 63.3% functions and 53.8% explicit branch arms across 96 coverage commands. Workers, popups and missing navigation scripts are not credited; coverage is not protocol completeness.
- TShark 4.6.4 reference comparison: six captures, 1,210 matched comparisons, 71 wire-verified adjudications and zero unresolved differences.

The exact-build automated summary is [RELEASE-REVIEW-v0.13.0.json](RELEASE-REVIEW-v0.13.0.json). The older local-only record and earlier review with a different application hash are retained in [history](../history/).

## Manual release evidence

The owner accepted the live Debian 13 WSL2 loopback capture over WSS as sufficient. It streamed 129 locally generated Ethernet frames into PacketExplorer with zero capture drops and zero application faults. The separate 900-second WSS soak received 450,000 byte-exact synthetic frames with zero faults. Desktop and mobile real-W2UI screenshots were reviewed across Chromium, Chrome and Edge.

The owner confirms the application and bundled synthetic example/test data were generated for this project with GPT 6.2 SOL. W2UI and Wasmoon notices and provenance are documented in [THIRD-PARTY.md](../../../THIRD-PARTY.md). No unresolved distribution-rights item is identified.

The release is published as the [v0.13.0 Development Preview](https://github.com/dirk4000/PacketExplorer/releases/tag/v0.13.0). The HTML distribution loads the pinned W2UI assets from its CDN and needs an internet connection; it is not the verified offline edition.
