# v0.13.0 – private release staging

This source tree is the exact v0.13.0 private development-preview candidate. The exact v0.13.0 local and external automated qualification passed. The owner accepts the completed Debian 13 WSL2 live loopback/WSS capture as sufficient; a physical or industrial adapter test is not a publication gate. The owner confirms the application and bundled synthetic example/test data were generated for this project with GPT 6.2 SOL; dependency notices are documented and no unresolved distribution-rights item is identified. No release, tag, or Pages deployment has been created. Use `RELEASE-NOTES.md` as the GitHub release-description draft and `START-HERE-DE.md` as the handoff checklist. The standard HTML remains network-dependent for W2UI.

## Exact-build qualification and integrity

`python tools/qualify_release.py --out ../qualification-v0.13.0` runs local checks without installing or publishing. Node, Python, native Lua 5.4 shared library and Pandoc must already be present for all local checks to pass. The JSON summary includes exact build and test-suite digests; individual logs and a private Pages review build stay in the chosen output directory. To require a complete exact-build Chromium report, add `--browser-report PATH_TO_REPORT.zip --require-browser`.

`python tools/package_release.py --out ../PacketExplorer-review.zip` creates a deterministic review ZIP outside the source tree, with `MANIFEST.sha256`. `python tools/package_release.py --verify ../PacketExplorer-review.zip` checks the archive file set and every file digest. The manifest is not a digital signature. Local success does not authorize public distribution, and the qualification summary intentionally retains the public release gates.

# Public preview release guide (draft)

## Decision gates

The project name is PacketExplorer. Retain the original serialized identifiers and browser storage keys for compatibility. Name availability and trademark clearance remain separate release checks.

The owner selected MIT and confirmed Dirk Heinrich as copyright holder. LICENSE.txt contains the completed notice. Third-party dependency provenance and notices have been reviewed. The remaining rights review covers bundled fixtures and protocol/specification material; the owner should also account for any applicable employer obligations.

## GitHub Pages review artifact

Build with `python tools/build_github_pages.py --out site` and validate with `python tests/docs-rc91.py site`. The built homepage is `site/index.html`; its analyzer is `site/analyzer.html`. The manual documentation workflow uploads a review artifact only. See [publishing instructions](docs/PUBLISHING.md). Publish only after owner approval and release gates.

## Validation

1. Create a private staging repository (owner action). Extract this kit, commit, and push.
2. Run the normal smoke workflow. Inspect every result.
3. Run **Real dependency release gates (manual)**. Review all browser/origin combinations, offline provenance, actual screenshots and Wasmoon tests. This review passed; see the current checklist for evidence.
4. The owner accepted Debian 13 WSL2 live loopback capture over WSS on the target Windows 10 laptop. No physical NIC or industrial device test is required for this preview. Do not publish private capture contents. See RELEASE-CHECKLIST.md and SECURITY.md.
5. Set the approved display brand, update docs, and preserve old serialized format identifiers. Review final dependency notices. Enable GitHub Pages from the approved branch and verify the actual HTTPS site. A remote live source needs WSS where required by browser policies.
6. Tag `v0.13.0` only after review. Publish as a development preview, with online HTML, verified offline HTML if available, example bundle, release notes and SHA-256 sums. Do not advertise Wireshark parity or unmeasured performance.

## Draft GitHub description

Browser-based network analysis for industrial Ethernet and embedded systems. PCAP/PCAPNG, live WebSocket capture, protocol decoding, signal timelines and multi-capture diagnostics.

Suggested topics: pcap, pcapng, network-analysis, ethernet, trdp, embedded, lua, websocket, protocol-analyzer.

## Screenshot plan

Capture screenshots from actual W2UI after the dependency gate passes: packet grid and protocol details, communication timeline, signal timeline, anomaly correlation and live source. Use synthetic demo data only. Mock-rendered screenshots are not release screenshots.
