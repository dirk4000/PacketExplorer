# PacketExplorer v0.13.1 quality assurance

## Exact build

- Build: `0.13.1`
- `index.html` SHA-256: `d10a348ca1b963bf83dddf85ba48be941a6b66bee09b24b9c5eade6a2fca0a8a`
- Test-suite SHA-256: `3b2fe105b2bb21df7349b6f8b046bb79f74edeaf08a0ba9e29d0ace362b7c4e0`
- Windows 10 Chromium: 101/101 normal commands and 101/101 instrumented commands passed.
- Real W2UI corpus: 95 synthetic captures, 42,601 decoded frames, zero caught faults.
- Timed live browser test: 45 seconds, 22,500 byte-exact frames, 11,250 filter matches, zero faults.
- Coverage (97 Chromium commands): 65.3% statements, 63.3% functions and 53.8% explicit branch arms. Workers, popups and missing navigation scripts are not credited.

## Reference validation

TShark 4.6.4 on GitHub Actions compared all six frozen captures: 1,210 matched comparisons, 71 narrowly documented adjudications and zero unresolved differences. The per-capture wire and reference records are in [per-capture reference records](reference/README.md); the source workflow run is [52377873124](https://github.com/dirk4000/PacketExplorer/actions/runs/52377873124). The local TShark 5.0.1 installation exits with code 2 because its catalog does not provide the requested TRDP reference fields; that local environment result is not used as the passing reference evidence.

## Pages and distribution

- [Live interactive synthetic-capture demo](https://dirk4000.github.io/PacketExplorer/analyzer.html?demo=topology)
- The hosted demo loads only the bundled synthetic capture. Live network capture still requires a separately configured WebSocket source.
- `dist/PacketExplorer-v0.13.1.html` is byte-identical to the exact `index.html`; W2UI loads from the pinned CDN.
- Pages site and links passed the documentation review; deployment run: [52381472571](https://github.com/dirk4000/PacketExplorer/actions/runs/52381472571).
- The release-review JSON says `publication: NOT_AUTHORIZED` because the automated reviewer never authorizes publication. The owner separately authorized the v0.13.1 follow-up in this conversation.

The automated review verifies these build and test identities; it is not a digital signature or a security certification.
