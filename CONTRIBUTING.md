# Contributing to PacketExplorer

Fork the repository and create a branch for one change. Describe the affected
workflow, how to reproduce the issue, and the expected behavior in the pull
request. Include the commands and results of relevant tests.

## Find the source

| Area | Source |
| --- | --- |
| App shell and CSS cascade | `src/index.html`, `src/styles/` |
| Capture storage, protocol fields, row scopes and filters | `src/core/`, `src/protocols/`, `src/reassembly/`, `src/filters/` |
| Plugin runtimes and debugger | `src/plugins/`, `src/debugger/`, `src/workers/` |
| Analysis, interface and live capture | `src/analysis/`, `src/ui/`, `src/live/` |
| Capture bundles, workspace and export | `src/storage/` |

The template determines where each block runs. The ordered lists in
`src/build-manifest.json` determine how files form that block. Some declarations
share a classic script or ES module scope. Keep their order, script IDs and
worker consumers in mind when moving code. Edit the sources under `src/`.
The root HTML is a generated compatibility artifact for local use and the
existing tests, and versioned downloads represent their published releases.

## Build and test

Use Node.js 22 or a newer version supported by the test launchers.

```sh
node tools/build.mjs --target single --out reports/build/review/index.html
node tools/build.mjs --check
node tests/build-single.mjs
```

Choose a fresh output filename for each build. Open the built HTML in a
supported browser. The standard edition loads pinned W2UI assets over the
network. To use localhost, start a server from the output directory with
`python -m http.server 8000 --bind 127.0.0.1` and open
`http://127.0.0.1:8000/index.html`.

For an intentional behavior change, review the built HTML diff and update the
root compatibility artifact from that build before running tests against it.
See the [source build notes](docs/COMMUNITY-SOURCE.md) for the comparison with
v0.13.1. The existing offline builder can embed verified local W2UI assets.
See [third-party notices](THIRD-PARTY.md).

```sh
node tests/row-type-rc116.mjs
node tests/reassembly-rc113.mjs
node tests/trdp-detail-rc132.mjs
node tests/qa-wire-corpus-rc135.mjs
```

Use the test under `tests/` that exercises your workflow. For UI and worker
changes, include the corresponding Playwright Chromium test with real W2UI.
Run timing comparisons without coverage. Set up Python and Playwright as
described in the [release guide](RELEASE-GUIDE.md). Windows and Bash launchers
are in `tests/`.

## Fixtures and review

Use a small synthetic capture that exercises the relevant case. Keep its
generator or document the exact packet layout, and assert correct ranges as
well as decoded values. Preserve physical, PDU and SDU scope when adding
filter or decoder coverage. Do not include private captures, keys,
credentials, raw reports or proprietary plugins.

Record any material changes in worker use, memory, or packet throughput.
Retain existing trust and resource limits. Check the upstream license and
provenance before proposing a dependency or asset. Keep the scope of each
pull request small enough for contributors to review independently.
