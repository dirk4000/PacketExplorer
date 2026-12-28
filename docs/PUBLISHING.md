# GitHub Pages and visual documentation

## Preview the documentation locally

From the extracted release kit, open `docs/index.html`. Its links refer to the analyzer, demo files and guides in the same kit. The project README is written for GitHub's repository front page. No web deployment or repository creation is performed automatically.

## Build the publishable static Pages directory

Install Python 3 and Pandoc on the build workstation. The build tool creates a new, self-contained staging directory; it deliberately refuses to overwrite an existing one:

```sh
python tools/build_github_pages.py --out site
```

Open `site/index.html` locally or preview it using `python -m http.server 8000 --bind 127.0.0.1 --directory site`. The website homepage is the illustrated introduction; **Open analyzer** links to `site/analyzer.html`. Guides are rendered as readable, linked HTML with a contents navigation; their Markdown sources are also included. The standard analyzer still loads pinned W2UI over the network. The build does not produce a verified offline analyzer. Release and license approval remain required before distribution.

For GitHub Pages, the **contents of the generated site folder** are the deployment artifact. Use GitHub Actions' Pages deployment or an approved Pages branch at the repository root. Do not select the unbuilt source `docs/` folder as the deployed root: it contains relative links to application and example files outside that directory. Only publish the staged site after checking licensing, example-data rights, genuine browser screenshots and release gates. The included `.nojekyll` keeps the static artifact unchanged. Never add private captures, credentials or logs to the public repository. All shipped demo addresses and captures are synthetic examples; sample TLS keys are test-only, not production credentials.

The manually triggered documentation workflow builds and validates a Pages artifact. The separate real dependency release-gates workflow generates actual UI screenshot candidates; neither workflow deploys. Review screenshots and test results before adding them to the published gallery. Deployment requires the repository owner's separate action.

## Visual assets already included

- `images/network-topology.png`: actual graph renderer output using `examples/topology-demo.pcap`; 440 mapped packets, nine endpoints, eleven directed links; PLC-A selected. Descriptive aliases make the diagram readable.
- `images/network-topology-trdp.png`: same demo filtered by `trdp`, 416 packets, seven endpoints, seven directed links. This illustrates the difference between all traffic and a protocol-specific scope.

These are **native graph exports**, not screenshots of a full browser interface. They were produced by calling the production `topologyModel` and `topoDraw` functions in the shipped HTML, through a minimal SVG serialization adapter. The graph layout, colors, direction, per-direction packet counts and byte-based line widths come from the analyzer itself. The JSON file records the source capture, aliases and graph counts. No fictional device UI or artificial performance measurement is inserted.

Reproduce the sample and source SVG figures (Python and Node, no external packages):

```sh
python tests/generate_topology_demo.py
node tools/render-doc-figures.mjs
node tools/render-doc-figures.mjs --check
```

PNG copies were rasterized at 144 dpi from these SVG exports. You can use an SVG-to-PNG renderer such as Inkscape or ImageMagick; preserve the 920 × 530 aspect ratio, use 1840 × 1060 PNG outputs and do not edit the data, labels or relationships. The native SVG exports are also included.

## Real browser screenshot candidates

Use the actual pinned W2UI 2.0.0 distribution files and applicable license notices. The optional `tools/fetch_w2ui.py` retrieves the package and records provenance. With Playwright and its Chromium binary installed, run:

```sh
python -m pip install -r tests/requirements.txt
python -m playwright install chromium
python tools/fetch_w2ui.py --assets upstream-w2ui --out PacketExplorer-offline.html
python tests/doc-screenshots.py --assets upstream-w2ui --out screenshot-review
```

The screenshot job requires the **real** W2UI module and CSS (not a test double), and uses public synthetic fixtures shipped in the kit. It generates these full-resolution screenshots, with build, fixture and SHA-256 metadata:

| Image | Shows |
|---|---|
| `packet-details.png` | Packet list, TRDP fields and raw bytes |
| `network-topology-ui.png` | Actual Network topology dialog, selected PLC-A and its traffic details |
| `topology-filtered-ui.png` | TRDP-scoped topology dialog |
| `communication-timeline.png` | Actual TRDP ComID tracks |
| `expert-overview.png` | Plugin Expert findings from telemetry demo |
| `plugin-debugger.png` | Source, real Watch grid, Call Stack and Memory Watch |
| `live-capture.png` | Actual local WebSocket and measured browser-side batch latency |

Review every image against its caption, check for empty/cropped grids and private content, then copy selected verified images into `docs/images/screenshots/` and add a corresponding caption and link to README and the project page. Browser measurements are specific to the test environment and must not be presented as performance guarantees. Do not use image-generation approximations or W2UI mock screenshots as evidence of actual UI behavior.

The v0.13.0 exact-build browser and reference gates passed; genuine W2UI screenshots were reviewed. The detailed historical test log is in [qualification/history/TEST-REPORT.md](qualification/history/TEST-REPORT.md). The manual documentation workflow builds a review artifact and does not deploy Pages.

## RC93 analysis-dialog screenshot candidates

The real dependency workflow also runs `python tests/analysis-dialogs-rc93-browser.py --assets upstream-w2ui --out screenshot-review/analysis-dialogs`. It checks actual W2UI dialogs with synthetic S7 and industrial timing captures at 1440 and 430 pixels, intercepts clipboard writes for exact text assertions, and generates review candidates for Transactions, Unified Reassembly, TCP Performance, Expert Info, TRDP and Industrial Timing. This is a pending browser gate; it does not automatically publish any image.


The v0.13.1 Pages workflow (`.github/workflows/pages.yml`) builds and validates the static site before deployment. The hosted analyzer opens the bundled synthetic PCAP; it does not connect to a capture service automatically.

The v0.13.1 Pages workflow (`.github/workflows/pages.yml`) builds and validates the static site before deployment. The hosted analyzer opens the bundled synthetic PCAP; it does not connect to a capture service automatically.
