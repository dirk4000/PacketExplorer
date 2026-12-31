# GitHub Pages and visual documentation

## Preview the documentation locally

From the project or release package, open `docs/index.html`. Its links refer
to the analyzer, demo files and guides in the same package. GitHub Pages uses
a generated site artifact; the unbuilt `docs/` folder is not the deployment
root.

## Build and review the Pages artifact

Install Python 3 and Pandoc on the build workstation. The builder requires a
new output directory and refuses to overwrite an existing one:

```sh
python tools/build_github_pages.py --out ../site-review
python tests/docs-rc91.py ../site-review
```

Open `site-review/index.html` to inspect the landing page and
`site-review/analyzer.html` to inspect the application. The hosted demo opens
the bundled synthetic topology capture. W2UI loads from its pinned CDN, so the
analyzer needs network access. The Pages build does not provide live capture
from the hosted page; a separately configured WebSocket source is required.

Deploy the contents of the generated site directory through the manually
triggered **Publish GitHub Pages demo** workflow. The separate
**Documentation review artifact** workflow builds and validates a review
artifact without deploying it. The Pages workflow builds again, checks the
generated site, uploads the artifact and deploys it through the protected
`github-pages` environment. That environment only accepts a source branch or
tag listed in its deployment policy.

## Included figures and training screenshots

- `images/network-topology.png` and `images/network-topology-trdp.png` are
  native graph exports generated from `examples/topology-demo.pcap`. They show
  nine endpoints and eleven directed links for the full capture, and seven
  endpoints and seven links after applying `trdp`.
- `docs/images/training/` contains genuine browser screenshots for the
  illustrated course, including packet details, timing, protocol transactions,
  plugin debugging and live WebSocket capture.

The topology figures come from the production `topologyModel` and `topoDraw`
functions. The application supplies the graph layout, directions, packet
counts and byte-based line widths. They are not screenshots of a complete
browser interface.

Reproduce the sample PCAP and native SVG figures with Python and Node:

```sh
python tests/generate_topology_demo.py
node tools/render-doc-figures.mjs
node tools/render-doc-figures.mjs --check
```

## Generate additional browser screenshots

Use the pinned W2UI 2.0.0 distribution and its license notices. With Playwright
and Chromium installed, run:

```sh
python -m pip install -r tests/requirements.txt
python -m playwright install chromium
python tools/fetch_w2ui.py --assets upstream-w2ui --out PacketExplorer-offline.html
python tests/doc-screenshots.py --assets upstream-w2ui --out screenshot-review
```

The screenshot workflow uses the real W2UI module and CSS with bundled
synthetic captures. It creates review candidates with build, fixture and
SHA-256 metadata for packet details, topology, communication timeline, Expert
Info, plugin debugging and live capture. Review each image for empty or
cropped grids and private content before adding it to a public gallery.
Browser measurements apply only to the recorded machine and are not
performance guarantees. Mock screenshots and generated approximations are
not evidence of UI behavior.

The real dependency workflow also creates six analysis-dialog candidates at
desktop and narrow viewports. It does not publish those screenshots. Historical
qualification evidence is indexed in
[`qualification/README.md`](qualification/README.md).
