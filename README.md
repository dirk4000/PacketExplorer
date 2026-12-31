# PacketExplorer

**High-performance network analysis. In your browser.**

PacketExplorer is a portable, browser-based alternative to desktop packet analyzers such as Wireshark, with a special focus on **industrial Ethernet, embedded-system troubleshooting and custom protocol development**. Open a PCAP or PCAPNG file, explore communication, inspect timing and extend the analyzer using Lua or JavaScript — without installing a native desktop analyzer on the analysis workstation.

[Open the illustrated project page](docs/index.html) · [Quick start](#quick-start) · [User guide](USER-GUIDE.md) | [Practical training](TRAINING.md) · [Performance](PERFORMANCE.md) · [Plugin validation](PLUGIN-VALIDATION.md) · [Known limitations](#scope-and-limitations)

**Current development build: v0.14.0.** The portable application is built from the community source tree. The published v0.13.1 preview remains available as a [single-file HTML download](dist/PacketExplorer-v0.13.1.html) and [hosted synthetic demo](https://dirk4000.github.io/PacketExplorer/).

[![Observed synthetic industrial network topology: PLC-A communicates with PLC-B, Remote I/O, HMI, Historian, Syslog, Time server, Engineering and a multicast process-data group](docs/images/network-topology.png)](docs/images/network-topology.png)

*Actual PacketExplorer topology graph, exported from the production graph renderer using the included [synthetic 440-packet demo](examples/topology-demo.pcap). Nine endpoints, eleven directed communication links. Aliases were assigned for readability. Arrow direction represents observed traffic; width represents captured byte volume; labels show directional packet counts. This is an observed logical communication graph, not physical cabling or a browser screenshot.*

## Community contributions

Build the portable application from the source files with Node.js:

```sh
node tools/build.mjs --target single --out reports/build/review/index.html
node tools/build.mjs --check
```

Open the generated file in a supported browser with access to the pinned W2UI CDN.
See [Contributing](CONTRIBUTING.md) for the source layout, local HTTP setup, offline build and tests.

## Why PacketExplorer exists

Network troubleshooting often combines Windows workstations, Linux servers, long-lived embedded or industrial targets and remote captures. Maintaining a native analyzer on each machine is inconvenient, particularly when installations are restricted or software support changes. For example, the Wireshark User's Guide identifies Wireshark 3.2 as the last branch officially supporting Windows 7 ([official system requirements](https://www.wireshark.org/docs/wsug_html_chunked/ChIntroPlatforms.html)). A browser-based approach separates **where packets are captured** from **where they are analyzed**.

PacketExplorer aims to provide:

- **Portability:** one HTML application, with the same workflow on compatible browsers across operating systems. Native packet capture can happen on a separate system.
- **Performance:** column-oriented packet storage, block-based file access, worker-assisted decoding, indexed/bitmap filtering and bounded live batches; minimize repeated work and make latency measurable.
- **Industrial insight:** cyclic traffic, loss and jitter, request/response matching, multi-capture timing, endpoint topology and signal analysis.
- **Extensibility:** Wireshark-style Lua APIs within a documented subset, a Wasmoon Lua runtime, a JavaScript power-user interface, Protocol Designer and plugin debugging.
- **Local analysis:** the analyzer processes capture contents in the browser. The standard build loads its pinned UI dependency from a CDN; optional runtime sources and user-selected WebSocket connections are part of the trust boundary. Use trusted captures and plugins.

**Legacy OS note:** a browser-based architecture does not guarantee Windows 7 support. The analyzer needs modern browser features; Windows 7/browser compatibility is not verified. For legacy targets, capture on that machine or another authorized capture host and analyze on a supported modern workstation. Do not rely on an obsolete browser for sensitive captures.

## Quick start

1. Extract the release ZIP. Open [`index.html`](index.html) using a modern desktop browser with access to the pinned W2UI CDN (or use the verified offline edition when available). If file-origin restrictions interfere, serve the directory on localhost with `python -m http.server 8000 --bind 127.0.0.1`, then open `http://127.0.0.1:8000/`.
2. Select **Open** and load [`examples/topology-demo.pcap`](examples/topology-demo.pcap). Accept the Time Explorer import scope, or use **File → Open without preview** to skip it.
3. Open **Analyze → Network topology**. Switch between the graph, device inventory and communication links. Select an endpoint or link and click **Filter packets** to inspect its traffic. Use Edit alias to label devices.
4. Try `trdp`, `trdp.comid == 1001`, `ip.addr == 10.77.0.10`, or `udp.port == 17224` in the display filter and press Enter. Open topology again with **Displayed packets** as the scope.
5. Choose a packet to inspect protocol fields and exact supported byte ranges. Use **Goto Frame**, **Follow TCP Stream**, **Expert overview**, **Communication timeline** or **TRDP Analysis** as appropriate to the capture. Press F1 for the integrated help.

[![TRDP-only logical graph from the same demo with seven endpoints and seven directed links](docs/images/network-topology-trdp.png)](docs/images/network-topology-trdp.png)

*Same demo, display filter `trdp`: 416 packets, seven endpoints and seven directed links. The Syslog and NTP links disappear from the scoped graph. This is the native graph output, not a mock screenshot.*

## Feature guide

| Area | What you can do |
|---|---|
| Capture & navigation | PCAP/PCAPNG, multiple captures, packet list, scoped import, exact frame navigation, time reference, local annotations, bundle/workspace import/export |
| Display & filters | Structured filters, autocomplete, named filters, highlights, configurable columns/profiles, virtual fields, copy/export |
| Reassembly & transactions | TCP/IP/application message reconstruction for supported formats, linked original frame IDs, stream follow, communication timing and expert findings |
| Industrial protocols | TRDP PD/MD and XML datasets, OPC UA service decoding in supported modes, classic S7comm, Modbus/TCP, SOME/IP, PROFINET/EtherCAT observations |
| Network analysis | Observed endpoint topology, directed communication matrix, multicast observations, network statistics, fingerprinting, TCP performance, event correlation, multi-capture timing |
| Signals & time | Communication timeline, dashboards, signal plots, time synchronization, cyclic timing analysis |
| Plugins | Compiled Lua IR, trusted Wasmoon Lua 5.4, trusted direct JS, local modules, registered protocol fields, comments and Expert Info, supported trace/debug features |
| Live capture | Binary PCAP/PCAPNG over ws/wss, adaptive analysis, configurable 50/100/250-ms updates, Auto-scroll, Pause/Resume, bounded reception, timing statistics |

See the [detailed user guide](USER-GUIDE.md), [Lua API](LUA-API.md), [JavaScript API](JS-DISSECTOR-API.md), [Lua-to-JavaScript migration](LUA-TO-JS.md) and [protocol audit](RELEASE-AUDIT.md). Not every field, service, cipher or feature of every protocol is implemented.

## Live capture from a remote Linux host

For an authorized capture, install the demo server dependency locally (`python -m pip install "websockets>=15,<17"`). With a binary-safe pipe (e.g. Windows Command Prompt):

```sh
ssh -T user@192.168.0.100 "tcpdump -i any -s 0 -U -w - 'tcp port 80'" | python examples/websocket_capture_server.py --host 127.0.0.1 --port 8088 -
```

The remote account must have capture permissions. Open **File → Open WebSocket**, enter `ws://127.0.0.1:8088/capture`, enable **Live append**, choose the interval, and connect. The standard low-latency target is 100 ms. Browser scheduling, processing and analysis can make actual latency higher. `-U` enables packet-buffered capture output; use a binary-safe transport. On an HTTPS page browser policies may require WSS. The example server has **no authentication or TLS** and must not be exposed publicly; use a secured deployment for remote access. See [SECURITY.md](SECURITY.md).

## Performance by design — and with evidence

| Validation | Result and scope |
|---|---|
| Historical RC39 synthetic Syslog import | 380,000 packets / 199.88 MB, median 2.873 s (5 runs, Chromium with W2UI test double; not real-grid paint) |
| RC95 cold numeric bitmap kernel | 1M synthetic records, median 14.319 ms vs 365.965 ms general predicate (7 pairs, Node; excludes browser/UI) |
| RC90 raw receive/metadata stress | 500,000 records / 49.35 MB; byte-identical exported data; not a full decode/UI throughput benchmark |
| RC90 deferred-filter differential test | 50 new candidates evaluated out of 9,050 for an eligible physical-header filter; identical match and delta results to the full pass |
| Live update scheduling | 50, 100, 250 ms and slower options; rolling batch receive-to-grid statistics with queue age; not a hard latency guarantee or remote capture clock measurement |

See [PERFORMANCE.md](PERFORMANCE.md) for reproduction commands, prior test environment and limitations. No general speed advantage over Wireshark is claimed without comparable benchmarks. Real W2UI foreground latency, multi-hour live load and reference-machine memory measurements are release gates.

## Scope and limitations

- This is an analysis-oriented development preview, **not** a clone of Wireshark or an implementation of its entire protocol/Lua ecosystem. HTTP/2, TLS and QUIC/HTTP3 decoding cover documented subsets; encrypted traffic requires supported keys/context where applicable. See the [release audit](RELEASE-AUDIT.md).
- A graph represents observed communication, not a physical wiring diagram. Capture points and missing traffic matter.
- Adaptive Live may defer reassembly and dependent Expert/transaction results. Choose **Every batch** for a full analysis before publishing the next batch; stop to finish the final pass. Capture limits remain in place; no endless rolling recording.
- Trusted plugins can run code. Wasmoon and direct JavaScript are not a hardened isolation boundary; use reviewed plugins only. Privacy and deployment constraints: [SECURITY.md](SECURITY.md).
- Current offline builder embeds authentic W2UI assets **but disables Wasmoon**. Treat online/offline and legacy OS support as distinct compatibility claims.
- The exact v0.13.0 Windows Chromium review passed 100 normal and 100 instrumented test commands, and all six reference captures. Representative target-hardware acceptance and publication approval remain separate gates.

## Development and release documents

[Quality assurance](docs/qualification/v0.13.0/QUALITY-ASSURANCE-v0.13.0.md) · [Release notes](RELEASE-NOTES.md) · [GitHub handoff (German)](START-HERE-DE.md) · [Changelog](CHANGELOG.md) · [Qualification records](docs/qualification/README.md) · [Test report](docs/qualification/history/TEST-REPORT.md) · [Reference capture validation](REFERENCE-VALIDATION.md) · [Release checklist](RELEASE-CHECKLIST.md) · [Release roadmap (German)](RELEASE-ROADMAP.md) · [Release guide](RELEASE-GUIDE.md) · [Dependency notices](THIRD-PARTY.md) · [License decision](LICENSE-DECISION.md)

The project owner selected MIT and confirmed Dirk Heinrich as copyright holder. See [LICENSE.txt](LICENSE.txt), [license decision](LICENSE-DECISION.md) and [third-party review](THIRD-PARTY.md). The v0.13.0 Development Preview is available from the [GitHub release](https://github.com/dirk4000/PacketExplorer/releases/tag/v0.13.0). The GitHub Pages site is a buildable static artifact; see [documentation publishing](docs/PUBLISHING.md).
