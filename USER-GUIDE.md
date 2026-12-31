# PacketExplorer user guide

Start with the [illustrated practical training](TRAINING.md) to learn the
application with synthetic captures. This guide groups the main workflows and
gives detailed steps for plugin debugging and live WebSocket capture.

Use the table to choose a workflow, or press **F1** in PacketExplorer to open
the built-in Help Center with controls, filter syntax and field references.

## Choose a workflow

| Goal                                                      | Start here                                                                          | Related reference                                                                                          |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Open, scope and inspect a capture                         | [Load a capture and trace a field to bytes](TRAINING.md#lab-capture)                | [Quick start](USER-GUIDE-HISTORY.md#quick-start), [Protocol and field coverage](RELEASE-AUDIT.md)          |
| Write a display filter and inspect directed traffic       | [Narrow the view and explain a change in topology](TRAINING.md#lab-topology)        | [Example filters](USER-GUIDE-HISTORY.md#example-filters)                                                   |
| Inspect cyclic traffic and timing                         | [Investigate cyclic timing](TRAINING.md#lab-timing)                                 | [Analysis workspace and linked time views](USER-GUIDE-HISTORY.md#analysis-workspace-and-linked-time-views) |
| Inspect reconstructed messages and request/response pairs | [Separate captured frames, messages and transactions](TRAINING.md#lab-transactions) | [Physical frames, PDU and SDU rows](USER-GUIDE-HISTORY.md#rc127-physical-frames-pdu-and-sdu-rows)          |
| Match an individual OPC UA item                           | [Find the exact OPC UA service item](TRAINING.md#lab-opcua)                         | [OPC UA SDU filtering](USER-GUIDE-HISTORY.md#rc105-opc-ua-sdu-filtering)                                   |
| Share a packet subset or investigation                    | [Export a reproducible subset](TRAINING.md#lab-export)                              | [Analysis workspace and linked time views](USER-GUIDE-HISTORY.md#analysis-workspace-and-linked-time-views) |
| Inspect plugin findings and debug code                    | [Debug a plugin](#debug-a-plugin)                                                   | [Plugin validation](PLUGIN-VALIDATION.md), [Lua API](LUA-API.md), [JavaScript API](JS-DISSECTOR-API.md)    |
| Receive binary capture data live                          | [Capture live packets over WebSocket](#capture-live-packets-over-websocket)         | [WebSocket training lab](TRAINING.md#lab-live), [Security and privacy](SECURITY.md)                        |
| Reopen a complete investigation                           | [Restore an investigation from a workspace](TRAINING.md#lab-workspace)              | [Save and resume an investigation](#save-and-resume-an-investigation)                                      |
| Plot a decoded field across time                          | [Plot a decoded field in Signal Timeline](TRAINING.md#lab-signals)                  | [Analysis workspace and linked time views](USER-GUIDE-HISTORY.md#analysis-workspace-and-linked-time-views) |
| Check a declarative protocol definition                   | [Share a Protocol Designer test vector](TRAINING.md#lab-designer)                   | [Protocol and field coverage](RELEASE-AUDIT.md)                                                            |

## Debug a plugin

PacketExplorer has separate plugin runtimes. Choose the runtime that matches
the plugin and follow its documented capabilities. The Compiled IR example
below uses a bundled synthetic capture and can be repeated without a network
capture.

1. In **Settings → Plugins**, select **Compiled IR**. Import and enable
   [`packet-comments.lua`](examples/plugins/packet-comments.lua), then load
   [`telemetry.pcap`](examples/plugins/telemetry.pcap).
2. Open **Expert overview**. Select the short-payload finding to navigate to
   its frame and inspect the associated diagnostic.
3. Use a fresh tab for the debugger example so its plugin configuration stays
   separate from the telemetry example. Follow the setup in
   [`examples/debugger/README.md`](examples/debugger/README.md), select frame 1,
   and choose **Settings → Plugins → Debug → Debug selection**.
4. Use **Restart**, **Step into**, **Step over**, **Step out**, **Step back**,
   or **Continue** to move through the recorded trace. Click a source line to
   set or clear a breakpoint. Use **Watch** to filter variables, **Call Stack**
   to inspect callers, and **Memory Watch** to inspect packet-backed bytes.

In the Compiled IR debugger, watched values are shown from before the
highlighted statement. Memory Watch marks the byte range owned by a selected
buffer or packet range. Stepping through the bundled helper should show the
caller and helper as separate stack frames.

![Compiled IR debugger paused with source, call stack, variables and Memory Watch](docs/images/training/plugin-debugger.png)

For other runtimes, use their supported trace mode. Direct JavaScript uses
checkpoint debugging. Wasmoon uses hook tracing. Their stepping behavior and
available variables differ from Compiled IR. See the [JavaScript dissector
API](JS-DISSECTOR-API.md), [Lua API](LUA-API.md), and
[plugin validation matrix](PLUGIN-VALIDATION.md).

The debugger does not sandbox plugin code. Enable only code you trust, use
captures you are authorized to inspect, and avoid sharing credentials, TLS
secrets or private capture data in screenshots and bundles. See
[Security and privacy](SECURITY.md).

## Capture live packets over WebSocket

The browser accepts a binary PCAP or PCAPNG byte stream over WebSocket. The
included server can replay a synthetic capture or forward a packet-buffered
capture from another host. Its default bind address is loopback.

### Replay the synthetic capture

1. Install the optional server dependency in a local Python environment:

   ```sh
   python -m pip install "websockets>=15,<17"
   ```

2. From the project directory, start a paced replay of the synthetic topology
   capture:

   ```sh
   python examples/websocket_capture_server.py examples/topology-demo.pcap --chunk 1024 --pause 0.25
   ```

3. In PacketExplorer, choose **File → Open WebSocket**. Enter
   `ws://127.0.0.1:8765/capture`, enable **Live append (skip time explorer)**,
   and connect.
4. Watch the complete packet count and receive-to-grid statistics. Pause
   display updates briefly, resume, and let the file replay finish. Use
   **Save capture** to save received bytes or **Import stopped capture** after
   reception ends.

![Live WebSocket dialog during replay with packet counts, queue state and browser receive-to-grid statistics](docs/images/training/live-capture.png)

The client treats WebSocket message boundaries as transport details. It reads
the binary capture stream and recognizes complete PCAP or PCAPNG records. A
trailing incomplete record is not presented as a complete packet.

### Forward an authorized remote capture

Run the capture command on the remote Linux host and pipe its binary output
through SSH to the local example server. Replace the host, interface and
capture filter with values authorized for your environment:

```sh
ssh -T user@capture-host "sudo tcpdump -i eth0 -s 0 -U -w - 'tcp port 80'" |
  python examples/websocket_capture_server.py --host 127.0.0.1 --port 8088 -
```

Then choose **File → Open WebSocket** and connect to
`ws://127.0.0.1:8088/capture`. The `-U` option asks tcpdump to flush packets as
they are written. Use a binary-safe pipe; do not route capture bytes through
text conversion. A stdin-backed server accepts one connection, so restart it
before starting another capture session.

The example server has no authentication or TLS. Keep it bound to loopback.
For an HTTPS-hosted analyzer, configure an authenticated, secured WSS endpoint
that you control. Do not expose the sample server directly to an untrusted
network. See [Security and privacy](SECURITY.md).

## Save and resume an investigation

Use **File → Analysis workspace (ZIP)** to bundle the analysis state with its
captures. Review the bundle contents before sharing because it may include
original traffic, settings, annotations or plugins. Use **Open files** to
reopen a workspace. Check the restored capture, display filter and frame
annotations. For a packet subset, use **Packets (PCAPNG)** and confirm the
scope in the export dialog.

## Guide coverage

The [illustrated training course](TRAINING.md) includes expected results and
screenshots for capture inspection, topology, timing, transactions, OPC UA
SDUs, export, plugin debugging, WebSocket replay, workspaces, signal plots and
Protocol Designer vectors. Specialized tasks still use the linked detailed
references. Dedicated labs for dashboard layout, multi-capture correlation and
Lua-to-JavaScript migration remain open. See [Lua-to-JavaScript
migration](LUA-TO-JS.md) and [Performance](PERFORMANCE.md) for their current
reference material.

## Further reference

See the [user guide history](USER-GUIDE-HISTORY.md) for archived RC material
and earlier behavior notes. For current limitations, consult the
[protocol audit](RELEASE-AUDIT.md) and [security guide](SECURITY.md).
