# PacketExplorer practical training

Work through these labs in order or start with the question you need to
answer. A modern desktop browser and the repository or release files are
enough for the first seven labs. The standard analyzer needs access to its
pinned W2UI CDN. The live lab also needs Python and the example WebSocket
server dependency. All capture data in the course are synthetic.

Open the [analyzer](index.html). Start each lab in a fresh tab, or close the
previous capture and clear the display filter. Values such as receive latency
depend on the machine. Packet counts and field values below are checkpoints
for the named fixtures and settings.

<a id="lab-capture"></a>

## 1. Load a capture and trace a field to bytes

**Question.** Which PLC is sending the first cyclic message?

1. Select **Open files** and choose [topology-demo.pcap](examples/topology-demo.pcap).
2. In Time Explorer, keep the full range and select **Load selected scope**.
3. Select frame 1. In **Protocol fields**, search for `trdp.comid` and select
   the value. Read the corresponding bytes in the Hex / ASCII pane.

**Check.** The capture contains 440 physical packets. Frame 1 runs from
`10.77.0.10` to `239.77.0.1` and carries TRDP ComID 1001. Selecting a field
with recorded offsets marks that field's bytes.

![Time Explorer showing the activity and full time range of the synthetic capture](docs/images/training/capture-scope.png)

![Packet list with the first TRDP frame selected, Protocol fields at lower left and Hex / ASCII at lower right](docs/images/training/packet-details.png)

<a id="lab-topology"></a>

## 2. Narrow the view and explain a change in topology

**Question.** Which directed relationships remain when the display is limited
to TRDP?

1. Apply `trdp` in the main display filter.
2. Open **Analyze → Network topology** and select **Displayed packets**.
3. Compare it with the graph for the complete capture. Follow the arrow on a
   selected edge and inspect its source, destination and packet count.
4. Try `trdp && trdp.comid == 1001` to narrow the investigation to a stream.

**Check.** The complete capture has nine logical endpoints and eleven
directed links. The `trdp` view has 416 matching physical packets, seven
endpoints and seven directed links. The graph describes observed traffic,
including multicast destinations.

![Production topology export with seven directed links after applying the TRDP filter](docs/images/network-topology-trdp.png)

<a id="lab-timing"></a>

## 3. Investigate cyclic timing

**Question.** When does traffic occur, and where should you inspect intervals?

1. With the topology demo and the `trdp` filter, open **Communication timeline**.
   Inspect the ComID lanes across the displayed time range.
2. In a separate tab load [industrial-timing.pcap](examples/industrial-timing.pcap)
   and open **Industrial Timing Analysis**. Select a stream in the table.
3. Compare the observed interval with the nominal period and inspect samples
   behind a timing finding. Use the frame jump to see the individual packet.

**Check.** The timing fixture contains 24 physical packets. The timeline
groups observations by lane, while Industrial Timing computes intervals
within its stream and capture scope. A counter gap is evidence in the
capture and has to be assessed with the capture setup.

![Communication timeline with TRDP lanes in the filtered topology demo](docs/images/training/communication-timeline.png)

![Industrial Timing Analysis with a selected stream and interval summary](docs/images/training/industrial-timing.png)

<a id="lab-transactions"></a>

## 4. Separate captured frames, messages and transactions

**Question.** How many S7 operations are represented when one frame carries
more than one application message?

1. Load [s7comm.pcap](examples/s7comm.pcap) and apply `frame.number == 9 && not frame.virtual`.
2. Inspect both S7 groups in **Protocol fields**. Their request references
   are 3 and 4. Select each reference to see its own byte range.
3. Enable **Messages**, apply `frame.type == "pdu"`, and compare an individual
   virtual row with its backing frames.
4. Open **Transaction Analysis**, select S7comm and inspect request and response
   frames for a matched operation. On a narrow viewport, reveal the toolbar
   using the menu button before opening the analysis.

**Check.** Frame 9 is one physical frame with two complete TPKTs.
With all S7comm transactions displayed, the fixture shows seven transactions,
five matched, one timeout and one orphan. A timeout describes the recorded
interval.

![S7comm transactions and response latency in the desktop dialog](docs/images/training/s7-transactions.png)

![S7comm transaction dialog at a 430-pixel Chromium viewport](docs/images/training/s7-transactions-mobile.png)

<a id="lab-opcua"></a>

## 5. Find the exact OPC UA service item

**Question.** In which service item do the NodeID and value match together?

1. Load [opcua-sdus.pcap](tests/fixtures/rc105/opcua-sdus.pcap).
2. In **Settings → General**, enable **Show individual SDU rows** and keep
   **Match conditions within the same SDU** enabled.
3. Apply this display filter:

   ```text
   opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03") && frame.type == "sdu"
   ```

4. Select the result and inspect its Protocol fields and reconstructed bytes.
   Use **Go to frame** for physical frame 3 and use the context return control
   to restore the SDU result.

**Check.** One individual SDU matches and its value is `02`. Changing the row type changes
which scope is displayed. The original captured frames remain available.

![Single matching OPC UA service item selected in the packet list with its scoped fields](docs/images/training/opcua-sdu.png)

<a id="lab-export"></a>

## 6. Export a reproducible subset

**Question.** Can a colleague reopen the same physical packets?

1. Reload [topology-demo.pcap](examples/topology-demo.pcap) and apply `trdp`.
2. In the **File** menu, choose **Packets (PCAPNG)**. Choose
   **Displayed packets (current filter)**.
3. Export, clear the analyzer and reopen the saved PCAPNG. For a reusable
   investigation with workspace state, use the separate analysis workspace
   export described in the [user guide](USER-GUIDE.md#save-and-resume-an-investigation).

**Check.** The export dialog shows 416 packets. The reopened file has 416
physical frames with the full import range. Virtual message rows never add
extra copies of their backing frames.

![Export packets dialog scoped to the current display filter with PCAPNG selected](docs/images/training/packet-export.png)

<a id="lab-plugins"></a>

## 7. Diagnose a trusted Lua plugin

**Question.** Where did the plugin report an issue, and how can you see what
its code read?

1. In **Settings → Plugins**, choose **Compiled IR**. Import and enable
   [packet-comments.lua](examples/plugins/packet-comments.lua) as a dissector.
   Load [telemetry.pcap](examples/plugins/telemetry.pcap).
2. Open **Expert overview**. Find the entry about a payload shorter than
   eight bytes and jump to the associated frame.
3. In a fresh tab, use the [debugger project instructions](examples/debugger/README.md)
   to load the module, dissector and its fixture. Select frame 1 and use the
   plugin debugger under **Settings → Plugins → Debug**. Step into the helper
   and inspect the call stack, variables and memory.

**Check.** Both the expert event and debugger state are tied to the synthetic
examples. The debugger walkthrough uses Compiled IR.

![Expert overview showing the Lua plugin's short-payload finding](docs/images/training/expert-overview.png)

![Compiled IR debugger paused with source, call stack, variables and Memory Watch](docs/images/training/plugin-debugger.png)

<a id="lab-live"></a>

## 8. Replay a synthetic capture over WebSocket

**Question.** How do reception, display updates and analysis catch-up relate?

1. In a local Python environment with the `websockets` dependency installed,
   run this command from the project directory. Install the dependency if needed
   with `python -m pip install "websockets>=15,<17"`:

   ```sh
   python examples/websocket_capture_server.py examples/topology-demo.pcap --chunk 1024 --pause 0.25
   ```

2. Open the analyzer locally. Choose **File → Open WebSocket**. Use
   `ws://127.0.0.1:8765/capture` and enable **Live append (skip time explorer)**.
   Connect. The sample server binds to loopback by default.
3. Watch the complete packet count and pause display updates briefly. Resume
   and let replay finish. Compare the browser's receive-to-grid statistics
   with the analysis progress.

**Check.** With the full stream and no filter, the capture reaches 440 physical
packets. The shown statistics have the scope **browser receive → grid update**.
The screenshot was taken mid-replay with a test-assigned loopback port.

![Live WebSocket dialog during replay with complete packets, backlog and browser receive-to-grid statistics](docs/images/training/live-capture.png)

## Final exercise

Export the filtered TRDP capture from lab 6. Reopen it and recreate the
seven-link topology from lab 2. Write down the filter, one directed link,
its packet count and the file you analyzed. This is enough information for
another trainee to reproduce your observation.

[Browser screenshot provenance](docs/images/training/provenance.json)
