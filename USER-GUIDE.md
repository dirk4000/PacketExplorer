# PacketExplorer user guide

Start with the [illustrated practical training](TRAINING.md) to learn the
application on synthetic captures. Use this table to find the workflow that
answers your current question. Each course lab has a capture or plugin,
steps, an expected result and an image of the relevant view.

## Choose a workflow

| Goal | Start here | Related reference |
| --- | --- | --- |
| Open, scope and inspect a capture | [Load a capture and trace a field to bytes](TRAINING.md#lab-capture) | [Quick start](USER-GUIDE-HISTORY.md#quick-start), [Protocol and field coverage](RELEASE-AUDIT.md) |
| Write a display filter and inspect directed traffic | [Narrow the view and explain a change in topology](TRAINING.md#lab-topology) | [Example filters](USER-GUIDE-HISTORY.md#example-filters) |
| Inspect cyclic traffic and timing | [Investigate cyclic timing](TRAINING.md#lab-timing) | [Analysis workspace and linked time views](USER-GUIDE-HISTORY.md#analysis-workspace-and-linked-time-views) |
| Inspect reconstructed messages and request/response pairs | [Separate captured frames, messages and transactions](TRAINING.md#lab-transactions) | [Physical frames, PDU and SDU rows](USER-GUIDE-HISTORY.md#rc127-physical-frames-pdu-and-sdu-rows) |
| Match an individual OPC UA item | [Find the exact OPC UA service item](TRAINING.md#lab-opcua) | [OPC UA SDU filtering](USER-GUIDE-HISTORY.md#rc105-opc-ua-sdu-filtering) |
| Share a packet subset or investigation | [Export a reproducible subset](TRAINING.md#lab-export) | [Analysis workspace and linked time views](USER-GUIDE-HISTORY.md#analysis-workspace-and-linked-time-views) |
| Inspect plugin findings and troubleshoot code | [Diagnose a trusted Lua plugin](TRAINING.md#lab-plugins) | [Plugin validation](PLUGIN-VALIDATION.md), [Lua API](LUA-API.md), [JS API](JS-DISSECTOR-API.md) |
| Receive binary capture data live | [Replay a synthetic capture over WebSocket](TRAINING.md#lab-live) | [WebSocket capture source](USER-GUIDE-HISTORY.md#websocket-capture-source), [Security and privacy](SECURITY.md) |
| Reopen a complete investigation | [Restore an investigation from a workspace](TRAINING.md#lab-workspace) | [Save and resume an investigation](#save-and-resume-an-investigation) |
| Plot a decoded field across time | [Plot a decoded field in Signal Timeline](TRAINING.md#lab-signals) | [Analysis workspace and linked time views](USER-GUIDE-HISTORY.md#analysis-workspace-and-linked-time-views) |
| Check a declarative protocol definition | [Share a Protocol Designer test vector](TRAINING.md#lab-designer) | [Protocol and field coverage](RELEASE-AUDIT.md) |

Use the **Help** button or **F1** for controls, syntax and context while working
in the analyzer.

## Guide coverage

The illustrated course covers the workflows above, including a narrow-viewport
example. Specialized tasks still use the linked detailed references. The course includes Signal Timeline and a basic Protocol Designer example.
Dedicated labs for dashboard layout, multi-capture correlation, Lua-to-JS
migration and engine selection remain open. See [Lua-to-JavaScript migration](LUA-TO-JS.md)
and [Performance](PERFORMANCE.md) for their current reference material.

## Save and resume an investigation

Use **File ? Analysis workspace (ZIP)** to bundle the analysis state with
its captures. Review the bundle contents before sharing because it may
include original traffic, settings, annotations or plugins. Use **Open files**
to reopen a workspace. Check the restored capture, display filter and frame
annotations. For a packet subset, use **Packets (PCAPNG)** and confirm the
scope in the export dialog.

## Further reference

See the [user guide history](USER-GUIDE-HISTORY.md) for the RC material and
earlier behavior notes. For current limitations, consult the
[protocol audit](RELEASE-AUDIT.md) and [security guide](SECURITY.md).
