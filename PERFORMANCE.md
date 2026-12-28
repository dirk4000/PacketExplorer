# RC128 — Optional Lua result replay

Enable Cache Lua results (stateless) in the Lua runtime settings only for decoders that depend solely on the current message and its exposed metadata. When active and eligible, the Lua cache adds a sixth partition to the shared replay budget; no increase in total configured 10/20/40 MiB. Cold decode remains normal; warm live reanalysis reuses exact results, not code execution or interpreter state. Native desegment, probes, non-live analysis, packet-level indexing, logging and profiling remain uncached. Wasmoon replay is limited to final reconstructed UDP/IP datagrams. Real PCAP tests confirm five TCP PDU hits, three UDP/IP hits in Compiled IR, and one IP datagram hit with the actual embedded Wasmoon runtime. These are avoided decoder calls, not measured browser throughput.

# RC126 — Resource overview and limits

Open Performance Lab to inspect separate resource counters. Replay caches (TCP, IP, OPC UA service, transaction and JS) share a configurable 10/20/40 MiB estimated budget, divided equally. The default 40 MiB preserves the previous five 8 MiB partitions. Lowering the budget clears existing replay state; it does not truncate captures. Warnings indicate near-capacity replay/live limits. Release analysis caches clears replay, raw-reader, SDU and filter caches, while retaining loaded capture data and decoded fields. Cold reanalysis may temporarily be slower.

These are cache estimates, file sizes and typed-array allocation measurements with overlapping scope, not a hard limit on total browser RAM. `performance.memory`, when provided by the browser, is an optional JS heap sample; garbage collection and actual process memory are controlled by the browser. The live archive remains available for export. Stop live reception and wait for analysis before changing/releasing budgets.

# RC125 — Scan-resistant bounded caching

A classic LRU sequential scan over 256 unique items with only 64 entries yielded zero warm hits. With live scan admission protection, each repeated pass reused 64 entries and decoded the remaining 192 normally. Across 50 warm passes that is 3,200 avoided wire reads in the synthetic TCP workload; matching outputs verified. IP, native OPC UA service, native PDU and explicitly opted-in JS caches verified separately with exact output and bounded memory. Cache entries not visited are retired at successful pass completion. A bounded cache may prefer earlier stable flows; new flows use normal decoding if no capacity remains. This is a work-count measurement, not end-to-end speedup.

Continuous receive simulation: 1,000 commits × 32 records, 32,000 records, 3,072,024 bytes, byte-exact immutable archive and byte-exact reconstructed raw range. Peak post-commit raw receive allocation 131,072 bytes (two 64 KiB test blocks), 2,949,120 bytes released; does not include committed file, decoded packet models, JS heap or other caches. Actual browser heap and throughput remain unmeasured.

Test: `node tests/live-cache-soak-rc125.mjs`.

# RC124 — Stateless JavaScript decoder replay

RC124 saves actual final decoder calls only on opted-in reconstructed live messages. Production split-TCP PCAP gate: four cold decodes, four warm cache hits, zero additional decodes; identical fields and static reanalysis. Production reassembled UDP/IP gate: three cold decodes, three warm hits, zero additional decodes; comments/Expert Info and message identity unchanged. Native desegment, probes, framing, plugin state and physical decode are not cached. Exact byte verification and copying introduce overhead, so inexpensive or changing payloads may not benefit. No end-to-end browser throughput claim. Tests: `node tests/js-replay-rc124.mjs` and `node tests/reconstructed-events-rc88.mjs`.

# RC123 — Incremental transaction matching

Native transaction events are grouped by capture and flow; an exact prefix can reuse earlier request/response matching. Synthetic 1,000-flow gate: 2,000 existing events plus one appended event; 2,000 reused and one matched, with full reference equality. Estimated state in that test: 927,760 bytes. Event extraction, input comparison, timeouts, IDs, field projection and multicast association still run. Cache admission and comparison can offset saved matching work: diagnostic median timings on 20,000 synthetic DNS events ranged from faster to slower than full matching depending on grouping/JIT. No end-to-end speedup claim. Static captures and custom rules use full matching. Test: `node tests/transaction-replay-rc123.mjs`.

# RC122 — Native TCP PDU replay

Unchanged live TCP directions skip native PDU framing and native wire-level decoding. Real fixtures and split synthetic messages verify 17 directions, 58 PDUs and seven protocols. Worker replay and no-worker fallback both use the same cache, while higher-level OPC UA services, TLS handshake/session processing, plugin dissection and transaction correlation remain separate. Combined raw/native cache estimated budget 8 MiB, maximum 2048 entries; native metadata/data capped at 1 MiB per entry. Copying and cache admission add overhead; no measured browser throughput claim. Test: `node tests/native-pdu-replay-rc122.mjs`.

# RC121 — Native OPC UA service decode replay

Synthetic repeated decode of an actual 117-byte WriteRequest service body from the RC105 fixture, warmed Node, 3,000 operations per run: median of five full scans 67.0 ms, cache 25.0 ms (about 2.7x for this isolated stage). Exactly one native decode across the initial fill and 15,500 replay calls; 12,659 estimated cache bytes for this body. The hash is verified against the complete bytes and results are copied. This is not a measurement of browser throughput or complete application reassembly. Unique or frequently changing service bodies can reduce/eliminate the benefit and cold insertion costs extra work. Cache is in-memory only, bounded to an estimated 8 MiB / 1024 entries and 128 KiB body size. Other kinds of messages, plugin state and decoding, and channel/transport reconstruction are not cached by this stage.

# RC120 — Transport index on live append

Synthetic mixed TCP/UDP stage (100,000 existing frames, 100 appended): full replay scans 100,100 frames, append scans 100. In one run of the core index/projection helper, 199.2 ms full vs 1.7 ms append; timing is diagnostic, not end-to-end import or a browser measurement. Exact stream IDs and projected fields match full replay. No separate duplicate packet-reference index is retained. The append optimization is limited to captures without IP fragment groups; application reassembly and other higher-level analysis still run. Test: `node tests/transport-append-rc120.mjs`.

# RC118 — Live TCP replay

Isolated Node synthetic stage, 1,000 physical TCP directions, two 32-byte payload segments each (one representative run; not browser import timing):

| Pass | Reader calls | Stage time |
|---|---:|---:|
| Cold cached replay | 2,000 | 28.0 ms |
| Uncached full reconstruction | 2,000 | 9.4 ms |
| Unchanged warm replay | 0 | 3.7 ms |
| Append one segment to one direction | 3 | 5.6 ms |

Approximately 672 KiB estimated retained bytes for this workload; budget 8 MiB and at most 2,048 directions. Limits also cap eligibility per direction at 512 KiB / 4,096 packet records. Exact reader-call assertions are deterministic; CPU times are not acceptance thresholds. Reader calls are not disk seeks. Cold cache setup costs CPU and copying, and high churn or a working set larger than the cache can reduce or eliminate benefits. Changed directions are still fully reconstructed, and the complete unified transport index, protocol decoders, application projections and higher-level analysis still run. Warm worker hits decode the raw stream on the main thread, which can shift CPU cost. No end-to-end live latency or browser speedup is claimed. See `node tests/tcp-replay-rc118.mjs`.

# RC115 — Selective IP append, bounded wire cache, ACK fast path

Isolated Node synthetic stage measurements (final run, not complete browser load times):

| Case | Baseline | RC115 |
|---|---:|---:|
| 10,000 previously complete IP groups, late fragment (full replay vs selective) | 312.8 ms / 30,003 reader calls | 4.1 ms / 3 calls |
| No new IP fragment (full replay comparison) | 312.8 ms / 30,013 calls | 0.67 ms / 0 calls |
| 4,096 reconstructed IP datagrams (cold vs warm cache) | 55.3 ms / 12,288 calls | 28.0 ms / 0 calls |
| 100,000 ACKs plus SYN and one payload (RC114 vs RC115, median of 5) | 86.1 ms / 100,002 calls | 15.1 ms / 1 call |

The IP comparison deliberately times analyzer-only full replay (without projection) vs production incremental projection; exact group and field parity checked. Reader-call counts are calls into the simulated file-backed reader, not physical disk seeks. Results depend on input and CPU. The ACK comparison uses exact RC114 and RC115 core scripts. No reassembly application-level result caching or scope changes. The raw wire cache is bounded by an estimated 8 MiB budget (payload + 256 bytes per entry estimate), at most 16,384 entries; not a direct JavaScript heap measurement.

Reproduce: `node tests/ip-live-rc115.mjs 10000`; `node tests/tcp-ack-rc115.mjs` (optional argument: baseline RC114 index.html). Logs in tests/results/rc115-*.txt. Existing one-million-record capture ingestion stress: `node tests/live-stability-rc89.mjs 1000000`.

Browser benchmark: `tests/Run-Chromium-Tests.cmd --test ip-live-rc115` uses real W2UI and WebSocket, 4,096 complete groups and a late fragment. Records actual unified/ingestion time and operation counts without wall-time assertions. Real browser test pending.

# RC95 — Cold numeric bitmap filters and interaction timing

For eligible scalar numeric comparisons the production bitmap evaluator reads typed columns directly, without calling the general predicate per packet. Unsupported fields, virtual aliases, sparse exceptions and other comparisons fall back to the existing predicate. Cold caches, exact mask equality verified in every run.

| Synthetic records | General path (median) | Typed path (median) | Matches |
|---:|---:|---:|---:|
| 100,000 | 37.100 ms | 1.407 ms | 22,739 |
| 380,000 | 137.754 ms | 5.478 ms | 68,214 |
| 1,000,000 | 365.965 ms | 14.319 ms | 176,943 |

Reproduce: `node tests/numeric-bitmap-rc95.mjs --benchmark`. Seven alternating pairs per size; same production evaluator with numeric optimization metadata disabled/enabled, not two historical RC binaries. Query: `frame.len >= 800 && tcp.srcport < 30000`. Synthetic typed-column datasets in Node 24.24.0 on Linux x64; no capture loading, W2UI, displayed-delta recalculation, browser rendering or remote clock measurement. The million-record typed path had one 41.094 ms sample. Raw samples: [benchmark log](tests/results/rc95-filter-benchmark.txt). No comparative Wireshark or general end-to-end speed claim.

After a successful Apply/Enter/Reset, open Performance Lab and choose **Refresh measurements**. The latest `filterInteraction` records queueMs (request to evaluation start), applyMs (start to grid return), gridReturnMs (request to grid return) and frameOpportunityMs (request to second foreground animation frame). The latter is a rendering opportunity, not observed physical paint, and excludes hardware-input-to-handler delay. Superseded, backgrounded or unsupported observations remain unavailable. This is a bounded last-sample metric, not an interaction percentile. RC90 live batch statistics remain independent. Actual W2UI interaction latency, sustained capture and reference-machine memory remain unverified.

# RC90 low-latency metrics and validation
The previous 1 s default is now 100 ms (50 and 250 ms alternatives). In a deterministic adapter of the production controller, a 100 ms timer and **simulated** 8 ms physical processing produced 108 ms oldest-record-to-grid latency; the **simulated** 420 ms analysis ran separately. These values exercise scheduling arithmetic, not measured browser or hardware speed. Production predicate evaluation on 9,050 synthetic rows examined only the 50 appended rows for the eligible deferred header filter and produced the exact same match set and delta values as the full pass. Real W2UI paint, remote capture transport, P95 on reference hardware and prolonged active plugin/analysis load are not measured. See README RC90 for definitions and benchmark procedure. Per-batch statistics are oldest-record samples, not packet-weighted. No source-to-browser latency is inferred from capture timestamps.

## RC89 — Bounded live buffer and metadata stress

`node tests/live-stability-rc89.mjs 500000` uses real File/Blob, production CaptureStreamBuffer, CaptureReader and fileMetadata in Node. 500,000 records / 49,352,930 source bytes yielded 62 append batches; maximum 8,192 records and 808,656 bytes in this deliberately small-frame workload. Peak sampled duplicate receive-array storage after commits: 2,097,152 bytes; final array storage: 524,288 bytes with 256 KiB test blocks. Raw retained File: 49,352,930 bytes. Original and exported SHA-256 match. These measurements do not measure total process RAM, decode cost, WebSocket throughput, full protocol analysis or UI latency. Actual browser uses 1 MiB receive blocks.

Production live scheduler adapter with simulated 1,200 ms expensive full passes: six append batches for 25,005 records, four deferred passes and three full runs (including stop-triggered analysis-only run). Exact-count and original bytes verified. Production addCaptures with actual IPv4 fragment PCAP verifies a fragment deferred in one append is recovered on the next full analysis. This is a correctness/scheduling test, not a measured browser speedup.

`Every batch` preserves immediate full analysis; Adaptive deliberately trades up to a 15-second cooldown (plus processing/waiting for UI) for fewer repeated full scans. It does not convert the unified analysis into an incremental algorithm. Real decode throughput and sustained memory use require browser/hardware testing.

## RC44 lazy tree performance check

The new detail collector is created only on an explicit selected-detail request, never inside bulk decoding. A paired test with an active tree-capable JS worker decoded 380,000 frames and verified all 1.52 million values on RC43 and RC44, with zero fallbacks and one capture read pass. Times: 9.289 s and 6.331 s; both slower than historical measurements and the attempted second pair timed out. No defensible regression or speedup estimate from these two observations. `tests/results/rc44-tree-import.json` contains the completed pair. Reproduce with `python tests/rc44-tree-import.py --baseline /path/to/rc43/index.html --runs 5` in a stable environment.

## RC39 — Repeated full UDP import comparison

Active JS-worker benchmark: five 380,000-frame imports, four numeric fields per frame, profiling off; 3.313 / 2.926 / 2.953 / 2.848 / 2.944 s (median 2.944 s). All 1,520,000 values per run verified, zero fallbacks or JS errors. Different synthetic UDP payload/port from the Syslog-only comparison; do not infer direct plugin overhead. Results: `tests/results/rc39-js-import.json`; reproduce with `python tests/rc39-js-import.py`.

380,000 synthetic UDP Syslog frames, 199,880,024 bytes, 2 decode workers; standard analysis features enabled, optional Syslog text/checksum decoding disabled, no active plugins, W2UI testdouble. Fresh Chromium processes; alternate version order over five pairs. Timing is app `load.totalMs`, not the prescan or file chooser. Every run verifies UDP destination and payload length; no worker fallbacks or JS errors.

| Run | RC38 (s) | RC39 (s) |
|---|---:|---:|
| 1 | 3.364 | 2.647 |
| 2 | 3.964 | 2.873 |
| 3 | 4.297 | 3.001 |
| 4 | 3.793 | 2.733 |
| 5 | 3.840 | 2.994 |
| Median | 3.840 | 2.873 |

| Phase median | RC38 | RC39 |
|---|---:|---:|
| Plugin + unified analysis stage | 1,058.3 ms | 191.1 ms |
| Anomaly/correlation | 835.9 ms | 10.5 ms |
| Unified stream publication/application | 61.0 ms | 12.4 ms |

The improvement is workload-dependent: when actual TCP/TRDP diagnostics and timing inputs exist they are still analyzed. No user-hardware performance promise. Reproduce from RC39 with `python tests/rc39-import.py --baseline /path/to/rc38/index.html`. Raw data: `tests/results/rc39-import.json`.

## RC38 — Re-index and TCP reconstruction measurements

Chromium, W2UI testdouble, profiling disabled. `tests/results/rc38-reindex.json`: 380,000 UDP packets, 199,880,024 bytes, four numeric fields per packet. Initial capture import without plugin 4.282 s. Re-index after the capture is already loaded, measured around `activateJs()` (not the full plugin settings action), after initial plugin enable. Alternating 1/2/2/1 workers in the same page. All 1,520,000 numeric values and status fields verified after each run.

| Mode | Run 1 | Run 2 | Mean |
|---|---:|---:|---:|
| Serial re-index | 1,026 ms | 740 ms | 883 ms |
| Two-worker re-index | 588 ms | 919 ms | 754 ms |

Worker runs used 24 batches, no errors. Only two samples per mode; the ranges overlap, so the 14.6% lower mean is not a robust general speedup claim. Initial import is not a direct RC37 comparison.

`tests/results/rc38-tcp.json`: 16,094 TCP frames / 5,240,140 bytes / 8,000 PDUs across eight productive streams, plus a gap and a conflicting overlap stream. Full unified analysis: 275.6/206.5 ms serial, 250.0/218.1 ms with two workers. Application reassembly phase: 112.9/93.9 ms serial, 138.6/110.4 ms with workers. Worker results and source-frame lists matched the serial output; 10 direction tasks, 8,000 PDUs, zero fallbacks. For this small workload the reassembly phase was slower with workers, despite similar complete analysis time; no TCP speedup established. Main-thread responsiveness and process RAM not measured. Larger recordings may behave differently.

## RC37 — Optional decoder profiling

`tests/dissector-profile-import.py` / `tests/results/dissector-profile-import.json`: 380,000 synthetic UDP packets, four numerical fields per packet, 199,880,024 bytes, Chromium with two decode workers and W2UI testdouble. Single sequential measurements, not a statistically controlled overhead estimate.

| Profiling | Import wall time | File reader bytes | Worker calls |
|---|---:|---:|---:|
| Off | 3.484 s | 199,891,754 | 380,000 |
| On | 4.121 s | 199,891,754 | 380,000 |

All 1,520,000 decoded values checked in each run, no worker fallback. Profiling on: 353.4 ms summed measured decoder durations, 0.93 µs/call, 7.1 ms observed max. These are elapsed times on the worker clocks, including emission and scheduling/GC pauses, not CPU utilization or overall wall time. Aggregate RPC time for Wasmoon includes transport overhead; no individual max. Lua IR timings exclude later field indexing. The timer may be coarse for fast calls. Do not compare max or mean as precise CPU measurements. Reset before measuring a fresh import. Stats are optional, not part of a persistent capture index.

## RC36 — UDP worker path

See `tests/results/js-worker-import.json` (three single-run Chromium imports, 380,000 packets / 199.88 MB, W2UI testdouble). No plugin: 3.257 s, JS main: 4.564 s, JS worker: 3.895 s. The reader processes approximately half as many bytes with worker-safe UDP decoding. `parallel.jsPackets` reports actual worker calls; `jsAnalysisMs` excludes work done inside the decode workers and must not be interpreted as total JS execution time.

# Preview.9 capture workflow benchmark

Chromium 144.0.7559.96, headless Linux, two actual decode workers, progressive preview disabled. Synthetic classic PCAP Ethernet/IPv4/UDP frames (42 bytes each, no payload), two alternating destination ports, timestamps 100 µs apart. The capture loader, column merge, transport and automatic analyses, filter and canvas timeline are real app code. W2UI is a stub; grid row objects are built but real layout/paint are not measured. No active Lua plugins. All results are single workflow runs per size; warm filter time is median of four alternating cached-filter runs after two cold runs; timeline draw time is mean of five synchronous canvas calls, not presented frame latency.

| Packets | Preview.8 load | Preview.9 load | Preview.8 warm filter | Preview.9 warm filter | Preview.8 timeline build | Preview.9 timeline build |
|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 352.7 ms | 350.0 ms | 4.35 ms | 3.65 ms | 80.0 ms | 72.9 ms |
| 100,000 | 1948.6 ms | 1771.9 ms | 39.65 ms | 29.15 ms | 396.5 ms | 223.7 ms |
| 1,000,000 | not measured | 15433.5 ms | not measured | 403.55 ms | not measured | 2009.9 ms |

At one million packets: 58,000,024 byte file; 256,999,424 allocated typed-array bytes (approximately 245.1 MiB); raw-cache peak 16 MiB. This is not total process memory. Mean canvas draw call 13.16 ms. Largest instrumented automatic-analysis stages: anomaly/correlation 2244.1 ms, unified transport index 1217.3 ms. Displayed-field rebuild 364.55 ms median during warm filter. No 10M, Wasmoon, real W2UI, or Wireshark comparison. Results may vary with hardware, capture distribution, protocol complexity and browser state.

Reproduce: `python tests/performance.py --counts 10000 100000 --output measurements.json`; `--html /path/to/previous.html` selects an earlier version. `--counts 1000000` opts into the large test. `--counts 10000 --ports 80 --check-virtuals` verifies track overflow and transitions of virtual field definitions. Raw output from the measured runs is included under tests/results. There are deliberately no timing thresholds in CI.

## RC34 JS plugin benchmark

See `tests/js-benchmark.py`, `tests/results/js-benchmark.json` and `JS-DISSECTOR-API.md`. 199,880,024 bytes / 380,000 UDP records, four numeric fields each: baseline 3.121 s, JS enabled 4.671 s, JS pass 0.715 s. W2UI testdouble; no claim of same performance on user hardware. The separate pass uses cached DataView slices and avoids per-packet copies except cache-boundary reads; no worker integration yet.

## RC108: SDU scaling

The compact SDU format indexes field names/namespace/ownership once per PDU.
Derived plugin and OPC UA caches are bounded to 8 MiB **estimated** weight
and 4096 entries each (not a limit on capture size or a hard JS heap ceiling).
Large records bypass cache, not decoding. Encoded metadata remains complete.
The import worker and reassembly path use this format. Pure indexed SDU
queries share the existing 32 MiB/32-entry result bitmap budget; changed
indexed state invalidates result bitmaps. Mixed, displayed/virtual and
raw-byte predicates do not use that SDU result cache.

### Reproducible A/B measurements (Node v24.24.0, single runs, synthetic)

`node --expose-gc tests/sdu-performance-rc108.mjs 300000 4 path/to/index.html`

300,000 frames; 150,000 tagged JS frames, 4 SDUs each, unique sequence values;
18,750 correct positive matches, 150,000 flat/legacy matches. No browser,
capture parsing, W2UI rendering or concurrent workers in these CPU/heap
measurements. Heap deltas include the packet model, after explicit GC.

| Metric | RC107 | RC108 |
|---|---:|---:|
| ASCII SDU JSON size | 221.36 MiB | 53.99 MiB |
| Heap delta after indexing | 336.72 MiB | 169.36 MiB |
| Heap delta after first SDU filter | 865.14 MiB | 174.54 MiB |
| JS index construction | 6097 ms | 5715 ms |
| Unscoped normal field scan | 87 ms | 94 ms |
| First correlated SDU scan | 2761 ms | 1818 ms |
| Repeated correlated full scan | 873 ms | 1696 ms |
| Different negative full scan | 646 ms | 1554 ms |

High-cardinality repeated **full** scans trade some speed for bounded heap.
The UI's exact pure-SDU result bitmap avoids a full repeat scan; the production
controller is verified by `sdu-bitmap-rc108.mjs`, but browser latency is
not measured here. No performance guarantee follows from single runs.
Repeated identical serialized data benefits from the content-keyed cache:
100k frames with a repeated sequence: first scope scan 1394 → 204 ms; heap
after first scan 210.56 → 33.89 MiB. All 600k SDUs retain their byte spans.

Nested OPC UA PublishResponse with 1000 monitored items and ByteStrings
(`node tests/sdu-ua-performance-rc108.mjs path/to/index.html`):
scope construction 1825 → 93 ms, exact raw Variant ranges and same-SDU
byte queries verified. No global performance claim for arbitrary plugins.

Raw JSON measurements: `tests/results/rc108-sdu-benchmarks.json`.

Windows real-browser validation: `tests/Run-Chromium-Tests.cmd --test sdu-performance-rc108 --timeout 1200`.
Manual capture generator:
`python tools/generate_sdu_benchmark.py stress.pcap --frames 300000 --sdus 4`.
Load `examples/js/sdu-performance.js` and enable it before loading the capture.


## RC109: external real Chromium/W2UI SDU benchmark (21 Dec 2026)

Both attached test runs match RC109 index SHA-256. Windows 11 / Chromium
143, synthetic unique sequence payloads, one in two frames with four SDUs.

| Metric | 100,000 frames / 200,000 SDUs | 300,000 frames / 600,000 SDUs |
|---|---:|---:|
| Internal import | 829.5 ms | 2280 ms |
| Capture UI wall import | 1044 ms | 2711 ms |
| Normal filter total | 33.7 ms | 88.9 ms |
| Same-SDU cold filter total | 272.2 ms | 804.8 ms |
| Same-SDU warm filter total | 14.6 ms | 22.3 ms |
| Warm scan only | 0.3 ms | 1 ms |
| Legacy full packet filter total | 79.1 ms | 217 ms |
| Warm filter with SDU rows | 75.2 ms | 177.3 ms |
| Correct matching SDU rows | 6250 | 18750 |
| Legacy matching packets | 50000 | 150000 |
| JS heap after cold filter | 39.4 MiB | 106.9 MiB |
| JS heap with SDU rows | 43.4 MiB | 111.6 MiB |

Chrome CDP heap usedSize after explicit collection; not total browser RAM.
At 300k, backingStorageSize after cold query was 119.3 MiB separately.
Cache estimate stayed below 8 MiB. All expected matches, rows and
warm bitmap mode validated. These are single-run synthetic measurements
from the actual browser and W2UI, not a comparison with Wireshark or
measurements on a complex real capture.
