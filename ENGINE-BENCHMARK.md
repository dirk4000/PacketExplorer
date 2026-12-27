# PacketExplorer RC34 – engine comparison

No application code was changed. Extract this archive into the RC34 directory containing index.html. The tests use RC34's actual core, Lua IR and JS Dissector API.

## Reproduction

```
node tests/engine-comparison.mjs
python tests/engine-import-comparison.py
```

Node 22.16.0 and Chromium 144, AMD EPYC 9V74 environment. The Python script requires Playwright and a working Chromium installation. The browser test replaces W2UI with a test double; the real decoder and column store are used. It creates a temporary 199,880,024-byte PCAP with 380,000 UDP packets. The UI test enables each plugin through the normal plugin settings. Standard analysis enabled; checksum validation and native syslog text decoding off. Two decode workers; plugin processing stays on the main thread. Fresh browser context per case. One full import per case, not a statistically robust benchmark. The four outputs are checked on all 380,000 packets in each plugin case. No Wasmoon run (assets unavailable, CDN DNS failed).

The microbenchmark prebuilds 4,096 different 468-byte payloads, checks all four output values across all engines, warms up each engine for 20,000 calls, and records five rotated-order runs of 100,000 calls per engine. It includes API dispatch, result delivery and checksum accumulation, not file I/O, column storage or GUI. The loop16 case reads 16 additional signed values and outputs their sum as the fourth field. In the full PCAP the 16 values happen to be zero; the microbenchmark uses varying values. This is not a TCP reassembly benchmark.

## Microbenchmark medians (ms / 100,000 calls)

| Scenario | JS | Lua native/auto | Lua optimized | Lua generic |
|---|---:|---:|---:|---:|
| fixed | 31.01 | 60.34 | 343.14 | 511.24 |
| loop16 | 48.07 | 1500.90 | 1406.64 | 1511.57 |

## Full PCAP imports

| Case | Total s | JS indexing s | Lua indexing status |
|---|---:|---:|---|
| none | 3.250 | 0.000 | - |
| js_fixed | 4.224 | 0.667 | - |
| lua_fixed | 5.173 | 0.000 | 380,000 matching packets · 380,000 decoded via Compiled IR · 0 errors · 4 registered fields · 1801 ms · IR budget 32,768 |
| js_loop16 | 4.154 | 0.626 | - |
| lua_loop16 | 8.479 | 0.000 | 380,000 matching packets · 380,000 decoded via Compiled IR · 0 errors · 4 registered fields · 5052 ms · IR budget 32,768 |

Raw per-run times and load metrics are included in tests/results/*.json.
