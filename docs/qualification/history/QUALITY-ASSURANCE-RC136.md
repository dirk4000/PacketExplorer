# RC136 measured gap closure and stress

No behavior or feature changes beyond version identifiers. RC135 identified source coverage gaps; RC136 adds targeted verification of failure pathways and stress rather than more repetitions of normal captures.

| Test | Scope |
|---|---|
| qa-storage-failures-rc136.mjs | Production index/cache/reader/export routines using an in-memory OPFS API double; permission/IO/close failures, corrupt index, cancellation, fingerprint mutation, UTF-8 annotation limits, timed/untimed export |
| qa-malformed-capture-rc136.mjs | Generated PCAP in both byte orders/micro- and nanosecond timestamp modes and multi-section PCAPNG; 1,277 prefix lengths, 48 malformed complete structures; compare full and file-backed parser and complete-record receive semantics |
| qa-filter-failures-rc136.mjs | 28 invalid filter/config expressions and 300 live Apply/draft/error sequences using production controller in a DOM adapter; compare exact frame identities |
| qa-tcp-permutations-rc136.mjs | 96 orderings of independently generated TCP segments, wrap, duplicate, conflict, gap and opposite direction, 1,155 assertions |
| qa-stream-stress-rc136.mjs | Actual receive buffer, immutable capture snapshots, resumed metadata and sampled packet decode: 120,000 frames default, optional 1,000,000; all raw bytes verified with SHA-256; internal buffer and reader bounds |

Run extended accelerated stress with `node tests/qa-stream-stress-rc136.mjs 1000`. This is not a real-time throughput benchmark or total-process memory measurement. The optional million-frame exercise was run locally. In-memory OPFS and DOM adapters do not validate actual browser storage or rendering.

## Real WebSocket soak
Run `tests/Run-Chromium-Tests.cmd --full --timeout 900` (45-second real-time soak included), or `tests/Run-Chromium-Tests.cmd --test qa-live-soak-rc136 --soak-seconds 900 --timeout 1500` for 15 minutes. Supports 45–1800 s at 500 generated UDP frames/s. The independent sender digest is compared to the downloaded capture, exact filter count is verified, incomplete evidence rejected by the full browser release gate. Samples include cache budget and optional browser heap availability, not a proof of absence of memory leaks. Browser binary unavailable locally, so the real-time test is implemented but not locally executed. Target-system/hardware and longer live capture acceptance remain separate.

## Coverage
Use the same V8 exact-source/AST point mapping as RC135 and compare unchanged source denominator. See COVERAGE-RC136.json and COVERAGE-COMPARISON-RC136.md. Statement/function entries and explicit branch arms are conservative metrics, not all implicit branches; actual browser coverage is still open. External tshark reference remains pending. No new features.
