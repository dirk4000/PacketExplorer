# RC134 quality assurance
No feature changes; RC133 application code unchanged apart from build identifiers.
See [RC133 QA](QUALITY-ASSURANCE-RC133.md) for lower-left Protocol Fields coverage.

## New local qualification
- Full existing corpus: 95 captures, 42,601 frames. 14 separately formulated native-field/byte predicates checked in cold and warm production bitmaps, exact per-frame identity. 1,192,828 comparisons. Cache generation cancellation and invalidation tested per capture. The decoded fields are the input to the oracle; this is not independent wire-protocol certification.
- Exhaustive synthetic correlation: 256 two-PDU/four-SDU node/value combinations on one physical completion frame, six queries, four visibility combinations. 6,144 exact ordered row comparisons; 50 arrangements with misleading aggregate hits and no actual same-SDU match.
- Sparse multi-file export: first/middle/last frames (deduplicated), 278 frames total. Real streaming writer, 257-byte output chunks, exact captured bytes, order, original and capture length, link type, timestamp ticks/resolution/offset, comments including Unicode, cancellation. Not a complete all-frame export benchmark; interface names are not asserted preserved.
- Reject missing coverage evidence.

## Browser release gate
Run `tests/Run-Chromium-Tests.cmd --timeout 600` for all 36 default commands, or `--full` for the additional workflows. New genuine W2UI integration loads and appends the bundled standard headers capture, checks exact filter row identities, annotates, navigates, downloads filtered and unfiltered PCAPNG, verifies with a separate little-endian block parser and reimports the filtered export. Four existing workflows are promoted to default: standard headers/checksum, live controls, live views, workspace; these use test doubles in Chromium. Existing real W2UI OPC UA, reassembly, JS/Lua, and other tests remain in the suite.
Chromium executable unavailable locally: these browser checks are pending. Independent protocol-reference and target hardware/long live capture validation remain release gates.
