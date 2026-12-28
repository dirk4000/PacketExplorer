# RC137 – corrective regression release
Input: Windows Chromium full RC136 report (91/100 passed; all 100 executed).
- Workspace: production fix, with real restore and navigation routines executed in an adapter for visible, filtered-out, unset and invalid saved selection, failed filter restore, and busy navigation guard. Existing exact snapshot browser test retained unchanged.
- DNS: actual native and reassembled fixture verified in Node. Direct native matches 2 and 15; completion frame 14 carries reconstructed TCP DNS. Test expects exact frame IDs 2,14,15 and explicit PDU 14. Separate virtual-row predicate expects only msg_1.
- MEDIA JS / Lua / converted and IP/UDP: lightweight W2UI mocks now execute click callbacks in before/selection/after order. Previously they never selected the clicked record, so the real callback saw an empty selection. Original byte offset and count assertions retained. Added actual W2UI MEDIA field click to detail gate.
- Live control: normal disabled opacity is 0.55 after UI stylesheet override; explicitly assert disabled and enabled state, plus unchanged previous quiet-import assertions.
- Wasmoon: actual bundled engine initialization expected; explicitly select CDN with offline browser to test network failure, retain synthetic local-file loader and IR budget roundtrip. No interpreter optimization.
- Syslog: real Lua/JS field/offset/value equality retained, assert the additional JS status is decoded metadata, exclude only that specific field from protocol equivalence.
- Full browser evidence required to qualify; quick or focused results cannot qualify. No new features.

Local Node/adapter tests do not substitute for actual Chromium. Current execution environment lacks a usable local Chromium binary. Run the focused retest first and then the full suite. Browser coverage and independent reference validation still pending.

Local qualification: 163/163 PASS. The exact build and suite hashes are recorded in QUALIFICATION-RC137.json. Browser status PENDING; public release NOT_QUALIFIED.
