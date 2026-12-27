# v0.13.0 release assurance

**Exact-build automated qualification: PASS.** The RC153 and final v0.13.0 external reports have been independently recomputed from their nested browser/coverage archive and reference JSON files, with exact application and test-suite hashes. The sanitized summaries are RELEASE-REVIEW-RC153.json and RELEASE-REVIEW-v0.13.0.json. No raw user report logs are included.

v0.13.0: 165 local checks; 100/100 normal Chromium, 100/100 instrumented; 95 capture corpus (42,601 frames, zero caught faults); six reference captures, 1,206 matches, 75 adjudications, zero unresolved errors; 45-s WebSocket soak, 22,500 frames, byte exact, zero faults. Main-page coverage 65.2% statements / 63.3% functions / 53.8% explicit branch arms; 96 instrumented browser commands (four checks do not execute in the browser), no worker/popup coverage. Coverage is not protocol completeness.

The original QUALIFICATION-v0.13.0.json records the earlier local-only run, so its browser flag is historical. The later exact-build RELEASE-REVIEW-v0.13.0.json verifies the external automated gate for the recorded hashes. Private staging changed the release and reference tools, followed by a narrow layout fix for the mobile Event correlation dialog. The historical qualification applies to its recorded application and test-suite hashes.

Representative real-world hardware and WSS acceptance, private CI and visual review, third-party notices and rights, and explicit owner approval remain gates. No public release authorized or performed.
