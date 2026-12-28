# v0.13.0 – first public development preview, automated qualification passed

RC153 automated external evidence passed and was independently revalidated. The v0.13.0 application is a version-only transition. Exact-build v0.13.0 automated qualification passed. Finish only the remaining manual and private CI publication gates; do not add features or publish automatically.

# RC153 – private GitHub staging

No new analysis features. Complete license notice (holder confirmed), fix the documentation rendering pipeline and portable SVG hit target transparency, and preserve the original capture/demo data. Verify RC153 locally and collect exact-build external qualification. Then finish private CI, rights and hardware review; publish v0.13.0 only after approval.

# RC139 – final candidate acceptance

Feature freeze. One combined external qualification review, independent evidence checks, no automatic publication. No RC140 planned unless results identify a defect. The final publication decision still requires exact build evidence and owner approval.

# RC138 – final open regression and measured coverage

Owner reported nine of ten focused RC137 runs passing; Lua budget browser remains open. RC138 repairs the test harness and reruns local qualification and coverage. Full normal and instrumented Chromium reports and installed tshark comparison remain external gates. RC139 only after clean evidence.

# RC137 – correction of full Windows regression

RC136: 91/100 passed; nine failed. RC137 addresses the report without new features. RC138: full browser regression, coverage and reference validation. RC139: release qualification only after clean evidence.

# RC136 – measured gap closure and stress

Coverage remeasured on exact build, robustness tests expanded. Remaining RC137: actual browser regression/coverage, tshark comparison, optional extended target soak and final review. If failures/coverage gaps remain, add corrective RC(s); no automatic public release.

# RC135 – measured coverage

Local Node coverage measured; browser coverage and installed tshark comparison still pending. RC136 should close actual measured coverage gaps and qualify stress/robustness. RC137 remains final qualification, not an unconditional release date.

# RC134 – Breite Regression

Keine neuen Features. Native Filter- und Export-Integrität, PDU-/SDU-Grenzen, tatsächliche UI-Workflows, Workspace und Live-Capture sind nun explizit Teil der QA. Veröffentlichung weiterhin erst nach vollständiger Browser- und Zielsystemqualifizierung.

# RC133 – Qualitätssicherung statt neuer Funktionen

Capture-Inventar, Detail-Regression, negative Fehlerprüfung, browserbasiertes Corpus-Gate. Keine Veröffentlichung bis zum bestandenen exakten Browser-Testbericht und den weiteren unabhängigen Release-Gates.

# RC132 — TRDP Detailbaum

Reproduzierbaren Fehler im echten mitgelieferten Beispiel behoben. RC131-Fix für SDU-Elternkontext erhalten; keine Änderung an Filter- oder Zeilenlogik.

# RC131 — Korrektur vor Veröffentlichung

SDU-Detailkontext korrigiert, keine neue Funktion und keine Änderung der Filter-/Zeilenlogik. Veröffentlichung bleibt gesperrt bis zur RC131-Browser-Freigabe.

# v0.13.0 — Release staging

RC130 feature freeze complete and user-reported green. MIT selected. No new features. Prepare final version, documentation and distribution; revalidate the final build. Review notices, reference validation, real hardware/load, CI and actual screenshots before publication. Communication Unit Testing remains deferred.

## RC130 — Feature freeze candidate

RC128 external Chromium: 28/29 passed, including separate Wasmoon native TCP, actual W2UI row type, and live replay gates. The remaining test failed before the Lua result cache assertions due to a pre-RC87 expectation. RC130 corrects the test, not the interpreter. RC129 and RC130 require exact-build external acceptance. Freeze new features pending qualification; representative sustained live capture, independent reference validation, dependency review and owner license/publication approval remain outstanding. Communication Unit Testing remains deferred.

## RC129 — Local regression and release qualification

142/142 local qualification checks passed (135 Node workflow commands, syntax checks, 2 native Lua 5.4 tests, integrity check and Pages build/link validation). The new Lua cache pressure test ran 13,056 real IR decodes/replay attempts and recorded 3,200 warm hits. User confirmed RC126 externally; RC127–RC129 Chromium acceptance not yet confirmed. Browser reports are now tied to the exact application and test-suite identity. The public release gate is still open; this is an internal review candidate.

Next RC130: feature freeze and GitHub release preparation. Before public distribution, obtain owner license/rights approval, verify dependency notices, confirm real-browser/representative capture and reference checks. Communication Unit Testing remains deferred.

## RC128 — Plugin compatibility and diagnostics

User-controlled Lua result caching, default off and no source edits, implemented for Compiled IR and eligible Wasmoon messages. Improved error/rejection distinctions, overlapping decoder route warnings and source-located Lua warnings. Native desegment callbacks remain uncached deliberately. External Chromium validation remains pending.

Next RC129: final regression and release qualification, including long live captures and target browser memory. RC130: feature freeze and GitHub release preparation. Communication Unit Testing remains deferred.

## RC127 — PDU/SDU filtering and navigation

Implemented exact reconstructed TCP/IP raw-byte message matching, projected sibling-field isolation, virtual-only navigation and exact row selection retention. Node regression includes a real OPC UA PCAP; Chromium acceptance remains pending.

Next RC128: plugin compatibility and error diagnostics. Explicit stateless Lua caching from RC124 remains an open item for review (JS caching is implemented). RC129: final regression and release qualification, including long live captures and browser memory. RC130: feature freeze and GitHub release preparation. Communication Unit Testing remains deferred.

## RC126 — Resource limits and lifecycle

Implemented estimated replay budget, diagnostic breakdown, explicit cache release and capture lifecycle cleanup. The corrected RC125 external Chromium test fixture now uses DNS for its transaction assertion. External RC126 browser acceptance and real heap measurement remain pending.

Remaining original roadmap:
- RC127: stabilize PDU/SDU views, scoped filtering, pseudo-frame selection and navigation.
- RC128: plugin compatibility and diagnostics, including review of optional stateless Lua caching (not implemented in RC124).
- RC129: final regression and release qualification, including long live captures on target hardware.
- RC130: feature freeze and GitHub release preparation. Communication Unit Testing remains deferred.

## RC125 — Live soak and scan-resistant caches

130 Node workflow checks passed. Four bounded caches sustain hits on oversized repeated live passes; 1,000 receive/commit cycles, 32,000 records, byte-exact archive. Extended Chromium tests include a reduced 16-entry TCP cache for 64 streams. Actual Chromium execution remains pending (local executable unavailable).

Next RC126: release stabilization, external Windows Chromium report and fix any failures; profile large real captures on the target hardware, review documentation and release packaging. Communication Unit Testing remains deferred.

## RC124 — Explicit stateless JavaScript decoder replay

129 Node workflow checks passed. Real PCAP integration confirms four unchanged TCP PDU hits and three UDP/IP message hits, exact output parity and no extra decode calls on replay. The opt-in is a developer contract, not automatic purity detection. External Chromium gate pending.

Next RC125+: full Chromium regression and extended live-capture soak/profiling; investigate remaining expensive projections, check release packaging/documentation and GitHub release readiness. Communication Unit Testing remains deferred.

## RC123 — Incremental live transaction matching

128 Node workflow checks passed. Exact full-matcher parity across incremental appends, late replies, ambiguous keys, old-message changes, multiple captures and multicast. Production OPC UA live append verified; Chromium acceptance pending. Event matching work is reduced, but isolated timing varies and the browser throughput benefit is not established.

Next: RC124 explicit opt-in stateless plugin result reuse, with plugin version/configuration invalidation and no caching of state-dependent dissectors. RC125+ browser acceptance, profiling of long-running live capture and release stabilization. Communication Unit Testing remains deferred.

## RC122 — Native TCP PDU replay

All 127 Node workflow checks passed. Native framing/field reuse verified for 17 directions and 58 PDUs across seven protocols; external Chromium acceptance pending.

Next:
- RC123: incremental transaction correlation (measure first; preserve request/response matching, timeouts and late responses).
- RC124: explicit opt-in stateless plugin result reuse, with version/settings invalidation and no caching of state-dependent dissectors.
- RC125+: browser acceptance, profiling of long-running live capture, documentation and GitHub release preparation. Communication Unit Testing remains deferred.

## RC121 — Native application service replay

Reuse complete OPC UA native service decodes for exact equal allowlisted bodies during live analysis; preserve security and flow decisions. All 126 Node checks green, external Chromium gate pending. Next: profile native framing/transaction stages, design explicit opt-in stateless plugin result reuse only after verifying state-sensitive dissectors. Communication Unit Testing remains deferred.

## RC120 — Incremental transport index

Append-only transport index and stream projection for physical captures without IP fragment groups. Full parity verified on actual PCAP and mixed 100,000+100 synthetic frames. All 125 Node regression gates pass; external browser retest pending. Next: profile higher-level application/projection stages and long-running live capture. Communication Unit Testing remains deferred.

## RC119 — External RC116 report and OPC UA isolation

25/26 RC116 browser gates passed. Corrected test oracle for both PDU tiers and actual service-field ownership leak, preserved RC117/RC118 improvements. All 124 Node gates green, targeted external browser acceptance of the corrected build still pending. RC116 performance report (100,000 packets): 439.7 ms decode/import total, 94 ms unified analysis, 75.7 ms transport index. Continue profiling global transport index on live append after acceptance. Communication Unit Testing deferred.

## RC118 — Bounded live TCP replay

Implemented strict raw replay for unchanged physical TCP directions, with exact signature, immutable copies, worker integration and bounded cache. 124/124 Node gates green, external live WebSocket/W2UI acceptance pending. Next: profile long-duration real capture; measure whether global transport/application rebuild or projection is dominant and safely target that stage. Communication Unit Testing remains deferred.

## RC117 — Virtual row visibility correction

User reported extra parent PDU hits when adding frame.virtual. RC117 respects configured row visibility and retains strict SDU field filtering. External acceptance pending; continue live reassembly performance after validation.

## RC116 — Virtual row filtering

RC114 externally accepted. RC115 and RC116 external tests to be combined. RC116 adds row-level display filtering and column support; existing reassembly performance work remains intact. Next priority after acceptance: continue live reassembly performance and analysis robustness. Communication Unit Testing remains deferred.

## RC115 — Live reassembly performance

Implemented selective IP fragment replay, bounded raw datagram replay cache, and no-read TCP ACK fast path. 122/122 Node commands pass, one-million-record capture ingestion stress passes. New browser performance gate prepared; RC114/RC115 external targeted browser validation still needed. The next step is real long-duration browser/load profiling and an analysis of per-flow incremental TCP/application indexing (still rebuilt globally; avoid premature optimization). Feature freeze and GitHub release after real capture/plugin acceptance. Communication Unit Testing remains deferred.

## RC114 — Corrective gate after RC113 external feedback

RC113 report hash matched. Live reassembly, OPC UA/JS/Lua SDUs, detail scroll anchor and 23/25 browser commands passed. Corrected the IPv6 test oracle and explicit filter focus handoff; retest both W2UI origins and combined-layer test before the next release. Performance optimization moves to RC115, followed by long-duration/real-capture release validation and feature freeze. Analysis-first; Communication Unit Testing remains deferred.

## RC113 — Live reassembly and isolation

Verified deferred and late IP/TCP data, exact recovery, duplicate and conflict invalidation, selection stability, independent captures and PCAPNG interfaces. New actual-capture Node integration passes (119/119 total). Prepared a real WebSocket + W2UI live scenario; RC111–RC113 browser acceptance pending.

Next RC114: measure and optimize live/full reassembly CPU, peak memory and sustained loads, with controlled large capture and long-running WebSocket tests. Avoid unbounded reassembly state. Then feature freeze, external capture/plugin validation, release packaging and GitHub release. Communication Unit Testing remains deferred.

## RC112 — Combined IP/TCP/application reassembly

Implemented VLAN-preserving reconstructed transport, exact physical byte origins for TCP PDUs and plaintext OPC UA bodies, and mixed TCP/SDU filters even when the completion frame is a non-initial fragment. New combined IPv4/IPv6 captures pass; 118/118 Node commands green. Browser acceptance pending (RC111 and RC112).

Next: RC113 live append, late fragments and segments, reassembly invalidation and stream identity across file/interface boundaries. RC114 memory/performance and long-duration stability; then analysis-first feature freeze, real capture/plugin validation, GitHub packaging. Communication Unit Testing remains deferred.

## RC111 — Reassembly quality gate

RC110 targeted retest reported passed. RC111 adds deterministic reference and negative cases, strict Follow TCP overlap handling, and byte-exact TCP PDU payload origins. Core regression green after extending the fixture inventory. Real-browser retest remains outstanding.

Next quality gates: deeper mixed TCP/IP fragmentation/application reassembly, provenance across physical IP fragments, multiple capture/flow boundaries and live append with late segments. Then real-world capture/plugin validation, release packaging and feature freeze. Defer Communication Unit Testing, CI/JUnit test generation and code generators until the analysis gates are met.

## RC110 — External RC109 feedback and scroll stabilization

All three RC109 external reports match the exact HTML hash.
Lua/JS SDU plus OPC UA retest passed, and 100k/300k/600k SDU performance
acceptance passed. Full standard suite 22/23: only detail-tree scroll anchor
failed; RC110 targets that issue. Real-browser retest pending. Broad
reassembly quality validation follows acceptance, not before. RC numbers
shift accordingly.

## RC109 — External RC108 feedback, targeted correction

RC108 external Windows 11 / Chromium 143 report, exact build hash matched:
22/23 standard test commands and 4/4 setup steps passed. The one failing
assertion is packet-wide / legacy plugin SDU filtering. Fixed opt-in Lua IR
repeated-field indexing in RC109; focused browser rerun and large SDU load
benchmark remain open. Defer the planned broad reassembly validation until
this correction is accepted; RC numbers may shift. Analysis-first and the
public-preview quality gates remain unchanged.

## RC105 — OPC UA SDU correlation

- Same-instance filtering for complete decoded OPC UA top-level service array items and sibling message separation in the main display filter. Independent virtual SDU rows.
- External Chromium acceptance remains outstanding; no claim of general nested or plugin SDU support. Continue analysis-first; defer Communication Unit Testing.
- RC104 external test results recorded, focused retests prepared.

## RC104 — Legacy Lua compatibility

- Implicit globals supported with source-line warnings, deterministic per-packet scratch scope and Watch visibility.
- Keep true persistent state in Wasmoon; no weakening of host API or captured-state protection. Lua-to-JS migration remains conservative.
- Regression and focused editor warning scenario added; RC103/RC104 external Chromium acceptance still outstanding.

## RC103 — Full-value clipboard / data-model integrity

- Implemented: rendering-only previews, full source values and common clipboard serialization across W2UI Copy, keyboard and actions. Added deterministic regression and real-browser checks.
- External RC102 result: 17/21. Settings race fixed; Lua Watch locator and scroll test adjusted; actual RC103 browser acceptance remains pending.
- Release gate: all 21 external Chromium commands plus real capture/plugin validation; no claim of release readiness until green.

## RC102 — Plugin authoring and trust policy

- Implemented: dedicated source editor, Apply, syntax diagnostics and source navigation, per-runtime persistent Yes/No/Ask under Security.
- Verification: production helper/controller tests, full Node regression including two adapter updates, real bundled Wasmoon tests. New focused Chromium scenario and mobile Security layout test included; external real-browser acceptance remains outstanding.
- Release gate: rerun Chromium, validate on real-life capture and plugin project; network protocol completeness and performance remain separate gates. Communication Unit Testing remains deferred.

## RC101 — real-world OPC UA follow-up

RC100 browser suite reported green by the user, but actual trace use exposed missing per-frame field marking, truncated previews/copy and scroll jumps. RC101 fixes TCP/UA chunk provenance and scoped Variant byte filters, adds deterministic regression and updates the focused Chromium tests. Real user-capture confirmation and Chromium rerun remain release gates. Continue feature freeze and correctness work.

## RC100 — externe Chromium-Abnahme (20.12.2026)

- 19 von 20 Browser-Tests und alle vier Setup-Schritte bestanden; Mobile-Layout-Prüfung bestanden.
- Ausstehend: fokussierter Mobile-Retest mit expliziter Parent-/Leaf-Auswahl und Abschluss der Debugger-Checks. Das Testpaket ändert die Anwendung nicht, 19 frühere Nachweise bleiben gültig.
- Weitere Freigabepunkte: anonymisierte reale PCAP / unabhängiger Referenzvergleich, Langzeit-Live-Abnahme, reale Handgeräte, Lizenz- und Veröffentlichungsfreigabe. Keine zusätzlichen Großfeatures vor der Freigabe.

## RC100 — additional real-world analysis feedback

- Implemented: hierarchical multi-request OPC UA views; collapsible filtered subtrees; full captured packet byte filters with hex regex and exact bytes.
- Release gates still open: RC99/RC100 external mobile and Chromium verification, real capture/reference comparison, long-running live capture and release owner/license approval. No new protocol family added.

# PacketExplorer – Release-Roadmap v0.13.0

Stand: 20. Dezember 2026 · Basis: v0.13.0-rc.99

**Ziel:** erster öffentlicher GitHub-Release als „Public Preview“ bis 31.12.2026, sofern die Freigabekriterien erfüllt sind. Kein fester Veröffentlichungstermin auf Kosten der Qualität. Version, Aufteilung und Termine sind Vorschläge; die Projektlizenz und Veröffentlichung benötigen Eigentümerfreigabe.

## Ausgangslage

RC91 hat 96 bestandene Node-Workflow-Aufrufe, einen geprüften statischen Pages-Build mit 866 lokalen Links und zwei reproduzierbare native Topologie-Exporte. RC90 hatte einen bestandenen synthetischen 500.000-Paket-Transport-/Metadaten-Stresstest mit identischem Rohdaten-SHA-256. Der echte Wasmoon-WASM-Runtime wurde in früheren automatisierten Tests ausgeführt; vollständige Browser-Integration ist weiterhin offen. Der lokale Chromium-Start scheiterte wegen fehlender ausführbarer Browserdateien. Es liegen keine neuen realen Full-W2UI-Latenz- oder mehrstündigen Live-Messungen vor.

### Feature Freeze ab RC90

Der erste Release konzentriert sich auf zuverlässige PCAP/PCAPNG-Analyse, Live Capture, industrielle Kommunikation, Filter, Reassembly und Plugin-Entwicklung. Keine neuen Protokollfamilien oder großen Analysefeatures vor der Freigabe. Korrektheits-, Datenschutz- und Stabilitätsfehler werden weiterhin behoben. Teilimplementierungen werden deutlich gekennzeichnet; keine Wireshark-Vollkompatibilität versprechen.

## Meilensteine

| Zielversion | Vorschlagszeitraum | Schwerpunkt | Freigabenachweis |
|---|---|---|---|
| RC91 | 20.12. | Dokumentation und Projektwebsite | Statischer Build, reproduzierbare Topologie, 96 Node-Tests bestanden |
| RC92 | 20.–22.12. | Professional UI & UX, Browser | UI-Design, reale Browser-/Origin-Matrix, reproduzierbare Screenshots, UI-Regressionsbericht |
| RC93 | 22.–24.12. | UI-Feinschliff und Dissector-Abnahme | UI-Panels implementiert; reale Browser- und Referenz-PCAP-Abnahme offen |
| RC94 | 25.–27.12. | Dissector-Validierung und Referenzwerkzeug | Lokaler Wire-Check bestanden; tatsächlicher tshark-/Real-PCAP-Vergleich weiterhin offen |
| RC95 | anschließend | Live-Latenz, Speicher, Langzeitbetrieb | Numerischer Bitmap-Kernel und Apply-Metrik getestet; reale Hardware-/Live-Langzeitabnahme offen |
| RC96 | 27.–29.12. | Plugin-Kompatibilität, Robustheit, Security | Automatisierte Matrix, Runtime-Aktivierung und Trust-Guards geprüft; reale Browser-/Fremdplugin-Abnahme offen |
| RC97 | 29.–30.12. | Release-Paket, Dokumentation, Lizenzen | Verifizierte Artefakte, grüne CI, bekannte Einschränkungen, Lizenzentscheidung |
| v0.13.0 | frühestens 31.12. | Public Preview | Go/No-Go und ausdrückliche Freigabe des Eigentümers |

Die Versionsplanung wurde nach RC91 um einen eigenen UI-Meilenstein erweitert. Die Arbeitspakete können parallel laufen; insbesondere Hardwaretests und Lizenzklärung sind frühzeitig zu starten. Falls Feiertage, fehlende Hardware/PCAPs, offene Lizenzfragen oder kritische Bugs die Freigabe verhindern, Termin verschieben. Versionsnummern sind Meilensteine, nicht eine Zusage, dass genau diese weiteren RCs genügen.

## RC92 – Professional UI & UX (P0)

- [x] Eigenständiges, konsistentes visuelles System mit kompakter Analyse-Toolbar, gruppiertem Analyze-Menü, klarer Filterleiste, ruhiger Panel- und Dialoggestaltung, verbessertem Empty State und Tastatur-Resize.
- [x] Bestehende W2UI-Grids, Bedienfunktionen, IDs, Highlight-Regeln und Performance-Pfade beibehalten; Design-Overlays ohne Änderungen an der Decoder-Engine.
- [ ] Reale Desktop- und Mobile-Abnahme aller Dialoge, sichtbare Fokuszustände, Layout bei 320/360/740/1440 px, Tabellenbreiten/Overflow, Statusmeldungen und Bedienführung. Erst nach echter visueller Prüfung als abgeschlossen markieren.
- [ ] Weitere gezielte Detailkorrekturen nach echter W2UI-Abnahme (Settings, Protocol Designer, Debugger, TCP Performance, Timeline und Topologie).
- [ ] Echte Screenshots der wichtigsten Arbeitsabläufe in die Dokumentation übernehmen; keine UI-Mockups als Testergebnis.

### Bestehende Browser- und UI-Abnahmekriterien

- [ ] GitHub-Workflow `.github/workflows/test.yml` auf genau dem vorgesehenen Commit vollständig ausführen.
- [ ] Manuelles Workflow `release-integration.yml`: echtes W2UI 2.0.0, Windows 11 Chrome/Edge sowie Linux Chromium, jeweils localhost und file://, online und Offline-Variante. Firefox/Android mindestens Explorations- und Layout-Smoke; nur getestete Konfigurationen als unterstützt bezeichnen.
- [ ] Capture öffnen, mehrere Dateien, Time Explorer/Abbruch, Filter/Autocomplete, Spalteneditor, Named Filters, Highlight Rules und Profiles inklusive Persistenz.
- [ ] Goto Frame, Frame Number, Event Correlation/Expert Info, Follow TCP Stream, Copy/Export, Time Reference ohne unerwünschtes Scrollen, Layer-Reihenfolge und exakte Payload-Markierung.
- [ ] Alle Analyse- und Settings-Dialoge prüfen (TCP Performance, Communication Timeline, Protocol Designer, Plugins/Debugger), Resize, kleine Displays, Dark/Light soweit vorhanden; echte Screenshots, keine Mock-Screenshots.
- [ ] PCAPNG- und Workspace-Export/Reimport, Captures/Kommentare/Referenz und Einstellungen erhalten; fehlerhafte/abgebrochene Importe sichtbar behandeln.

## RC93 – UI-Feinschliff und Protokollvalidierung (P0)

UI-Fortschritt:
- [x] Expert Info, Unified Reassembly, Transaction Analysis, TRDP, Industrial Timing und TCP Performance überarbeitet. Ergebnisliste, Statistik und Diagramm erhalten eigene Bereiche. Vier Copy-Aktionen kopieren die ausgewählten Details.
- [x] Bestehende Dialog-Feld-IDs und Selektions-/Filterfunktionen bleiben erhalten.
- [ ] Reale W2UI-Browserabnahme (Desktop/Mobil) und Screenshot-Review; gezielte Prüfung der tatsächlichen Bedienung und Clipboard-Fallbacks.
- [ ] Externe Referenzaufzeichnungen und tshark-Vergleiche fehlen weiterhin. Synthetische Tests ersetzen diese Abnahme nicht.

### RC94 – Fortschritt Protokollvalidierung
- [x] Gemeinsame OPC-UA-Transportheader-Prüfung; 92 ungültige Längenfälle und alle sieben Nachrichtentypen getestet.
- [x] Unabhängige Wire-Oracle-Prüfung: 20 synthetische Captures / 430 Frames / 2.704 Feldwerte und Offsets; 13.661 vollständige/gekürzte Decodes.
- [x] Lokales Referenzwerkzeug und manueller tshark-CI-Workflow vorbereitet.
- [ ] Tatsächlicher tshark-Lauf und autorisierte Real-Life-Aufzeichnungen, siehe [REFERENCE-VALIDATION.md](REFERENCE-VALIDATION.md). Keine reale Konformitätsaussage.

### Protokollvalidierung

Protokolle mit echten, autorisierten und anonymisierbaren Aufzeichnungen gegen eine dokumentierte Wireshark/tshark-Version vergleichen. Feste Golden-Assertions für Frame-IDs, Felder, Bytebereiche, Reassembly-Grenzen, Request/Response-Zuordnung und Zeitdifferenzen. Bei Fehlern: korrigieren oder Feature explizit als nicht unterstützt markieren; keine plausibel aussehenden falschen Werte.

| Priorität | Protokoll | Abnahmefälle |
|---|---|---|
| P0 | TCP/UDP/IP | Retransmission, Out-of-order, Overlap, Gap, Start mitten im Stream, IPv4/IPv6-Fragmente, RST/FIN, Stream-Zuordnung |
| P0 | TRDP PD/MD | ComID, Sequenz/Wrap, Zyklus, Timeout, Verlust, Multicast-Replies, XML-Datensatz und dynamische Arrays, genaue Offsets |
| P0 | OPC UA | Read/Write, Browse, GetEndpoints, Create/ActivateSession, Subscription/Publish, StatusCodes und Variant-Werte, Midstream/Gaps, verschlüsselt vs. unverschlüsselt, Payload-Markierung |
| P0 | S7 classic / Modbus TCP | Setup, Read/Write, Request/Response, TPKT/COTP-Reassembly, häufige Modbus-Funktionen; S7plus explizit nicht enthalten |
| P1* | PROFINET/EtherCAT/SOME-IP | Native unterstützte Header, TP, Fehlerfälle; keine vollständige industrielle Semantik behaupten |
| P1* | HTTP/1.1 + WebSocket, HTTP/2, TLS, QUIC/HTTP3 | Unterstützte Frames, Streams und Dekodierung; verschlüsselte Bereiche/fehlender Kontext klar kennzeichnen; keine vollständige Standardkonformität behaupten |
| P1* | DNS/ARP/IGMP/DHCP/PTP/NTP/LLDP und weitere | Basisfelder, Grenzen/Trunkierung, Filter und Zeitbezug |

*P1 bedeutet vertiefte Abnahme nach den P0-Kernprotokollen. Jede als unterstützt beworbene Funktion benötigt einen Smoke- und Negativtest; ungeprüfte Teile werden als experimentell gekennzeichnet oder aus dem Release-Scope genommen. Korrektheitsfehler oder falsche Sicherheitsannahmen in einem beworbenen Pfad sind immer P0.

## RC95 – Live-Capture und Performance (P0)

- [x] Kalte numerische Bitmap-Filter optimiert und bit-identisch validiert (100k/380k/1M synthetische Datensätze, sieben Messpaare; 1M Median 14,319 statt 365,965 ms). Nur Kernelmessung ohne UI.
- [x] Apply-Warteschlange, Grid-Rückkehr und Vordergrund-Frame-Opportunity im Performance Lab messbar; deterministische Tests, keine echte Paint-Messung.

- [ ] Reales tcpdump `-U` über SSH und WebSocket auf repräsentativem Windows-11-PC; ws:// (isoliertes LAN/Loopback) und WSS (vertrauenswürdiger TLS-Endpunkt). Lokalen Demo-Server nicht öffentlich exponieren.
- [ ] 50/100/250/1000 ms, leere und 100k/500k/1M-Paketbestände, niedrige Last, normaler Verkehr, Bursts; Filter vor und während Capture setzen, Apply/Reset, Auto-scroll, Pause/Resume, Stop, Limit, Verbindungsfehler. Große Bestände ggf. mit mehreren Captures und Offline-Import innerhalb der Grenzen prüfen.
- [ ] Messwerte: Browser receive→grid P50/P95/P99/max bzw. verfügbare Kennzahlen, Apply-Latenz, Backlog, Analyseverzug, Durchsatz, CPU/Heap/RSS und Rohdatenvergleich. Browser Paint separat messen; remote End-to-End nur mit synchronisierten Uhren/Referenz. Keine aus Capture-Zeitstempeln abgeleitete unsynchronisierte Latenz.
- [ ] Vorschlagsziele auf zuvor festgelegter Referenzhardware und Last: P95 <100 ms bei geringer Last (50-ms-Modus), <250 ms bei typischer Last; Default 100 ms separat vermessen. Das ist kein zugesagter Wert. Falls verfehlt: Ursachen und zulässige Grenzen dokumentieren, gravierende UI-Blockaden beheben.
- [ ] Kontrollierter Langzeitlauf (mind. 2 Stunden bei innerhalb der Capture-Grenzen bleibender Last; separater Hochlast-/Limit-Test). Kein stiller Verlust bereits akzeptierter vollständiger Records, keine Duplikate, keine unkontrollierte Heap-Zunahme bei festem Datenbestand; Capture-Wachstum und browserseitige Puffer separat ausweisen. Bei Limit klarer Stop und Byte-genauer Export des akzeptierten vollständigen Präfixes.
- [ ] Abgleich live vs. offline nach finalem Analysepass für dieselbe Aufzeichnung (Fields, Filter, Kommentare/Expert, Reassembly, Zeitwerte); adaptive Snapshots dürfen temporär unvollständig, aber nicht stillschweigend aktuell erscheinen.

## RC96 – Plugin-Matrix und Security (P0)

- [x] Veraltete Wasmoon-TCP-Aktivierungssperre korrigiert, tatsächliche eingebettete Runtime und Engine-Controller getestet.
- [x] Decoderänderungen während Live-Capture/Backlog verhindert, Namespace- und Persistenzlimits vereinheitlicht, neue Wasmoon-Quellen mit Trust-Abfrage.
- [x] Automatisierte Teilmatrix, einschließlich realer WASM-Ausführung im Node-Adapter, Expert/Comments und Reassembly. Siehe [PLUGIN-VALIDATION.md](PLUGIN-VALIDATION.md).

- [ ] Compiled Lua IR, Wasmoon Lua 5.4 und direkte Power-User-JS-Plugins mit mitgelieferten und repräsentativen älteren eigenen Dissectoren. UDP, TCP, IP-Fragmente; supported API-Parität einschließlich ProtoField.bytes, Field/FieldInfo, Uint64/Int64, Module/require, Desegmentierung und DissectorTable. Lua→JS Konverter nur im dokumentierten Umfang.
- [ ] Debugger: Breakpoints, Step, Watch, Call Stack, Memory/Hexview, Quellbezug und Logs je Level; tatsächlichen unterstützten Umfang je Engine testen. JS-Checkpoint-Debugger nicht als vollständigen JS-VM-Debugger bezeichnen.
- [ ] Expert Info & Packet Comments über physische Pakete und rekonstruierte Nachrichten, keine doppelten Einträge durch Debugger/Probe/Reindex; native/importierte/manuelle Kommentare erhalten; PCAPNG/CSV-Export prüfen.
- [ ] Fehlerfälle: kaputte oder riesige PCAP/PCAPNG/ZIP, abgeschnittene Protokolle, zyklische Module, Syntaxfehler, Plugins mit übermäßigem Ressourcenverbrauch und ungültige Filter. Fuzzing zeit- und speicherbegrenzt; keine Behauptung einer formalen Security-Zertifizierung.
- [ ] Trust-UI und Dokumentation: Lua/Wasmoon/JS nur aus vertrauenswürdiger Quelle; JS ist derzeit nicht sandboxed, beliebig hängende Skripte besitzen keinen sicheren Watchdog. OPC-UA-Passwortanzeige standardmäßig aus, nicht indexieren/loggen, unverschlüsseltes Material und Schlüssel vertraulich behandeln. WSS/HTTPS-Regeln und lokaler Wrapper dokumentieren; keine versteckte Telemetrie behaupten ohne Prüfung.
- [ ] Bekannte Einschränkungen: Wasmoon custom UDP application fragmentation, beliebig zustandsbehaftete Lua-Probe-Rollbacks, vollständige Wireshark-Lua-Parität und erweiterte Isolation nicht zusagen.

## RC97 – Release Engineering (P0)

- [ ] Eigentümer entscheidet Projektlizenz (MIT vorgeschlagen; Rechte/Arbeitgeberfreigabe, Drittkomponenten und Beispieldaten klären, Lizenztext und Copyright tatsächlich hinzufügen). Branding/Namens- und GitHub-Verfügbarkeit prüfen. Keine Veröffentlichung ohne Genehmigung.
- [ ] W2UI/Wasmoon/Lua/WASM exakte Versionsstände, Herkunft, Integrität und Lizenzhinweise verifizieren, `THIRD-PARTY.md` und `SECURITY.md` aktualisieren.
- [ ] Online-Single-file-HTML validieren; Offline-Single-file-HTML aus authentischen W2UI-Dateien erzeugen und offline testen. Aktueller Offline-Builder deaktiviert Wasmoon und entfernt eingebettete WASM/JS-Assets – klar kennzeichnen oder als separates späteres Feature beheben; nicht als volle Runtime-Parität bewerben.
- [ ] README auf Englisch, Quick Start, SSH/WebSocket/Tcpdump-Beispiel, Filter- und Highlight-Beispiele, Lua/Wasmoon/JS-API, Plugin-/PCAP-Demos, Debugger, Expert Info, Known Limitations, Troubleshooting und Screenshots. Keine vertraulichen Real-Life-PCAPs in öffentliche Fixtures übernehmen.
- [ ] Release-Notes, Changelog, reproduzierbare Build-Schritte, SHA256SUMS, standalone HTML, vollständiges ZIP-Kit und getrenntes Demo-Bundle; Integrität, Download auf Windows/Android und Launch aus ZIP-Extraktion prüfen.
- [ ] Gesamte CI auf finalem Commit erneut ausführen, Prüfergebnisse archivieren; GitHub-Release zunächst als Entwurf, anschließend nur nach Freigabe taggen und veröffentlichen (Public Preview, nicht stabile Vollversion).

## Go/No-Go

- Kein offener P0: Datenverlust, falsche Frames/Zeiten/Filter/Offsets, falsche Entschlüsselungsbehauptungen, Crash/Freeze im beworbenen Kernpfad, unkontrollierte Ressourcenfehler, unsichere Default-Einstellungen, fehlende Rechte oder fehlende reale Browserabnahme.
- Alle Tests des finalen Commits erfolgreich; Ausnahmen nur bei klar abgegrenztem, deaktiviertem oder experimentellem Feature und dokumentiertem Risiko.
- Mindestens ein realer TRDP-, OPC-UA- und TCP-Reassembly-Referenzlauf; andere beworbene Kernpfade mit reproduzierbaren Fixtures; Ergebnisse nachvollziehbar.
- UI, Plugins, Live-Export, Capture-Fidelity und Dokumentation auf getesteter Referenzumgebung abgenommen.
- Eigentümerfreigabe für Lizenz, Umfang und Veröffentlichung. Zieltermin verschieben statt P0 aus dem Plan zu streichen.

## Nach dem Release (bewusst verschoben)

| Vorschlag | Inhalt |
|---|---|
| v0.13.x | Fehlerkorrekturen, Benutzerfeedback, mehr echte PCAP-Korpora, UI-Polish, breitere Browserabdeckung |
| v0.14 | Vollständigere inkrementelle Reassembly/Transaktionen, Rolling Capture/Retention, erweiterte Live-Sicherheit und Plugin-Isolation; umfassendere Protokollkonformität (OPC UA Security, S7plus, TLS Cipher/KeyUpdate, HTTP/3 Dynamic QPACK/CID-Migration), nach Priorisierung |
| v0.15+ | Communication Unit Testing, Replay, Telegrammgenerator, CI/JUnit für Nutzerkommunikation, Protokoll-/Codegeneratoren; erst nach Stabilisierung der Analyse |

Versionszuordnung nach Release ist ein unverbindlicher Vorschlag. Der erste Release soll PacketExplorer als schnellen, gut dokumentierten industriellen Browser-Paketanalysator mit starken Plugin- und Debugging-Möglichkeiten zeigen, nicht als vollständigen Ersatz jedes Wireshark-Dissectors.

## Grundlage (RC90-Paket)

`RELEASE-CHECKLIST.md`, `RELEASE-AUDIT.md`, `RELEASE-GUIDE.md`, `PERFORMANCE.md`, `docs/qualification/history/TEST-REPORT.md`, `SECURITY.md`, `THIRD-PARTY.md`, `LICENSE-DECISION.md`, `tools/build_offline.py`, `.github/workflows/test.yml` und `.github/workflows/release-integration.yml`. Historische Checklisten wurden konsolidiert; erledigte Funktionen zählen nicht erneut als offene Implementierung, ihre reale Abnahme jedoch schon.

## RC97 – Real-Life UI feedback (P0)

Splitter, Shift/Ctrl selection, subtree copy, grouped array values and regex search implemented. Node regression and actual Chromium interaction are separate gates; public release still requires real browser report and independent real captures. Mobile browser use is a potential differentiator; exact device compatibility and mobile performance remain to be verified.


## RC98 – externe Windows-Chromium-Abnahme (P0)

RC96: 4/4 Setup-Schritte und 10/18 Browserskripte bestanden, 8 fehlgeschlagen. Ursache: fünf Testharness-Probleme (W2UI-Zellselektoren, Windows UTF-8), ein veralteter JavaScript-Tree-Test und zwei Fehlerbilder durch fehlende Portmetadaten bei Lua-TCP-Reassembly. RC98 korrigiert die Übergabe aus dem Column Store und erweitert die Integrationsregression. Die acht Fälle und der RC97-Detailtest sind erneut im realen Chromium auszuführen. Die Release-Freigabe bleibt offen.


## RC99 – Abschluss der gezielten Windows-Chromium-Korrekturen

RC98 Retest: 4/4 Setup, 8/9 Browsertests PASS. Die sieben weiteren RC96-Fehler sowie der neue Detail-UI-Test sind im realen Chromium bestanden. Einziger Fehler: horizontale Überbreite im mobilen Plugin-Dialog. RC99 begrenzt intrinsische Select-Breiten, Labels und Aktionen, ohne Inhalt abzuschneiden. Offene Gates: mobiler RC99-Test, kompletter 19-Tests-Standardlauf auf demselben Build, unabhängige Real-Life-PCAP-Abnahme, Veröffentlichungs- und Lizenzprüfung.
