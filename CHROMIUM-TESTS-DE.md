
## Cross-platform launchers

The Windows launchers live under `tests/` and run from the repository root. Bash equivalents are provided for Linux, macOS and WSL; they use a separate ignored `.venv` and keep reports under `reports/`.

| Windows | Bash |
| --- | --- |
| `tests/Run-Chromium-Tests.cmd --full --timeout 900` | `bash tests/run-chromium-tests.sh --full --timeout 900` |
| `tests/Run-Release-Qualification.cmd` | `bash tests/run-release-qualification.sh` |
| `tests/Run-Reference-Tests.cmd` | `bash tests/run-reference-tests.sh` |
| `tests/Run-Node-Coverage.cmd` | `bash tests/run-node-coverage.sh` |
| `tests/Run-Chromium-Mobile.cmd` | `bash tests/run-chromium-mobile.sh` |
| `tests/Run-Chromium-Retest.cmd` | `bash tests/run-chromium-retest.sh` |

Bash launchers require Python 3.10+ and Node.js 22/24/26 as applicable. Chromium and Python dependencies are installed into `.venv` by the Chromium/release launchers. TShark is required for the reference launcher. Set `PE_PYTHON` to select a Python executable.
# RC152 – gezielte Korrektur aus RC151 Windows-Berichten

`tests/Run-Chromium-Retest.cmd` prüft die beiden tatsächlich fehlgeschlagenen Browser-Tests: mobile-dialogs und reassembly-rc113. Anschließend erst bei Erfolg `tests/Run-Release-Qualification.cmd` ausführen. Die RC151-Referenztests und der 45-s-Soak waren grün, gelten aber nicht als Nachweis für einen anderen Build. Bitte ZIP-Berichte zurücksenden.

# RC139 – abschließende Qualifizierung

`tests/Run-Release-Qualification.cmd` startet vollständige normale Chromium-Regression (100 Läufe), danach nur bei Erfolg den separaten instrumentierten Coverage-Lauf. Der installierte tshark-Vergleich läuft zusätzlich. Voraussetzung: Python und Node.js 22/24; Wireshark/tshark für den Referenztest. Optional `--soak-seconds 900` für einen 15-Minuten-Live-Test je Browser-Lauf. Bitte die resultierende PacketExplorer-Release-Review-ZIP aus reports zurücksenden. Kein automatischer Upload.

# RC138 – letzter gezielter Nachtest

1. `tests/Run-Chromium-Retest.cmd` prüft nur Lua budget browser.
2. Wenn grün: `tests/Run-Chromium-Tests.cmd --full --timeout 900` für die vollständige Regression.
3. Separat: `tests/Run-Chromium-Tests.cmd --full --coverage --timeout 900` für die Chromium-Codeabdeckung (Node 22/24 erforderlich; Instrumentierung kann Laufzeiten beeinflussen).
4. `tests/Run-Reference-Tests.cmd` prüft sechs Captures mittels installiertem tshark.

Bitte ZIP-Report(s) zurücksenden.

# RC137 – gezielter Nachtest

`tests/Run-Chromium-Retest.cmd` prüft die neun fehlgeschlagenen RC136-Testläufe sowie den erweiterten echten W2UI-Byte-Markierungstest (10 Läufe). Danach `tests/Run-Chromium-Tests.cmd --full --timeout 900` für die vollständige Freigabe. Optional `--coverage` für Browser-Codeabdeckung; der Testlauf kann damit länger dauern.

# RC136 – Zeitlich echter Live-Soak

Standard: `tests/Run-Chromium-Tests.cmd --full --timeout 900` (100 Prüfkommandos inklusive 45-s-Soak). Separater 15-min-Test: `tests/Run-Chromium-Tests.cmd --test qa-live-soak-rc136 --soak-seconds 900 --timeout 1500`. Der Generator sendet 500 Frames/s über einen lokalen WebSocket (450.000 Frames in 15 Minuten), echte W2UI, Filter und originaler Byte-Export. Der Generator, Protokoll und Netzwerkpfad bleiben lokal; Echtbetrieb mit Hardware ist gesondert nötig. Browser-Coverage optional per `--coverage` separat.

# RC135 – Browser-Coverage (optional, separat von Performance-Tests)

Normaler vollständiger Durchlauf: `tests/Run-Chromium-Tests.cmd --full --timeout 600`. Für zusätzliche JavaScript-Coverage: `tests/Run-Chromium-Tests.cmd --full --coverage --timeout 900` (Node.js nötig). Die instrumentierte Variante kann Timing beeinflussen und ersetzt deshalb nicht den normalen Durchlauf. Der Report enthält kompakte Source-Coverage-Snapshots und bei vollständigem Durchlauf coverage.json/coverage.md. Kein Roh-Capture oder Skriptquelltext wird im Coverage-Report gespeichert. Coverage der Hauptseiten, keine Worker-/Popup-Coverage; fehlende Messungen werden nicht als PASS gewertet.

# RC134 – Erweiterte Gesamtprüfung

**Ein Durchlauf:** `tests/Run-Chromium-Tests.cmd --timeout 600` (36 Prüfkommandos). Enthält die RC133-Corpusprüfung, den neuen echten W2UI-Workflow und zusätzlich bereits vorhandene Tests für Header/Checksums, Live-Bedienung, Live-Ansichten und Workspace. Optional `--full` für sämtliche weiteren Browser-Workflows. Gezielte Tests sind nur für Debugging gedacht, nicht als Release-Nachweis.

# RC133 – systematische QA

Zunächst gezielt `tests/Run-Chromium-Tests.cmd --test qa-detail-corpus-rc133`. Lädt sämtliche 95 mitgelieferten Captures inklusive ZIP-Beispielen und Test-Fixtures in Batches. Prüft native und repräsentative rekonstruierte Details mit echter W2UI, einschließlich gefangener Detailfehler. Danach vollständige Quick-Suite (31 Prüfkommandos) für die Release-Freigabe.

# RC132 – TRDP im unteren linken Protocol-Fields-Bereich

Gezielter Test: `tests/Run-Chromium-Tests.cmd --test trdp-detail-rc132`. Originales TRDP Analysis Demo mit XML, echter W2UI-Paketklick, Protocol Fields mit/ohne SDU-Einzelzeilen und Reassembly-Referenzen sowie Detail-Suche. Danach komplette Quick-Suite (30 Tests).

# RC131 — Protocol Fields bei SDU-Zeilen

Gezielter Rücktest: `tests/Run-Chromium-Tests.cmd --test sdu-rc107`. Der Test prüft TRDP und UDP im Protokollbaum, wenn eine eigene SDU-Zeile ausgewählt wird, korrekte Bytepositionen und Ausschluss der Schwester-SDU. Danach die vollständige Quick-Suite ausführen. Für einen eigenen Capture: SDU-Zeilen einschalten, nach TRDP filtern und SDU-Zeile auswählen.

# v0.13.0 – finaler Build

RC130 ist laut Rückmeldung grün. Die Anwendung ist funktional unverändert; die Versionskennung wurde auf 0.13.0 gesetzt. Bitte die vollständige Quick-Suite ausführen: `tests/Run-Chromium-Tests.cmd`. Der neue Bericht muss zur finalen Build-ID und Prüfsumme passen.

# RC130 – Korrektur des RC128-Rücktests

Der RC128-Bericht enthielt 28/29 bestandene Tests. Der einzige Fehlschlag betraf eine veraltete Erwartung zur Wasmoon-Unterstützung von `dissect_tcp_pdus`. Der IR-Cache-Test wird nun unabhängig davon ausgeführt. Die separate Wasmoon-Regression bleibt im Standardumfang enthalten.

Zuerst gezielt:

```bat
tests/Run-Chromium-Tests.cmd --test chunked-engine
```

Danach die komplette Suite mit `tests/Run-Chromium-Tests.cmd`. Bitte ZIP-Bericht von RC130 zurückgeben; RC128 kann RC130 nicht qualifizieren.

# RC129 – Release-Qualifizierung

```bat
tests/Run-Chromium-Tests.cmd
```

Der Standard-Rücktest enthält 29 Chromium-Prüfungen (einschließlich der neuen Lua-Ergebnis-Cache-Prüfung); `--full` führt die erweiterte Suite aus. Bitte die erzeugte `PacketExplorer-Chromium-Report-*.zip` zurückgeben. RC129 erfasst nun außer dem SHA-256-Hash des HTML auch den Hash der Tests, Fixtures, Tools und Hilfsdateien. Ein Bericht zu einer anderen Version oder ein unvollständiger Testlauf kann damit nicht als vollständiger RC129-Prüfnachweis zählen. Der lokale Qualifikationsstatus und die ausstehende externe Freigabe werden getrennt ausgewiesen.

# RC128 – Lua-Ergebnis-Cache und Plugin-Diagnostik

```bat
tests/Run-Chromium-Tests.cmd --test chunked-engine --test js-dissectors --test row-type-rc116
```

Der Chunked-Telemetry-Browser-Test aktiviert die Option Cache Lua results (stateless) in Settings → Plugins → Lua runtime, ohne Lua-Quelltext zu ändern. Fünf vollständige TCP-PDUs müssen beim zweiten Live-Reindex aus dem Cache kommen; Ergebnisse und Gesamtbudget müssen exakt gleich bleiben. Node: `node tests/lua-replay-rc128.mjs` und `node tests/reconstructed-events-rc88.mjs`. Letzterer nutzt auch den tatsächlich eingebetteten Wasmoon/WebAssembly-Interpreter für den IP-Datagramm-Test. Browser-Praxistest weiterhin erforderlich.

# RC127 – PDU-/SDU-Filter und Navigation

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test frame-navigation-rc72
```

Der OPC-UA-Test erweitert die vorhandenen Zeilentyp- und NodeID/Value-Prüfungen: In Frame 4 enden zwei TCP-PDUs, nur einer enthält den Suchtext `99`. Der Filter `frame.virtual && tcp.reassembled.data contains "99"` muss exakt die drei passenden Wire-PDUs der Capture liefern, auch beim erneuten Filtern. Der Test prüft ebenfalls die gewöhnliche Ansicht ohne `frame.virtual` und den Sprung zum ausgeblendeten physischen Frame aus einem SDU-Treffer. Nach Rückkehr muss dieselbe SDU selektiert sein; der Filter bleibt unverändert.

Node: `node tests/row-navigation-rc127.mjs`.

# RC126 – Speicher und korrigierter Live-Test

```bat
tests/Run-Chromium-Tests.cmd --test tcp-replay-rc118 --test js-dissectors
```

Der RC125-Bericht enthielt 26/28 erfolgreiche Browser-Tests. Beide fehlgeschlagenen Varianten prüften ein nicht verifiziertes OPC-UA-Midstream-Telegramm als Transaktion. RC126 nutzt für diese Assertion eine native DNS-Anfrage mit verspäteter Antwort; TCP-Replay und Konfliktprüfung bleiben erhalten. Der JS-Browser-Test prüft zusätzlich das 10-MiB-Budget und Cache-Freigabe bei weiterhin geladenen 12 Paketen. Danach den vollständigen Runner ohne Argumente starten.

# RC125 – Live-Dauertest und Cache-Überlauf

```bat
tests/Run-Chromium-Tests.cmd --test tcp-replay-rc118 --test js-dissectors --test row-type-rc116
```

Der Runner enthält jetzt zusätzlich einen WebSocket-Test mit 64 Streams und nur 16 TCP-Cache-Einträgen. Unveränderte Einträge müssen auch beim überfüllten Cache wiederverwendet werden. Node-Langzeittest: `node tests/live-cache-soak-rc125.mjs`.

# RC124 – Optionale zustandslose JS-Dekoder

```bat
tests/Run-Chromium-Tests.cmd --test js-dissectors --test reconstructed-events-rc88 --test tcp-replay-rc118
```

Der JavaScript-Browser-Test lädt zwei TCP-Plugins mit `stateless: true` und prüft beim wiederholten Live-Reindex vier Cache-Treffer, unveränderte Ergebnisse und keine zusätzlichen Dekoder-Aufrufe. Node: `node tests/js-replay-rc124.mjs` und `node tests/reconstructed-events-rc88.mjs`.

# RC123 – Inkrementelle Transaktionsanalyse

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115 --test tcp-replay-rc118
```

Der vorhandene WebSocket-Replay-Test vergleicht die Transaktionen zusätzlich mit einer Vollberechnung und prüft die Wiederverwendung der unveränderten Flüsse nach Duplikat und Konflikt. Node: `node tests/transaction-replay-rc123.mjs`.

# RC122 – Native TCP-PDU-Replay

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115 --test tcp-replay-rc118
```

Der vorhandene WebSocket-Replay-Test prüft zusätzlich mindestens 63 native PDU-Cache-Treffer bei 64 Streams nach Duplikat und Konflikt. Node: `node tests/native-pdu-replay-rc122.mjs`.

# RC121 – OPC UA Service-Decode-Replay

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115 --test tcp-replay-rc118
```

Der TCP-Live-Test überprüft nun zusätzlich den OPC-UA-Service-Cache: 64 Streams mit je vier identischen Service-Bodies dürfen nur vier native Service-Decodes benötigen. Bei Duplikat und Konflikt bleiben Frame-Zuordnung und Nachrichtenanzahl korrekt. Node: `node tests/ua-service-replay-rc121.mjs`.

# RC120 – Inkrementeller Transport-Index

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115 --test tcp-replay-rc118
```

Der vorhandene TCP-Replay-Browser-Test prüft zusätzlich den Transport-Index: Nach dem initialen Aufbau dürfen bei einem einzelnen neuen Segment höchstens ein neuer Frame und keine alten Frames neu indexiert werden. IP-Fragment-Test bleibt erhalten. Lokal: `node tests/transport-append-rc120.mjs`.

# RC119 – OPC-UA-PDU/SDU-Korrektur

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115 --test tcp-replay-rc118
```

Der RC116-Report lieferte 25/26 bestandene Tests. Der Row-Type-Test erwartete 11 statt 15 virtuellen Zeilen. RC119 korrigiert die Erwartung (4 TCP-Wire-PDUs, 4 OPC-UA-Service-PDUs, 7 SDUs) und prüft, dass TCP-Wire-PDUs keine NodeID/Variant-Daten vom Abschlussframe übernehmen. RC117-Sichtbarkeitskorrektur und RC118-Replay bleiben enthalten.

# RC118 – TCP Live-Replay

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115 --test tcp-replay-rc118
```

Der neue reale WebSocket/W2UI-Test nutzt 64 unabhängige OPC-UA-TCP-Verbindungen. Ein Duplikat darf die Nachrichtenzahl nicht verändern; ein widersprüchliches überlappendes Segment muss nur den betroffenen Stream invalidieren. Unveränderte Richtungen müssen Cache-Hits liefern. Der Cache bleibt innerhalb des Budgets. Browser-Binärdatei lokal nicht verfügbar; externer Lauf erforderlich.

# RC117 – Pseudo-Frame-Filter und Sichtbarkeit

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115
```

Der aktualisierte row-type-Test überprüft alle Kombinationen der PDU-/SDU-Sichtbarkeit, SDU-NodeID/Value und das Umschalten der PDU-Zeilen über die Toolbar bei aktivem Filter. RC115-Live-Test bleibt enthalten.

# RC116 – Pseudo-Frame-Filter

Gezielter Test inklusive RC115:

```bat
tests/Run-Chromium-Tests.cmd --test row-type-rc116 --test ip-live-rc115
```

Der neue Test überprüft PDU/SDU/physische Zeilen, gemischte Bedingungen, OPC-UA-Byte-Suche, die Spaltenwerte sowie die Rückkehr zur konfigurierten Standardansicht. Die lokale Browser-Binärdatei fehlt; externer Chromium-Test erforderlich.

# RC115 – Live-Reassembly-Performance

Gezielter Retest inklusive RC114-Korrekturen und RC115-Live-Benchmark:

```bat
tests/Run-Chromium-Tests.cmd --test w2ui-real --test reassembly-rc112 --test reassembly-rc113 --test ip-live-rc115
```

Der neue reale WebSocket/W2UI-Test liefert 4.096 vollständige Datagramme und ein unvollständiges Datagramm. Nach einem verspäteten Fragment müssen 4.097 Gruppen vollständig sein. Nur zwei Fragmente dürfen erneut analysiert werden; 4.096 Gruppen bleiben erhalten. Cache-Grenze und Treffer werden geprüft. Import-/Unified-Zeiten werden protokolliert, aber nicht mit maschinenabhängigen Schwellen bewertet.

Node-Messungen:

```bat
node tests/ip-live-rc115.mjs 10000
node tests/tcp-ack-rc115.mjs
node tests/live-stability-rc89.mjs 1000000
```

Lokale Node-Regression grün; Chromium-Binärdatei lokal nicht verfügbar. Bitte den neuen gezielten Report senden.

# RC114 – Externer RC113-Report: gezielter Retest

RC113: 23/25 Browsertests sowie 4/4 Setup-Schritte bestanden; HTML-Hash verifiziert. Der neue Live-Reassembly-Test war grün. Zwei Fehler bleiben abzunehmen: falsche IPv6-Testannahme und Filter-Fokus nach Schließen des Stream-Dialogs. Der IPv6-Body liegt wegen des Extension-Headers tatsächlich nur in einem Originalfragment; die neuen Assertions prüfen den exakten Offset und die Länge.

```bat
tests/Run-Chromium-Tests.cmd --test w2ui-real --test reassembly-rc112
```

Das führt drei Testbefehle aus (localhost, file, kombinierte IPv4/IPv6-Reassembly). Anschließend bitte den neuen ZIP-Report senden. Der Fokus-Fix ist lokal über einen DOM-Adapter geprüft, aber der reale Chromium-Fokuswechsel muss noch verifiziert werden. Keine Performance-Änderung in RC114.

# RC113 – Live-Reassembly, verspätete Fragmente und Retransmissions

Gezielter Live-Test (echter WebSocket und W2UI):

```bat
tests/Run-Chromium-Tests.cmd --test reassembly-rc113
```

Der Server liefert die deterministische PCAP in fünf Sendephasen: zunächst 4, dann 7, 8, 10 und 11 Frames. Erwartet: 1, 3, 4, 4 und 0 OPC-UA-Nachrichten. Eine ausgewählte unveränderte Nachricht bleibt beim Umnummerieren ausgewählt. Die letzte widersprüchliche TCP-Retransmission invalidiert die PDUs und SDUs, und die vorher passende kombinierte Node-ID/Value/Port-Abfrage liefert keinen Treffer mehr.

Node-Test einschließlich zusätzlicher Prüfung der getrennten PCAPNG-Interfaces und Capture-Dateien:

```bat
node tests/reassembly-rc113.mjs
```

Testdateien: `tests/fixtures/rc113/late-reassembly.pcap`, `isolated-interfaces.pcapng` und `expected.json`; Generator: `python tests/generate_reassembly_rc113.py`.

Der Live-Modus zeigt bei adaptiver Verzögerung explizit den letzten analysierten Snapshot und die Anzahl noch nicht analysierter Pakete. Die aktuelle globale Neuberechnung bleibt bewusst erhalten; Optimierung folgt nach der Korrektheitsabnahme. Chromium lokal nicht ausführbar, daher Browser-Test noch offen.

# RC112 – Kombinierte Reassembly

Gezielter Chromium-Test (echtes W2UI):

```bat
tests/Run-Chromium-Tests.cmd --test reassembly-rc112
```

Der neue Test lädt beide VLAN-getaggten Captures unter `tests/fixtures/rc112/` (IPv4/IPv6 mit jeweils neun Frames). Vier OPC-UA-PDUs und vier Nachrichten pro Datei; nur die zweite Nachricht erfüllt die kombinierte Bedingung:

```text
tcp.dstport == 4840 && opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03")
```

Im SDU-Modus: Frame 7, genau eine passende virtuelle SDU. Der zweite Test prüft `opcua.value.bytes contains 0x3032`. In Unified Reassembly können die physischen Ursprungsbereiche kontrolliert werden: `id` = Frame, `off` = Nachrichtenoﬀset, `packetOff` = Offset vom Anfang des Originalframes, `len` = Anzahl Bytes. Die Liste `frames` zeigt alle für die Rekonstruktion verwendeten Frames, nicht nur die Lieferanten einzelner Bytebereiche.

Automatischer Node-Test: `node tests/reassembly-rc112.mjs`; Generator: `python tests/generate_reassembly_rc112.py`. Chromium-Test vorbereitet, lokal mangels lauffähiger Chromium-Binärdatei nicht ausgeführt.

# RC111 – Reassembly-Qualität

Automatischer neuer Referenztest (Node.js, ohne Browser):

```bat
node tests/reassembly-rc111.mjs
```

Die Test-PCAP liegt unter `tests/fixtures/reassembly-rc111.pcap`; das Skript `tests/generate_reassembly_rc111.py` erzeugt diese deterministisch samt JSON-Orakel. Manuelle Browser-Prüfung: PCAP öffnen; TCP-Stream mit Quellport 40002 in Statistics / Conversations wählen und Follow Stream öffnen. Erwartet: `CONFLICTING OVERLAP`, bei Binärexport Sicherheitsabfrage und in der PDU-Analyse 0 Nachrichten mit Konflikthinweis. Quellport 40001 hat eine Lücke von einem Byte. Quellport 40000 hat reguläre, identische Überlappungen (kein Konflikt); der Node-Test prüft drei PDUs mit 8-Byte-Fixed-Framing. Der IP-Fragmenttest überprüft die getrennten IPv4-/IPv6-Gruppen.

Bestehende Browser-Regression:

```bat
tests/Run-Chromium-Tests.cmd --test opcua-sdu --test sdu-rc107 --test detail-ui
```

Für die zusätzlichen Reassembly-Browser-Tests:

```bat
tests/Run-Chromium-Tests.cmd --full --test media-reassembly --test ip-udp-message
```

RC111 wurde lokal auf Node-Ebene geprüft, nicht in einem lauffähigen Chromium.

# RC110 – Detailbaum Scroll-Anker

RC109: Lua-SDU- und OPC-UA-Retest 2/2 bestanden; SDU-Performance-Test mit
100.000 und 300.000 Frames bestanden. Standardtest 22/23 bestanden; nur der
Scroll-Anker beim Auf-/Zuklappen des Detailbaums schlug fehl.

```bat
tests/Run-Chromium-Tests.cmd --test detail-ui
```

Der Test prüft den Anker unmittelbar und nach dem verzögerten W2UI-Fokus.
Bitte den Report senden. Die große SDU-Performance-Abnahme ist erfolgt;
sie muss für diese kleine UI-Korrektur nicht zwingend wiederholt werden.

# RC109 – Gezielter Lua-SDU-Retest

RC108: 22/23 Standardtests und 4/4 Setup-Schritte bestanden. Einziger Fehler:
Legacy-Filter im SDU-Plugin-Test. Die Lua-IR-Indexierung speicherte nur den
letzten Wert eines wiederholt geschriebenen Feldes. RC109 erhält alle
Vorkommen in markierten Lua-SDU-Plugins; unmarkierte bleiben unverändert.

```bat
tests/Run-Chromium-Tests.cmd --test sdu-rc107 --test opcua-sdu
```

Der optionale große SDU-Lasttest wurde im übermittelten Report nicht ausgeführt:

```bat
tests/Run-Chromium-Tests.cmd --test sdu-performance-rc108 --timeout 1200
```

# RC108 – SDU-Performance

Gezielter Lasttest mit echten W2UI-Ansichten und synthetischen 100.000 und 300.000 Frames:

```bat
tests/Run-Chromium-Tests.cmd --test sdu-performance-rc108 --timeout 1200
```

Der Lasttest prüft Import, normalen Filter, ersten SDU-Filter, wiederholte
SDU-Abfrage (Ergebnis-Bitmap), Legacy-Modus und virtuelle SDU-Zeilen. Er
protokolliert Chromium-Heap nach GC, Filter-/Grid-Zeiten, Indexdaten und
Cache-Statistik. Die PCAPs werden lokal erzeugt. Bitte die Report-ZIP senden.
Für die funktionale Regression: `tests/Run-Chromium-Tests.cmd --test sdu-rc107 --test opcua-sdu`.
Der Lasttest ist nicht Teil des 23 Tests umfassenden Standardlaufs; er ist
über --test oder --full abrufbar. RC107-Tests laut Anwender grün.

# RC107 – Generische SDUs

Gezielter Testlauf (Windows, nach Entpacken):

```bat
tests/Run-Chromium-Tests.cmd --test sdu-rc107 --test opcua-sdu
```

Der vollständige Standardlauf enthält 23 Testaufrufe. Der neue Test lädt die
beiden Beispiel-Dissektoren sowie die vier Testframes, prüft korrelierte
Treffer, Legacy-Modus, virtuelle Zeilen und die Byte-Markierung.
RC106-Clipboard-Retest laut Anwender erfolgreich.

# RC106 – Clipboard-Fokus

RC105: 21/22 Tests bestanden, einschließlich SDU und Filterentwurf. Nur Ctrl+C im Detailbaum fehlgeschlagen.

```bat
tests/Run-Chromium-Tests.cmd --test detail-ui
```

Der überarbeitete Test prüft vollständige Werte mit Ctrl+C und Copy-Schaltfläche und stellt sicher, dass ein reguläres Eingabefeld weiterhin normal kopiert. Bei Fehler protokolliert er Fokus, Zeilenauswahl und Clipboard-Text bzw. Textlänge. Bitte Report-ZIP senden.

# RC105 – SDU-Filter und Regressionen aus RC104

Gezielter Testlauf (Windows):

```bat
tests/Run-Chromium-Tests.cmd --test w2ui-real --test detail-ui --test opcua-sdu
```

Der vollständige Standardlauf enthält jetzt 22 Tests. Die SDU-Fixture prüft getrennte NodeID/Value-Treffer, richtige Treffer, zwei Nachrichten im selben TCP-Frame, Rohbytes, NOT sowie virtuelle Zeilen und den Legacy-Modus. Der Detailtest prüft tatsächliches Ctrl+C statt eines parameterlosen W2UI-Copy-Aufrufs. Bitte Report-ZIP senden.

# RC104 – Lua-Globals / Plugin-Editor

Der Plugin-Editor-Test prüft jetzt zusätzlich, dass eine fehlende `local`-Deklaration als Warning mit Zeilensprung erscheint und Apply nicht blockiert. Die vier RC102-Retests weiterhin ausführen:

```bat
tests/Run-Chromium-Tests.cmd --test lua-watch --test opcua-password --test detail-ui --test plugin-editor
```

# RC103 – gezielte Chromium-Abnahme

RC102: 17/21 Tests bestanden. Bitte die vier fehlgeschlagenen Fälle erneut ausführen:

```bat
tests/Run-Chromium-Tests.cmd --test lua-watch --test opcua-password --test detail-ui --test plugin-editor
```

Der Detailtest prüft jetzt zusätzlich das vollständige W2UI-Datenmodell, den nativen Grid-Copy-Pfad und Ctrl+C (1000 Elemente bzw. 1000 Byte). Die Scroll- und Markierungsprüfungen bleiben erhalten. Bitte die neue Report-ZIP senden.

# PacketExplorer RC102 – Chromium-Abnahme

Für den neuen Plugin-Editor und die Runtime-Vertrauensoptionen bitte zunächst:

```bat
tests/Run-Chromium-Tests.cmd --test plugin-editor --test mobile-dialogs
```

Der neue Test prüft den Editor, Fehlersprung, Apply, JavaScript-Syntax ohne Ausführung und dauerhafte unabhängige Security-Einstellungen. Bitte die erzeugte Report-ZIP zurückschicken. Für die vollständige RC102-Abnahme alle 21 Standardtests ausführen. Die folgenden Hinweise zu RC101 gelten weiterhin für die OPC-UA-Abnahme.

# PacketExplorer RC101 – Chromium-Abnahme (Windows 10/11)

## Schnellstart

1. ZIP vollständig in einen normalen Ordner entpacken (nicht aus dem Explorer-ZIP starten).
2. Python 3.10+ muss installiert und über `py -3` oder `python` erreichbar sein.
3. `tests/Run-Chromium-Tests.cmd` doppelklicken. Das Skript erstellt eine lokale Python-Umgebung, installiert die Testabhängigkeiten und lädt die von Playwright verwaltete Chromium-Version. Vorhandenes Chrome/Edge wird nicht geändert. Internetzugriff ist für Installation und W2UI nötig; kein Administrator erforderlich.
4. Warten, bis die Zusammenfassung erscheint. Auch fehlgeschlagene Tests werden gesammelt. Im Unterordner `reports` liegt anschließend `PacketExplorer-Chromium-Report-YYYYMMDD-HHMMSS.zip`. Bitte diese ZIP zurückschicken, nicht die PCAPs oder persönlichen Browserdaten.

Der Standardlauf enthält 20 Testaufrufe: echte W2UI-Ansichten unter HTTP und file://, Desktop-/Mobile-Dialoge, Lua Watch, Wasmoon TCP/Module, JavaScript, Expert Info/Packet Comments, OPC UA Passwortoption, Frame-Navigation, Live-WebSocket und Performance. Einige der älteren Browser-Tests verwenden bewusst ein W2UI-Testdouble; die Tests mit tatsächlichem W2UI sind entsprechend beschriftet. Der neue Test filtert 100.000 synthetische Frames mit echter W2UI und protokolliert die Queue-, Grid- und Frame-Opportunity-Zeiten. Das ist keine physische Paint-Messung, sondern ein browserseitiger Vergleich; keine pauschalen Latenzgrenzen.

## RC101: fokussierte OPC-UA- und Detailansicht-Abnahme

RC100 wurde laut Anwender vollständig grün getestet, trotzdem trat bei realen OPC-UA-Aufzeichnungen ein Fehler in der Byte-Markierung und im Scroll-Verhalten auf. RC101 enthält einen neuen Test-PCAP mit einer 1000-Byte-Variant über drei TCP-Frames und zwei UA-Chunks, sowie eine zweite Nachricht mit einem bewusst nur im Header enthaltenen Suchmuster.

Für die gezielte Prüfung:

    tests/Run-Chromium-Tests.cmd --test detail-ui --test filter-rc17

Danach den Report zurückschicken. Für die komplette erneute Release-Abnahme auf RC101 alle 20 Standardaufrufe starten. Lokale Plattform: Chromium-Launcher vorhanden, ausführbare Chromium-Datei fehlt; daher keine lokalen realen Browser-PASS-Behauptungen.

## Gezielte Wiederholung nach RC96

**tests/Run-Chromium-Retest.cmd** startet die acht tatsächlich fehlgeschlagenen RC96-Tests (zwei W2UI-Origins, Analysis Dialogs, Mobile, Lua Watch, Wasmoon TCP, Reconstructed Events, JS Tree) sowie den neuen RC97-Detailansichtstest. Auch dieser Lauf erzeugt eine Report-ZIP. Die zehn bereits bestandenen Tests bleiben im normalen Standardlauf erhalten.

## Optional

Im entpackten Verzeichnis eine Eingabeaufforderung öffnen:

    tests/Run-Chromium-Tests.cmd --full

Die erweiterte Liste enthält bis zu 81 Browser-Testaufrufe (kann wesentlich länger dauern). Für schwächere Rechner lässt sich der Timeout erhöhen:

    tests/Run-Chromium-Tests.cmd --full --timeout 900

Nur TCP-Desegmentierung und Wasmoon-Module:

    tests/Run-Chromium-Tests.cmd --test wasmoon-desegment --test wasmoon-modules

Bei bereits installierten Abhängigkeiten ohne erneute Installation:

    .chromium-venv\Scripts\python.exe tools\chromium_test_runner.py --test w2ui-real

Auch auf Linux kann der Python-Runner nach Installation der Voraussetzungen direkt genutzt werden. Das Windows-Startskript wurde nicht auf Windows ausgeführt. Er nutzt die in den vorhandenen Testskripten vorgesehenen Chromium-Startparameter; alle Browser laufen in temporären Playwright-Profilen, ohne Zugriff auf das normale Nutzerprofil. Für lokale W2UI-Tests werden die beiden gepinnten CDN-Dateien W2UI 2.0.0 über HTTPS geladen, Größe und JS-Header geprüft und SHA-256 im Log erfasst. Alternativ authentische lokale Dateien mit `--assets C:\Pfad\zu\w2ui` angeben. Die Versions-/Header-Prüfung ist keine unabhängige Herkunftszertifizierung.

Falls die Installation, der Chromium-Start oder ein CDN-Zugriff scheitert, bitte den Report trotzdem zurückschicken. Der Report enthält Betriebssystem, Python/Chromium-Version (bei erfolgreichem Start), Testausgaben, Zeitmessungen, Status und RC101-HTML-Prüfsumme. Logs können lokale Dateipfade enthalten: vor Weitergabe kurz prüfen. Nur die mitgelieferten synthetischen Testaufzeichnungen werden verarbeitet; es erfolgt kein automatischer Upload. Keine vertraulichen Real-Life-PCAPs in dieses Testpaket legen.

RC97 enthält zusätzlich den Test detail-ui-rc97-browser.py für Shift-Auswahl, Copy, Regex, vollständige Byte-Markierung und den Splitter. Chromium fehlt in der lokalen Ausführungsumgebung; deshalb sind die tatsächlichen Browserergebnisse noch offen. Der Runner wurde lokal für PASS/FAIL/TIMEOUT und Report-Erzeugung bei fehlgeschlagenem Chromium-Start geprüft.
