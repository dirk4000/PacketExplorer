# PacketExplorer v0.13.0 – GitHub-Übergabe (privates Staging)

1. ZIP entpacken und `index.html` öffnen. Demo: `examples/topology-demo.pcap`.
2. v0.13.0 ist für den exakten Build lokal und extern automatisiert qualifiziert: 165/165 lokale, 100/100 normale, 100/100 instrumentierte Chromium-Tests und sechs Referenz-Captures. Die Nachweise stehen in QUALIFICATION-v0.13.0.json und RELEASE-REVIEW-v0.13.0.json. Kein erneuter lokaler Windows-Komplettlauf nötig, sofern Anwendung und Test-Suite unverändert bleiben.
3. Ein **privates** GitHub-Repository anlegen und den entpackten Quellbaum einchecken. Keine persönlichen PCAPs, Schlüssel, lokalen Reports oder Zugangsdaten hinzufügen.
4. Normale Tests, **Real dependency release gates (manual)**, **Documentation review artifact (manual)** und den Referenztest in GitHub Actions ausführen. Die Workflows veröffentlichen nichts automatisch.
5. Echte W2UI-Screenshots, Ressourcenverhalten und Live/WSS pruefen. Die Debian-13-Quelle unter WSL2 hat live Ã¼ber `tcpdump -i lo` aufgezeichnet und an PacketExplorer gestreamt; der Eigentuemer akzeptiert dies als ausreichende Abnahme. Ein physischer Adapter oder ein Industrie-Geraet ist fÃ¼r diese Preview nicht erforderlich.
6. MIT-Lizenz und Drittanbieter-Nachweise sind dokumentiert. Vor Veroeffentlichung bleibt die RechteprÃ¼fung fÃ¼r gebÃ¼ndelte Fixtures und Protokoll-/Spezifikationsmaterial durch den Eigentuemer. Aktueller Stand im [Release-Checklist](RELEASE-CHECKLIST.md).
7. Erst nach Freigabe den Tag `v0.13.0` erstellen; Release als Development Preview veröffentlichen. [Release Notes](RELEASE-NOTES.md), [Pages-Anleitung](docs/PUBLISHING.md).

Das ZIP enthält keine privaten Roh-Testberichte. Keine öffentliche Veröffentlichung erfolgt.
