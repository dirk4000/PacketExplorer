# PacketExplorer v0.13.1 - Übergabe und Abnahme

v0.13.1 ist ein Release-Follow-up für Distribution und Dokumentation. Exakte normale Chromium- und Coverage-Suiten sind lokal bestanden; der TShark-Referenzgate ist mit der installierten Version 5.0.1 unvollständig und wird in GitHub Actions erneut geprüft.

- Direkter HTML-Download: `dist/PacketExplorer-v0.13.1.html`. Er ist bytegleich mit `index.html` und lädt W2UI über das gepinnte CDN.
- Browserdemo: GitHub Pages stellt den Analyzer mit einem automatisch geladenen synthetischen PCAP bereit. Das ist eine interaktive Analyse-Demo, keine serverseitige oder automatische Live-Erfassung.
- Nachweise liegen gebündelt unter `docs/qualification/`. Windows-Starter (`tests/Run-*.cmd`) und Bash-Starter (`tests/run-*.sh`) liegen unter `tests/`.
- Vor Release: TShark-Referenzgate, Pages-Build/Deployment und sauberes Releasepaket verifizieren.
- v0.13.0 bleibt als bereits veröffentlichter Development Preview mit eigenem Tag und Release bestehen.

Siehe [Release-Checklist](RELEASE-CHECKLIST.md), [Release Notes](RELEASE-NOTES.md), [Pages-Dokumentation](docs/PUBLISHING.md) und [Qualifikationsindex](docs/qualification/README.md).
