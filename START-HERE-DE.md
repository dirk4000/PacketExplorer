# PacketExplorer v0.13.1 - Übergabe und Abnahme

Der exakte v0.13.1-Build ist qualifiziert. Die normale Chromium-Suite und die instrumentierte Coverage-Suite bestanden jeweils mit 101/101; der TShark-Referenzvergleich auf GitHub Actions bestand für alle sechs Captures.

- Live-Demo mit synthetischem PCAP: <https://dirk4000.github.io/PacketExplorer/>
- Direkt herunterladbare HTML-Datei: `dist/PacketExplorer-v0.13.1.html`; bytegleich mit `index.html`, W2UI wird über das gepinnte CDN geladen.
- Qualifikationsnachweise: `docs/qualification/v0.13.1/`; historische und v0.13.0-Nachweise bleiben dort ebenfalls abgelegt.
- Windows-Teststarter: `tests/Run-*.cmd`; Bash-Starter für Linux, macOS und WSL: `tests/run-*.sh`.
- Die gehostete Demo lädt ausschließlich den enthaltenen synthetischen Mitschnitt. Live-Erfassung erfordert weiterhin eine separat konfigurierte WebSocket-Quelle.

Siehe [Release-Checklist](RELEASE-CHECKLIST.md), [Release Notes](RELEASE-NOTES.md), [Pages-Dokumentation](docs/PUBLISHING.md) und [Qualifikationsindex](docs/qualification/README.md).
