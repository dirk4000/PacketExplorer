# RC150 — Mobile network topology

On each mobile opening of Network topology, the detail panel is hidden and the graph or table uses the available space. Desktop starts with details open. Select an endpoint or link and use the Details icon to show or hide its facts, without changing selected traffic. Toolbar actions have accessible English labels.

The graph adapts to mobile portrait or landscape dimensions. Packet counts are exact directed-edge totals from the existing capture model; opposite directions retain their own paths and labels. Position labels near arrowheads while minimizing overlap with nodes and other labels. Dense graphs can still overlap; graph limits and complete inventory / communication-link tables remain unchanged. SVG export adopts the viewBox of the graph; underlying packet model and CSV export are unchanged.

Local regression uses topology-demo.pcap (11 directed links) and the actual SVG rendering routines to validate all exact counts, reciprocal-label positions, selection, self-loop geometry, detail visibility and viewports. Chromium mobile acceptance adds real fixture loading, detail toggle, graph height, label count, orientation and desktop default. Actual device and external Chromium acceptance remain to be verified separately.
