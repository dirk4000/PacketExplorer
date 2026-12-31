// Self-contained help; no network dependency. All examples use the actual filter engine.
const helpTopics = [
  {
    id: "start",
    title: "Getting started",
    keywords: "open pcap pcapng demo zip import toolbar workspace filter grid",
    html: '<h2>Getting started</h2><p>PacketExplorer is a browser-based packet analyzer for local PCAP and PCAPNG captures. The main toolbar is intentionally small; analysis tools are grouped into menus.</p><figure class="helpFigure"><svg viewBox="0 0 620 110" role="img" aria-label="Typical capture workflow. The original frames are preserved." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><rect x="10" y="40" width="141" height="42" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="80.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Open capture</text><rect x="163" y="40" width="141" height="42" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="233.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Apply filter</text><rect x="316" y="40" width="141" height="42" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="386.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Inspect fields</text><rect x="469" y="40" width="141" height="42" rx="5" fill="#f4e8d0" stroke="#8fb5df"/><text x="539.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Analyze / export</text><path d="M151 61 L163 61" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M304 61 L316 61" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M457 61 L469 61" stroke="#6b8095" stroke-width="1.7" fill="none"/></svg><figcaption>Typical capture workflow. The original frames are preserved.</figcaption></figure><ol><li><b>Open</b> a capture, or drop it onto the application to replace loaded captures. Use File \u2192 Append to add capture files to the current session. Open files also accepts PacketExplorer ZIP bundles, plugins and protocol definitions. Open and Append capture files normally show Time Explorer for time/model filtering; File → Open without preview or Append without preview skip that scan and load all original packets. Bundle and workspace ZIP files always use their own import confirmation.</li><li>Enter a display filter and press Enter or Apply. Select a frame to inspect its fields and bytes.</li><li>Use <b>Analyze</b> for network statistics, reassembly, transactions, TCP performance and TRDP analysis. Use <b>Signals</b> for graphs and triggers.</li><li>Use <b>Settings</b> to configure views, plugins, columns, virtual fields and performance. Settings and Help both have a search box.</li></ol><h3>Keyboard and mouse</h3><table><tr><th>Action</th><th>Shortcut</th></tr><tr><td>Open help</td><td>F1 (where the browser permits it)</td></tr><tr><td>Field suggestions</td><td>Up / Down, Tab, Enter</td></tr><tr><td>Close modal</td><td>Esc or Close</td></tr><tr><td>Inspect a field</td><td>Click to highlight bytes, double-click to filter; right-click for more actions</td></tr></table><p class="helpNote">Captures are processed locally. W2UI and optional Wasmoon Lua runtime may load from a CDN. No capture is uploaded by these tools.</p><p>In Protocol fields, select a field and click the copy icon or press Ctrl+C (Cmd+C on macOS). Right-click for Copy key, Copy value or Copy key = value. Setting or clearing the time reference retains the committed filter and scroll position.</p>',
  },
  {
    id: "filters",
    title: "Display filters",
    keywords:
      "syntax boolean operators match regex contains ip udp tcp comid missing named base displayed",
    html: '<h2>Display filters</h2><p>Filter expressions select original frames. The profile base filter is combined with your additional filter using AND. Reset clears only the additional filter.</p><div class="helpExample"><div><code>trdp.comid == 1001</code><p>Show PD or MD frames with the specified ComID.</p></div><button data-help-filter="trdp.comid == 1001">Apply filter</button></div><div class="helpExample"><div><code>ip.addr == 192.168.1.10 &amp;&amp; udp.port == 17224</code><p>Match either IP address and either UDP port.</p></div><button data-help-filter="ip.addr == 192.168.1.10 &amp;&amp; udp.port == 17224">Apply filter</button></div><div class="helpExample"><div><code>(tcp.srcport == 443 || tcp.dstport == 443) &amp;&amp; !ipv6</code><p>Combine conditions with parentheses and negation.</p></div><button data-help-filter="(tcp.srcport == 443 || tcp.dstport == 443) &amp;&amp; !ipv6">Apply filter</button></div><div class="helpExample"><div><code>frame.file contains &quot;test&quot;</code><p>Match capture names containing a substring.</p></div><button data-help-filter="frame.file contains &quot;test&quot;">Apply filter</button></div><div class="helpExample"><div><code>frame.number &gt;= 10</code><p>Compare numeric fields.</p></div><button data-help-filter="frame.number &gt;= 10">Apply filter</button></div><div class="helpExample"><div><code>ip.src matches &quot;^10\\.&quot;</code><p>Match an IP prefix using a regular expression.</p></div><button data-help-filter="ip.src matches &quot;^10\\.&quot;">Apply filter</button></div><h3>Operators</h3><table><tr><th>Syntax</th><th>Meaning</th></tr><tr><td><code>== != &lt; &lt;= &gt; &gt;=</code></td><td>Comparison</td></tr><tr><td><code>&amp;&amp; || !</code></td><td>AND, OR, NOT (also and/or/not)</td></tr><tr><td><code>contains matches</code></td><td>Substring / JavaScript regular expression</td></tr><tr><td><code>udp</code></td><td>Field presence</td></tr></table><p>Missing fields do not satisfy comparisons. Multi-valued fields can match individual elements. Quote strings containing whitespace. PacketExplorer uses its own expression grammar rather than the complete Wireshark language.</p><h3>Named filters</h3><p>Create a reusable ID in Settings \u2192 Named Filters. For example, a rule named <code>trdp</code> can be referenced as <code>filter.id.trdp</code>. Autocomplete lists registered fields and named filters.</p>',
  },
  {
    id: "views",
    title: "Views, columns & colors",
    keywords: "profile base filter named filter grid settings pagination color highlight",
    html: '<h2>Views, columns &amp; colors</h2><p>A view combines a permanent base filter, an additional filter, columns, color rules and signal configuration. Switch views without rebuilding your configuration.</p><ol><li>Open Settings \u2192 Profiles and select or create a view.</li><li>Set a base filter, e.g. <code>udp</code>. It remains active when the filter bar is cleared.</li><li>In Columns, add a field or reorder the header preview. Width 0 means automatic width.</li><li>In Colors, create ordered rules. The first enabled matching rule wins.</li></ol><div class="helpExample"><div><code>trdp.analysis.gap_unresolved &gt; 0</code><p>Example condition for a loss-candidate view or a color rule.</p></div><button data-help-filter="trdp.analysis.gap_unresolved &gt; 0">Apply filter</button></div><p class="helpNote">A restrictive base filter can hide results from analysis dialogs. Switch to Default or modify the base filter to see all matching frames. Optional pagination is under Settings \u2192 General.</p>',
  },
  {
    id: "virtual",
    title: "Virtual fields & timing",
    keywords:
      "delta displayed time cycle jitter previous moving avg rate expressions units field virtual",
    html: '<h2>Virtual fields &amp; timing</h2><p>Virtual fields are expressions calculated from decoded fields. Create them in Settings \u2192 Virtual Fields. IDs are exposed as <code>virtual.&lt;id&gt;</code>.</p><figure class="helpFigure"><svg viewBox="0 0 620 145" role="img" aria-label="A forward sequence gap and a 20 ms observed interval at a nominal cycle of 10 ms." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><path d="M45 35 L45 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="45" y="130" fill="#40576f" text-anchor="middle" font-size="12">0 ms</text><path d="M170 35 L170 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="170" y="130" fill="#40576f" text-anchor="middle" font-size="12">10 ms</text><path d="M295 35 L295 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="295" y="130" fill="#40576f" text-anchor="middle" font-size="12">20 ms</text><path d="M420 35 L420 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="420" y="130" fill="#40576f" text-anchor="middle" font-size="12">30 ms</text><path d="M545 35 L545 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="545" y="130" fill="#40576f" text-anchor="middle" font-size="12">40 ms</text><path d="M45 90 L545 90" stroke="#6b8095" stroke-width="1.7" fill="none"/><rect x="33" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="45.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="45" y="43" fill="#40576f" text-anchor="middle" font-size="12">100</text><rect x="158" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="170.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="170" y="43" fill="#40576f" text-anchor="middle" font-size="12">101</text><rect x="408" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="420.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="420" y="43" fill="#40576f" text-anchor="middle" font-size="12">103</text><rect x="533" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="545.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="545" y="43" fill="#40576f" text-anchor="middle" font-size="12">104</text><text x="295" y="66" fill="#b34e47" text-anchor="middle" font-size="12">Missing 102</text><path d="M170 104 L420 104" stroke="#b34e47" stroke-width="1.7" fill="none"/><text x="295" y="101" fill="#b34e47" text-anchor="middle" font-size="12">20 ms</text></svg><figcaption>A forward sequence gap and a 20 ms observed interval at a nominal cycle of 10 ms.</figcaption></figure><table><tr><th>Expression</th><th>Meaning</th></tr><tr><td><code>delta(frame.time_epoch, ip.src, ip.dst, trdp.comid) * 1000</code></td><td>Time since previous packet of the same communication key, in ms.</td></tr><tr><td><code>delta_displayed(frame.time_epoch) * 1000</code></td><td>Time between displayed frames, in ms.</td></tr><tr><td><code>moving_avg(virtual.deltaDisplayedMs, 100)</code></td><td>Average of last 100 displayed intervals.</td></tr><tr><td><code>abs(virtual.deltaDisplayedMs - 10)</code></td><td>Absolute deviation from a 10 ms cycle.</td></tr><tr><td><code>changed(frame.len, trdp.comid)</code></td><td>Whether packet size changed for a ComID.</td></tr><tr><td><code>array_max(custom.sensor.samples)</code></td><td>Maximum array element, when defined.</td></tr></table><h3>Why displayed delta matters</h3><p>Apply <code>trdp.comid == 1001</code> first, then plot <code>virtual.deltaDisplayedMs</code> to inspect that stream. <code>frame.time_delta</code> and <code>frame.time_delta_displayed</code> are seconds; <code>virtual.deltaDisplayedMs</code> is milliseconds.</p><p class="helpNote">Display-dependent values are computed after filtering, so they cannot themselves be used in the packet filter. Use them in columns, colors, dashboards and timelines. Use grouped pre-filter virtual fields or TRDP analysis fields for filtering.</p>',
  },
  {
    id: "signals",
    title: "Signals, dashboard & triggers",
    keywords:
      "signal timeline graph plot chart zoom cursor trigger threshold timeout comparison reference",
    html: '<h2>Signals, dashboard &amp; triggers</h2><p>Right-click a numeric protocol field and add it to the Dashboard or Signal Timeline. Both use the entire filtered view, not only the current page.</p><figure class="helpFigure"><svg viewBox="0 0 620 150" role="img" aria-label="Digital or step-style signal with measurement cursors A and B." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><path d="M35 115 L585 115" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M35 10 L35 115" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M35 90 H135 V55 H245 V78 H395 V26 H585" fill="none" stroke="#1169bd" stroke-width="3"/><path d="M180 10 V115 M420 10 V115" stroke="#269b76" stroke-dasharray="5 3"/><text x="180" y="9" fill="#269b76" text-anchor="middle" font-size="12">A</text><text x="420" y="9" fill="#269b76" text-anchor="middle" font-size="12">B</text><text x="300" y="140" fill="#40576f" text-anchor="middle" font-size="12">Time \u2192</text></svg><figcaption>Digital or step-style signal with measurement cursors A and B.</figcaption></figure><p>Zoom with the mouse wheel or drag a time range. In the timeline, select A or B and click the desired time; the difference is shown as \u0394t. Values are last observations, not interpolated samples.</p><h3>Triggers</h3><p>Configure change, threshold, edge, condition or timeout triggers in Settings \u2192 Trigger. Group by fields such as <code>ip.src, ip.dst, trdp.comid</code>. Use the event list to jump to a packet or its time context.</p><h3>Compare</h3><p>Analyze \u2192 Compare aligns samples or rising conditions from captures A and B. Use a time tolerance and optional offset; the tool does not automatically synchronize capture clocks.</p>',
  },
  {
    id: "trdp",
    title: "TRDP analysis",
    keywords: "comid explorer pd md xml sequence cycle jitter timeout loss burst publisher dataset",
    html: '<h2>TRDP analysis</h2><p>Open Analyze \u2192 TRDP Analysis. Streams are grouped by capture, interface, VLAN, sender, destination, ports, ComID and message type.</p><figure class="helpFigure"><svg viewBox="0 0 620 145" role="img" aria-label="A forward sequence gap and a 20 ms observed interval at a nominal cycle of 10 ms." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><path d="M45 35 L45 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="45" y="130" fill="#40576f" text-anchor="middle" font-size="12">0 ms</text><path d="M170 35 L170 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="170" y="130" fill="#40576f" text-anchor="middle" font-size="12">10 ms</text><path d="M295 35 L295 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="295" y="130" fill="#40576f" text-anchor="middle" font-size="12">20 ms</text><path d="M420 35 L420 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="420" y="130" fill="#40576f" text-anchor="middle" font-size="12">30 ms</text><path d="M545 35 L545 110" stroke="#d7e0e9" stroke-width="1.7" fill="none"/><text x="545" y="130" fill="#40576f" text-anchor="middle" font-size="12">40 ms</text><path d="M45 90 L545 90" stroke="#6b8095" stroke-width="1.7" fill="none"/><rect x="33" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="45.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="45" y="43" fill="#40576f" text-anchor="middle" font-size="12">100</text><rect x="158" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="170.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="170" y="43" fill="#40576f" text-anchor="middle" font-size="12">101</text><rect x="408" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="420.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="420" y="43" fill="#40576f" text-anchor="middle" font-size="12">103</text><rect x="533" y="52" width="24" height="38" rx="5" fill="#dff2e8" stroke="#269b76"/><text x="545.0" y="75.0" text-anchor="middle" fill="#25384c" font-size="12"></text><text x="545" y="43" fill="#40576f" text-anchor="middle" font-size="12">104</text><text x="295" y="66" fill="#b34e47" text-anchor="middle" font-size="12">Missing 102</text><path d="M170 104 L420 104" stroke="#b34e47" stroke-width="1.7" fill="none"/><text x="295" y="101" fill="#b34e47" text-anchor="middle" font-size="12">20 ms</text></svg><figcaption>A forward sequence gap and a 20 ms observed interval at a nominal cycle of 10 ms.</figcaption></figure><p>Import a bus configuration XML in Settings \u2192 Plugins to decode datasets and supply configured cycle and timeout values. Override nominal cycle and tolerance in the explorer if necessary. Select a stream to view cycle, jitter, histogram, sequence and signal change age.</p><div class="helpExample"><div><code>trdp.comid == 1001 &amp;&amp; trdp.analysis.gap_unresolved &gt; 0</code><p>Forward gap with still unobserved sequence IDs.</p></div><button data-help-filter="trdp.comid == 1001 &amp;&amp; trdp.analysis.gap_unresolved &gt; 0">Apply filter</button></div><div class="helpExample"><div><code>trdp.analysis.jitter_ms &gt; 1 || trdp.analysis.jitter_ms &lt; -1</code><p>Cycle deviation greater than \u00b11 ms.</p></div><button data-help-filter="trdp.analysis.jitter_ms &gt; 1 || trdp.analysis.jitter_ms &lt; -1">Apply filter</button></div><div class="helpExample"><div><code>trdp.analysis.length_mismatch || trdp.analysis.xml_unknown</code><p>Unexpected dataset size or unconfigured ComID.</p></div><button data-help-filter="trdp.analysis.length_mismatch || trdp.analysis.xml_unknown">Apply filter</button></div><p class="helpNote">Sequence gaps are loss candidates, not proof of network loss. A later observed sequence can resolve a gap. Restart and burst detection are heuristics. Signal change age measures unchanged observed values, not the age of signal production.</p>',
  },
  {
    id: "reassembly",
    title: "Reassembly & follow streams",
    keywords: "ipv4 ipv6 fragments tcp udp pdu mqtt opc ua some ip http tls follow stream raw",
    html: '<h2>Reassembly &amp; follow streams</h2><p>PacketExplorer reconstructs IP fragments, joins TCP sequence ranges, and extracts supported application PDUs. It keeps original frames and exposes reconstructed values separately.</p><figure class="helpFigure"><svg viewBox="0 0 620 150" role="img" aria-label="Application messages can span multiple TCP segments or share one segment." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><rect x="10" y="12" width="175" height="35" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="97.5" y="33.5" text-anchor="middle" fill="#25384c" font-size="12">Frame 1 \u00b7 part A</text><rect x="195" y="12" width="215" height="35" rx="5" fill="#e4e6f8" stroke="#8fb5df"/><text x="302.5" y="33.5" text-anchor="middle" fill="#25384c" font-size="12">Frame 2 \u00b7 A + B</text><rect x="420" y="12" width="190" height="35" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="515.0" y="33.5" text-anchor="middle" fill="#25384c" font-size="12">Frame 3 \u00b7 part B</text><path d="M100 48 L100 72" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M302 48 L302 72" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M515 48 L515 72" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M100 72 L515 72" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M302 72 L302 90" stroke="#6b8095" stroke-width="1.7" fill="none"/><rect x="55" y="92" width="245" height="40" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="177.5" y="116.0" text-anchor="middle" fill="#25384c" font-size="12">Reassembled message A</text><rect x="310" y="92" width="245" height="40" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="432.5" y="116.0" text-anchor="middle" fill="#25384c" font-size="12">Reassembled message B</text></svg><figcaption>Application messages can span multiple TCP segments or share one segment.</figcaption></figure><ol><li>Open Analyze \u2192 Reassembly for complete messages, their source frames and binary export.</li><li>Use Network Analysis \u2192 IPv4 / IPv6 Fragment Reassembly for datagram status and individual fragments.</li><li>Use Follow Stream from network statistics or a packet context menu to inspect the full bidirectional transport stream.</li></ol><div class="helpExample"><div><code>ip.reassembly.complete == false</code><p>Find incomplete or rejected IP fragment groups.</p></div><button data-help-filter="ip.reassembly.complete == false">Apply filter</button></div><div class="helpExample"><div><code>tcp.reassembled.segments &gt; 1</code><p>Find messages spanning several TCP segments.</p></div><button data-help-filter="tcp.reassembled.segments &gt; 1">Apply filter</button></div><div class="helpExample"><div><code>pdu.mqtt.topic == &quot;a&quot;</code><p>Filter a decoded MQTT topic after TCP reconstruction.</p></div><button data-help-filter="pdu.mqtt.topic == &quot;a&quot;">Apply filter</button></div><p class="helpNote">Gaps and conflicting overlaps are not silently interpreted. Automatic TCP processing is bounded by the current direction/message limits. HTTP chunked framing, SOME/IP-TP and complete TLS handshake reassembly are not yet supported.</p><h3>Follow streams</h3><p>Opening Follow TCP or UDP Stream automatically applies its stream-number display filter. Close or Show filtered packets returns to that list. Copy preview and Export preview (.txt) use the selected direction and display format, including gap markers and preview limits. Raw direction exports contain all observed bytes, with a warning for gaps. Profile and capture scope still apply to the list.</p>',
  },
  {
    id: "transactions",
    title: "Transactions & latency",
    keywords:
      "request response reply confirm timeout pending orphan dns some ip mqtt opc ua md correlation custom rules",
    html: '<h2>Transactions &amp; latency</h2><p>Open Analyze \u2192 Transactions. Correlation uses the available protocol IDs, communication direction and endpoints; response time is measured from request completion to response completion.</p><figure class="helpFigure"><svg viewBox="0 0 620 150" role="img" aria-label="Request/response pairing and measured latency." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><text x="100" y="15" fill="#40576f" text-anchor="middle" font-size="12">Client</text><text x="520" y="15" fill="#40576f" text-anchor="middle" font-size="12">Server</text><path d="M100 25 L100 145" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M520 25 L520 145" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M100 47 L520 47" stroke="#1169bd" stroke-width="1.7" fill="none"/><text x="310" y="40" fill="#1169bd" text-anchor="middle" font-size="12">Request #42</text><path d="M520 95 L100 95" stroke="#269b76" stroke-width="1.7" fill="none"/><text x="310" y="88" fill="#269b76" text-anchor="middle" font-size="12">Response #42</text><text x="545" y="72" fill="#269b76" text-anchor="start" font-size="12">12 ms</text></svg><figcaption>Request/response pairing and measured latency.</figcaption></figure><div class="helpExample"><div><code>transaction.status == &quot;Timeout&quot;</code><p>Observed timeout window elapsed without a response.</p></div><button data-help-filter="transaction.status == &quot;Timeout&quot;">Apply filter</button></div><div class="helpExample"><div><code>transaction.response_time &gt; 50</code><p>Response latency greater than 50 ms.</p></div><button data-help-filter="transaction.response_time &gt; 50">Apply filter</button></div><table><tr><th>Status</th><th>Meaning</th></tr><tr><td>Matched / Late</td><td>Response observed within / after timeout.</td></tr><tr><td>Timeout / Pending</td><td>Timeout window observed / capture ended too early.</td></tr><tr><td>Orphan</td><td>No corresponding request observed.</td></tr></table><p>Custom rules use <code>request</code>, <code>response</code>, <code>keys</code> and <code>timeoutMs</code>. OPC UA MSG correlation is optional and assumes SecurityMode None. Multicast TRDP MD with multiple repliers is not yet supported.</p>',
  },
  {
    id: "tcp",
    title: "TCP performance",
    keywords: "rtt retransmission window goodput throughput ack bytes flight graph sack",
    html: '<h2>TCP performance</h2><p>Open Analyze \u2192 TCP Performance and select a stream, direction and graph mode.</p><figure class="helpFigure"><svg viewBox="0 0 620 150" role="img" aria-label="Time-sequence graph: outstanding bytes exist between observed sequence advancement and cumulative ACK." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><path d="M40 115 L590 115" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M40 10 L40 115" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M40 110 H100 V83 H215 V55 H380 V22 H580" fill="none" stroke="#1169bd" stroke-width="2.5"/><path d="M40 110 H155 V83 H280 V55 H455 V22 H580" fill="none" stroke="#269b76" stroke-width="2.5"/><text x="405" y="15" fill="#1169bd" text-anchor="start" font-size="12">Sequence</text><text x="470" y="43" fill="#269b76" text-anchor="start" font-size="12">ACK</text><text x="300" y="139" fill="#40576f" text-anchor="middle" font-size="12">Time \u2192</text></svg><figcaption>Time-sequence graph: outstanding bytes exist between observed sequence advancement and cumulative ACK.</figcaption></figure><table><tr><th>Graph</th><th>Interpretation</th></tr><tr><td>RTT / histogram</td><td>Unambiguous observed ACK timing.</td></tr><tr><td>Bytes in flight</td><td>Observed, not cumulatively acknowledged bytes.</td></tr><tr><td>Throughput / Goodput</td><td>Captured payload / newly acknowledged unique payload.</td></tr><tr><td>Receive window</td><td>Advertised effective window if scaling is known.</td></tr></table><div class="helpExample"><div><code>tcp.analysis.rtt_ms &gt; 50</code><p>Find observed RTT greater than 50 ms.</p></div><button data-help-filter="tcp.analysis.rtt_ms &gt; 50">Apply filter</button></div><div class="helpExample"><div><code>tcp.analysis.retransmitted_bytes &gt; 0</code><p>Find repeated TCP payload ranges.</p></div><button data-help-filter="tcp.analysis.retransmitted_bytes &gt; 0">Apply filter</button></div><p class="helpNote">RTT is capture-point timing; SACK is not included in flight calculations. Fast retransmission and window full are heuristics.</p>',
  },
  {
    id: "protocols",
    title: "Protocol Designer",
    keywords:
      "custom schema arrays length offset bits endian 8 16 32 64 framing crc structures lua",
    html: '<h2>Protocol Designer</h2><p>Open Tools \u2192 Protocol Designer to define custom UDP and TCP payloads. Fields support integer and floating-point values, strings, nested structures, dynamic arrays, conditions, bitfields, enumerations and checksums.</p><figure class="helpFigure"><svg viewBox="0 0 620 150" role="img" aria-label="Dynamic array with a 16-bit element count and an automatically positioned following field." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><rect x="10" y="45" width="104" height="55" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="62.0" y="76.5" text-anchor="middle" fill="#25384c" font-size="12">Message ID</text><rect x="114" y="45" width="104" height="55" rx="5" fill="#f9e8bb" stroke="#8fb5df"/><text x="166.0" y="76.5" text-anchor="middle" fill="#25384c" font-size="12">Length = 3</text><rect x="218" y="45" width="94" height="55" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="265.0" y="76.5" text-anchor="middle" fill="#25384c" font-size="12">Sample 0</text><rect x="312" y="45" width="94" height="55" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="359.0" y="76.5" text-anchor="middle" fill="#25384c" font-size="12">Sample 1</text><rect x="406" y="45" width="94" height="55" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="453.0" y="76.5" text-anchor="middle" fill="#25384c" font-size="12">Sample 2</text><rect x="500" y="45" width="110" height="55" rx="5" fill="#e9dff6" stroke="#8fb5df"/><text x="555.0" y="76.5" text-anchor="middle" fill="#25384c" font-size="12">Status</text><text x="10" y="30" fill="#40576f" text-anchor="start" font-size="12">0</text><text x="114" y="30" fill="#40576f" text-anchor="start" font-size="12">2</text><text x="218" y="30" fill="#40576f" text-anchor="start" font-size="12">4</text><text x="500" y="30" fill="#40576f" text-anchor="start" font-size="12">10</text><text x="310" y="125" fill="#40576f" text-anchor="middle" font-size="12">Offsets in bytes \u00b7 UINT16 length prefix \u00b7 INT16 elements</text></svg><figcaption>Dynamic array with a 16-bit element count and an automatically positioned following field.</figcaption></figure><pre>{"id":"samples","type":"INT16","mode":"dynamic",\n "lengthBits":16,"lengthUnit":"elements",\n "offset":"auto","dataOffset":"auto"}</pre><p>The length field may use 8, 16, 32 or 64 bits, count bytes or elements, and use independent endianness. Nested arrays and automatic offsets are supported. Advanced JSON supports complex definitions and TCP framing. Test a hex payload before saving; the message generator creates local bytes, not network traffic.</p><p>Decoded custom fields use <code>custom.&lt;protocol&gt;.&lt;field&gt;</code>. For reassembled TCP messages use <code>pdu.custom...</code>.</p>',
  },
  {
    id: "plugins",
    title: "Plugins & bundles",
    keywords:
      "lua xml localstorage enable disable remove delete zip manifest import export demo workspace tcp desegment dissect_tcp_pdus wasmoon reassembly",
    html: '<h2>Plugins &amp; bundles</h2><p>Open Settings \u2192 Plugins. Import Lua files or TRDP XML, enable or disable entries, inspect source or remove plugins. Imported Lua is disabled by default; only run trusted scripts. Removing an entry deletes its stored source from the PacketExplorer plugin list in LocalStorage.</p><p>Lua uses the PacketExplorer dissector API, not the Wireshark Lua API. Example scripts and protocol definitions are included in the separate demo bundle.</p><h3>Bundle format</h3><pre>project.zip\n  manifest.json\n  plugins/decoder.lua\n  plugins/network.xml\n  protocols/definitions.json\n  captures/reference.pcapng</pre><pre>{"format":"packetscope.bundle","version":1,"name":"Project",\n "entries":[{"path":"plugins/decoder.lua","kind":"lua",\n "enabled":false}]}</pre><p>Open a ZIP to preview its contents. Select captures, plugins and definitions; confirm replacements explicitly. File \u2192 Export plugins / definitions exports the decoder collection. Export workspace with captures includes loaded capture bytes. The bundle format uses ZIP and a versioned manifest.</p><p class="helpNote">Bundles are limited to 256 MiB; open larger captures directly. User profiles use a separate Settings JSON export.</p><h3>Lua folders and require</h3><p>Choose Settings \u2192 Plugins \u2192 General \u2192 Lua folder\u2026 and select the parent folder of alarming/operational.lua. Relative paths are retained; require("alarming.operational") resolves alarming/operational.lua or alarming/operational/init.lua. Use Entry/Module to correct the detected role, enable the libraries, then the entry. Imports are disabled by default; local module resolution is supported by Compiled IR, Wasmoon and supported Lua-to-JS migration. Wasmoon loads enabled modules once during initialization, with real source-file tracing. See RELEASE-AUDIT.md in the ZIP.</p><h3>Native header field extractors (RC79)</h3><p>Use <code>local src = Field.new("ip.src")</code> during plugin initialization and <code>local f = src()</code> inside a packet callback. Both Compiled IR and Wasmoon expose the selected native packet header values (including selected TRDP headers). Read <code>f.value</code> or call <code>f()</code>. Missing fields return nil, repeated fields return multiple values. No source ranges are fabricated for native indexed fields. Reassembled PDU contexts and arbitrary custom fields are not supported. Example: field-extract.lua with telemetry.pcap. See LUA-API.md.</p><h3>Nanosecond time fields</h3><p>Both Lua engines support NSTime, ProtoField.absolute_time and relative_time. Import time-fields.lua and open time-fields.pcap (UDP 32090). Try <code>timedemo.epoch == &quot;1700000000.123456789&quot;</code>. Time fields use exact signed decimal seconds with nine fractional digits; explicit tonumber() is approximate. Use Debug selection to inspect the NSTime values. Numeric/date filter syntax, Wireshark date display styles, other time encodings and automatic JS conversion are not yet supported.</p><h3>Lua Address objects</h3><p>Both Lua engines support literal IPv4, IPv6 and Ethernet address constructors, TvbRange address methods, comparisons, pinfo.src/dst/net_src/net_dst and physical Ethernet dl_src/dl_dst, plus native address FieldInfo values. Use tostring(address) for text and compare to Address.ip/ipv6/ether rather than a string. DNS lookup and other address families are not supported. Enable address-fields.lua and open address-fields.pcap (UDP 32091); filter <code>addressdemo.ip == 192.168.0.1</code> or debug frame 1.</p><h3>Exact 64-bit Lua integers</h3><p>Both Lua engines support UInt64 and Int64 constructors, arithmetic, shifts, rotations, binary encode/decode, tohex, high/low words and 64-bit ProtoField masks. Use decimal strings for exact input beyond the JavaScript safe integer range; tostring preserves every bit. Only explicit tonumber() may round. Try wide-integers.lua and wide-integers.pcap (UDP 32092); filter <code>wideint.unsigned == &quot;9007199254740993&quot;</code>. Debug frame 1. Mixed signed/unsigned arithmetic requires explicit conversion. Lua-to-JS object migration and typed 64-bit range filters remain unsupported.</p><h3>Wasmoon TCP desegmentation</h3><p>Enable Application Reassembly and select Wasmoon. Native TCP Lua dissectors using pinfo.desegment_len/offset or dissect_tcp_pdus can reconstruct TCP PDUs. Try examples/reassembly/media-tcp.lua and media-tcp.pcap; select a reconstructed message in Unified Reassembly. Route detection can be overridden with proto.packetscope_desegment=true or false before port registration. Use replayable, deterministic dissectors; mutable Lua state is not rolled back during probes. FIN completion and custom PacketExplorer UDP fragmentation in Wasmoon are unsupported.</p>',
  },
  {
    id: "performance",
    title: "Performance & storage",
    keywords: "worker parallel file cache opfs memory bitmap performance lab large pcap benchmark",
    html: '<h2>Performance &amp; storage</h2><p>Settings \u2192 Performance &amp; Storage configures decode workers, preview, raw cache and the optional persistent metadata index. Changes apply to the next capture.</p><figure class="helpFigure"><svg viewBox="0 0 620 110" role="img" aria-label="Typical capture workflow. The original frames are preserved." xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif"><rect x="10" y="40" width="141" height="42" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="80.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Open capture</text><rect x="163" y="40" width="141" height="42" rx="5" fill="#dff2e8" stroke="#8fb5df"/><text x="233.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Apply filter</text><rect x="316" y="40" width="141" height="42" rx="5" fill="#dceafb" stroke="#8fb5df"/><text x="386.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Inspect fields</text><rect x="469" y="40" width="141" height="42" rx="5" fill="#f4e8d0" stroke="#8fb5df"/><text x="539.5" y="65.0" text-anchor="middle" fill="#25384c" font-size="12">Analyze / export</text><path d="M151 61 L163 61" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M304 61 L316 61" stroke="#6b8095" stroke-width="1.7" fill="none"/><path d="M457 61 L469 61" stroke="#6b8095" stroke-width="1.7" fill="none"/></svg><figcaption>Typical capture workflow. The original frames are preserved.</figcaption></figure><p>File-backed access reads blocks rather than loading all capture bytes into RAM. Columnar fields and bitmap filters reduce memory and repeated scans; decoded fields, analysis results and grid records still require RAM.</p><h3>Performance Lab</h3><p>Tools \u2192 Performance runs metadata, column-store and bitmap benchmarks. These are isolated synthetic tests, not complete end-to-end Wireshark comparisons. OPFS is optional and needs browser support; full content fingerprinting reads the file again.</p>',
  },
  {
    id: "fields",
    title: "Live field reference",
    keywords:
      "catalog autocomplete registry list fields keys lua xml virtual pdu reassembled custom",
    html: '<h2>Live field reference</h2><p>Search registered field names and descriptions, including currently available plugin fields. Use autocomplete in the main filter bar to insert fields. Display-dependent virtual fields are not valid packet filter predicates.</p><input id="helpFieldSearch" type="search" placeholder="Search e.g. trdp.analysis or tcp.analysis.rtt" aria-label="Search field reference"><p class="muted" id="helpFieldCount"></p><div class="helpFieldList" id="helpFieldList"></div>',
  },
  {
    id: "pluginComments",
    title: "Plugin comments and expert info",
    keywords:
      "lua javascript packet comment annotation expert warning remarks export pcapng reconstructed messages tcp pdu expert occurrence comment",
    html: "<h2>Plugin comments and expert info</h2><p>Lua (Compiled IR or Wasmoon): <code>pinfo:add_packet_comment('Check this packet')</code>. JavaScript: declare <code>comments: true</code> and call <code>meta.addPacketComment('Check this packet')</code> inside decode.</p><p>Generated comments appear in Info and Bookmarks &amp; Comments; filter with <code>comment contains \"Check\"</code> or <code>frame.plugin_comment</code>. Manual/imported comments are separate. Generated comments are rebuilt on plugin activation and included in timed PCAPNG exports. Accepted physical packet and fully reconstructed-message callbacks can generate comments. Up to 8 distinct messages, 2048 units per message, 4096 total; rejected or failed decoding does not publish comments.</p><p>Use Lua <code>ProtoExpert.new</code> and <code>tree:add_proto_expert_info</code> or JavaScript <code>tree.addExpertInfo</code> for classified diagnostics. Physical packet and reconstructed-message plugin expert findings are aggregated by the Expert overview (JavaScript requires expert: true).</p><p>Test with examples/plugins/telemetry.pcap and examples/plugins/packet-comments.lua or examples/js/packet-comments.js (disable conflicting plugins on UDP port 32000).</p><h3>Reconstructed messages (RC88)</h3><p>Accepted TCP PDUs, custom UDP messages (IR/JS), and reconstructed UDP IP datagrams can generate comments and Expert Info. Findings belong to a message, with a projection on its completion frame. In Expert Overview choose Messages, then Open message or Go to frame. Two PDUs on one frame count separately. Filter expert.reassembly.key, expert.reassembly.message, frame.plugin_comment.reassembled or comment. The message-detail panel contains its own events. Try media-tcp-events.lua or media-tcp-events.js with media-tcp.pcap; disable the original media-tcp plugin first. Probe and failed decodes do not commit events.</p>",
  },
  {
    id: "expertPlugin",
    title: "Expert Information",
    keywords: "expert severity warning lua javascript group diagnostics highlight export csv",
    html: '<h2>Expert Information</h2><p>Open Expert overview from the analysis menu. Built-in rules and plugin findings are grouped by capture, source, protocol, category, severity and message. Use Frames to list every matched frame. Double-click or Go to frame navigates without changing the current display filter. Apply filter is explicit. Export CSV exports the selected group occurrences or all matching finding groups.</p><p>Lua: <code>ProtoExpert.new(...)</code> and <code>tree:add_proto_expert_info(...)</code> automatically contribute physical packet findings. JavaScript: declare <code>expert: true</code>, then call <code>meta.addExpertInfo(message, group, severity)</code> or <code>tree.addExpertInfo(...)</code>. Only accepted physical packet decodes are indexed. Up to 16 findings per engine per packet; messages are clipped to 512 characters.</p><p>Highlight plugin warnings with <code>expert.plugin.severity == "WARN"</code> or errors with <code>expert.plugin.severity == "ERROR"</code>. Use existing native fields for built-in highlights, e.g. <code>tcp.analysis.retransmission</code>. Reconstructed message diagnostics remain selected-detail only.</p>',
  },
  {
    id: "luaPacketFields",
    title: "Lua packet fields and offsets",
    keywords:
      "lua add_packet_field oid rel_oid eui64 uint_bytes bytearray encoding hex stringz endian offset",
    html: "<h2>Lua packet fields and offsets</h2><p>Both Lua engines support ProtoField.oid, rel_oid, eui64 and uint_bytes (including ProtoField.new with the corresponding ftypes). For a length-prefixed byte array pass only the 1\u20134 byte length prefix as the TvbRange. The next offset includes prefix and payload; the byte highlight covers both.</p><pre>local item, value, next_offset = tree:add_packet_field(field, buf(offset,2), ENC_BIG_ENDIAN)</pre><p>For bytes, OID and relative OID the returned value is a ByteArray; OID display/filter values are dotted decimal. Byte order is supported for binary fixed and length-prefixed fields. EUI64 is a colon-separated string. For ASCII hexadecimal bytes combine ENC_STR_HEX with permitted ENC_SEP_* flags; malformed hexadecimal input returns nil value/offset without a field. For stringz the supplied range must include a NUL and the next offset stops after it. Other string/time encodings and range-less fields remain unsupported.</p><p>Try examples/plugins/packet-fields.lua with packet-fields.pcap. Frame 1 is valid; frames 2\u20134 exercise truncation, malformed OID and invalid hex.</p>",
  },
];
helpTopics.push({
  id: "detail-controls",
  title: "Protocol fields: search and copy",
  keywords: "regex regular expression splitter shift ctrl copy subtree value array packet bytes",
  html: "<h2>Protocol fields</h2><p>Drag the vertical divider to resize Protocol fields and Packet bytes. Select rows with Shift (range) or Ctrl/Cmd (individual rows). Use the small triangles to expand or collapse layers and values. Copy or Ctrl/Cmd+C copies a single value or the selected subtree(s), including collapsed children. Select a value parent to highlight its encoded byte range. The hex view displays a maximum 16 KiB window.</p><p>Search normally by words, or enable <b>.*</b> for case-insensitive regular expressions over layer names, field keys and values. Examples: <code>node_id|attribute_id</code>, <code>^opcua[.]parameters</code>, <code>value\\[999\\]$</code>. Invalid expressions show an error. This search does not change the packet display filter.</p>",
});
helpTopics.push({
  id: "decode-as",
  title: "Decode As (alternate ports)",
  keywords: "decode as nonstandard port mapping TCP UDP native OPC UA Modbus DNS",
  html: "<h2>Decode As</h2><p>Open Settings → Decode As, add an enabled TCP or UDP port mapping and select a native protocol. For example TCP 14840 → OPC UA or UDP 15353 → DNS. Save to apply, including re-decoding loaded captures. Stop live reception before changing rules.</p><p>Both source and destination ports match. If both endpoints match different rules, the first enabled rule wins in either direction. The real port fields and stream endpoints are not rewritten. Use protocol fields such as <code>opcua</code> or <code>dns</code>, or filter the actual port. Data suppresses native application decoding on that port. Independent Lua/custom routes are unaffected; custom TCP framing takes priority. Syslog explicitly decodes the chosen UDP port even if automatic Syslog analysis is disabled. TCP TRDP MD retains packet-level decoding only.</p><p>Rules are global, stored in settings and included in workspace export. Reset to automatic removes all overrides. Encrypted payloads and unsupported protocol variants remain subject to the existing decoder limitations.</p>",
});
let helpCurrent = "start";
helpTopics.push({
  id: "timepan",
  title: "Time zoom & panning",
  keywords: "scrollbar zoom time histogram orange selection pan dashboard timeline tcp trdp io",
  html: `<h2>Time zoom &amp; panning</h2><p>In Capture Import, blue bars show packet activity and orange indicates the selected import range. Wheel or +/− zoom the visible time axis. Drag the horizontal scrollbar to pan without changing your selected time range. Drag inside the plot to choose a new range. Reset zoom restores the full view without changing the selection; Full time range resets both.</p><p>Dashboard, Signal Timeline, TCP Performance, TRDP time plots and I/O graphs also support horizontal panning. The scrollbar thumb represents the visible portion. Focus the bar and use arrows, Page Up/Down, Home or End. Value histograms do not use a time scrollbar.</p><p>The import activity histogram is approximate; zoom does not read or reconstruct finer bins. The actual import uses exact stored timestamp bounds.</p>`,
});
helpTopics.push({
  id: "scope",
  title: "Capture import & model filters",
  keywords: "quick scan time range import scope udp ip model filter prefilter",
  html: `<h2>Capture import &amp; model filters</h2><p>Opening captures scans metadata first, showing first/last and minimum/maximum timestamps for every file. Select an inclusive ISO 8601 UTC start/end range using the calendar/time controls, or choose an event time with a before/after timespan. Drag across the approximate packet activity histogram to select an interval. The histogram is built during the metadata scan; actual filtering uses exact stored timestamps. An optional header-only model filter is applied before full decoding.</p><p><code>udp &amp;&amp; ip.addr == &quot;10.0.0.1&quot;</code></p><p>Excluded frames never enter the analysis store. This can reduce memory and decoding work, but can change reassembly, transaction and timing results. The display filter instead operates on the loaded model. Reopen original files for a different scope. Workspace exports contain full originals.</p><p>UDP/TCP are IP protocol classifications, not checks for valid transport headers. Original frame numbers are available as <code>frame.source_number</code>.</p>`,
});
helpTopics.push({
  id: "annotations",
  title: "Time reference & packet comments",
  keywords: "comment annotation tag bookmark reference relative time regex filter",
  html: `<h2>Time reference &amp; packet comments</h2><p>Right-click a timed packet and choose <b>Set time reference</b>. The Time column becomes relative to this packet (zero); earlier packets have negative offsets. The reference badge shows the absolute UTC time and clears the reference when clicked. The original relative time, absolute time, delta calculations and analysis graphs remain unchanged. Add <code>frame.time_reference</code> or <code>frame.time_reference_ms</code> as a column or signal to use the new timebase explicitly.</p><figure class="helpFigure"><svg viewBox="0 0 620 110" role="img" aria-label="Relative time before and after the reference"><path d="M30 62 H590" stroke="#7690a8" stroke-width="2"/><g fill="#438dc9"><circle cx="90" cy="62" r="6"/><circle cx="200" cy="62" r="6"/><circle cx="420" cy="62" r="6"/><circle cx="530" cy="62" r="6"/></g><path d="M310 15 V90" stroke="#b65b00" stroke-width="3"/><circle cx="310" cy="62" r="8" fill="#e58b24"/><g font-family="system-ui" font-size="13" text-anchor="middle" fill="#26364a"><text x="90" y="85">−20 ms</text><text x="200" y="85">−10 ms</text><text x="310" y="12">Reference</text><text x="310" y="105">0 ms</text><text x="420" y="85">+10 ms</text><text x="530" y="85">+20 ms</text></g></svg></figure><p>Choose <b>Add packet comment</b> or <b>Edit packet comment</b> in the packet context menu. Comments can contain arbitrary text and tags, e.g. <code>#connection</code>. Bookmarks are independent of comments. The Info column shows a comment marker and text. Network Analysis → Bookmarks &amp; Comments lists both.</p><p><code>comment</code> selects only non-empty comments. <button data-help-filter="comment">Apply filter</button><br><code>comment matches &quot;connection broken&quot;</code> <button data-help-filter='comment matches &quot;connection broken&quot;'>Apply filter</button> performs case-insensitive regular expression matching.<br><code>comment contains &quot;#connection&quot;</code> matches a literal substring.<br><code>frame.ref_time</code> selects the reference packet.<br><code>frame.time_reference &gt;= -0.5 &amp;&amp; frame.time_reference &lt;= 0.5</code> selects half a second on either side.</p><p>Comments and bookmarks are saved locally by exact capture fingerprint and original source frame number. Fingerprinting is lazy and may take time on large files. If browser storage or WebCrypto is unavailable, annotations remain in the current session. A saved reference is restored when its original frame is loaded. Filtered PCAPNG exports include packet comments in timed packet blocks; original capture files are never modified. Untimed Simple Packet Blocks cannot carry packet comments.</p>`,
});
helpTopics.push({
  id: "topology",
  title: "Network topology & inventory",
  keywords:
    "network topology inventory multicast device address mac vlan comid links alias bandwidth",
  html: '<h2>Network topology &amp; inventory</h2><p>Open Analysis \u2192 Network topology. Choose displayed packets, all loaded packets or a single capture. Select an endpoint or a directed link to inspect its observed traffic and filter original packets. Double-click a table row to apply its filter.</p><figure class="helpFigure"><svg viewBox="0 0 620 120" role="img" aria-label="Two senders communicating with a multicast destination"><path d="M150 30 L460 60 M150 90 L460 60" stroke="#438dc9" stroke-width="3"/><rect x="15" y="10" width="135" height="40" rx="5" fill="#dceaff"/><rect x="15" y="70" width="135" height="40" rx="5" fill="#dceaff"/><rect x="460" y="40" width="145" height="40" rx="5" fill="#eee9fb"/><g fill="#24364a" font-size="13" text-anchor="middle"><text x="82" y="35">10.0.0.1</text><text x="82" y="95">10.0.0.2</text><text x="532" y="65">239.1.1.1</text></g></svg><figcaption>Observed multicast senders and destination group. Receiver membership and physical links are not inferred.</figcaption></figure><p>Device inventory groups by network address (MAC for non-IP frames). MAC associations are observations, not proof of device identity. Aliases are stored locally. Communication links are directed, and frame bytes include original frame lengths. Average bit/s uses the time span of mapped packets in the selected scope, not link capacity. Multiple captures may include duplicated observations. The graph shows a bounded number of high-volume endpoints and links; the tables contain all entries.</p><p>CSV exports the selected table (inventory when the graph is selected); SVG exports the bounded graph. Model filtering may omit relevant traffic.</p>',
});
helpTopics.push({
  id: "matrix",
  title: "Communication matrix",
  keywords:
    "matrix heatmap communication source destination vlan comid time comparison reference bandwidth errors",
  html: '<h2>Communication matrix</h2><p>Open Analyze \u2192 Communication matrix. Rows are sources, columns are destinations. Choose displayed packets, all loaded packets, or a specific capture. Switch between IP endpoints (non-IP frames use MAC addresses) and MAC endpoints. Filter traffic using the existing display-filter syntax, e.g. <code>vlan.id == 100 &amp;&amp; udp</code> or <code>trdp.comid == 1001</code>. Click Apply scope.</p><figure class="helpFigure"><svg viewBox="0 0 400 150" role="img" aria-label="Directed heatmap with two senders"><g font-size="12" fill="#24364a"><text x="190" y="18">Destination A</text><text x="300" y="18">Destination B</text><text x="5" y="60">Source A</text><text x="5" y="112">Source B</text></g><rect x="160" y="30" width="105" height="42" fill="#dceaff"/><rect x="270" y="30" width="105" height="42" fill="#1169bd"/><rect x="160" y="82" width="105" height="42" fill="#438dc9"/><rect x="270" y="82" width="105" height="42" fill="#eef2f6"/><g text-anchor="middle" font-size="14"><text x="212" y="56" fill="#24364a">12</text><text x="322" y="56" fill="white">80</text><text x="212" y="108" fill="white">40</text><text x="322" y="108" fill="#24364a">\u2014</text></g></svg><figcaption>Blue intensity represents the chosen metric; click a cell for exact totals and filter original packets.</figcaption></figure><p>Drag on the activity chart or use the ISO 8601 UTC fields to restrict time. Scroll the wheel to zoom, Shift+wheel or the horizontal scrollbar to pan. Zoom does not modify the selection. Enable Before / after reference after setting a packet time reference. Delta is after minus before; the reference timestamp belongs to the after interval. Positive deltas are blue and negative deltas orange.</p><p>Frame bytes count original frame lengths. Average bit/s uses the selected observation span, not physical link capacity. Distinct ComIDs are counted once per link. Flagged packets count a frame once if selected TCP, TRDP, transaction or IP reassembly diagnostics indicate a problem; these are not confirmed network failures. Duplicate captures can double-count observations. The matrix limits each axis to the highest packet-count endpoints; CSV includes every matching link, including links outside that visual limit.</p>',
});
helpTopics.push({
  id: "communicationTimeline",
  title: "Communication timeline",
  keywords:
    "logic analyzer communication timeline named filter lanes tracks gap cursor reference packet comments zoom pan",
  html: '<h2>Communication timeline</h2><p>Open Analyze \u2192 Communication timeline. Choose the capture scope and automatic tracks by TRDP ComID and endpoints, TCP/UDP stream or directed link. Add a named filter or your own filter track. Filter tracks persist locally and may overlap; the same frame can appear on multiple tracks. Automatic tracks are separated by capture. The top 64 tracks including annotations and filter tracks are shown.</p><figure class="helpFigure"><svg viewBox="0 0 520 132" role="img" aria-label="Packets on two tracks with an observed gap and a reference marker"><g font-size="12" fill="#24364a"><text x="5" y="35">ComID 1001</text><text x="5" y="75">ComID 1002</text><text x="5" y="115">Comments</text></g><rect x="250" y="52" width="145" height="32" fill="#fbd7ad"/><g stroke="#2879b8" stroke-width="4"><path d="M150 15v25m35-25v25m35-25v25m35-25v25m35-25v25m35-25v25m35-25v25m35-25v25m35-25v25m35-25v25"/><path d="M150 55v25m35-25v25m35-25v25m35-25v25M395 55v25m35-25v25m35-25v25"/></g><path d="M255 0V130" stroke="#b45309" stroke-dasharray="4 3"/><rect x="251" y="95" width="8" height="25" fill="#d97706"/><text x="267" y="110" fill="#b45309" font-size="11">REF / comment</text></svg><figcaption>Blue marks observed packets; orange shades intervals above the configured gap threshold. These are candidates, not proof of packet loss.</figcaption></figure><p>Set an inclusive UTC range using the calendar/time controls. Wheel zooms at the pointer; Shift+wheel or the horizontal scrollbar pans. With a time reference, the axis shows relative seconds, otherwise ISO UTC. Click sets cursor A, Shift+click sets B; the difference is shown. Select a track and use the gap navigation buttons to jump between intervals above the threshold. Click near a packet to inspect its exact UTC timestamp and comment; double-click or Go to packet jumps to the original frame. Filter track applies its expression and selected time scope to the packet list.</p><p>Set Gap to 0 to disable interval highlighting. Only intervals between observed packets in a track are marked. Filter tracks mixing devices or captures may have misleading intervals; isolate a communication stream for gap diagnosis. Untimed frames are excluded. Export CSV contains track summaries, not every packet.</p>',
});
helpTopics.push({
  id: "networkFingerprint",
  title: "Network fingerprint",
  keywords:
    "fingerprint comparison reference baseline missing new device ComID rate latency JSON CSV",
  html: '<h2>Network fingerprint</h2><p>Open Analyze \u2192 Network fingerprint. Build a reference from one loaded capture, or import a previously exported fingerprint JSON. Select a current capture and Compare. The fingerprint stores aggregate metadata and statistics, not packet payloads. It includes logical endpoints, directed links, primary decoded protocols, TRDP PD streams, transaction protocols and diagnostics.</p><figure class="helpFigure"><svg viewBox="0 0 520 126" role="img" aria-label="Reference and current comparison"><g font-size="13" fill="#24364a"><text x="5" y="22">Reference</text><text x="5" y="70">Current</text><text x="315" y="22">100 packets/s</text><text x="315" y="70">60 packets/s</text></g><rect x="100" y="8" width="200" height="20" rx="3" fill="#2879b8"/><rect x="100" y="56" width="120" height="20" rx="3" fill="#2879b8"/><rect x="220" y="56" width="80" height="20" fill="#fbd7ad"/><text x="100" y="108" font-size="13" fill="#a24a00">\u221240% \u00b7 Changed</text></svg><figcaption>Compare rates, not just counts, when observation spans differ.</figcaption></figure><p>New and Missing indicate an observed identity difference, not proof of failure. Changed indicates a relative difference above the chosen tolerance (a nonzero change from zero is always flagged). Context rows contain raw counts and configuration; Unavailable indicates missing samples or zero observation duration. Transaction latency excludes ambiguous matches. TRDP stream identity includes interface, VLAN, endpoints, ports, ComID and message type; comparable interface numbering is required.</p><p>The scope is the loaded model of a single capture, not its display filter. Model filtering or a short capture may remove important context. Rates use the span between first and last timed packets; gaps and idle periods remain part of that span. Diagnostic rates count affected frames, not proven network losses. Inspect metrics in the right pane; supported current rows can filter original packets. Export comparison CSV includes all rows matching the category, search and status selection, even beyond the grid display limit. The reference JSON does not contain packets or executable filters.</p>',
});
{
  const h = helpTopics.find((x) => x.id === "communicationTimeline");
  if (h) {
    h.html +=
      "<h3>Time selection and density</h3><p>The overview shows packet activity before the selected time filter. Drag to select a range, or use an ISO 8601 start/end or event plus/minus timespan. Apply time range rebuilds the lanes. Drag in the main timeline to zoom into a range. Click for cursor A; Shift+click for cursor B. Zoom and scroll only change the viewport. Dense tracks show packets per horizontal pixel with per-track logarithmic height; zoom in to see individual packet marks. Orange top-edge marks indicate observed gaps even in dense views. Axis ticks use rounded intervals and compact UTC or reference-relative labels.</p>";
  }
}
helpTopics.push({
  id: "anomaly",
  title: "Automatic anomaly detection",
  keywords: "anomaly robust median MAD outlier gap burst RTT latency diagnostics priority score",
  html: `<h2>Anomaly explorer</h2><p>Open Analyze → Anomaly explorer. The model learns timing baselines independently per capture and stream. For regular TRDP PD cycles, unambiguous TCP ACK RTT and matched non-ambiguous transactions, a median and median absolute deviation (MAD) are calculated. Timing tolerance is the largest of the absolute floor, relative floor and robust sigma × 1.4826 × MAD. Groups with too few observations are not evaluated statistically. Large groups use a bounded, evenly strided sample.</p><figure class="helpFigure"><svg viewBox="0 0 540 150" width="100%" aria-label="Median timing band and outlier"><rect x="35" y="72" width="490" height="42" fill="#dceaff"/><path d="M35 93 H525" stroke="#2879b8" stroke-dasharray="5 4"/><path d="M35 92 L90 95 L145 90 L200 93 L255 19 L310 94 L365 92 L420 90 L475 95 L525 91" fill="none" stroke="#2879b8" stroke-width="2"/><circle cx="255" cy="19" r="5" fill="#d97706"/><text x="268" y="23" fill="#9a3412" font-size="12">Timing outlier</text><text x="40" y="85" font-size="12" fill="#24547d">Normal timing band</text><path d="M35 10 V130 H525" stroke="#9aaabc" fill="none"/><text x="460" y="144" font-size="12">Time →</text></svg><figcaption>Example: robust baseline and unusual timing.</figcaption></figure><p>Existing protocol diagnostics (sequence gaps, retransmissions, timeout, malformed data) appear alongside statistical findings. A late reply is anchored to the response frame, a missing reply to the request, tail silence to the last observed packet. These anchors are not necessarily the actual failure time. Priority 0–100 is a ranking heuristic, not confidence or severity probability. A stable but incorrect stream may not look unusual; compare against a known-good fingerprint as well.</p><div class="helpExample"><div><code>anomaly</code><p>All flagged packets</p></div><button data-help-filter="anomaly">Apply filter</button></div><div class="helpExample"><div><code>anomaly.score &gt;= 80</code><p>High priority</p></div><button data-help-filter="anomaly.score &gt;= 80">Apply filter</button></div><div class="helpExample"><div><code>anomaly.statistical &amp;&amp; trdp</code><p>Statistical findings on TRDP packets</p></div><button data-help-filter="anomaly.statistical &amp;&amp; trdp">Apply filter</button></div><div class="helpExample"><div><code>anomaly.reason matches &quot;sequence|RTT&quot;</code><p>Match sequence or RTT findings</p></div><button data-help-filter="anomaly.reason matches &quot;sequence|RTT&quot;">Apply filter</button></div><p>Use Timeline to display an orange anomaly lane, or Show event to center on one finding. Search, category and evidence filters affect the table only; the display filter fields represent all findings. CSV contains matching retained events. The table shows up to 20,000 rows and retains up to 200,000 findings; packet fields include all flagged packets. Capture scopes and model filtering can hide required context.</p>`,
});
helpTopics.push({
  id: "correlation",
  title: "Event correlation",
  keywords:
    "event group root cause correlation trigger consequence first evidence timestamp gap shared endpoint",
  html: `<h2>Event correlation</h2><p>Open Analyze → Event correlation. PacketExplorer groups retained anomaly findings by their observed frame time, independently for each capture. Multiple findings on a frame belong to the same group. The default mode requires a shared unicast IP or MAC endpoint; multicast and broadcast destinations alone do not link unrelated publishers. Time-only mode can group unrelated events and is useful for exploratory correlation.</p><figure class="helpFigure"><svg viewBox="0 0 540 115" width="100%"><rect x="30" y="15" width="315" height="70" rx="6" fill="#dceaff"/><rect x="412" y="15" width="90" height="70" rx="6" fill="#e9eef4"/><path d="M30 64 H510" stroke="#94a3b8"/><g fill="#2879b8"><rect x="50" y="36" width="5" height="28"/><rect x="130" y="36" width="5" height="28"/><rect x="205" y="36" width="5" height="28"/><rect x="330" y="36" width="5" height="28"/><rect x="450" y="36" width="5" height="28"/></g><circle cx="50" cy="26" r="5" fill="#d97706"/><g font-size="12" fill="#24364a"><text x="60" y="28">First observed evidence</text><text x="30" y="102">Group 1</text><text x="412" y="102">Group 2</text></g></svg><figcaption>Example: temporal groups with bounded gap and maximum span.</figcaption></figure><p>Max. gap (default 100 ms) limits the interval since the last evidence frame in a group. Max. span (default 1000 ms) bounds the total duration, preventing unlimited chains. If more than one group qualifies, the most recently active group is used; groups are not merged retrospectively. Singletons are retained. The ID is specific to the current analysis and may change after reloading or recomputing.</p><p><code>correlation</code> — evidence belonging to a group<br><code>correlation.id == 1</code> — selected group<br><code>correlation.first</code> — first observed frame per group<br><code>correlation.count &gt;= 3</code> — groups with at least three distinct evidence frames<br><code>correlation.span_ms &gt; 100</code> — longer groups.</p><p>Nearby comments and bookmarks are shown as context, not additional anomaly evidence. Select an entry to jump to the original packet or set a time reference. Show timeline centers on the group. CSV exports retained findings in matching groups. Earlier evidence is a lead for investigation, not proof of cause. Timeout and silence findings can be anchored to a request or last observed frame; their actual onset is unknown. Captures are not correlated across files before clock synchronization. Untimed findings and findings beyond the anomaly retention limit are not grouped.</p>`,
});
helpTopics.push({
  id: "basic-network",
  title: "Basic network protocols",
  keywords: "DNS DHCP ARP IGMP MLD mDNS LLMNR ICMP LLDP Syslog IPv6",
  html: `<h2>Basic network protocols</h2><p>Native DNS (UDP and TCP PDU), mDNS, LLMNR, DHCPv4/v6, ARP, IGMP, ICMP/ICMPv6, MLD and LLDP fields are available without plugins. Arrays preserve element association using zero-based paths.</p><pre>dns.a == 192.168.1.11
dns.answers[1].ttl == 600
pdu.dns.answers[1].address == "192.168.1.11"
dhcp.option.router == 10.0.0.254
dhcp.options[6].type == 200
arp.isprobe
igmp.group_records[1].group == 239.1.1.2
icmpv6.nd.ns.target_address == "2001:db8::100"
mld
lldp</pre><p>DNS transaction fields <code>dns.response_in</code>, <code>dns.response_to</code> and <code>dns.time</code> (seconds) require unambiguous matched requests and enabled transaction analysis.</p><h3>Syslog</h3><p>Enable Syslog text decoding under Settings → Performance &amp; Storage, then Save &amp; apply. It is off by default to avoid decoding hundreds of thousands of text payloads during capture loading. Supports UDP port 514, common RFC3164 and RFC5424 formats, and a 16 KiB text preview limit. Example: <code>syslog.level &lt;= 3</code> or <code>syslog.msg contains "ERROR"</code>. TCP Syslog framing is not implemented. See the included basic-network and basic-syslog PCAP files.</p>`,
});
helpTopics.push({
  id: "filter-engine-rc17",
  title: "Advanced display filters",
  keywords: "slice CIDR subnet membership bitmask field comparison raw bytes count length case",
  html: "<h2>Advanced filters</h2><p>Examples: <code>udp.payload[0:2] == 00:68</code>, <code>frame contains &quot;ERROR&quot;</code>, <code>ip.addr == 10.0.0.0/8</code>, <code>udp.port in {53, 514, 32000..32010}</code>, <code>tcp.flags &amp; 0x02</code>, <code>frame.cap_len &lt; frame.len</code>, <code>len(udp.payload) &gt; 10</code>, <code>count(ip.addr) == 2</code>. String equality and contains are case-sensitive; use lower() or upper() for explicit case folding. Slices use zero-based offsets. OPC UA and DNS structured array paths are unchanged. Reassembled bytes are available for completed IP datagrams and supported TCP PDUs. Use <code>int64(js.widevalues.count) == 18446744073709551615</code> for exact signed or unsigned 64-bit integer comparison; decoded wide values are stored as decimal text and this function avoids floating-point rounding.</p>",
});
helpTopics.push({
  id: "opcua-sdus",
  title: "OPC UA SDU filtering",
  keywords: "SDU repeated structures node id value PDU",
  html: "<h2>OPC UA SDU filtering</h2><p>Settings → General → Service data units (SDUs). Match conditions within the same SDU is enabled by default. Aliases such as <code>opcua.node_id</code> and <code>opcua.value</code> are evaluated on each individual decoded top-level service array entry. A packet matches if at least one entry satisfies the whole expression; NOT applies to each entry. Explicit indexed paths remain independently addressable. Disable the option for legacy packet-wide alias matching. Show individual SDU rows adds per-entry rows below the original frame and optional messages, only for matching entries. Selection highlights the encoded entry in reconstructed message bytes. Frame export remains original packets only. Nested repeated child arrays and plugins are not independently split by this version.</p>",
});
helpTopics.push({
  id: "plugin-sdus",
  title: "Plugin SDUs",
  keywords: "SDU Lua JavaScript nested virtual row",
  html: "<h2>Plugin SDUs</h2><p>JavaScript: register with <code>sdus: true</code>, then use <code>tree.addSDU(label, offset, length)</code>. Lua: label a tree item <code>SDU: Item</code>. Nesting inherits enclosing fields; siblings are evaluated independently. Enable virtual SDU rows in Settings → General. Unmarked legacy groups are not split automatically.</p>",
});

helpTopics.push({
  id: "raw-payload-ua-index",
  title: "Raw payload filters & OPC UA arrays",
  keywords: "udp.payload tcp.payload hex bytes array index native Lua bit operators",
  html: "<h2>Raw packet and payload filters</h2><p>To search only OPC UA Variant values, use <code>opcua.value contains 04:00:00</code> (unquoted hex), <code>opcua.value.bytes contains 04:00:00</code>, or <code>opcua.value.bytes matches &quot;04:00:00:[0-9a-f]{2}&quot;</code>. Searches complete decoded values on their completion frames; excludes outer Variant masks, array/string/ByteString length prefixes, other fields and TCP headers. Matches never cross different Variant values. Quoted <code>opcua.value contains &quot;text&quot;</code> keeps decoded text semantics. Only decoded, retained messages are searchable.</p><p>Search all captured packet bytes (including link, network and transport headers): <code>frame.bytes contains 04:00:00:02</code> (also <code>4:0:0:02</code>), or <code>frame.bytes matches &quot;04:00:00:[0-9a-f]{2}&quot;</code>. Hex regex operates on normalized colon-separated bytes, case-insensitive. Quoted contains text is UTF-8. Existing <code>frame matches</code> and TCP/UDP payload regex use byte-oriented text. Only captured bytes are searched, not missing bytes or reassembled messages.</p><p>In the main display filter, <code>udp.payload</code> and <code>tcp.payload</code> select packets with captured application bytes. Use <code>udp.payload contains &quot;ERROR&quot;</code>, <code>tcp.payload contains 4f:50:4e</code> or <code>udp.payload == 0x0102</code>. Quoted text is UTF-8 and case-sensitive; unquoted hex is binary. <code>matches</code> uses case-insensitive regular expressions over byte-oriented text. TCP payload refers to one TCP segment, not a reassembled PDU. Raw bytes are read on demand via the file cache; no full payload strings are indexed. Named display filters and color rules are supported. Raw data is not available in virtual fields or synchronous analysis predicates.</p><h2>OPC UA arrays</h2><p>Array indices are zero-based, e.g. <code>opcua.parameters.nodes_to_write[0].node_id</code> and <code>opcua.parameters.nodes_to_write[0].data_value.value.value</code>. Array-of-structures member order is preserved. If several messages complete in one frame use <code>opcua.messages[1].parameters...</code>. Short aliases such as <code>opcua.value</code> remain aggregate filters. The decoded object in Unified Reassembly preserves complete nested arrays.</p>",
});
helpTopics.push({
  id: "clock-sync",
  title: "Capture time synchronization",
  keywords:
    "clock synchronization TCP SYN sequence client source port drift offset TRDP matching corrected UTC",
  html: `<h2>Capture time synchronization</h2><p>Open Analyze → Capture time synchronization. Select a reference capture and a target. Choose TCP SYN for client connection establishment, TCP data / control for matching segments, or TRDP PD for sequence and payload matching. Use a display-filter expression to narrow candidates, for example <code>tcp.flags.syn &amp;&amp; !tcp.flags.ack &amp;&amp; tcp.srcport == 49152</code>. Match uses the loaded model, independent of the current display filter. Repeated identities are excluded, and payload bytes must match. NAT, different segmentation, capture truncation or duplicate observations may prevent matches.</p><figure class="helpFigure"><svg viewBox="0 0 520 126" role="img" aria-label="Clock offset correction"><g font-size="12" fill="#24364a"><text x="5" y="22">Reference</text><text x="5" y="64">Target raw</text><text x="5" y="106">Target aligned</text></g><path d="M120 18 H500 M120 60 H500 M120 102 H500" stroke="#94a3b8"/><path d="M250 5 V115" stroke="#2879b8" stroke-dasharray="4 3"/><circle cx="250" cy="18" r="5" fill="#2879b8"/><circle cx="345" cy="60" r="5" fill="#d97706"/><path d="M340 77 H255 L263 73 M255 77 L263 81" stroke="#d97706" fill="none"/><circle cx="250" cy="102" r="5" fill="#2879b8"/></svg><figcaption>Move target timestamps by the proposed correction; keep original UTC unchanged.</figcaption></figure><p>By default the median observed difference is used. Optional drift fitting needs at least three matches spanning one second, and uses a robust slope estimate. Review residuals and apply only if appropriate. Apparent differences include path delay and clock offset; they cannot establish one-way latency without independent clock calibration. Manual frame alignment uses global frame numbers; manual offset is relative to the first timed target frame. Positive correction moves time later. Models are session-only. Tools → Time columns adds Corrected UTC and Clock correction. Communication timeline → Clock → Corrected displays aligned timestamps; unaligned captures retain original timestamps. Other analyses and PCAPNG exports retain original timing.</p>`,
});
helpTopics.push({
  id: "packet-tracking",
  title: "Multi-capture packet tracking",
  keywords: "packet tracking TCP SYN TRDP loss observation points matching payload clock alignment",
  html: `<h2>Multi-capture packet tracking</h2><p>Open Analyze → Multi-capture packet tracking. Select a reference capture and up to seven target captures. Choose TRDP PD, TCP SYN or TCP data / control and optionally narrow the traffic filter. Matching uses the loaded model, independently of the display filter. Every identity from all selected captures is included.</p><figure class="helpFigure"><svg viewBox="0 0 520 110" role="img" aria-label="Packet observations"><g font-size="12" fill="#24364a"><text x="12" y="18">Capture A</text><text x="200" y="18">Capture B</text><text x="390" y="18">Capture C</text></g><path d="M50 40 H440 M50 78 H250" stroke="#2879b8" stroke-width="2"/><path d="M250 78 H440" stroke="#d97706" stroke-dasharray="5 4"/><g fill="#2879b8"><circle cx="50" cy="40" r="5"/><circle cx="250" cy="40" r="5"/><circle cx="440" cy="40" r="5"/><circle cx="50" cy="78" r="5"/><circle cx="250" cy="78" r="5"/></g><path d="M435 73 L445 83 M445 73 L435 83" stroke="#d97706" stroke-width="2"/></svg><figcaption>Same identity observed at multiple capture points; a missing observation is not proof of network loss.</figcaption></figure><p>Repeated identities are ambiguous, not forcibly paired. Unique candidates must have identical captured transport payload. Payload mismatches are reported separately. Use the result filter and select a row to inspect original frames, original UTC and corrected UTC. Aligned time differences require a shared clock model; they are residuals, not independent one-way latency. An absent observation outside the observed time span is classified separately when clocks are aligned. Model filters, truncation, NAT, segmentation and capture loss can affect results. Filter example frames includes up to eight observations per capture for repeated identities. Maximum 50,000 identities per scan. CSV exports the selected result subset.</p>`,
});
helpTopics.push({
  id: "ntp-sync-cross",
  title: "NTP and cross-capture correlation",
  keywords: "ntp udp 123 time sync aligned correlation",
  html: `<h2>NTP and cross-capture correlation</h2><p>Choose NTP client / server in Capture time synchronization or Multi-capture packet tracking. Filter <code>ntp &amp;&amp; ntp.mode == 3</code> for requests. The raw 64-bit origin and transmit timestamps identify candidates; duplicate keys and unequal payloads are excluded by synchronization. This aligns observations of the same packet, not the clock of the NTP client. NTP timestamp fields are raw hexadecimal values, not Unix time. NTPv3/v4 client and server messages are decoded. Periodic polling may provide repeated anchors if both capture points observe the same traffic. The poll exponent is a nominal interval, not a guarantee of observations. No server trust or absolute clock accuracy is inferred.</p><p>After applying alignment, open Event correlation, enable Correlate aligned captures in the detection settings and Recompute. Only captures sharing the applied reference clock can be grouped together. Unaligned captures stay separate. First evidence and duration use the corrected clock for aligned groups; original packet timestamps stay unchanged. A shared endpoint or time proximity is evidence of association, not causation. Resetting the alignment rebuilds cross-capture correlation.</p>`,
});
helpTopics.push({
  id: "sync-discovery",
  title: "Synchronization source discovery",
  keywords: "NTP PTP clock drift candidates discovery DHCP LLDP HTTP chunked",
  html: `<h2>Synchronization source discovery</h2><p>Open Analyze → Capture time synchronization and choose Discover sources. Candidate sources are grouped by protocol and endpoint or PTP clock identity. Select a candidate to preview an alignment; Apply alignment is always explicit.</p><p>Unique matches require identical captured payload. PTP transparent clocks may alter the correction field, preventing strict matches. Rank is a heuristic based on match count, time span, uniqueness and residuals, not an accuracy guarantee.</p><p>NTP poll seconds, server clock status, PTP headers, DHCPv4 options, LLDP, ARP addresses, ICMP echo fields and TCP SACK blocks are filterable. HTTP chunked framing recognizes complete wire messages, including trailers, but does not dechunk bodies.</p>`,
});
helpTopics.push({
  id: "protocol-preview",
  title: "Protocol engine preview",
  keywords: "SOME/IP TP reassembly IGMP signal compare corrected UTC",
  html: `<h2>Protocol engine preview</h2><p>SOME/IP-TP segments on recognized UDP ports are reconstructed in Unified Reassembly. Filter <code>someip.tp</code> or <code>someip.tp.status</code>. Overlap, repeated identities and missing bytes are not silently accepted. Limits: 4 MiB per reconstructed message and 64 MiB retained TP data. A datagram must contain exactly one segment. IGMP group reports describe observed messages, not proven membership.</p><p>Signal Comparison supports Corrected UTC after applying a shared clock model. Original timestamps and exports remain unchanged.</p>`,
});
helpTopics.push({
  id: "shared-time",
  title: "Shared time navigation and clock monitoring",
  keywords: "timeline signal dashboard UTC NTP PTP clock SACK",
  html: `<h2>Shared time navigation</h2><p>Zoom in Communication timeline, then choose Signals or Dashboard. The next view uses the same visible range, capture scope and traffic filter, on the selected original or corrected clock. The origin is the reference packet if set, otherwise the visible range start. The signal view also receives both measurement cursors. This is a one-way transfer between dialogs, not a live linked multi-window layout.</p><h2>Clock traffic monitor</h2><p>In Capture time synchronization, expand Clock traffic monitor and refresh. Observed intervals and server status are shown per clock traffic source. The monitor does not infer a device's true UTC accuracy.</p><p>TCP SACK left and right edges are filterable. The current ACK reports covered pending payload bytes separately from cumulative bytes in flight. SACK reneging and a persistent scoreboard are not modeled.</p>`,
});
helpTopics.push({
  id: "application-reassembly",
  title: "TLS and OPC UA application reassembly",
  keywords: "TLS handshake record OPC UA MSG chunk service nodeid plaintext",
  html: `<h2>TLS plaintext handshake</h2><p>Unified Reassembly recognizes messages spanning multiple TLS records, starting with a structurally valid ClientHello or ServerHello in a direction. It stops at other record types; no encrypted TLS payload is decrypted. Exports contain the handshake message, not record headers.</p><h2>OPC UA MSG chunks</h2><p>A captured OPN with SecurityPolicy#None automatically enables UA Binary decoding. For a known plaintext capture that starts midstream, enable the None assumption in Transactions and recalculate. OPN, MSG and CLO chunks are joined using channel, token, RequestId and consecutive sequence numbers. Aborted, incomplete or discontinuous messages are not emitted as complete. Numeric namespace-zero service encoding IDs are exposed if present. Exports contain the reconstructed binary message body. Signed/encrypted channels are not decoded. Unknown services and custom ExtensionObjects are explicitly reported as unsupported or raw.</p>`,
});
helpTopics.push({
  id: "md-multicast",
  title: "TRDP MD multicast replies",
  keywords: "TRDP MD multicast session request reply repliers",
  html: `<h2>TRDP MD multicast replies</h2><p>UDP multicast requests with a unique requester and session UUID can be associated with multiple distinct unicast repliers. Each observed replier produces a transaction. The count is observed replies, not the configured expected count. Repeated replies from one source are marked ambiguous. Reused session keys and competing unicast requests are left to conservative standard matching.</p><p>Filter <code>transaction.multicast</code>, <code>transaction.reply_count</code>, or <code>transaction.reply_source</code>. Confirm messages use the existing reply/confirm matching. Missing individual repliers cannot be inferred without an expected endpoint list.</p>`,
});
helpTopics.push({
  id: "http-websocket",
  title: "HTTP bodies & WebSocket",
  keywords: "HTTP chunked HEAD upgrade WebSocket masking fragmentation body export",
  html: `<h2>HTTP bodies &amp; WebSocket</h2><p>Unified Reassembly pairs HTTP/1.1 requests and responses in stream order, extracts Content-Length and chunked bodies, and respects bodyless HEAD and status responses. Select HTTP Body to export the transfer-decoded payload; content compression is not removed.</p><p>Cleartext WebSocket messages are decoded after an observed, verified opening handshake on HTTP ports. Client masks and continuation frames are removed. Control frames can occur between fragments. Negotiated extensions, TLS-encrypted WebSocket, close-delimited HTTP bodies and incomplete handshakes are not decoded by this path.</p><p>Filters: <code>reassembled.http.body.length &gt; 0</code>, <code>reassembled.websocket</code>, <code>reassembled.websocket.opcode == 1</code>.</p><p>IGMPv3 <code>igmp.records</code> preserves group-to-source-list associations as JSON strings; reports are evidence, not proof of current membership.</p>`,
});
helpTopics.push({
  id: "multicast-observations",
  title: "Multicast observations",
  keywords: "IGMP membership query report multicast group source list",
  html: `<h2>Multicast observations</h2><p>Analyze → Multicast observations lists one row per observed IGMP group record, including its associated source list and UTC timestamp. Search by group, reporter or source. Select a row and filter its original frame or export the records as CSV. Reports and leaves are observations only; receiver membership can change or be unobserved. IGMPv3 query source lists and IPv6 MLD are not yet decoded here.</p>`,
});
{
  const h = helpTopics.find((x) => x.id === "application-reassembly");
  if (h) {
    h.html +=
      '<h3>OPC UA service names</h3><p>Known namespace-zero binary encoding identifiers are mapped to service names, for example <code>reassembled.opcua.message.service_name == "ReadRequest"</code>. RC6 decodes common service headers and parameters, including typed Variants, DataValues, Browse results and subscriptions. A captured SecurityPolicy#None OPN enables automatic decoding; use the explicit assumption only for known plaintext midstream captures.</p>';
  }
}
helpTopics.push({
  id: "analysis-workspace",
  title: "Analysis workspace and linked time views",
  keywords: "workspace zip restore profiles annotations clocks cursor time range",
  html: `<h2>Analysis workspace</h2><p>File → Analysis workspace (ZIP) saves full original captures, model scopes, profiles, decoder definitions, annotations, clock models, analysis settings and linked time range. Open the workspace ZIP in an empty capture session, select all entries and confirm replacement of profiles and decoders. Lua execution is opt-in. The ZIP limit is 256 MiB. Captures contain original network data, including data outside the model scope.</p><h3>Linked time views</h3><p>Communication timeline, Signal Timeline and Dashboard share a visible range in UTC coordinates. Use the navigation buttons to switch views. Clear linked range to start fresh. The main packet filter is not changed.</p>`,
});
helpTopics.push({
  id: "lua-compatibility",
  title: "Lua dissector API",
  keywords: "wireshark lua protofield tvb bytearray expert preference pdu plugin",
  html: `<h2>Lua dissector API (preview)</h2><p>In Settings → Plugins import a trusted .lua file and enable it. PacketExplorer supports the original register_field/register_dissector API and a limited Wireshark-style Lua 5.4 compatibility layer.</p><pre>local p = Proto('example','Example')
local f = ProtoField.uint16('example.seq','Sequence',base.DEC)
p.fields = {f}
function p.dissector(buf,pinfo,tree)
  if buf:len() &lt; 2 then return end
  tree:add(p,buf()):add(f,buf(0,2))
  pinfo.cols.protocol = 'EXAMPLE'
end
DissectorTable.get('udp.port'):add(32000,p)</pre><p>Use <code>example.seq == 42</code> as a display filter. The buffer starts at the transport payload, not the Ethernet header. Use <code>pinfo.packetscope_stage</code> to distinguish packet, datagram and framed TCP PDU calls. Use the normal field name (for example <code>myproto.field1 == 42</code>) for either an ordinary packet or a reconstructed message. <code>pdu.myproto.field1</code> and <code>reassembled.myproto.field1</code> restrict a filter to the respective reconstruction stage. The registered protocol name <code>myproto</code> matches successful dissection and is offered in autocomplete. TCP framing must already be configured/supported.</p><h3>Supported subset</h3><p>ProtoField integers, booleans, floats, strings, bytes, IPv4 and MAC; TvbRange reads and bitfields; ByteArray raw/hex and slicing; tree:add/add_le; Lua-only nested dissectors; basic pinfo and columns; ProtoExpert messages; preference defaults. Wide integers are decimal strings, bytes are hex strings. The tree is flattened, repeated fields retain their last value. Expert severity, preference UI, general Wireshark built-in dissectors, Field.new, postdissectors, listeners, file handlers, desegmentation and arbitrary Tvb encodings are not implemented. Use trusted Lua only. Wasmoon is required at runtime.</p>`,
});
helpTopics.push({
  id: "lua-native",
  title: "Native Lua decoder plans",
  keywords: "lua native fixed layout optimizer",
  html: `<h2>Native Lua decoder plans</h2><p>Compiled IR automatically binds supported fixed layouts after local module initialization. The IR export reports the engine and field offsets for each registered protocol. Bounds, widths, masks and endian order are retained. Unsupported shapes stay on the existing IR path; no dynamic JavaScript generation or Wasmoon fallback.</p><p>Native plans are internal read-only layouts, not editable Protocol Designer definitions. The supported subset includes fixed field reads, simple short-packet guards, expert messages and selected Info/Protocol expressions.</p>`,
});
helpTopics.push({
  id: "lua-ir",
  title: "Compiled Lua & local modules",
  keywords: "lua ir compiler module require dependency engine safety",
  html: `<h2>Compiled Lua &amp; local modules</h2><p>Assignments without <code>local</code> are accepted as implicit globals and reported as source-line warnings. Compiled IR isolates them per file and resets packet-time assignments after every decode; use Wasmoon for state that must persist across packets. Unknown identifiers and unsupported APIs remain errors.</p><p>Select a packet or complete message, then use Settings → Plugins → Debug → Debug selection. Filter Watch by variable, type, value or scope. Choose a Call Stack frame to inspect its source and variables at the call site. Stepping resumes at the current instruction. Open Memory Watch for the full selected payload in paged hex/ASCII. Select a buffer variable to follow its range, or enter a decimal/hex offset. The isolated per-selection trace does not alter indexed values. Compiled IR and Wasmoon source-level traces and explicit JavaScript checkpoints are supported. </p><p>Settings → Plugins defaults to Compiled IR. It parses supported Lua into a bounded internal instruction plan and decodes binary payloads without Wasmoon or hex conversion. Unsupported syntax or dependencies fail closed; trusted legacy Wasmoon is a separate explicit choice.</p><p>Import helper files as Lua plugins, click Entry to mark each helper as Module, then enable it. Example: <code>lib.binary.lua</code> can be loaded with <code>local binary = require("lib.binary")</code>. Enable the entry script last. A module is loaded once per activation, not as a standalone entry. Select Lua folder… to preserve relative paths. Both engines resolve dotted paths and package init.lua: require("alarming.operational") uses alarming/operational.lua or alarming/operational/init.lua. Compiled IR requires literal load-time names. Wasmoon also uses load-time dynamic names and real package.loaded caching; cached modules can be required later. New modules cannot be initialized inside a packet callback, and no filesystem/network fallback is performed by the project require resolver. The compiled subsets of math and string also resolve internally through require(). All enabled entries share one local module namespace. Export compiler IR saves AST, routes, fields, dependency graph and optimization counts as JSON, not executable JS. Fixed literal ranges in numeric reads and tree:add/add_le are specialized to direct DataView access, with runtime tag guards and unchanged bounds and instruction budgets. Other calls retain the generic IR path.</p><p>Supported subset: local variables and functions, fixed assignments, if/elseif/else, return, basic expressions, tables, Proto/ProtoField, UDP/TCP registration, common TvbRange reads and expert messages. Numeric integer for loops, direct ipairs(table) and pairs(table) loops, while and repeat/until (including nesting and break), and #table use the bounded IR path. pairs visits existing numeric and string keys, with no guaranteed order; #table counts consecutive entries from index 1. RC29 adds Proto.new / ProtoField.new, multi-assignment and multiple returns, read-only ByteArray operations, IPv6 and registered Lua subdissector calls. Custom iterators, dynamic imports, mutable ByteArray operations, native Wireshark subdissectors (except raw data detail fallback), mutable packet-time global state and full Lua numeric semantics are not supported. Bounds checks and instruction/call budgets apply; this is not an audited security sandbox.</p>`,
});
helpTopics.push({
  id: "perfWorkflow",
  title: "Capture workflow performance",
  keywords: "benchmark performance load filter memory analysis timing workers large captures",
  html: `<h2>Capture workflow performance</h2><p>Open Settings → Performance Lab to inspect and export the latest load and filter measurements. The analysis timing breakdown includes transport indexing, application reassembly, TCP performance, transaction analysis, TRDP and anomalies/correlation. Timings are wall-clock measurements including asynchronous yields, not CPU profiles.</p><p>Displayed delta columns are cleared in bulk before rebuilding the displayed view. Timeline building collects automatic track rows in a single pass when the group count is within the track limit; for larger inventories the two-pass selection remains in use.</p><p>Typed-array memory figures exclude JavaScript object overhead, dictionaries, raw file cache and W2UI. A loaded capture is not equivalent to a fully rendered packet list benchmark. See the release kit for reproducible synthetic PCAP tests.</p>`,
});
helpTopics.push({
  title: "WebSocket capture source",
  keywords: "live stream pcap pcapng websocket snapshot capture source",
  html: `<h2>WebSocket capture source</h2><p>Open File → Open WebSocket, enter a ws:// or wss:// endpoint and connect. The server sends binary PCAP or PCAPNG bytes, beginning with the capture header. Messages may split or combine records. Stop receiving and import, or analyze an immutable snapshot while the connection continues. The normal capture import time explorer and model filter are available. Snapshots are separate captures and may contain overlapping packets. Save capture exports the received complete prefix. Incomplete trailing records are omitted; invalid framing or buffer overflow stops reception. The byte/packet limits are per connection; committed raw bytes remain available and no rolling eviction or automatic reconnect is performed. Enable Live append for continuous grid refresh. Analysis → Adaptive loads bounded batches and defers expensive full IP/application analyses, showing analysis pending on stale snapshots. Choose Every batch for immediate derived fields. On disconnect, the final pass catches up even when no packet bytes remain pending. Receive-array size does not measure total RAM. HTTPS pages normally require WSS.</p>`,
});
helpTopics.push({
  id: "liveappend",
  title: "WebSocket live append",
  keywords:
    "live capture chunk skip time filter load event append socket pcapng ssh tcpdump remote windows pipe py stdin 8088",
  html: `<h2>WebSocket live append</h2><p>In File → Open WebSocket, enable <b>Live append (skip time explorer)</b> before connecting. Close the dialog to watch the packet list. Every selected interval, new complete records are loaded through the normal capture loader without the Time Explorer or model filter. Select 50 / 100 / 250 ms for interactive work (100 ms default); 1–10 s reduces refresh overhead. The interval is a scheduling target, not a latency guarantee. Adaptive low-latency mode publishes physical packets first and schedules the first full analysis separately; derived fields may lag until the analysis snapshot catches up. Every batch performs full analysis before publishing. The Live latency panel reports browser receive to grid submission, for the oldest complete packet per append batch, with last / mean / P95 / P99 / max over the latest 256 batches. It does not measure paint, remote network delay, or actual application response time; those require capture timestamps and synchronized clocks when comparing different hosts. The last applied display filter stays active; you can type freely while updates arrive. Press Enter or Apply to commit the new expression. Requests during a batch are processed after indexing. Imports are serialized and the last batch is flushed after disconnect. No existing packets are imported again by live append.</p><p>Each connection is one logical capture; frame offsets, source numbering and PCAPNG section/interface metadata are preserved. TCP/IP reassembly and capture-specific analyses span chunks. Save capture exports the original complete byte stream. The receive buffer remains bounded; no automatic deletion or rolling retention is performed. Snapshot/import buttons are disabled in live mode to prevent duplicate imports.</p><h3>Remote capture via SSH (Windows Command Prompt)</h3><p>From the release folder, install the Python dependency once:</p><pre>py -m pip install "websockets&gt;=15,&lt;17"</pre><p>For an authorized capture on a remote Linux host, pipe tcpdump's binary PCAP output through SSH into the local server:</p><pre>ssh -T root@192.168.0.100 "tcpdump -O -i any -s 0 -U -w - 'tcp port 80'" | py examples/websocket_capture_server.py --host 127.0.0.1 --port 8088 -</pre><p>Connect PacketExplorer to <code>ws://127.0.0.1:8088/capture</code>. Enable Live append, choose the refresh interval and click Connect. The server runs on the browser computer and binds only to loopback. Use a binary-safe pipe (Windows Command Prompt or a suitable shell); do not use a text-converting PowerShell pipeline. <code>-T</code> avoids a remote pseudo-terminal, <code>-U</code> flushes packets promptly, <code>-s 0</code> captures full packets, <code>-O</code> disables the capture-filter optimizer, and the final <code>-</code> reads PCAP from stdin. Restart the pipeline for another connection. Prefer a capture-authorized non-root account where possible.</p>`,
});
helpTopics.push({
  id: "live-continuous",
  title: "Continuous live capture",
  keywords: "websocket live append pause follow capture chunks",
  html: `<h2>Continuous live capture</h2><p>File → Open WebSocket → Live append loads one growing logical capture per connection. Only new complete records are decoded; original bytes, source frame numbers and PCAPNG section/interface identifiers are preserved. The import time and model filters are skipped, not the display filter. TCP and IP reassembly and TRDP analysis span chunk boundaries. Global analyses are rebuilt after each append. Follow live advances the packet page and the visible chart range; Pause display updates buffers incoming data until resumed (final complete data is flushed on disconnect). Open Communication Timeline, Signal Timeline and Dashboard are refreshed. Other modal dialogs postpone appends. Live annotations are session/workspace-only. Save capture exports the received complete prefix. Stop reception before clearing or closing captures.</p>`,
});
helpTopics.push({
  id: "release-quick-start",
  title: "Quick start & release notes",
  keywords: "getting started demo pcap security offline local web socket",
  html: `<h2>Quick start</h2><ol><li>Open a trusted PCAP or PCAPNG file, or import a demo bundle.</li><li>Select the import time range and optional model filter, then load.</li><li>Enter <code>trdp.comid == 1001</code> or <code>tcp</code> in the display filter.</li><li>Use Analyze for reassembly, communication timelines, fingerprints and time synchronization.</li><li>Save a full analysis workspace to resume the investigation later.</li></ol><h2>Release candidate</h2><p>Packet decoding runs locally. The online edition loads W2UI from a pinned CDN. The restricted compiled Lua engine is the default; only run trusted plugins. Workspace ZIPs include full original capture files. Offline builds require authentic W2UI assets; external WebSocket sources are optional. This candidate is not a security-certified application.</p>`,
});
helpTopics.push({
  id: "analysis-performance",
  title: "Fast mode and capture loading",
  keywords: "performance fast mode analysis append open",
  html: `<h2>Automatic analysis</h2><p>Settings → Performance &amp; Storage lets you disable optional analysis passes individually or select Fast mode. Basic decoding, filters and original data remain available. Re-enable analysis and save to recompute the loaded captures. Open replaces the current captures only when Load is confirmed; File → Append retains them. Live WebSocket loads continue to append.</p>`,
});
const helpIndex = helpTopics.map((t) => {
  const el = document.createElement("div");
  el.innerHTML = t.html;
  return {
    ...t,
    search: (t.title + " " + t.keywords + " " + el.textContent).toLowerCase(),
  };
});
let rc22FieldPage = 0;
function rc22Suggestions(catalog, word) {
  const q = word.toLowerCase(),
    all = [...catalog],
    prefix = all.filter(([k]) => k.toLowerCase().startsWith(q));
  const options = prefix.length
    ? prefix
    : all.filter(([k, d]) => (k + " " + d).toLowerCase().includes(q));
  return options
    .sort(
      ([a], [b]) =>
        (a === word ? -1 : b === word ? 1 : 0) ||
        (!word ? Number(a.includes(".")) - Number(b.includes(".")) : 0) ||
        a.localeCompare(b)
    )
    .slice(0, 80);
}
function rc22Example(k) {
  const samples = {
    "opcua.value.bytes": "opcua.value.bytes contains 04:00:00",
    "frame.bytes": "frame.bytes contains 04:00:00:02",
    "udp.payload": 'udp.payload contains "ERROR"',
    "tcp.payload": "tcp.payload[0:2] == 01:02",
    frame: 'frame contains "ERROR"',
    "ip.addr": "ip.addr == 192.168.1.0/24",
    "udp.port": "udp.port in {53, 514}",
    "tcp.flags.syn": "tcp.flags.syn == 1",
    "frame.cap_len": "frame.cap_len < frame.len",
    "opcua.service_name": 'opcua.service_name == "ReadRequest"',
    "dns.qry.name": 'dns.qry.name == "server.local"',
    "trdp.comid": "trdp.comid == 1001",
  };
  return samples[k] || k;
}
function renderHelpFields() {
  const input = $("helpFieldSearch");
  if (!input) {
    return;
  }
  if (!$("rc22FieldProtocol")) {
    const select = node("select", {
      id: "rc22FieldProtocol",
      "aria-label": "Protocol",
    });
    const groups = [...new Set([...fields().keys()].map((k) => k.split(".")[0]))].sort();
    select.append(
      node("option", { value: "", text: "All protocols" }),
      ...groups.map((k) => node("option", { value: k, text: k }))
    );
    select.onchange = () => {
      rc22FieldPage = 0;
      renderHelpFields();
    };
    const controls = node(
      "div",
      { class: "analysisTools" },
      select,
      button("Previous", () => {
        rc22FieldPage--;
        renderHelpFields();
      }),
      button("Next", () => {
        rc22FieldPage++;
        renderHelpFields();
      })
    );
    input.after(controls);
    input.oninput = () => {
      rc22FieldPage = 0;
      renderHelpFields();
    };
    const hint = node("p", {
      text: "Catalog includes built-in, registered plugin, virtual and discovered fields. Availability depends on capture and enabled analyses. Ctrl+Space in the main filter opens suggestions. Examples use PacketExplorer syntax.",
    });
    controls.after(hint);
  }
  const proto = $("rc22FieldProtocol").value,
    q = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const rows = [...fields()]
    .filter(
      ([k, v]) =>
        (!proto || k.split(".")[0] === proto) &&
        q.every((t) => (k + " " + v).toLowerCase().includes(t))
    )
    .sort((a, b) => a[0].localeCompare(b[0], "en"));
  const size = 100,
    pages = Math.max(1, Math.ceil(rows.length / size));
  rc22FieldPage = Math.max(0, Math.min(pages - 1, rc22FieldPage));
  $("helpFieldCount").textContent =
    fmt(rows.length) + " fields · Page " + (rc22FieldPage + 1) + " / " + pages;
  const table = node(
    "table",
    {},
    node(
      "tr",
      {},
      node("th", { text: "Field" }),
      node("th", { text: "Description / example" }),
      node("th", { text: "Actions" })
    )
  );
  for (const [key, desc] of rows.slice(rc22FieldPage * size, (rc22FieldPage + 1) * size)) {
    const expr = rc22Example(key);
    table.append(
      node(
        "tr",
        {},
        node("td", {}, node("code", { text: key })),
        node("td", {}, node("div", { text: String(desc ?? "") }), node("code", { text: expr })),
        node(
          "td",
          {},
          button("Insert", () => {
            $("helpDialog").close();
            $("filter").value = key;
            hideSuggest();
            $("filter").className = "";
            $("filter").focus();
          }),
          node("button", {
            type: "button",
            text: "Apply example",
            "data-help-filter": expr,
          })
        )
      )
    );
  }
  $("helpFieldList").replaceChildren(table);
}
function showHelpTopic(id) {
  const t = helpTopics.find((x) => x.id === id);
  if (!t) {
    return;
  }
  helpCurrent = id;
  $("helpArticle").innerHTML = t.html;
  $("helpArticle").scrollTop = 0;
  for (const b of $("helpNav").querySelectorAll("button")) {
    b.setAttribute("aria-current", String(b.dataset.topic === id));
  }
  if ($("helpNav").scrollWidth > $("helpNav").clientWidth) {
    $("helpNav")
      .querySelector("[aria-current=true]")
      ?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
  if (id === "fields") {
    rc22FieldPage = 0;
    renderHelpFields();
  }
}
function filterHelp() {
  const q = $("helpSearch").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matched = helpIndex.filter((t) => q.every((x) => t.search.includes(x)));
  const ids = new Set(matched.map((t) => t.id));
  for (const b of $("helpNav").querySelectorAll("button")) {
    b.hidden = !ids.has(b.dataset.topic);
  }
  $("helpNoResults").hidden = !!matched.length;
  if (!matched.length) {
    $("helpArticle").innerHTML =
      "<h2>No matching help topics</h2><p>Try a shorter search, such as <b>jitter</b>, <b>Lua</b> or <b>reassembly</b>.</p>";
    helpCurrent = "";
    return;
  }
  if (!ids.has(helpCurrent)) {
    showHelpTopic(matched[0].id);
  }
}
function openHelp() {
  if ($("helpDialog").open) {
    return;
  }
  $("helpSearch").value = "";
  $("helpFeedback").textContent = "F1 · Esc to close";
  filterHelp();
  showHelpTopic(helpCurrent || "start");
  $("helpDialog").showModal();
  $("helpSearch").focus();
}
$("helpNav").replaceChildren(
  ...helpTopics.map((t) => node("button", { text: t.title, type: "button", "data-topic": t.id }))
);
$("helpNav").onclick = (e) => {
  const b = e.target.closest("button[data-topic]");
  if (b) {
    showHelpTopic(b.dataset.topic);
  }
};
$("helpSearch").oninput = filterHelp;
$("helpClose").onclick = () => $("helpDialog").close();
$("help").onclick = openHelp;
$("helpArticle").onclick = async (e) => {
  const b = e.target.closest("[data-help-filter]");
  if (!b) {
    return;
  }
  const expr = b.dataset.helpFilter;
  if (busy) {
    $("helpFeedback").textContent = "Capture processing is in progress.";
    return;
  }
  try {
    registry.compileView(expr);
  } catch (err) {
    $("helpFeedback").textContent = "Filter unavailable: " + err.message;
    return;
  }
  $("helpDialog").close();
  $("filter").value = expr;
  hideSuggest();
  await applyFilter();
  $("filter").focus();
};
document.addEventListener("keydown", (e) => {
  if (e.key === "F1" && !document.querySelector("dialog[open]:not(#helpDialog)")) {
    e.preventDefault();
    openHelp();
  }
});
