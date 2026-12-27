# Syslog text migration regression (RC47)

This is a synthetic UDP port 9999 example reconstructed from the screenshot, not the user's full script or an RFC 5424 implementation.

RC47 generates native replaceAll, matchAll and slice operations. The regexes are declared once outside decode; there is no Lua pattern parser or generic matcher in this generated plugin. Reconvert older JS drafts to obtain the optimization.

## Demonstrated operations

- Read the raw TVB as a Lua byte string, replace tabs, remove CR/LF in the Info column, truncate with :sub(1,120).
- Register six filterable fields. Use generated message/count items with no packet byte selection. Create a named subtree per attribute.
- Extract attribute names and values using gmatch with two captures and trim using chained gsub.
- Use scalar and two-return gsub. The converted JS is produced directly by the converter, without manual edits.

## Try it in PacketExplorer

1. Settings → Plugins → Import Lua; enable syslog-text.lua and use Compiled IR.
2. Open syslog-text.pcap; it has eight packets including both communication directions, empty data, whitespace, high bytes, repeated keys and a long message.
3. Select packet 1. Expect Info “INFO    device= motor  ; temp= 42 ; state= ready  ”, three attributes and generated fields.
4. Settings → Plugins → Convert to JS … on the Lua row. Download the draft. There should be no unresolved issues for this fixture.
5. Disable the Lua entry; import and explicitly enable the reviewed JS. Alternatively use the included unchanged syslog-text.js.
6. Compare the tree and Info. Try filters js.syslog9999.attr_count == 3 (frames 1, 7) and js.syslog9999.value == "motor" (frame 1).

The original unframed Lua IR indexes only the last occurrence of a repeated field; JS retains all occurrences. Both trees preserve each attribute in order. String values use byte-oriented semantics, not Unicode character indices.

Reproduce fixture: python tests/generate_syslog_text_fixture.py. Validate: node tests/lua-port-rc46.mjs, node tests/lua-port-rc47.mjs, python tests/syslog-text-native-lua.py, python tests/syslog-text-browser.py (requires Chromium). The browser test was not run successfully in the RC46/47 environment.
