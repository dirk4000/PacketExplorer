# v0.13.0 dependency review (2026-12-22)

- Project: MIT selected by owner, distinct from third-party licenses.
- W2UI 2.0.0: referenced via pinned CDN; not vendored in the online release. The upstream release is https://github.com/vitmalina/w2ui/releases/tag/2.0.0. Local test assets contain the 2.0.0 banner. Package metadata previously indicated MIT; the exact upstream license text and asset provenance must be verified via `tools/fetch_w2ui.py` before embedding it. The optional offline builder is not distributed as an already qualified binary.
- Wasmoon 1.16.0: upstream repository https://github.com/ceifa/wasmoon declares MIT; repository package metadata identifies 1.16.0. Exact embedded asset digests are recorded below. Existing `WASMOON-NOTICES.txt` and HTML include Wasmoon and Lua notices.
- Lua: https://www.lua.org/license.html confirms the upstream MIT license. The bundled Lua-specific notice identifies the 5.4.6 source and its original copyright years.
- Pending: exact pinned npm distribution license/provenance, bundled toolchain/runtime notices, and any additional rights pertaining to test fixtures and specifications. This is a preliminary review, not a complete license or compliance certification.

# Dependency and specification review (draft)

Runtime URLs used by the current HTML:
- W2UI 2.0.0: https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js and matching CSS. Upstream: https://github.com/vitmalina/w2ui
- Wasmoon 1.16.0: https://cdn.jsdelivr.net/npm/wasmoon@1.16.0/dist/ . Upstream: https://github.com/ceifa/wasmoon

W2UI is referenced, not vendored. RC70 embeds the original pinned Wasmoon assets (see WASMOON-NOTICES.txt). Before distribution, verify the upstream licenses and required notices for the exact versions, including any transitive WebAssembly/Lua components. No claim is made here that licensing review is complete.

Protocol reference starting points:
- NTP: RFC 5905 — https://www.rfc-editor.org/rfc/rfc5905
- DHCP: RFC 2131 / 2132 — https://www.rfc-editor.org/rfc/rfc2131
- TLS: RFC 8446 — https://www.rfc-editor.org/rfc/rfc8446
- WebSocket: RFC 6455 — https://www.rfc-editor.org/rfc/rfc6455
- IGMPv3 reports: RFC 3376 — https://www.rfc-editor.org/rfc/rfc3376
- Selected OPC UA service identifier/name pairs: https://github.com/OPCFoundation/UA-Nodeset/blob/latest/Schema/NodeIds.csv (selected standard identifiers, no upstream library bundled)
- HTTP framing: RFC 9112 — https://www.rfc-editor.org/rfc/rfc9112
- OPC UA Part 6, 6.7 — https://reference.opcfoundation.org/specs/OPC-10000-6/6.7
- AUTOSAR SOME/IP protocol specification — https://www.autosar.org/fileadmin/standards/R22-11/FO/AUTOSAR_PRS_SOMEIPProtocol.pdf

No standard-conformance certification is claimed.

RC.1 provides `tools/build_offline.py` for authentic locally supplied W2UI 2.0.0 ES-module/CSS assets and the associated license. It records SHA-256 hashes, embeds the supplied license text and disables legacy Wasmoon in the offline edition. No upstream dependency binaries have been added to this kit. Verify authenticity, complete notices and actual offline behavior before distribution.

RC.2 preliminary metadata review: upstream npm metadata lists W2UI 2.0.0 and Wasmoon 1.16.0 as MIT (https://www.npmjs.com/package/w2ui and https://www.npmjs.com/package/wasmoon). This does not substitute for checking exact asset notices, Lua/WASM components, or project authorship. `tools/fetch_w2ui.py` retrieves the pinned npm package without running package scripts and records asset SHA-256 and npm integrity. No W2UI assets are shipped in this kit.

RC64 reference material (independent implementation, no copied dissector source):
- RFC 1006: https://www.rfc-editor.org/rfc/rfc1006
- Wireshark S7comm protocol overview: https://wiki.wireshark.org/S7comm/
- S7 field reference: https://www.wireshark.org/docs/dfref/s/s7comm.html

RC65 TLS specifications (independent implementation using browser Web Crypto): RFC 5246, RFC 5288, RFC 8446 and RFC 9850. The sample key log contains only local synthetic-fixture keys. OpenSSL is used by the optional fixture generator, not bundled or required at runtime.


RC66 HTTP/2 and HPACK references: RFC 9113 (https://www.rfc-editor.org/rfc/rfc9113) and RFC 7541 (https://www.rfc-editor.org/rfc/rfc7541), including standard numeric HPACK code-table constants. Independent implementation; no third-party decoder source bundled. The optional fixture generator uses installed libnghttp2 and Python ssl/OpenSSL to create independent encoded test data. These are not runtime dependencies.


RC67 reference material (independent implementation, no copied dissector source):
- EtherCAT Slave Controller technology, section 2.2 (Beckhoff): https://download.beckhoff.com/download/document/io/ethercat-development-products/ethercat_esc_datasheet_sec1_technology_2i3.pdf
- EtherCAT command and datagram overview: https://infosys.beckhoff.com/content/1033/tc3_io_intro/1257993099.html
- PROFINET frame fields: https://www.wireshark.org/docs/dfref/p/pn_rt.html and https://www.wireshark.org/docs/dfref/p/pn_dcp.html
- PROFINET cyclic/acyclic/DCP overview: https://github.com/flyboy82/p-net-rtlabs_profinet/blob/master/doc/profinet_details.rst


RC68 reference specifications: RFC 9000 (https://www.rfc-editor.org/rfc/rfc9000), RFC 9001 (https://www.rfc-editor.org/rfc/rfc9001), RFC 9114 (https://www.rfc-editor.org/rfc/rfc9114), RFC 9204 (https://www.rfc-editor.org/rfc/rfc9204), including standard numeric test vectors and static table constants. Independent JavaScript implementation; Python cryptography is used only by the optional fixture generator, not bundled or required at runtime.

RC70 — Wasmoon 1.16.0: the original npm distribution files match the separately fetched jsDelivr files byte-for-byte. The standard HTML contains their Base64 representation, decoded only when selected. Upstream MIT and Lua 5.4 notices are included in WASMOON-NOTICES.txt and the HTML. Complete transitive build-tool/compiler-runtime license review remains a release gate.

- npm tarball SHA-256: 7a07cb6d39af10911fabd50740833477b18b47b6f03148f15218edf474c8af56
- dist/index.js SHA-256: dc2dcf019449008bb224370052473dc760db28b3ba14fc604e1ca3e8646af35d
- dist/glue.wasm SHA-256: 95f3f19ddb740125883bc41d5ec670cd0828e7b58c8bdad385323cbff497b55c
