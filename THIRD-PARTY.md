# v0.13.0 dependency review (2026-12-22)

- Project: MIT selected by owner, distinct from third-party licenses.
- W2UI 2.0.0: the online release loads assets from the pinned CDN. The npm archive declares MIT and omits the license file. [W2UI-NOTICES.txt](W2UI-NOTICES.txt) contains the verbatim license from the [upstream 2.0.0 tag](https://github.com/vitmalina/w2ui/blob/2.0.0/license.txt), Git blob `9801b51d4731801dca9a7b0b9595ce71d6dd2efc`. `tools/fetch_w2ui.py` checks the pinned npm archive and notice digests, records their provenance, and embeds the notice in the offline candidate.
- W2UI asset provenance: both pinned CDN files match the checked npm archive byte for byte. SHA-256: ES module `b5c48efdc1999bb70ca9b8d7ce0b78a4f629156c029fcf7245b6e0993fdb640c`, CSS `b6ea6e8f2a27d069f16e85e8349919e74654d8f72d5d0b5de90dbe8517abdfad`.
- Wasmoon 1.16.0: the embedded JS and WASM match the pinned npm archive byte for byte. The Wasmoon MIT text in `WASMOON-NOTICES.txt` matches the package license. See the asset digests below and the [npm package metadata](https://registry.npmjs.org/wasmoon/1.16.0).
- Lua: the npm release's recorded source commit `87c783a8d0bf65afeda933fa47d8dc996be53bb3` points to Lua submodule `be908a7d4d8130264ad67c5789169769f824c5d1`. The HTML and `WASMOON-NOTICES.txt` carry the notice from that recorded Lua 5.4.5 source, including the 1994–2022 copyright years. [Lua submodule header](https://github.com/lua/lua/blob/be908a7d4d8130264ad67c5789169769f824c5d1/lua.h)
- Emscripten provenance: the Wasmoon 1.16.0 [publish workflow](https://github.com/ceifa/wasmoon/blob/87c783a8d0bf65afeda933fa47d8dc996be53bb3/.github/workflows/publish.yml) invokes `setup-emsdk@v12` with its [default `latest` input](https://github.com/mymindstorm/setup-emsdk/blob/v12/action.yml). The [historical SDK manifest](https://github.com/emscripten-core/emsdk/blob/e2627e265d940db5ea58dffa63e490375bfc92e5/emscripten-releases-tags.json) resolves that alias to SDK release `2ce4170cef5ce46f337f9fd907b614a8db772c7d` / Emscripten 3.1.50 at the npm publication cutoff. Rebuilding the recorded `build.sh` with Lua submodule `be908a7d4d8130264ad67c5789169769f824c5d1` using `emcc 3.1.50` (source commit `047b82506d6b471873300a5e4d1e690420b582d0`) and LLD 18.0.0 produced the published 271,581-byte `glue.wasm` byte for byte: SHA-256 `95f3f19ddb740125883bc41d5ec670cd0828e7b58c8bdad385323cbff497b55c`. The historical build log is unavailable, so this is a byte-exact reproduction and strong provenance evidence, not proof of the original runner's installed toolchain.
- Linked Wasmoon runtime components: the reproducible link map contains Emscripten `libbulkmemory.a` and `libemmalloc.a`, musl-based `libc-debug.a`, and LLVM `libcompiler_rt.a`. [Emscripten's license](https://github.com/emscripten-core/emscripten/blob/047b82506d6b471873300a5e4d1e690420b582d0/LICENSE) provides MIT and University of Illinois/NCSA texts and includes the Node.js `library_path.js` MIT notice. The linked musl sources use the [musl MIT notice](https://github.com/emscripten-core/emscripten/blob/047b82506d6b471873300a5e4d1e690420b582d0/system/lib/libc/musl/COPYRIGHT); LLVM compiler-rt uses [Apache 2.0 with LLVM exceptions](https://github.com/emscripten-core/emscripten/blob/047b82506d6b471873300a5e4d1e690420b582d0/system/lib/compiler-rt/LICENSE.TXT). Full source notices are included in [WASMOON-NOTICES.txt](WASMOON-NOTICES.txt) and the HTML notice block.
- Project authorship and bundled data: the owner confirms that PacketExplorer, its example/test content and the included synthetic capture data were generated for this project with GPT 6.2 SOL. No third-party or private capture corpus is identified as a source. Protocol decoders are project implementations; protocol specifications and field references are linked as references, not bundled as copied specification text. No unresolved third-party distribution-rights item is currently identified.

# Dependency and specification review (draft)

Runtime URLs used by the current HTML:
- W2UI 2.0.0: https://cdn.jsdelivr.net/npm/w2ui@2.0.0/w2ui-2.0.es6.min.js and matching CSS. Upstream: https://github.com/vitmalina/w2ui
- Wasmoon 1.16.0: https://cdn.jsdelivr.net/npm/wasmoon@1.16.0/dist/ . Upstream: https://github.com/ceifa/wasmoon

W2UI is referenced, not vendored. RC70 embeds the original pinned Wasmoon assets (see WASMOON-NOTICES.txt). The exact Wasmoon/Lua/Emscripten-linked runtime licenses and required notices for these assets are recorded above and included with the application. The owner confirms project authorship of the application and generated fixtures; protocol references are links and the implementation is independently authored for this project.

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

RC70 — Wasmoon 1.16.0: the original npm distribution files match the separately fetched jsDelivr files byte-for-byte. The standard HTML contains their Base64 representation, decoded only when selected. Upstream MIT and Lua 5.4 notices are included in WASMOON-NOTICES.txt and the HTML. The transitive build-tool/compiler-runtime license review described here was completed later; the resulting notices are listed above and included in WASMOON-NOTICES.txt.

- npm tarball SHA-256: 7a07cb6d39af10911fabd50740833477b18b47b6f03148f15218edf474c8af56
- dist/index.js SHA-256: dc2dcf019449008bb224370052473dc760db28b3ba14fc604e1ca3e8646af35d
- dist/glue.wasm SHA-256: 95f3f19ddb740125883bc41d5ec670cd0828e7b58c8bdad385323cbff497b55c
