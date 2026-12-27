## RC96 plugin activation safeguards
- During live reception, live loading, a deferred live backlog or another busy operation, engine/budget/asset changes and plugin reload/bundle import are prevented before decoder settings are mutated. This avoids changing decoder state halfway through capture evaluation.
- New Wasmoon Lua file enabling and edited source require trust confirmation, in addition to switching to Wasmoon. JavaScript imports still start disabled; JavaScript enable requires trust. Imported Lua activation remains opt-in in bundles. Previously enabled scripts are not automatically disabled on startup.
- Local saved plugin source is validated against the existing 256-file, 2 Mi-character/file and 8 Mi-character aggregate limits before activation; rejected saved content is not deleted automatically. Lua engines use the same reserved-field validation, including js.*.
- These are local consistency, consent and resource-limit improvements, not a sandbox, formal security review or proof of isolation. An enabled trusted plugin may execute arbitrary supported operations; particularly direct JavaScript can freeze the page. No hardened watchdog is provided. Malicious code has not been run as part of this test.

## RC80 Wasmoon project imports
The project require resolver accepts enabled imported Module files and already-loaded Lua libraries. It replaces path/C-module search fallback with the preload searcher; validates canonical names, duplicate/reserved names and cycles; refuses first-time packet-callback module loading. This is a compatibility and correctness mechanism, **not a security sandbox**. Wasmoon plugins execute trusted Lua; they can alter globals and Lua package/cache state. Whole-project activation fails closed and clears old indexed plugin values when initialization fails. Only enable trusted project files.

## OPC UA password display
The optional Settings → Security password display is off by default. It interprets only captured username-token bytes with no declared encryption algorithm and a None or explicitly unverified channel assumption; encrypted tokens are not decrypted. Password text is generated for the selected detail view, not added to the packet index or log. The setting is persisted, not the password. Raw PCAP/PCAPNG and hex views may expose credentials regardless of the switch; treat captures and copied detail values as sensitive.

# Security and privacy — RC.1

This is a development release candidate, not a hardened isolation boundary or a security-certified application. Use trusted captures, protocol definitions and plugins. Do not treat arbitrary analysis workspaces as safe to open. No formal independent security audit or extensive fuzzing has been performed.

## Data handling

Capture parsing and analysis run locally in the browser. The online edition requests W2UI from the pinned CDN; trusted legacy Wasmoon mode uses embedded pinned runtime assets by default; optional external CDN or trusted local assets can be chosen. WebSocket connections are user-directed. A third-party runtime loaded into the browser is part of the trust boundary. No anonymous telemetry is intentionally implemented. Metadata indexes, settings and annotations may be stored locally. Analysis workspaces can include full original captures, even packets omitted from the model. The sample WebSocket server defaults to loopback and has no authentication or TLS. Do not expose it to untrusted networks.

## RC.1 checks

- PCAP 2.4 headers, valid timestamp fractions, captured length no larger than wire length, maximum captured packet of 16 MiB; PCAPNG section minimum, padding and interface count. Invalid capture parsing can leave a valid decoded prefix and warning. It is not a transactional import.
- ZIP maximum compressed/aggregate declared output of 256 MiB, maximum 1000 entries, directory/local header/CRC consistency, signed or unsigned data descriptor validation, no overlapping local records, no path traversal, bounded per-entry inflate. Browser decompression and overall JS heap still need headroom. Workspace manifest cap 16 MiB. ZIP64 and encrypted ZIPs unsupported.
- Restricted Lua IR: no dynamic code generation or automatic Wasmoon fallback; 128 Ki characters per source, 1 Mi characters aggregate, 64 active source entries, bounded token/AST depth and complexity, execution/recursion/string/table and binary bounds checks. These are defense-in-depth checks, not a hardened worker sandbox. Wasmoon is a separate trusted-only option, not suitable for untrusted scripts.
- Direct plugin import max 2 MiB per file, installed source max 8 Mi characters and 256 files. Protocol JSON direct file limit 16 MiB. Older local storage or additional parser paths may have different limits.
- The offline builder disables Wasmoon and strips its embedded JS/WASM payloads; trusted JavaScript and compiled IR/native execution remain available. It embeds externally supplied W2UI assets and records hashes but cannot verify their provenance on its own. Actual upstream integration remains untested.

## Known remaining risks

Large inputs, malformed protocol trees, expensive regular expressions and analysis combinations can still cause CPU/heap exhaustion. User-supplied regular expressions are JavaScript RegExp, not a bounded-time regex engine. The compiled decoder runs in the main thread in time-sliced batches, not in an isolated audited process. Persistent settings and imported workspaces are not fully transactional. Live reception and model storage are bounded only in certain dimensions; global analyses still rebuild, and the browser may buffer additional incoming network data. W2UI/Wasmoon and browser dependency behavior require further validation. No guarantee that all malicious input or vulnerabilities are detected.

For initial private testing, use a separate browser profile, trusted local assets, and an isolated network; do not use confidential captures in an unreviewed deployment. Report issues privately to the project maintainer; contact details and vulnerability handling policy must be finalized before public release.

## RC23 live limits

The byte and packet limits apply per WebSocket session, not across captures or to total browser RAM. A peer can still send a large individual WebSocket message before application code inspects it. Stop at limit and export the complete prefix; no rolling eviction, reconnect, authentication or TLS in the demo wrapper. Use trusted isolated networks or a secured proxy.

## RC34 trusted JavaScript plugins

JavaScript plugins use the browser Function constructor and execute in the application page (including offline build). No sandbox, instruction budget, or watchdog; a plugin can access/alter loaded data and settings, make network requests, and hang the page. Only reviewed trusted source should be enabled. Import is disabled by default, activation requires explicit confirmation, and workspace/bundle imports always disable JS even if the manifest marks it enabled. Previously trusted enabled scripts persist locally. DataViews are read-only by convention, not enforced. Output counts/lengths and existing reassembly limits are not execution isolation.

## RC36 worker-safe UDP

Opt-in trusted UDP decoders may execute in capture workers; plugin registration and subsequent re-indexing still execute in the application page. The 60 s decode-batch timeout terminates a failed worker; native capture decoding continues without automatic retry of affected worker JS calls. This does not isolate malicious code or guarantee that activation/reassembly cannot block. Worker-safe is a user assertion of statelessness, not a security policy.

### RC65 TLS secrets and plaintext
SSLKEYLOGFILE import is explicit. Secrets stay in the current tab's module memory and are not serialized into the application settings or workspace. Authenticated plaintext may contain credentials, private messages or other confidential data. Clear keys & plaintext triggers reanalysis without the keys; garbage collection and browser internals preclude guaranteed memory erasure. A user can explicitly export a decrypted message; normal PCAP exports still contain original encrypted capture bytes. Do not execute untrusted plugins. Missing keys or AEAD verification failures never yield plaintext; unsupported ciphers/epochs stop the affected direction. Certificate metadata is not certificate verification.


RC66: decoded HTTP/2 headers and bodies may contain credentials, cookies and personal or confidential content, including authenticated decrypted TLS traffic. Treat explicit message exports, screenshots and copied text as sensitive. HPACK and body buffers are bounded; clearing TLS keys rebuilds the index without TLS-derived HTTP/2 rows. This is not a secure-memory erasure guarantee.


RC68: public QUIC Initial secrets permit integrity checks but do not authenticate endpoints. Handshake/1-RTT decryption uses imported TLS traffic secrets with AES-GCM verification. HTTP/3 decoded headers/body and explicit plaintext exports can contain credentials and confidential data. Clearing keys reindexes secret-derived QUIC/HTTP3 rows away; public Initial analysis stays. Unsupported contexts do not produce guessed plaintext. Browser memory clearing is best effort, not secure erasure.
