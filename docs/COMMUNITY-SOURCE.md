# Community contribution preparation

## Reference and distribution

The public v0.14.0 preview tag points to
`1598e889d4829fe13f0bb93f6e1879be17f311c9`. Its source ZIP has SHA-256
`3d4871ef5884b6e081df3806711f80bf93a27e8a735b3ca2d9a66bf0cc1abd46`, and
the released single-file HTML has SHA-256
`69a2cfc3d442fd2318177eee3de8b14f83eb63ab011aeeb25cff399cc7cc6275`.
The readable-source and compact-build work is a follow-up to that tag; it does
not replace the assets attached to the existing release.

Pages builds a documentation homepage and a separate `analyzer.html` from
the root application. The hosted demo loads the bundled synthetic topology
fixture. The versioned download uses pinned W2UI CDN assets and includes
Wasmoon 1.16.0 JS, WASM and notices. The optional existing offline builder
embeds local W2UI assets and disables Wasmoon in that edition.

## Script and style boundaries

| Original block order                                                      | Runtime and dependency                                                                                                                               |
| ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| W2UI stylesheet link and 21 style blocks                                  | Ordered cascade across the head and body. Named overrides cover professional UI, analysis, details, narrow settings and mobile.                      |
| `core`                                                                    | Classic inline script. Parsing, indexed data, filters, protocol models and transport reassembly are shared with the main module and worker contexts. |
| `jsDissectorCore`, `luaPort`, `luaIR`                                     | Classic inline scripts in this order. They establish shared bindings used by the UI and various plugin paths.                                        |
| `wasmoonLicense`, `wasmoonEmbeddedJS`, `wasmoonEmbeddedWASM`, `luaWorker` | Inert script bodies. The runtime reads the embedded assets and worker text on demand.                                                                |
| Application module                                                        | Browser module with pinned W2UI imports. Creates the UI, worker URLs and runtime services using the previous shared bindings.                        |

The module builds worker programs from DOM script text: indexing uses its own
worker body, decoding combines core and JS dissectors, column and bitmap
benchmarks embed core, and TCP background analysis copies core. Plugin
execution and debugging combine core, JS and Lua runtime text as applicable.
Wasmoon execution and source validation use the Lua worker body with
runtime asset URLs. The JS source location check also has a worker path.
Each generated program needs its own bindings in its worker context.

Test launchers, browser coverage, extraction-based Node tests, the documentation
renderer, Pages, the offline builder and package verification consume the
root HTML or its script markers. The first source publication preserves the
entire byte layout, including ordering, script attributes and line offsets.

## First build

```sh
npm ci
npm run build:check
node tools/build.mjs --target single --out reports/build/review/index.html
```

The build reads the HTML template and ordered fragment lists under `src/`.
JavaScript and CSS are minified for the portable file; comments and unnecessary
whitespace are removed. JavaScript compression and name mangling stay disabled
because classic scripts and generated workers share bindings. Source files
remain formatted and keep their explanatory comments. The root `index.html` is
the checked generated artifact used by the existing tests and distribution
tools. Smoke CI compares its bytes with a fresh in-memory build. An external
three-file web target requires separate browser and worker parity validation.

Format application sources with:

```sh
npm run format
npm run format:check
```

## Source formatting

Application fragments use the repository's Prettier configuration. Keep each
JavaScript statement on its own line. Embedded Wasmoon base64 assets are data
and remain unchanged. From the repository root, format the source and Pages
styles with the pinned formatter version:

```sh
npx --yes prettier@3.6.2 --write "src/**/*.{js,css,html,json}" docs/index.html docs/guide.css
```

Then rebuild the single-file application as described above. The formatter is
a contributor tool; it is not required by the application or its build.

## Initial measurements

Reference commit `65624e9`, Windows 10 build 19045, Intel Core i5-3340M
(four logical processors), Node 24.11.1, Python 3.12.10 and Chromium
143.0.7499.4. Chromium used the verified local W2UI 2.0.0 assets. Each
scenario used one warm-up process and five measured processes without coverage.

| Scenario                                                          |      Median |              Min to max |
| ----------------------------------------------------------------- | ----------: | ----------------------: |
| Industrial timing, 380,000 predecoded observations                |   909.40 ms |   805.69 to 1,037.46 ms |
| SDU indexing, 100,000 synthetic frames                            | 4,677.73 ms | 4,138.08 to 6,410.47 ms |
| SDU cold filter                                                   | 1,273.29 ms |   963.57 to 1,760.99 ms |
| SDU warm filter                                                   | 1,307.82 ms |   928.23 to 1,869.24 ms |
| Chromium with real W2UI, 10,000 synthetic frames, wall-clock load | 1,089.14 ms | 1,019.37 to 1,396.40 ms |

Both configured decode workers were active in all five measured browser runs.
Local raw reports are under `reports/modular-baseline/`. Reproduce the
individual samples with:

```sh
node --expose-gc tests/industrial-timing-benchmark.mjs
node --expose-gc tests/sdu-performance-rc108.mjs 100000 4
python tests/sdu-performance-rc108-browser.py --assets upstream-w2ui --counts 10000 --sdus 4
```

The first four rows are engine measurements. Browser load includes the
test workflow with real W2UI. Full performance acceptance still requires
controlled A/B runs for the future web artifact, representative large
capture imports, UI interactions and sustained live resource measurements.

## Byte-identical build comparison

The existing root HTML and the rebuilt HTML were alternated in a second
series with the same Chromium and W2UI assets. The warm-up pair was excluded
from the following five measurements per artifact.

| Artifact     | Median load |              Min to max |
| ------------ | ----------: | ----------------------: |
| Release HTML | 1,302.93 ms |   964.30 to 1,847.84 ms |
| Rebuilt HTML | 1,275.24 ms | 1,011.77 to 1,636.09 ms |

The artifacts are byte-identical and the timings overlap. These measurements
do not establish a performance improvement. The browser test checks scoped
results and worker use. The targeted Chromium run passed Mobile, Reassembly,
the real-W2UI detail corpus and the 45-second live soak. This evidence does
not replace full release qualification.

The debugger controller and named CSS overrides now have separate source
files. The manifest preserves their position in the original runtime module
and style cascade. A future web entry point must explicitly preserve classic
script global bindings, module initialization and independent worker
programs before the external three-file build can be accepted.

## Community source layout checkpoint

The portable target is the current deliverable. The external three-file web
target is deferred. The source layout now separates protocol dissection,
transport reassembly, filters, analysis, storage, debugger, live capture,
worker plumbing and UI controls. The build reproduces the original classic
and module script boundaries and their ordered contents.

Local Chromium passed real W2UI import, filter and packet details through
both file and localhost origins for the CDN and offline editions. The
bundled Wasmoon test passed with network requests blocked. The targeted
Chromium run also passed Reassembly, row scopes, both TCP replay cache
configurations and JavaScript workers. CI definitions now check the source
build before smoke, dependency, documentation, Pages and reference jobs.
These checks require a fresh CI run before they can be counted as release
evidence for the current source layout.
