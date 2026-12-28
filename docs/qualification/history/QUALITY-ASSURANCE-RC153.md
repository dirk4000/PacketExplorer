# RC153 — Release preparation

Owner reported both RC152 targeted browser retests passed. No RC152 complete qualification report was supplied. The RC151 matched evidence and RC152 local pass remain historical.

During staging, executing tools/render-doc-figures.mjs exposed a SyntaxError: its one-line extraction of the old topoDraw no longer worked. Use a bounded full helper extraction and the actual production functions, with a fixed desktop viewport and explicit full-graph camera check. Verify every edge packet total, node/edge counts and reproducible SVG/JSON in the --check mode, now required by smoke and documentation CI. Regenerate the two production-derived SVG/PNG figures; both preserve the exact original demo traffic. Inspection showed that the transparent hit rectangle rendered black in Inkscape. Explicit zero fill opacity corrects the SVG compatibility problem while keeping the pointer target. No decoder or analysis change.

MIT copyright holder Dirk Heinrich was confirmed; complete LICENSE.txt. Pages includes the project and Wasmoon/Lua notices; exact bytes verified by the static documentation test. Distribution rights and full dependency approval remain separate gates. No public release authorized or performed.

The RC153 HTML and test identity differ from RC152, so the exact-build normal Chromium, coverage and external reference qualification is still required. Use tests/Run-Release-Qualification.cmd.
