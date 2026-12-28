# RC148 — mobile row selection without the screen keyboard

The installed W2UI 2.0 source creates an internal textarea with class `w2ui-grid-focus-input`. Its row-selection/focus path moves focus to this textarea after a short timeout. W2UI already sets readonly for iOS; Android can otherwise open the software keyboard even for read-only grids.

RC148 sets `readonly` and `inputmode=none` only on the hidden focus sink of the main packet list, Protocol Fields and read-only analysis grids for coarse-pointer or narrow layouts. Focus, keyboard events, numeric data, clipboard and row selection are not intercepted. Real filters, input fields, and editable Settings grids are not changed. The original attributes are restored on desktop layout transition; replacement sinks are protected by a bounded host observer; handlers are disconnected upon grid destruction.

Acceptance on Android: load a PCAP; tap several different rows, including virtual rows, quickly and slowly. Protocol Fields should update but the software keyboard should stay closed. Tap the filter to open the keyboard intentionally; tap a packet again to leave editing. Check touch selection and copy; inspect Protocol Fields and analysis table rows. Desktop: arrow-key navigation, selection and copy remain unchanged. Actual native IME behavior and exact-build Chromium/tshark execution remain pending.
