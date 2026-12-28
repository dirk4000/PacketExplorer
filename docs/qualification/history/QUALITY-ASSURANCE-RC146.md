# RC146 — mobile controls and English UI

RC145 already ships English text. Android browser translation was the cause of the translated display, as confirmed by the user. RC146 adds standard `translate=no`, `notranslate`, and Google translation opt-out metadata; browser settings or manual translation may override these hints. No application localization is introduced.

Mobile controls use self-contained inline icons: Menu, Loaded files (with a count badge), Packet details, Open capture, Go to frame, Help, Apply display filter, Browse filter fields. The existing clear-filter X is retained. English accessible names and titles identify each icon. Text labels, full menu entries and behavior are preserved on desktop. The filter label is visually hidden only on mobile; its accessibility wiring remains intact.

Acceptance: test on a fresh page opened with automatic German translation enabled, then with translation disabled if the browser overrides the hints. At 320/360 px width and landscape verify icon controls, active state, count badge, touch targets, filter entry/Apply/Clear/Fields, named filters, and desktop restoration on resizing. Existing decoder behavior is unchanged. The new exact-build browser acceptance has not been run locally.
