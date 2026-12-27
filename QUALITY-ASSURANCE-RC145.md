# RC145 — compact mobile filter bar

Mobile (portrait and coarse-pointer landscape) hides the Messages checkbox and its label with display:none, so the control consumes no space in the filter bar. Desktop retains its shortcut. Settings > General > Packet list > Show virtual message rows modifies the same saved `messageRows` value; default is true, existing explicit false values are preserved. Save and Cancel follow normal Settings behavior. This is a layout/configuration change only, not a decoder or filtering change.

Acceptance: fresh profile, 360x740 and 740x360 mobile viewports: no Messages control in filter bar; General Settings checkbox checked. Cancel an unchecked draft, then save an unchecked draft; desktop shortcut mirrors saved value. Re-enable, return to mobile and load a capture; virtual rows appear. Existing RC144 S7 and ordering tests remain unchanged. Actual phone acceptance and exact-build Chromium/tshark qualification remain pending.
