# Debug print example (RC57)

Import either debug-print.lua or the generated debug-print.js (enable only one). In Settings → Plugins → Plugin diagnostics / debugging, enable Capture print output. Load debug-print.pcap (UDP destination 32457) or select a packet and use Re-decode selection. Frame 1 prints length 4 and offset=0x00AB; frame 4 logs Not enough bytes and is rejected. Recompile & re-decode to record the registration message. No log records are added to the packet fields.
