// Load telemetry.pcap; disable other JavaScript decoders for port 32000.
register({
  id: 'commentdemo', transport: 'udp', ports: [32000],
  fields: ['short'], comments: true, expert: true, workerSafe: true,
  decode(view, emit, meta, tree) {
    if (view.byteLength < 8) {
      emit(0, 'Expected at least 8 bytes');
      tree?.addExpertInfo('Expected at least 8 bytes', 'MALFORMED', 'WARN');
      meta.addPacketComment('Malformed telemetry');
      return;
    }
    meta.addPacketComment('Telemetry sequence ' + view.getUint16(2));
  }
});
