// PacketExplorer JS API v1 — UDP telemetry, no allocations in decode.
// Header: sequence u32 BE, speed i16 BE (0.1 km/h), state u8, count u8,
// followed by count signed 16-bit samples (little endian).
register({
    id: 'telemetry', transport: 'udp', workerSafe: true, ports: [32070],
    fields: [
        {name:'sequence', description:'Sequence counter'},
        {name:'speed', description:'Speed (km/h)'},
        {name:'state', description:'State code'},
        {name:'state_label', description:'State label'},
        {name:'sample', description:'Signed sensor sample'}
    ],
    decode(v, emit, meta, tree) {
        if (v.byteLength < 8) return false;
        const count = v.getUint8(7);
        if (v.byteLength !== 8 + count * 2) return false;
        const state = v.getUint8(6);
        const header = tree?.addSubtree('Header', 0, 8);
        emit(0, v.getUint32(0), 0, 4, header);
        emit(1, v.getInt16(4) * 0.1, 4, 2, header);
        emit(2, state, 6, 1, header);
        emit(3, state === 0 ? 'Idle' : state === 1 ? 'Running' : 'Unknown', -1, 0, header)?.setGenerated();
        const samples = tree?.addSubtree('Samples', 8, count * 2);
        for (let i = 0; i < count; ++i) {
            const off = 8 + 2*i;
            const item = samples?.addSubtree('Sample ' + i, off, 2);
            emit(4, v.getInt16(off, true), off, 2, item);
        }
    }
});
