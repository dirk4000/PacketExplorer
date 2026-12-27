// TCP: u16 BE body length (not including 2-byte length), u8 message type,
// u32 BE request ID, followed by 0..N signed 16-bit values.
// TCP segments are not decoded as messages. PacketExplorer handles reassembly.
register({
    id: 'control', transport: 'tcp', ports: [32071],
    framing: {type:'length', offset:0, bits:16, endian:'be', add:2},
    fields: ['type','request_id','value','response'],
    decode(v, emit) {
        if (v.byteLength < 7 || v.getUint16(0) + 2 !== v.byteLength || (v.byteLength-7)%2) return false;
        const type = v.getUint8(2);
        emit(0, type);
        emit(1, v.getUint32(3));
        for (let offset=7; offset<v.byteLength; offset+=2) emit(2,v.getInt16(offset));
        emit(3, (type & 0x80) !== 0);
    }
});
