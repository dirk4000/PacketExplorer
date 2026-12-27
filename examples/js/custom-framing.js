// TCP protocol with a variable-length header: magic 0xAB, flags,
// optional u32 timestamp when bit 0 is set, then u16 body length, body.
// A framing callback sees the remaining contiguous stream, not one segment.
register({
    id:'variable', transport:'tcp', ports:[32072],
    framing(v) {
        if (v.byteLength < 2) return 0;
        if (v.getUint8(0)!==0xab) return -1;
        const offset = (v.getUint8(1)&1) ? 6 : 2;
        if (v.byteLength < offset+2) return 0;
        const n=v.getUint16(offset);
        return n > 8192 ? -1 : offset+2+n;
    },
    fields:['flags','timestamp','body_length','first_byte'],
    decode(v,emit) {
        const flags=v.getUint8(1), offset=(flags&1)?6:2;
        emit(0,flags);
        if(flags&1)emit(1,v.getUint32(2));
        const n=v.getUint16(offset);emit(2,n);
        if(n)emit(3,v.getUint8(offset+2));
    }
});
