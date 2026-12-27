// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
register({
    id: "bench", transport: "udp", ports: [32074],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"sequence","description":"Sequence"},{"name":"speed","description":"Speed"},{"name":"flags","description":"Flags"},{"name":"counter","description":"Counter"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 12) {
            return;
        }
        emit(0, buf.getUint32(0, false), 0, 4, tree);
        emit(1, buf.getInt16(4, false), 4, 2, tree);
        emit(2, buf.getUint16(6, false), 6, 2, tree);
        emit(3, buf.getInt32(8, false), 8, 4, tree);
    }
});

// Original Lua source (retained for review):
// local p=Proto('bench','Benchmark')
// local f={sequence=ProtoField.uint32('bench.sequence','Sequence'),speed=ProtoField.int16('bench.speed','Speed'),flags=ProtoField.uint16('bench.flags','Flags'),counter=ProtoField.int32('bench.counter','Counter')}
// p.fields=f
// function p.dissector(buf,pinfo,tree)
//  if buf:len()<12 then return end
//  tree:add(f.sequence,buf(0,4));tree:add(f.speed,buf(4,2));tree:add(f.flags,buf(6,2));tree:add(f.counter,buf(8,4))
// end
// DissectorTable.get('udp.port'):add(32074,p)
// 
