// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
register({
    id: "bench", transport: "udp", ports: [32074],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"sequence","description":"Sequence"},{"name":"speed","description":"Speed"},{"name":"flags","description":"Flags"},{"name":"counter","description":"Counter"}],
    decode(buf, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        if (buf.byteLength < 44) {
            return;
        }
        let sum = 0;
        for (let i = 12; i <= 42; i += 2) {
            sum = sum + buf.getInt16(checkedOffset(i), false);
        }
        emit(0, buf.getUint32(0, false), 0, 4, tree);
        emit(1, buf.getInt16(4, false), 4, 2, tree);
        emit(2, buf.getUint16(6, false), 6, 2, tree);
        emit(3, sum, -1, 0, tree);
    }
});

// Original Lua source (retained for review):
// local p=Proto('bench','Benchmark')
// local f={sequence=ProtoField.uint32('bench.sequence','Sequence'),speed=ProtoField.int16('bench.speed','Speed'),flags=ProtoField.uint16('bench.flags','Flags'),counter=ProtoField.int32('bench.counter','Counter')}
// p.fields=f
// function p.dissector(buf,pinfo,tree)
//  if buf:len()<44 then return end
//  local sum=0
//  for i=12,42,2 do sum=sum+buf(i,2):int() end
//  tree:add(f.sequence,buf(0,4));tree:add(f.speed,buf(4,2));tree:add(f.flags,buf(6,2));tree:add(f.counter,nil,sum)
// end
// DissectorTable.get('udp.port'):add(32074,p)
// 
