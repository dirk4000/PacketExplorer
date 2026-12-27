// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
// Lua numeric for: evaluate bounds once and retain the migration loop limit.
function psPortValidLoop(first, last, step) {
    return Number.isSafeInteger(first) && Number.isSafeInteger(last)
        && Math.abs(last - first) / Math.abs(step) <= 65536;
}

register({
    id: "readable_loop", transport: "udp", ports: [32455],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"offset","description":"Final offset"}],
    decode(tvb, emit, meta, tree) {
        if (tvb.byteLength < 2) {
            return false; // Lua return 0: reject this payload
        }
        let length = tvb.byteLength;
        let chunk_count = tvb.getUint16(0, false);
        let offset = 32;
        if (!psPortValidLoop(0, chunk_count - 1, 1)) return false;
        for (let i = 0; i <= chunk_count - 1; i++) {
            if (offset + 12 > length) {
                break;
            }
            offset = offset + 12;
        }
        emit(0, offset, -1, 0, tree);
    }
});

// Original Lua source (retained for review):
// local p = Proto("readable_loop", "Readable loop")
// local f = ProtoField.uint32("readable_loop.offset", "Final offset")
// p.fields = { f }
// 
// function p.dissector(tvb, pinfo, tree)
//     if tvb:len() < 2 then return 0 end
//     local length = tvb:len()
//     local chunk_count = tvb(0, 2):uint()
//     local offset = 32
//     for i = 0, chunk_count - 1 do
//         if offset + 12 > length then
//             break
//         end
//         offset = offset + 12
//     end
//     tree:add(f, nil, offset)
// end
// 
// DissectorTable.get("udp.port"):add(32455, p)
// 
