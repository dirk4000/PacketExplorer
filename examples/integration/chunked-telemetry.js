// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
// Lua numeric for: evaluate bounds once and retain the migration loop limit.
function psPortValidLoop(first, last, step) {
    return Number.isSafeInteger(first) && Number.isSafeInteger(last)
        && Math.abs(last - first) / Math.abs(step) <= 65536;
}

function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

const l1 = new Map([[1,"Request"],[2,"Response"]]);

const l2 = new Map([[1,"Samples"],[2,"Label"]]);

register({
    id: "ctelemetry", transport: "tcp", ports: [32142],
    framing: {"type":"length","offset":0,"bits":16,"endian":"be","add":2},
    fields: [{"name":"length","description":"Body length"},{"name":"version","description":"Version"},{"name":"kind","description":"Message type"},{"name":"kind.label","description":"Message type label"},{"name":"txid","description":"Transaction ID"},{"name":"chunk.count","description":"Chunk count"},{"name":"chunk.type","description":"Chunk type"},{"name":"chunk.type.label","description":"Chunk type label"},{"name":"chunk.length","description":"Chunk length"},{"name":"chunk.index","description":"Chunk index"},{"name":"sample.count","description":"Sample count"},{"name":"sample.sensor","description":"Sensor ID"},{"name":"sample.raw","description":"Raw value"},{"name":"sample.value","description":"Scaled value (0.25 units)"},{"name":"chunk.label","description":"ASCII label"},{"name":"valid","description":"Complete chunk layout"},{"name":"malformed","description":"Malformed chunk"}],
    decode(tvb, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        let t = (checkTextRange(tvb, 0, -1), tree?.addSubtree("Chunked Telemetry Protocol", 0, -1));
        if (tvb.byteLength < 10) {
            ((l3) => { emit(16, l3, -1, 0, undefined, false); t?.addExpertInfo(l3, "MALFORMED", "ERROR", 16); return t; })("Short PDU header");
            return tvb.byteLength !== 0;
        }
        emit(0, tvb.getUint16(0, false), 0, 2, t);
        emit(1, tvb.getUint8(2), 2, 1, t);
        ((l4) => { const l5 = emit(2, l4, 3, 1, t); emit(3, l1.get(l4) ?? "Unknown", -1, 0, undefined, false); return l5; })(tvb.getUint8(3));
        emit(4, tvb.getUint32(4, false), 4, 4, t);
        emit(5, tvb.getUint16(8, false), 8, 2, t);
        let count = tvb.getUint16(8, false);
        let pos = 10;
        if (!psPortValidLoop(0, count - 1, 1)) return false;
        for (let i = 0; i <= count - 1; i++) {
            if (pos + 3 > tvb.byteLength) {
                ((l6) => { emit(16, l6, -1, 0, undefined, false); t?.addExpertInfo(l6, "MALFORMED", "ERROR", 16); return t; })("Short chunk header");
                return tvb.byteLength !== 0;
            }
            let kind = tvb.getUint8(checkedOffset(pos));
            let length = tvb.getUint16(checkedOffset((pos + 1)), false);
            if (pos + 3 + length > tvb.byteLength) {
                ((l7) => { emit(16, l7, -1, 0, undefined, false); t?.addExpertInfo(l7, "MALFORMED", "ERROR", 16); return t; })("Chunk exceeds PDU");
                return tvb.byteLength !== 0;
            }
            let chunk = (checkTextRange(tvb, pos, (3 + length)), t?.addSubtree("Chunk", pos, (3 + length)));
            (emit(9, i, -1, 0, chunk))?.setGenerated();
            ((l8) => { const l9 = emit(6, l8, pos, 1, chunk); emit(7, l2.get(l8) ?? "Unknown", -1, 0, undefined, false); return l9; })(tvb.getUint8(checkedOffset(pos)));
            emit(8, tvb.getUint16(checkedOffset((pos + 1)), false), (pos + 1), 2, chunk);
            if (kind === 1) {
                if ((!((offset, lua_length_10) => { if (lua_length_10 < 1) { return false;
                 }
                    let lua_count_11 = tvb.getUint8(checkedOffset(offset)); // Lua: count
                if (lua_length_10 !== 1 + 3 * lua_count_11) { return false;
                 }
                    emit(10, tvb.getUint8(checkedOffset(offset)), offset, 1, chunk);
                    if (!psPortValidLoop(0, lua_count_11 - 1, 1)) throw new RangeError("Lua loop limit");
                    for (let lua_i_12 = 0; lua_i_12 <= lua_count_11 - 1; lua_i_12++) {
                        let lua_pos_13 = offset + 1 + lua_i_12 * 3; // Lua: pos
                        let item = (checkTextRange(tvb, lua_pos_13, 3), chunk?.addSubtree("Sensor sample", lua_pos_13, 3));
                        emit(11, tvb.getUint8(checkedOffset(lua_pos_13)), lua_pos_13, 1, item);
                        emit(12, tvb.getInt16(checkedOffset((lua_pos_13 + 1)), true), (lua_pos_13 + 1), 2, item);
                        let value = tvb.getInt16(checkedOffset((lua_pos_13 + 1)), true) * 0.25;
                        (emit(13, value, -1, 0, item))?.setGenerated();
                    }
                return true;
                 })((pos + 3), length))) {
                    ((l14) => { emit(16, l14, -1, 0, undefined, false); t?.addExpertInfo(l14, "MALFORMED", "ERROR", 16); return t; })("Invalid sample count");
                    return tvb.byteLength !== 0;
                }
            } else if (kind === 2) {
                emit(14, readText(tvb, (pos + 3), length), (pos + 3), length, chunk);
            }
            pos = pos + 3 + length;
        }
        if (pos !== tvb.byteLength) {
            ((l15) => { emit(16, l15, -1, 0, undefined, false); t?.addExpertInfo(l15, "MALFORMED", "ERROR", 16); return t; })("Trailing bytes");
            return tvb.byteLength !== 0;
        }
        (emit(15, true, -1, 0, t))?.setGenerated();
        return tvb.byteLength !== 0;
    }
});

// Original Lua source (retained for review):
// -- Wireshark-compatible Chunked Telemetry Protocol (CTP), TCP 32142.
// -- Each PDU: u16 BE body length, u8 version, u8 message type,
// -- u32 BE transaction ID, u16 BE chunk count. TLV chunks follow.
// -- Chunk 1: u8 sample count, then pairs of u8 sensor ID / i16 LE value.
// -- Chunk 2: ASCII label. Unknown chunks are skipped by length.
// local p = Proto('ctelemetry', 'Chunked Telemetry Protocol')
// local f = {
//     length = ProtoField.uint16('ctelemetry.length', 'Body length', base.DEC),
//     version = ProtoField.uint8('ctelemetry.version', 'Version', base.DEC),
//     kind = ProtoField.uint8('ctelemetry.kind', 'Message type', base.DEC, {[1]='Request',[2]='Response'}),
//     txid = ProtoField.uint32('ctelemetry.txid', 'Transaction ID', base.DEC),
//     count = ProtoField.uint16('ctelemetry.chunk.count', 'Chunk count', base.DEC),
//     chunk_type = ProtoField.uint8('ctelemetry.chunk.type', 'Chunk type', base.DEC, {[1]='Samples',[2]='Label'}),
//     chunk_len = ProtoField.uint16('ctelemetry.chunk.length', 'Chunk length', base.DEC),
//     chunk_index = ProtoField.uint16('ctelemetry.chunk.index', 'Chunk index', base.DEC),
//     sample_count = ProtoField.uint8('ctelemetry.sample.count', 'Sample count', base.DEC),
//     sensor = ProtoField.uint8('ctelemetry.sample.sensor', 'Sensor ID', base.DEC),
//     raw = ProtoField.int16('ctelemetry.sample.raw', 'Raw value', base.DEC),
//     value = ProtoField.float('ctelemetry.sample.value', 'Scaled value (0.25 units)'),
//     label = ProtoField.string('ctelemetry.chunk.label', 'ASCII label', base.ASCII),
//     valid = ProtoField.bool('ctelemetry.valid', 'Complete chunk layout'),
// }
// local bad = ProtoExpert.new('ctelemetry.malformed', 'Malformed chunk', expert.group.MALFORMED, expert.severity.ERROR)
// p.fields = f
// p.experts = {bad}
// 
// -- Wireshark calls this at each candidate PDU start (not just offset 0).
// local function pdu_length(tvb, pinfo, offset)
//     return tvb(offset, 2):uint() + 2
// end
// 
// local function decode_samples(tvb, t, offset, length)
//     if length < 1 then return false end
//     local count = tvb(offset,1):uint()
//     if length ~= 1 + 3 * count then return false end
//     t:add(f.sample_count, tvb(offset,1))
//     for i = 0, count-1 do
//         local pos = offset + 1 + i * 3
//         local item = t:add(tvb(pos,3), 'Sensor sample')
//         item:add(f.sensor, tvb(pos,1))
//         item:add_le(f.raw, tvb(pos+1,2))
//         local value = tvb(pos+1,2):le_int() * 0.25
//         item:add(f.value, nil, value):set_generated()
//     end
//     return true
// end
// 
// local function decode_pdu(tvb, pinfo, tree)
//     local t = tree:add(p, tvb())
//     if tvb:len() < 10 then
//         t:add_proto_expert_info(bad, 'Short PDU header')
//         return tvb:len()
//     end
//     t:add(f.length,tvb(0,2))
//     t:add(f.version,tvb(2,1))
//     t:add(f.kind,tvb(3,1))
//     t:add(f.txid,tvb(4,4))
//     t:add(f.count,tvb(8,2))
//     local count = tvb(8,2):uint()
//     local pos = 10
//     for i = 0, count-1 do
//         if pos+3 > tvb:len() then
//             t:add_proto_expert_info(bad, 'Short chunk header')
//             return tvb:len()
//         end
//         local kind = tvb(pos,1):uint()
//         local length = tvb(pos+1,2):uint()
//         if pos+3+length > tvb:len() then
//             t:add_proto_expert_info(bad, 'Chunk exceeds PDU')
//             return tvb:len()
//         end
//         local chunk = t:add(tvb(pos,3+length), 'Chunk')
//         chunk:add(f.chunk_index,nil,i):set_generated()
//         chunk:add(f.chunk_type,tvb(pos,1))
//         chunk:add(f.chunk_len,tvb(pos+1,2))
//         if kind == 1 then
//             if not decode_samples(tvb,chunk,pos+3,length) then
//                 t:add_proto_expert_info(bad, 'Invalid sample count')
//                 return tvb:len()
//             end
//         elseif kind == 2 then
//             chunk:add(f.label,tvb(pos+3,length))
//         end
//         pos = pos + 3 + length
//     end
//     if pos ~= tvb:len() then
//         t:add_proto_expert_info(bad, 'Trailing bytes')
//         return tvb:len()
//     end
//     t:add(f.valid,nil,true):set_generated()
//     return tvb:len()
// end
// 
// function p.dissector(tvb,pinfo,tree)
//     dissect_tcp_pdus(tvb,tree,2,pdu_length,decode_pdu)
// end
// DissectorTable.get('tcp.port'):add(32142,p)
// 
