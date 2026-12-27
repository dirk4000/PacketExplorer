-- Wireshark-compatible Chunked Telemetry Protocol (CTP), TCP 32142.
-- Each PDU: u16 BE body length, u8 version, u8 message type,
-- u32 BE transaction ID, u16 BE chunk count. TLV chunks follow.
-- Chunk 1: u8 sample count, then pairs of u8 sensor ID / i16 LE value.
-- Chunk 2: ASCII label. Unknown chunks are skipped by length.
local p = Proto('ctelemetry', 'Chunked Telemetry Protocol')
local f = {
    length = ProtoField.uint16('ctelemetry.length', 'Body length', base.DEC),
    version = ProtoField.uint8('ctelemetry.version', 'Version', base.DEC),
    kind = ProtoField.uint8('ctelemetry.kind', 'Message type', base.DEC, {[1]='Request',[2]='Response'}),
    txid = ProtoField.uint32('ctelemetry.txid', 'Transaction ID', base.DEC),
    count = ProtoField.uint16('ctelemetry.chunk.count', 'Chunk count', base.DEC),
    chunk_type = ProtoField.uint8('ctelemetry.chunk.type', 'Chunk type', base.DEC, {[1]='Samples',[2]='Label'}),
    chunk_len = ProtoField.uint16('ctelemetry.chunk.length', 'Chunk length', base.DEC),
    chunk_index = ProtoField.uint16('ctelemetry.chunk.index', 'Chunk index', base.DEC),
    sample_count = ProtoField.uint8('ctelemetry.sample.count', 'Sample count', base.DEC),
    sensor = ProtoField.uint8('ctelemetry.sample.sensor', 'Sensor ID', base.DEC),
    raw = ProtoField.int16('ctelemetry.sample.raw', 'Raw value', base.DEC),
    value = ProtoField.float('ctelemetry.sample.value', 'Scaled value (0.25 units)'),
    label = ProtoField.string('ctelemetry.chunk.label', 'ASCII label', base.ASCII),
    valid = ProtoField.bool('ctelemetry.valid', 'Complete chunk layout'),
}
local bad = ProtoExpert.new('ctelemetry.malformed', 'Malformed chunk', expert.group.MALFORMED, expert.severity.ERROR)
p.fields = f
p.experts = {bad}

-- Wireshark calls this at each candidate PDU start (not just offset 0).
local function pdu_length(tvb, pinfo, offset)
    return tvb(offset, 2):uint() + 2
end

local function decode_samples(tvb, t, offset, length)
    if length < 1 then return false end
    local count = tvb(offset,1):uint()
    if length ~= 1 + 3 * count then return false end
    t:add(f.sample_count, tvb(offset,1))
    for i = 0, count-1 do
        local pos = offset + 1 + i * 3
        local item = t:add(tvb(pos,3), 'Sensor sample')
        item:add(f.sensor, tvb(pos,1))
        item:add_le(f.raw, tvb(pos+1,2))
        local value = tvb(pos+1,2):le_int() * 0.25
        item:add(f.value, nil, value):set_generated()
    end
    return true
end

local function decode_pdu(tvb, pinfo, tree)
    local t = tree:add(p, tvb())
    if tvb:len() < 10 then
        t:add_proto_expert_info(bad, 'Short PDU header')
        return tvb:len()
    end
    t:add(f.length,tvb(0,2))
    t:add(f.version,tvb(2,1))
    t:add(f.kind,tvb(3,1))
    t:add(f.txid,tvb(4,4))
    t:add(f.count,tvb(8,2))
    local count = tvb(8,2):uint()
    local pos = 10
    for i = 0, count-1 do
        if pos+3 > tvb:len() then
            t:add_proto_expert_info(bad, 'Short chunk header')
            return tvb:len()
        end
        local kind = tvb(pos,1):uint()
        local length = tvb(pos+1,2):uint()
        if pos+3+length > tvb:len() then
            t:add_proto_expert_info(bad, 'Chunk exceeds PDU')
            return tvb:len()
        end
        local chunk = t:add(tvb(pos,3+length), 'Chunk')
        chunk:add(f.chunk_index,nil,i):set_generated()
        chunk:add(f.chunk_type,tvb(pos,1))
        chunk:add(f.chunk_len,tvb(pos+1,2))
        if kind == 1 then
            if not decode_samples(tvb,chunk,pos+3,length) then
                t:add_proto_expert_info(bad, 'Invalid sample count')
                return tvb:len()
            end
        elseif kind == 2 then
            chunk:add(f.label,tvb(pos+3,length))
        end
        pos = pos + 3 + length
    end
    if pos ~= tvb:len() then
        t:add_proto_expert_info(bad, 'Trailing bytes')
        return tvb:len()
    end
    t:add(f.valid,nil,true):set_generated()
    return tvb:len()
end

function p.dissector(tvb,pinfo,tree)
    dissect_tcp_pdus(tvb,tree,2,pdu_length,decode_pdu)
end
DissectorTable.get('tcp.port'):add(32142,p)
