local p = Proto("readable_loop", "Readable loop")
local f = ProtoField.uint32("readable_loop.offset", "Final offset")
p.fields = { f }

function p.dissector(tvb, pinfo, tree)
    if tvb:len() < 2 then return 0 end
    local length = tvb:len()
    local chunk_count = tvb(0, 2):uint()
    local offset = 32
    for i = 0, chunk_count - 1 do
        if offset + 12 > length then
            break
        end
        offset = offset + 12
    end
    tree:add(f, nil, offset)
end

DissectorTable.get("udp.port"):add(32455, p)
