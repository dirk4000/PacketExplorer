local p = Proto("debug_print", "Debug print example")
local f = ProtoField.uint16("debug_print.offset", "Offset")
p.fields = { f }
print("Registered", p.name)

function p.dissector(tvb, pinfo, tree)
    print("Frame", pinfo.number, "Length", tvb:len())
    if tvb:len() < 2 then
        print("Not enough bytes")
        return 0
    end
    local offset = tvb(0, 2):uint()
    print(string.format("offset=0x%04X", offset))
    tree:add(f, tvb(0, 2))
    return tvb:len()
end

DissectorTable.get("udp.port"):add(32457, p)
