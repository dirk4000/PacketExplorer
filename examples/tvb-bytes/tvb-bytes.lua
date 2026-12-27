local proto = Proto("tvbhex", "TVB hex example")
local prefix = proto.name:lower()
local f_all = ProtoField.string(prefix .. ".all", "Complete TVB")
local f_alias = ProtoField.string(prefix .. ".alias", "Camel-case alias")
local f_slice = ProtoField.string(prefix .. ".slice", "Slice (upper, separator)")
local f_lower = ProtoField.string(prefix .. ".lower", "Slice (lower, separator)")
local f_name = ProtoField.string(prefix .. ".name", "Proto short name")
local f_desc = ProtoField.string(prefix .. ".description", "Proto description")
local f_length = ProtoField.uint16(prefix .. ".length", "ByteArray size")
local f_text = ProtoField.string(prefix .. ".text", "ByteArray tostring")
local f_raw = ProtoField.string(prefix .. ".raw", "ByteArray raw")
proto.fields = { f_all, f_alias, f_slice, f_lower, f_name, f_desc, f_length, f_text, f_raw }

local function protocol_name(p)
    return p.name
end

function proto.dissector(tvb, pinfo, tree)
    if tvb:len() < 3 then return 0 end
    pinfo.cols.protocol = proto.name
    local branch = tree:add(proto, tvb())
    local data = tvb:bytes()
    local segment = tvb(1, 2):bytes()
    branch:add(f_all, tvb:bytes():tohex())
    branch:add(f_alias, tvb:bytes():toHex())
    branch:add(f_slice, segment:tohex(false, "x%"))
    branch:add(f_lower, tvb:bytes(1, 2):tohex(true, ":"))
    branch:add(f_name, protocol_name(proto))
    branch:add(f_desc, proto.description)
    branch:add(f_length, data:len())
    branch:add(f_text, tostring(segment))
    branch:add(f_raw, segment:raw())
    return tvb:len()
end

DissectorTable.get("udp.port"):add(32456, proto)
