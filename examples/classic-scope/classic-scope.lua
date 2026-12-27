-- Classic TCP segment dissector: no implicit message reassembly.
local p = Proto("classic_scope", "Classic scope")
local f = {
    magic = ProtoField.uint16("classic_scope.magic", "Magic", base.HEX),
    first = ProtoField.uint16("classic_scope.first", "First"),
    last = ProtoField.uint16("classic_scope.last", "Last"),
    captured = ProtoField.uint16("classic_scope.captured", "Captured lexical value"),
    current = ProtoField.uint16("classic_scope.current", "Current lexical value")
}
p.fields = f
local constant = 5
local function read_original()
    return constant
end
constant = 7
local constant = 99 -- separate lexical binding, not assignment to the captured one
function p.dissector(tvb, pinfo, tree)
    if tvb:len() < 6 then return 0 end
    if tvb(0, 1):uint() ~= 0xa5 then return 0 end
    local given = tvb:len()
    local tree = tree:add(p, tvb())
    local header = tvb(0, 2)
    tree:add(f.magic, header)
    local tvb = tvb(2):tvb()
    local value = tvb(0, 2)
    local function read_first()
        return value:uint()
    end
    local value = tvb(2, 2)
    local chunk = tree:add(tvb(), "Payload")
    chunk:add(f.first, tvb(0, 2), read_first())
    chunk:add(f.last, value)
    tree:add(f.captured, nil, read_original())
    tree:add(f.current, nil, constant)
    return given
end
DissectorTable.get("tcp.port"):add(32455, p)
