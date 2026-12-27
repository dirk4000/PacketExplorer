-- Standard Wireshark Lua API, without PacketExplorer-specific calls.
local p = Proto("bufferdemo", "Buffer Demo")
local child = Proto("bufferchild", "Buffer Child")
local f_state = ProtoField.new("State", "bufferdemo.state", ftypes.UINT8,
    {[0] = "Idle", [1] = "Ready"}, base.DEC)
local f_count = ProtoField.new("Counter", "bufferdemo.counter", ftypes.UINT16, nil, base.DEC)
local f_bytes = ProtoField.bytes("bufferdemo.bytes", "Bytes")
local f_text = ProtoField.string("bufferdemo.text", "Hex")
local f_child = ProtoField.uint8("bufferchild.first", "First byte")
p.fields = {f_state, f_count, f_bytes, f_text}
child.fields = {f_child}
function child.dissector(buf, pinfo, tree)
    if buf:len() == 0 then return 0 end
    tree:add(f_child, buf(0,1))
    return buf:len()
end
local sub = Dissector.get("bufferchild")
local function values(buf)
    return buf(0,1):uint(), buf(1,2):le_uint()
end
function p.dissector(buf, pinfo, tree)
    if buf:len() < 3 then return end
    local a,b = values(buf)
    a,b = b,a
    local subtree = tree:add(p,buf())
    subtree:add(f_state,buf(0,1),b)
    subtree:add(f_count,buf(1,2),a)
    local bytes = buf(1,-1):bytes()
    subtree:add(f_bytes,buf(1,2),bytes)
    subtree:add(f_text,bytes:tohex(true,":"))
    sub:call(bytes:tvb("Counter bytes"),pinfo,subtree)
    pinfo.cols.protocol = "BUFFERDEMO"
end
DissectorTable.get("udp.port"):add(17777,p)
