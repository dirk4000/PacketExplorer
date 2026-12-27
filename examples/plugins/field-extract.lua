-- Enable this example alone and open telemetry.pcap.
local p = Proto("fielddemo", "Header field extraction")
local udp_dst = Field.new("udp.dstport")
local ip_src = Field("ip.src")
local ip_addr = Field.new("ip.addr")
local tcp_dst = Field.new("tcp.dstport")
local frame_ref = ProtoField.framenum("fielddemo.frame", "Frame number", base.NONE, frametype.REQUEST)
local port = ProtoField.uint16("fielddemo.port", "Destination port")
local address = ProtoField.string("fielddemo.source", "IP source")
local pair = ProtoField.string("fielddemo.endpoints", "IP address pair")
local missing = ProtoField.bool("fielddemo.no_tcp", "TCP field absent")
p.fields = {frame_ref,port,address,pair,missing}
function p.dissector(tvb,pinfo,tree)
    local f = udp_dst()
    local src = ip_src()
    local a,b = ip_addr()
    local tcp = tcp_dst()
    local root = tree:add(p,tvb())
    root:add(frame_ref,pinfo.number):set_generated()
    if f then root:add(port,f.value):set_generated() end
    if src then root:add(address,tostring(src())):set_generated() end
    if a and b then root:add(pair,tostring(a.value) .. " -> " .. tostring(b.value)):set_generated() end
    root:add(missing,tcp == nil):set_generated()
end
DissectorTable.get("udp.port"):add(32000,p)
