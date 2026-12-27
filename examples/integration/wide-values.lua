-- Exact 64-bit counters, signed values, generated field and Info column.
local p = Proto('widevalues','Wide values')
local count = ProtoField.uint64('widevalues.count','Unsigned counter',base.DEC)
local signed = ProtoField.int64('widevalues.signed','Signed value',base.DEC)
local lecount = ProtoField.uint64('widevalues.lecount','Little-endian counter',base.HEX)
local lesigned = ProtoField.int64('widevalues.lesigned','Little-endian signed value',base.DEC)
local mirror = ProtoField.uint64('widevalues.mirror','Generated counter',base.DEC)
local enum = ProtoField.uint64('widevalues.enum','Counter state',base.DEC,{[1]='One'})
p.fields = {count,signed,lecount,lesigned,mirror,enum}
function p.dissector(tvb,pinfo,tree)
    if tvb:len()<32 then return end
    local root = tree:add(p,tvb(),'64-bit values')
    root:add(count,tvb(0,8))
    root:add(signed,tvb(8,8))
    root:add_le(lecount,tvb(16,8))
    root:add_le(lesigned,tvb(24,8))
    local value = tvb(0,8):uint64()
    local message_item = root:add(mirror,nil,value)
    message_item:set_generated()
    root:add(enum,tvb(0,8))
    pinfo.cols.protocol = 'WIDE'
    pinfo.cols.info = 'Counter ' .. tostring(value)
end
DissectorTable.get('udp.port'):add(32146,p)
