-- UDP port 32004: three four-byte string fields.
local p = Proto('pairfields', 'Pairs and length fields')
local offsets = {first=0, second=4, third=8}
local fields = {}
for name, offset in pairs(offsets) do
    fields[name] = ProtoField.string('pairfields.' .. name, name)
end
local names = {'first', 'second', 'third'}
local count = ProtoField.uint8('pairfields.count', 'Field count')
fields.count = count
p.fields = fields
function p.dissector(buf, pinfo, tree)
    if buf:len() < #names * 4 then return end
    local t = tree:add(p, buf())
    for name, offset in pairs(offsets) do
        t:add(fields[name], buf(offset, 4))
    end
    t:add(count, #names)
    pinfo.cols.protocol = 'PAIRFIELDS'
end
DissectorTable.get('udp.port'):add(32004, p)
