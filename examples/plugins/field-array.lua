-- Three 4-byte strings, UDP port 32002. Register fields once at load time.
local p = Proto('fieldtest', 'Field array test')
local fields = {}
local count = 3
for i = 1, count do
    fields[i] = ProtoField.string('fieldtest.text' .. i, 'Text ' .. i)
end
p.fields = fields
function p.dissector(buf, pinfo, tree)
    if buf:len() < count * 4 then return end
    local t = tree:add(p, buf())
    for i = 1, count do
        t:add(fields[i], buf((i - 1) * 4, 4))
    end
    pinfo.cols.protocol = 'FIELDTEST'
end
DissectorTable.get('udp.port'):add(32002, p)
