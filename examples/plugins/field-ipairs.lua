-- UDP port 32002. Alternative to field-array.lua; enable only one.
local p = Proto('fieldtest', 'Field array test')
local names = {'first', 'second', 'third'}
local fields = {}
for i, name in ipairs(names) do
    fields[i] = ProtoField.string('fieldtest.' .. name, name)
end
p.fields = fields
function p.dissector(buf, pinfo, tree)
    if buf:len() < 12 then return end
    local t = tree:add(p, buf())
    for i, f in ipairs(fields) do
        t:add(f, buf((i - 1) * 4, 4))
    end
    pinfo.cols.protocol = 'FIELDTEST'
end
DissectorTable.get('udp.port'):add(32002, p)
