-- UDP port 32003: three four-byte string fields.
local p = Proto('loopfields', 'While / repeat fields')
local names = {'first', 'second', 'third'}
local fields = {}
local i = 1
while names[i] ~= nil do
    fields[i] = ProtoField.string('loopfields.' .. names[i], names[i])
    i = i + 1
end
p.fields = fields
function p.dissector(buf, pinfo, tree)
    if buf:len() < 12 then return end
    local t = tree:add(p, buf())
    local i = 1
    repeat
        t:add(fields[i], buf((i - 1) * 4, 4))
        i = i + 1
    until fields[i] == nil
    pinfo.cols.protocol = 'LOOPFIELDS'
end
DissectorTable.get('udp.port'):add(32003, p)
