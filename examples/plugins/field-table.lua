-- UDP port 32005: table library example, three four-byte string fields.
local p = Proto('tablefields', 'Table library example')
local names = {'third', 'first'}
table.insert(names, 2, 'second')
table.sort(names)
local fields = {}
for i, name in ipairs(names) do
    table.insert(fields, ProtoField.string('tablefields.' .. name, name))
end
local summary = ProtoField.string('tablefields.summary', 'Sorted values')
local removed = ProtoField.string('tablefields.removed', 'Removed value')
local registered = {}
for i, field in ipairs(fields) do table.insert(registered, field) end
table.insert(registered, summary)
table.insert(registered, removed)
p.fields = registered
function p.dissector(buf, pinfo, tree)
    if buf:len() < #names * 4 then return end
    local t = tree:add(p, buf())
    local values = {}
    for i, field in ipairs(fields) do
        local value = buf((i-1)*4, 4):string()
        t:add(field, value)
        table.insert(values, value)
    end
    table.sort(values, function(a,b) return a > b end)
    t:add(removed, table.remove(values, 2))
    t:add(summary, table.concat(values, ', '))
    pinfo.cols.protocol = 'TABLEFIELDS'
end
DissectorTable.get('udp.port'):add(32005, p)
