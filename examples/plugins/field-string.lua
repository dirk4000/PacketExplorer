-- UDP port 32006: UInt16 BE + Float32 LE + ASCII name=value payload.
local p = Proto('strdemo', 'String library demo')
local seq = ProtoField.uint16('strdemo.seq', 'Sequence')
local value = ProtoField.float('strdemo.value', 'Sensor value')
local name = ProtoField.string('strdemo.name', 'Sensor name')
local text = ProtoField.string('strdemo.text', 'Normalized text')
local summary = ProtoField.string('strdemo.summary', 'Formatted summary')
local changes = ProtoField.uint16('strdemo.changes', 'Whitespace replacements')
p.fields = {seq, value, name, text, summary, changes}
function p.dissector(buf, pinfo, tree)
    if buf:len() < 7 then return end
    local payload = buf():string()
    local id, measurement, pos = string.unpack('>I2<f', payload)
    local tail = string.sub(payload, pos)
    local key, val = string.match(tail, '^(%a+)%s*=%s*(.+)$')
    if key == nil then return end
    local normalized, count = string.gsub(val, '%s+', '_')
    local t = tree:add(p, buf())
    t:add(seq, id)
    t:add(value, measurement)
    t:add(name, string.upper(key))
    t:add(text, string.lower(normalized))
    t:add(changes, count)
    t:add(summary, string.format('%04X: %.2f', id, measurement))
    pinfo.cols.protocol = 'STRDEMO'
end
DissectorTable.get('udp.port'):add(32006, p)
