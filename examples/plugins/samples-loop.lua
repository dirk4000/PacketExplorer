-- UDP port 32001: count (u8), followed by count signed int16 LE samples.
local p = Proto('samples', 'Sensor samples')
local f = {
 count = ProtoField.uint8('samples.count', 'Sample count'),
 sum = ProtoField.int32('samples.sum', 'Sum'),
 mean = ProtoField.double('samples.mean', 'Mean')
}
local bad = ProtoExpert.new('samples.short', 'Short message', expert.group.MALFORMED, expert.severity.WARN)
p.fields = f
p.experts = {bad}
function p.dissector(buf, pinfo, tree)
 local t = tree:add(p, buf())
 if buf:len() < 1 then t:add_proto_expert_info(bad, 'Missing count'); return end
 local count = buf(0, 1):uint()
 t:add(f.count, buf(0, 1))
 if buf:len() < 1 + count * 2 then t:add_proto_expert_info(bad, 'Missing samples'); return end
 local sum = 0
 for i = 0, count - 1 do
   local value = buf(1 + i * 2, 2):le_int()
   sum = sum + value
 end
 t:add(f.sum, sum)
 if count > 0 then t:add(f.mean, sum / count) end
 pinfo.cols.protocol = 'SAMPLES'
end
DissectorTable.get('udp.port'):add(32001, p)
