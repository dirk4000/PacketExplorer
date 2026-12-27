local p=Proto('bench','Benchmark')
local f={sequence=ProtoField.uint32('bench.sequence','Sequence'),speed=ProtoField.int16('bench.speed','Speed'),flags=ProtoField.uint16('bench.flags','Flags'),counter=ProtoField.int32('bench.counter','Counter')}
p.fields=f
function p.dissector(buf,pinfo,tree)
 if buf:len()<12 then return end
 tree:add(f.sequence,buf(0,4));tree:add(f.speed,buf(4,2));tree:add(f.flags,buf(6,2));tree:add(f.counter,buf(8,4))
end
DissectorTable.get('udp.port'):add(32074,p)
