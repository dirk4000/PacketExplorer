local binary = require("alarming.operational")
local same = require("alarming.operational")
-- Example: UDP or framed TCP telemetry, port 32000.
-- Header: type (u8), flags (u8), sequence (u16 BE), value (float32 LE).
local p=Proto('psdemo','PacketExplorer telemetry example')
local f={kind=ProtoField.uint8('psdemo.kind','Message type',base.DEC),
 flags=ProtoField.uint8('psdemo.flags','Flags',base.HEX),
 ready=ProtoField.bool('psdemo.ready','Ready',8,nil,0x01),
 seq=ProtoField.uint16('psdemo.seq','Sequence',base.DEC),
 value=ProtoField.float('psdemo.value','Value')}
local bad=ProtoExpert.new('psdemo.short','Short message',expert.group.MALFORMED,expert.severity.WARN)
p.fields=f;p.experts={bad};p.prefs.label=Pref.string('Label','Telemetry','Info column prefix')
function p.dissector(buf,pinfo,tree)
 if binary ~= same then return 0 end -- require must return the same cached table
 local t=tree:add(p,buf())
 if buf:len()<8 then t:add_proto_expert_info(bad,'Expected at least 8 bytes');return end
 t:add(f.kind,buf(0,1));t:add(f.flags,buf(1,1));t:add(f.ready,buf(1,1));t:add(f.seq,buf(2,2));t:add_le(f.value,buf(4,4))
 pinfo.cols.protocol='TELEMETRY';pinfo.cols.info=p.prefs.label..' sequence '..binary.seq(buf)
end
DissectorTable.get('udp.port'):add(32000,p)
DissectorTable.get('tcp.port'):add(32000,p)
