-- Load telemetry.pcap and enable this plugin (disable other decoders for port 32000).
local p = Proto('commentdemo','Packet comment demo')
local short = ProtoExpert.new('commentdemo.short','Short telemetry',expert.group.MALFORMED,expert.severity.WARN)
p.experts = {short}
function p.dissector(buf,pinfo,tree)
 local t=tree:add(p,buf())
 if buf:len()<8 then
  t:add_proto_expert_info(short,'Expected at least 8 bytes')
  pinfo:add_packet_comment('Malformed telemetry')
  return
 end
 pinfo:add_packet_comment('Telemetry sequence '..buf(2,2):uint())
end
DissectorTable.get('udp.port'):add(32000,p)
