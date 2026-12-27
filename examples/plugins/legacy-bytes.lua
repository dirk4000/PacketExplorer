-- Legacy Wireshark-style raw bytes fields, with display base and description.
local p=Proto.new('legacybytes','Legacy bytes')
local f=ProtoField.bytes('legacybytes.payload','Payload',base.COLON,'Captured payload')
local g=ProtoField.new('Raw bytes','legacybytes.raw',ftypes.BYTES,nil,base.NONE)
local h=ProtoField.bytes('legacybytes.explicit','Explicit ByteArray',base.DASH)
p.fields={f,g,h}
function p.dissector(tvb,pinfo,tree)
  if tvb:len()<3 then return 0 end
  tree:add(f,tvb(1,2))
  tree:add(g,tvb(0,3))
  tree:add(h,tvb(1,2),tvb(1,2):bytes())
end
DissectorTable.get('udp.port'):add(32457,p)
