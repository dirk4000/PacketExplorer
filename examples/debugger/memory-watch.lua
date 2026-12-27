local p=Proto("memwatch","Memory watch")
local f=ProtoField.uint8("memwatch.first","First byte")
p.fields={f}
function p.dissector(tvb,pinfo,tree)
 local r=tvb(510,6)
 local ba=r:bytes()
 local aux=ByteArray.new("41 26 3c 3e 00 ff")
 local sub=aux:subset(1,4)
 local other=sub:tvb()
 local moving=tvb(1,2)
 for i=0,2 do
   moving=tvb(510+i,2)
 end
 if tvb:len()>600 then
   local r=aux:subset(2,2)
   tree:add(f,r:tvb()(0,1))
 end
 tree:add(f,tvb(0,1))
 return tvb:len()
end
DissectorTable.get("udp.port"):add(32081,p)
