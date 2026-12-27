local p=Proto("sdulua","SDU test")
local f_id=ProtoField.uint8("sdulua.id","ID",base.DEC)
local f_value=ProtoField.uint8("sdulua.value","Value",base.DEC)
local f_parent=ProtoField.uint8("sdulua.parent","Parent",base.DEC)
p.fields={f_id,f_value,f_parent}
function p.dissector(tvb,pinfo,tree)
 local root=tree:add(p,tvb())
 local parent=root:add(tvb(0,5),"SDU: Container")
 parent:add(f_parent,tvb(0,1))
 for i=0,1 do
  local off=1+i*2
  local child=parent:add(tvb(off,2),"SDU: Item "..i)
  child:add(f_id,tvb(off,1))
  child:add(f_value,tvb(off+1,1))
 end
end
DissectorTable.get("udp.port"):add(32108,p)
