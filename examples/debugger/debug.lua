local p=Proto("dbgproto","Debugger fixture")
local f=ProtoField.uint16("dbgproto.value","Value")
local helper=require("dbg.helper")
p.fields={f}
function p.dissector(tvb,pinfo,tree)
 local offset=0
 local value=tvb(offset,2):uint()
 local flags={zero=0,ready=false}
 local buf=tvb(1,2)
 local result=helper.read(value)
 if result>0 then
  local value=99
  offset=value
 end
 local n=nil
 for i=0,2 do
  offset=offset+i
 end
 local part=tree:add(p,tvb())
 part:add(f,tvb(0,2),result)
 return tvb:len()
end
DissectorTable.get("udp.port"):add(32080,p)
