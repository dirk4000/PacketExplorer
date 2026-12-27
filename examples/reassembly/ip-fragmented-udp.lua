local p=Proto('myproto','My Protocol')
local a=ProtoField.uint8('myproto.field1','Value')
local b=ProtoField.bool('myproto.ready','Ready')
local c=ProtoField.uint32('myproto.span','Spanning field')
p.fields={a,b,c}
function p.dissector(tvb,pinfo,tree)
 if tvb:len()<24 or tvb(0,1):uint()~=170 then return 0 end
 pinfo.cols.protocol='MYPROTO'
 local t=tree:add(p,tvb())
 if tvb(1,1):uint()==255 then return tvb:len() end
 t:add(a,tvb(1,1))
 t:add(b,tvb(2,1),tvb(2,1):uint()~=0)
 local chunk=t:add(tvb(6,4),'Spanning chunk')
 chunk:add(c,tvb(6,4))
 return tvb:len()
end
DissectorTable.get('udp.port'):add(32480,p)
