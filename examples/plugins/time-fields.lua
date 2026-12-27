local p=Proto("timedemo","Nanosecond timestamps")
local f=ProtoField.absolute_time("timedemo.epoch","Epoch",base.UTC)
local g=ProtoField.relative_time("timedemo.delta","Delta","Signed duration")
local h=ProtoField.new("Little endian","timedemo.le",ftypes.ABSOLUTE_TIME,nil,base.UTC)
local j=ProtoField.relative_time("timedemo.generated","Generated")
local k=ProtoField.absolute_time("timedemo.seconds","Seconds only")
p.fields={f,g,h,j,k}
function p.dissector(tvb,pinfo,tree)
 if tvb:len()<20 then return 0 end
 local t,n=tvb(0,8):nstime()
 local u=tvb(8,8):le_nstime()
 local ul,used=tvb(8,8):nstime(ENC_LITTLE_ENDIAN)
 if ul~=u or used~=8 then return 0 end
 local diff=u-t
 local q=NSTime.new(0,999999999)
 q.nsecs=q.nsecs+1
 local z=NSTime(0,-1)
 if n~=8 or q.secs~=1 or q.nsecs~=0 or z>=NSTime() or -z~=NSTime(0,1) or q:tonumber()~=1 or diff~=z then return 0 end
 tree:add(f,tvb(0,8),t)
 tree:add(g,tvb(8,8),diff)
 tree:add_le(h,tvb(8,8))
 tree:add(j,diff):set_generated()
 tree:add(k,tvb(16,4))
 return tvb:len()
end
DissectorTable.get("udp.port"):add(32090,p)
