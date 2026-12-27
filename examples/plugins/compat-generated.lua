local p=Proto("generateddemo", "Generated demo")
local f=ProtoField.uint16("generateddemo.derived", "Derived", base.DEC)
local g=ProtoField.uint8("generateddemo.raw", "Raw", base.DEC)
local h=ProtoField.bool("generateddemo.ok", "OK")
p.fields={f,g,h}
function p.dissector(buf,pinfo,tree)
  local n = buf(0,1):uint()
  local r=tree:add(p,buf())
  r:add(f, nil, n*2):set_generated():append_text(" (calculated)")
  r:add(g,buf(0,1)):set_generated(true):set_generated(false)
  r:add(h,nil,false):set_generated(nil)
end
DissectorTable.get("udp.port"):add(32007,p)
