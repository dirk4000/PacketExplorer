local function fieldname(s) return 'helper.' .. s end
local p=Proto('helper','Helper example')
local fields={}
local names={'a','b'}
if #names == 2 then
 for i,name in ipairs(names) do fields[i]=ProtoField.uint16(fieldname(name),name) end
end
p.fields=fields
local function sum(buf,off)
 local n=buf(off,2):uint()
 if n < 100 then return n+1 end
 return n
end
function p.dissector(buf,pinfo,tree)
 if buf:len()<4 then return end
 local function twice(n) return n*2 end
 local function values(buf) return buf(0,2):uint(),buf(2,2):uint() end
 local a,b=values(buf)
 a,b=b,a
 tree:add(fields[1],nil,twice(sum(buf,0))+a)
 tree:add(fields[2],nil,b)
end
DissectorTable.get('udp.port'):add(32080,p)
