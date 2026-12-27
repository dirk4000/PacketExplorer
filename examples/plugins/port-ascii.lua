myfunc = Proto('ascii_demo','ASCII test')
a = ProtoField.string('ascii_demo.a','A',base.ASCII,'ASCII description')
b = ProtoField.stringz('ascii_demo.b','B',base.ASCII)
c = ProtoField.uint8('ascii_demo.c','C',base.DEC)
d = ProtoField.new('D','ascii_demo.d',ftypes.STRING,nil,base.ASCII)
abc = { a, b, c, d }
myfunc.fields = abc
function abc_helper(buf, offset, delta)
    local value = buf(offset,1):uint()
    if value < 10 then return value + delta end
    return value
end
function emit_value(t, field, value)
    t:add(field,nil,value):set_generated()
end
function main(tvb, pinfo, tree)
    if tvb:len()<8 then return end
    local function read_part(buf,t,f)
        t:add(f,buf(0,4))
    end
    read_part(tvb,tree,a)
    tree:add(b,tvb(4,4))
    emit_value(tree,c,abc_helper(tvb,0,1))
    tree:add(d,nil,tvb(0,4):stringz())
end
myfunc.dissector = main
local udp_port = DissectorTable.get('udp.port')
udp_port:add(1234,myfunc)
udp_port:add(1235,Dissector.get('ascii_demo'))
