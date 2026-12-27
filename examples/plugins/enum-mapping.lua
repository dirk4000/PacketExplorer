local p = Proto('enumdemo', 'Enum mapping demo')
local states = {[0] = 'Idle', [1] = 'Running', [0xff] = 'Fault'}
local f_state = ProtoField.uint8('enumdemo.state', 'State', base.DEC, states)
local f_mode = ProtoField.uint8('enumdemo.mode', 'Mode', base.HEX, {[0]='Auto',[2]='Manual'}, 0x30)
local f_ready = ProtoField.bool('enumdemo.ready', 'Ready', 8, {'Ready','Not ready'}, 0x01)
local f_signed = ProtoField.int8('enumdemo.signed', 'Signed status', base.DEC, {[-1]='Error',[0]='OK'})
local f_code = ProtoField.uint16('enumdemo.code', 'Code', base.HEX, {[0x1234]='Configured'})
p.fields = {f_state, f_mode, f_ready, f_signed, f_code}
function p.dissector(buf, pinfo, tree)
    if buf:len() < 5 then return end
    local t = tree:add(p, buf())
    t:add(f_state, buf(0,1))
    t:add(f_mode, buf(1,1))
    t:add(f_ready, buf(1,1))
    t:add(f_signed, buf(2,1))
    t:add_le(f_code, buf(3,2))
end
DissectorTable.get('udp.port'):add(32008, p)
