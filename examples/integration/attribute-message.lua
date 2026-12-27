-- Example: 64 dynamically registered attributes, columns and nested TreeItems.
MAX_ATTR = 64
local p = Proto('attrmsg','Attribute message')
local fields = {}
for i = 1, MAX_ATTR do
    fields[i] = ProtoField.uint16(string.format('attrmsg.attr_%02d',i), string.format('Attribute %02d',i),base.DEC)
end
local count = ProtoField.uint8('attrmsg.count','Attribute count',base.DEC)
local message_id = ProtoField.uint16('attrmsg.id','Message ID',base.DEC)
local calculated = ProtoField.uint16('attrmsg.calculated','Calculated value',base.DEC)
fields[MAX_ATTR+1] = count
fields[MAX_ATTR+2] = message_id
fields[MAX_ATTR+3] = calculated
p.fields = fields
local function describe(pi,n)
    pi.cols.info:append(string.format(' (%d attributes)',n))
end
local function add_generated(t,f,value)
    local message_item = t:add(f,nil,value)
    message_item:set_generated()
    return message_item
end
function p.dissector(tvb,pinfo,tree)
    if tvb:len()<3 then return end
    local n = tvb(2,1):uint()
    if n > MAX_ATTR or tvb:len() < 3+n*2 then return end
    local id = tvb(0,2):uint()
    pinfo.cols.protocol = 'ATTR'
    pinfo.cols.info = string.format('Message %04X',id)
    describe(pinfo,n)
    local root = tree:add(p,tvb(),'Attribute message')
    root:add(message_id,tvb(0,2))
    root:add(count,tvb(2,1))
    for i=1,n do
        local message_item = root:add(fields[i],tvb(3+(i-1)*2,2))
        message_item:append_text(' (raw)')
        local alias = message_item
        alias:set_generated(false)
    end
    local message_item = add_generated(root,calculated,n*2)
    message_item:append_text(' bytes')
    pinfo.cols.info:prepend('RX ')
    pinfo.cols.info = tostring(pinfo.cols.info) .. '!'
end
DissectorTable.get('udp.port'):add(32145,p)
