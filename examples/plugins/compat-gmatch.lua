local p = Proto("tabdemo", "Tab-separated payload")
local f_count = ProtoField.uint16("tabdemo.count", "Field count")
local f_text = ProtoField.string("tabdemo.text", "Parsed fields")
p.fields = {f_count, f_text}
function p.dissector(buffer, pinfo, tree)
    local payload = buffer():string()
    local count, text = 0, ""
    for value in (payload .. "\t"):gmatch("(.-)\t") do
        count = count + 1
        text = text .. "[" .. value .. "]"
    end
    pinfo.cols.protocol = "TABDEMO"
    local subtree = tree:add(p, buffer())
    subtree:add(f_count, count)
    subtree:add(f_text, text)
end
DissectorTable.get("udp.port"):add(32006, p)
