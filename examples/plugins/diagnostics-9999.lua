local p = Proto("diag9999", "Diagnostic demo")
local f = ProtoField.string("diag9999.text", "Text")
p.fields = {f}
function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 3 then return end
    if buffer(0,3):string() == "ERR" then
        -- Intentional out-of-bounds test to demonstrate diagnostics.
        tree:add(f, buffer(100, 1))
        return
    end
    tree:add(f, buffer():string())
end
DissectorTable.get("udp.port"):add(9999, p)
