-- Independent example of ordinary Wireshark Lua API usage.
compat_proto = Proto("compatdemo", "Compatibility demo")
compat_names = {[0]="Idle", [1]="Ready"}
compat_state = ProtoField.uint8("compatdemo.state", "State", base.DEC, compat_names)
compat_counter = ProtoField.uint16("compatdemo.counter", "Counter", base.DEC)
compat_proto.fields = {compat_state, compat_counter}
function compat_proto.dissector(buf, pinfo, tree)
    if buf:len() < 3 then return end
    pinfo.cols.protocol:set("COMPAT")
    pinfo.columns.info:clear()
    pinfo.cols.info:append("Decoded")
    local root = tree:add(compat_proto, buf(), "Compatibility payload")
    local state = root:add(compat_state, buf(0,1))
    state:append_text(" (" .. (compat_names[buf(0,1):uint()] or "Unknown") .. ")")
    local item, counter, next_offset = root:add_packet_field(compat_counter, buf(1,2), ENC_LITTLE_ENDIAN)
    item:set_text("Counter = " .. counter)
    item:prepend_text("LE ")
    root:add(buf(0,3), "Payload ends at " .. next_offset)
    pinfo.cols.info:append(tostring(counter), ": ")
end
compat_udp = DissectorTable.get("udp.port")
compat_udp:add(17777, compat_proto)
