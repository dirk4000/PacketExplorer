-- Illustrates text preprocessing, generated fields and attribute parsing.
-- Synthetic UDP/9999 protocol, not an RFC 5424 implementation.
local syslog9999 = Proto("syslog9999", "Syslog over UDP 9999")
local f_message = ProtoField.string("syslog9999.message", "Message", base.ASCII)
local f_key = ProtoField.string("syslog9999.key", "Attribute name")
local f_value = ProtoField.string("syslog9999.value", "Attribute value")
local f_index = ProtoField.uint16("syslog9999.index", "Attribute number")
local f_tabs = ProtoField.uint16("syslog9999.tabs", "Tab replacements")
local f_attr_count = ProtoField.uint16("syslog9999.attr_count", "Attribute count")
syslog9999.fields = {f_message, f_key, f_value, f_index, f_tabs, f_attr_count}

local function trim(value)
    return (value:gsub("^%s+", ""):gsub("%s+$", ""))
end

function syslog9999.dissector(tvb, pinfo, tree)
    if tvb:len() == 0 then return end
    local payload = tvb(0, tvb:len()):raw()
    local displayed_message = payload:gsub("\t", "    ")
    local normalized, tabs = string.gsub(payload, "\t", " ")
    pinfo.cols.protocol = "SYSLOG9999"
    pinfo.cols.info = displayed_message:gsub("[\r\n]", " "):sub(1, 120)
    local subtree = tree:add(syslog9999, tvb())
    local message_item = subtree:add(f_message, nil, displayed_message)
    message_item:set_generated()
    subtree:add(f_tabs, nil, tabs):set_generated()
    local index = 0
    for key, value in normalized:gmatch("([%w_]+)=([^;\r\n]*)") do
        index = index + 1
        value = trim(value)
        local attr = subtree:add("Attribute " .. index)
        attr:add(f_index, nil, index):set_generated()
        attr:add(f_key, nil, key):set_generated()
        attr:add(f_value, nil, value):set_generated()
    end
    subtree:add(f_attr_count, nil, index):set_generated()
end

local udp_port = DissectorTable.get("udp.port")
udp_port:add(9999, syslog9999)
