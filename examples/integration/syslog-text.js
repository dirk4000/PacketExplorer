// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

function psPortByteString(s){if(typeof s!=='string'||s.length>8192||/[^\x00-\xff]/.test(s))throw new RangeError("Expected bounded Lua byte string");return s;}

function psPortStringLimit(s){if(s.length>8192)throw new RangeError("String limit");return s;}

function psPortReplaceCount(s,p,replacement){let count=0;const out=s.replaceAll(p,()=>{count++;return replacement;});return [psPortStringLimit(out),count];}

const lua_regex_1 = /[\n\r]/g;

const lua_regex_2 = /(?<![0-9A-Z_a-z])([0-9A-Z_a-z]+)=([^\n\r;]*)/g;

const lua_regex_4 = /^[\t-\r ]+/g;

const lua_regex_5 = /(?<![\t-\r ])[\t-\r ]+$(?![\s\S])/g;

register({
    id: "syslog9999", transport: "udp", ports: [9999],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"message","description":"Message"},{"name":"key","description":"Attribute name"},{"name":"value","description":"Attribute value"},{"name":"index","description":"Attribute number"},{"name":"tabs","description":"Tab replacements"},{"name":"attr_count","description":"Attribute count"}],
    decode(tvb, emit, meta, tree) {
        if (tvb.byteLength === 0) {
            return;
        }
        let payload = readText(tvb, 0, tvb.byteLength);
        let displayed_message = psPortStringLimit((payload).replaceAll("\t", "    "));
        let [normalized = null, tabs = null] = psPortReplaceCount((payload), "\t", " ");
        meta.setColumn("protocol", "SYSLOG9999");
        meta.setColumn("info", ((displayed_message).replaceAll(lua_regex_1, " ")).slice(0, 120));
        let subtree = (checkTextRange(tvb, 0, -1), tree?.addSubtree("Syslog over UDP 9999", 0, -1));
        let message_item = emit(0, displayed_message, -1, 0, subtree);
        (message_item)?.setGenerated();
        (emit(4, tabs, -1, 0, subtree))?.setGenerated();
        let index = 0;
        for (let [, key = null, value = null] of psPortByteString(normalized).matchAll(lua_regex_2)) {
            index = index + 1;
            value = (psPortByteString(value).replaceAll(lua_regex_4, "")).replaceAll(lua_regex_5, "");
            let attr = subtree?.addSubtree((String("Attribute ") + String(index)));
            (emit(3, index, -1, 0, attr))?.setGenerated();
            (emit(1, key, -1, 0, attr))?.setGenerated();
            (emit(2, value, -1, 0, attr))?.setGenerated();
        }
        (emit(5, index, -1, 0, subtree))?.setGenerated();
    }
});

// Original Lua source (retained for review):
// -- Illustrates text preprocessing, generated fields and attribute parsing.
// -- Synthetic UDP/9999 protocol, not an RFC 5424 implementation.
// local syslog9999 = Proto("syslog9999", "Syslog over UDP 9999")
// local f_message = ProtoField.string("syslog9999.message", "Message", base.ASCII)
// local f_key = ProtoField.string("syslog9999.key", "Attribute name")
// local f_value = ProtoField.string("syslog9999.value", "Attribute value")
// local f_index = ProtoField.uint16("syslog9999.index", "Attribute number")
// local f_tabs = ProtoField.uint16("syslog9999.tabs", "Tab replacements")
// local f_attr_count = ProtoField.uint16("syslog9999.attr_count", "Attribute count")
// syslog9999.fields = {f_message, f_key, f_value, f_index, f_tabs, f_attr_count}
// 
// local function trim(value)
//     return (value:gsub("^%s+", ""):gsub("%s+$", ""))
// end
// 
// function syslog9999.dissector(tvb, pinfo, tree)
//     if tvb:len() == 0 then return end
//     local payload = tvb(0, tvb:len()):raw()
//     local displayed_message = payload:gsub("\t", "    ")
//     local normalized, tabs = string.gsub(payload, "\t", " ")
//     pinfo.cols.protocol = "SYSLOG9999"
//     pinfo.cols.info = displayed_message:gsub("[\r\n]", " "):sub(1, 120)
//     local subtree = tree:add(syslog9999, tvb())
//     local message_item = subtree:add(f_message, nil, displayed_message)
//     message_item:set_generated()
//     subtree:add(f_tabs, nil, tabs):set_generated()
//     local index = 0
//     for key, value in normalized:gmatch("([%w_]+)=([^;\r\n]*)") do
//         index = index + 1
//         value = trim(value)
//         local attr = subtree:add("Attribute " .. index)
//         attr:add(f_index, nil, index):set_generated()
//         attr:add(f_key, nil, key):set_generated()
//         attr:add(f_value, nil, value):set_generated()
//     end
//     subtree:add(f_attr_count, nil, index):set_generated()
// end
// 
// local udp_port = DissectorTable.get("udp.port")
// udp_port:add(9999, syslog9999)
// 
