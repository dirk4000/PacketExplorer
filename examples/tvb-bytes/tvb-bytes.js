// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function psPortSlice(view,o,n) { n=checkTextRange(view,o,n); return new DataView(view.buffer,view.byteOffset+o,n); }

function psPortHex(view, lowercase = false, separator = "") {
    if (separator === null) separator = "";
    if (typeof separator !== "string" || separator.length > 16 || /[^\x00-\xff]/.test(separator) || view.byteLength * (2 + separator.length) > 8192) throw new RangeError("ByteArray hex limit");
    const bytes = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    let result = "";
    for (let i = 0; i < bytes.length; i++) {
        if (i) result += separator;
        const hex = bytes[i].toString(16).padStart(2, "0");
        result += lowercase ? hex : hex.toUpperCase();
    }
    return result;
}

function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "tvbhex", transport: "udp", ports: [32456],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"all","description":"Complete TVB"},{"name":"alias","description":"Camel-case alias"},{"name":"slice","description":"Slice (upper, separator)"},{"name":"lower","description":"Slice (lower, separator)"},{"name":"name","description":"Proto short name"},{"name":"description","description":"Proto description"},{"name":"length","description":"ByteArray size"},{"name":"text","description":"ByteArray tostring"},{"name":"raw","description":"ByteArray raw"}],
    decode(tvb, emit, meta, tree) {
        if (tvb.byteLength < 3) {
            return false; // Lua return 0: reject this payload
        }
        meta.setColumn("protocol", "TVBHEX");
        let branch = (checkTextRange(tvb, 0, -1), tree?.addSubtree("TVB hex example", 0, -1));
        let data = tvb;
        let segment = psPortSlice(tvb, 1, 2);
        emit(0, psPortHex(tvb), -1, 0, branch);
        emit(1, psPortHex(tvb), -1, 0, branch);
        emit(2, psPortHex(segment, false, "x%"), -1, 0, branch);
        emit(3, psPortHex(psPortSlice(tvb, 1, 2), true, ":"), -1, 0, branch);
        emit(4, (() => { return "TVBHEX";
         })(), -1, 0, branch);
        emit(5, "TVB hex example", -1, 0, branch);
        emit(6, data.byteLength, -1, 0, branch);
        emit(7, psPortHex(segment), -1, 0, branch);
        emit(8, readText(segment, 0, -1), -1, 0, branch);
        return tvb.byteLength !== 0;
    }
});

// Original Lua source (retained for review):
// local proto = Proto("tvbhex", "TVB hex example")
// local prefix = proto.name:lower()
// local f_all = ProtoField.string(prefix .. ".all", "Complete TVB")
// local f_alias = ProtoField.string(prefix .. ".alias", "Camel-case alias")
// local f_slice = ProtoField.string(prefix .. ".slice", "Slice (upper, separator)")
// local f_lower = ProtoField.string(prefix .. ".lower", "Slice (lower, separator)")
// local f_name = ProtoField.string(prefix .. ".name", "Proto short name")
// local f_desc = ProtoField.string(prefix .. ".description", "Proto description")
// local f_length = ProtoField.uint16(prefix .. ".length", "ByteArray size")
// local f_text = ProtoField.string(prefix .. ".text", "ByteArray tostring")
// local f_raw = ProtoField.string(prefix .. ".raw", "ByteArray raw")
// proto.fields = { f_all, f_alias, f_slice, f_lower, f_name, f_desc, f_length, f_text, f_raw }
// 
// local function protocol_name(p)
//     return p.name
// end
// 
// function proto.dissector(tvb, pinfo, tree)
//     if tvb:len() < 3 then return 0 end
//     pinfo.cols.protocol = proto.name
//     local branch = tree:add(proto, tvb())
//     local data = tvb:bytes()
//     local segment = tvb(1, 2):bytes()
//     branch:add(f_all, tvb:bytes():tohex())
//     branch:add(f_alias, tvb:bytes():toHex())
//     branch:add(f_slice, segment:tohex(false, "x%"))
//     branch:add(f_lower, tvb:bytes(1, 2):tohex(true, ":"))
//     branch:add(f_name, protocol_name(proto))
//     branch:add(f_desc, proto.description)
//     branch:add(f_length, data:len())
//     branch:add(f_text, tostring(segment))
//     branch:add(f_raw, segment:raw())
//     return tvb:len()
// end
// 
// DissectorTable.get("udp.port"):add(32456, proto)
// 
