// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "tabdemo", transport: "udp", ports: [32006],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"count","description":"Field count"},{"name":"text","description":"Parsed fields"}],
    decode(buffer, emit, meta, tree) {
        let payload = readText(buffer, 0, -1);
        let [count, text] = [0, ""];
        for (let l1 = (String(payload) + String("\t")), l2 = 0, l3; (l3 = l1.indexOf("\t", l2)) !== -1; l2 = l3 + 1) {
            let value = l1.slice(l2, l3);
            count = count + 1;
            text = (String(text) + String((String("[") + String((String(value) + String("]"))))));
        }
        meta.setColumn("protocol", "TABDEMO");
        let subtree = (checkTextRange(buffer, 0, -1), tree?.addSubtree("Tab-separated payload", 0, -1));
        emit(0, count, -1, 0, subtree);
        emit(1, text, -1, 0, subtree);
    }
});

// Original Lua source (retained for review):
// local p = Proto("tabdemo", "Tab-separated payload")
// local f_count = ProtoField.uint16("tabdemo.count", "Field count")
// local f_text = ProtoField.string("tabdemo.text", "Parsed fields")
// p.fields = {f_count, f_text}
// function p.dissector(buffer, pinfo, tree)
//     local payload = buffer():string()
//     local count, text = 0, ""
//     for value in (payload .. "\t"):gmatch("(.-)\t") do
//         count = count + 1
//         text = text .. "[" .. value .. "]"
//     end
//     pinfo.cols.protocol = "TABDEMO"
//     local subtree = tree:add(p, buffer())
//     subtree:add(f_count, count)
//     subtree:add(f_text, text)
// end
// DissectorTable.get("udp.port"):add(32006, p)
// 
