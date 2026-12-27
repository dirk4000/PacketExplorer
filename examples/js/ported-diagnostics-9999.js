// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "diag9999", transport: "udp", ports: [9999],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"text","description":"Text"}],
    decode(buffer, emit, meta, tree) {
        if (buffer.byteLength < 3) {
            return;
        }
        if (readText(buffer, 0, 3) === "ERR") {
            emit(0, readText(buffer, 100, 1), 100, 1, tree);
            return;
        }
        emit(0, readText(buffer, 0, -1), -1, 0, tree);
    }
});

// Original Lua source (retained for review):
// local p = Proto("diag9999", "Diagnostic demo")
// local f = ProtoField.string("diag9999.text", "Text")
// p.fields = {f}
// function p.dissector(buffer, pinfo, tree)
//     if buffer:len() < 3 then return end
//     if buffer(0,3):string() == "ERR" then
//         -- Intentional out-of-bounds test to demonstrate diagnostics.
//         tree:add(f, buffer(100, 1))
//         return
//     end
//     tree:add(f, buffer():string())
// end
// DissectorTable.get("udp.port"):add(9999, p)
// 
