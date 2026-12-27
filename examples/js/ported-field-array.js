// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "fieldtest", transport: "udp", ports: [32002],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"text1","description":"Text 1"},{"name":"text2","description":"Text 2"},{"name":"text3","description":"Text 3"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 3 * 4) {
            return;
        }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("Field array test", 0, -1));
        for (let i = 1; i <= 3; i++) {
            switch (i) { case 1: { emit(0, readText(buf, ((i - 1) * 4), 4), ((i - 1) * 4), 4, t); break; } case 2: { emit(1, readText(buf, ((i - 1) * 4), 4), ((i - 1) * 4), 4, t); break; } case 3: { emit(2, readText(buf, ((i - 1) * 4), 4), ((i - 1) * 4), 4, t); break; } default: throw new RangeError("Unknown Lua field index"); }
        }
        meta.setColumn("protocol", "FIELDTEST");
    }
});

// Original Lua source (retained for review):
// -- Three 4-byte strings, UDP port 32002. Register fields once at load time.
// local p = Proto('fieldtest', 'Field array test')
// local fields = {}
// local count = 3
// for i = 1, count do
//     fields[i] = ProtoField.string('fieldtest.text' .. i, 'Text ' .. i)
// end
// p.fields = fields
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < count * 4 then return end
//     local t = tree:add(p, buf())
//     for i = 1, count do
//         t:add(fields[i], buf((i - 1) * 4, 4))
//     end
//     pinfo.cols.protocol = 'FIELDTEST'
// end
// DissectorTable.get('udp.port'):add(32002, p)
// 
