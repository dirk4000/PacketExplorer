// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

const l3 = new Set([1,2,3]);

register({
    id: "loopfields", transport: "udp", ports: [32003],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"first","description":"first"},{"name":"second","description":"second"},{"name":"third","description":"third"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 12) {
            return;
        }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("While / repeat fields", 0, -1));
        let i = 1;
        { let l1 = 0; do { if (++l1 > 65536) throw new RangeError("Lua loop limit");
            switch (i) { case 1: { emit(0, readText(buf, ((i - 1) * 4), 4), ((i - 1) * 4), 4, t); break; } case 2: { emit(1, readText(buf, ((i - 1) * 4), 4), ((i - 1) * 4), 4, t); break; } case 3: { emit(2, readText(buf, ((i - 1) * 4), 4), ((i - 1) * 4), 4, t); break; } default: throw new RangeError("Unknown Lua field index"); }
            i = i + 1;
        } while (!(!l3.has(i))); }
        meta.setColumn("protocol", "LOOPFIELDS");
    }
});

// Original Lua source (retained for review):
// -- UDP port 32003: three four-byte string fields.
// local p = Proto('loopfields', 'While / repeat fields')
// local names = {'first', 'second', 'third'}
// local fields = {}
// local i = 1
// while names[i] ~= nil do
//     fields[i] = ProtoField.string('loopfields.' .. names[i], names[i])
//     i = i + 1
// end
// p.fields = fields
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < 12 then return end
//     local t = tree:add(p, buf())
//     local i = 1
//     repeat
//         t:add(fields[i], buf((i - 1) * 4, 4))
//         i = i + 1
//     until fields[i] == nil
//     pinfo.cols.protocol = 'LOOPFIELDS'
// end
// DissectorTable.get('udp.port'):add(32003, p)
// 
