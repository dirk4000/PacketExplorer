// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "fieldtest", transport: "udp", ports: [32002],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"first","description":"first"},{"name":"second","description":"second"},{"name":"third","description":"third"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 12) {
            return;
        }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("Field array test", 0, -1));
        do {
        {
            emit(0, readText(buf, ((1 - 1) * 4), 4), ((1 - 1) * 4), 4, t);
        }
        {
            emit(1, readText(buf, ((2 - 1) * 4), 4), ((2 - 1) * 4), 4, t);
        }
        {
            emit(2, readText(buf, ((3 - 1) * 4), 4), ((3 - 1) * 4), 4, t);
        }
        } while (false);
        meta.setColumn("protocol", "FIELDTEST");
    }
});

// Original Lua source (retained for review):
// -- UDP port 32002. Alternative to field-array.lua; enable only one.
// local p = Proto('fieldtest', 'Field array test')
// local names = {'first', 'second', 'third'}
// local fields = {}
// for i, name in ipairs(names) do
//     fields[i] = ProtoField.string('fieldtest.' .. name, name)
// end
// p.fields = fields
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < 12 then return end
//     local t = tree:add(p, buf())
//     for i, f in ipairs(fields) do
//         t:add(f, buf((i - 1) * 4, 4))
//     end
//     pinfo.cols.protocol = 'FIELDTEST'
// end
// DissectorTable.get('udp.port'):add(32002, p)
// 
