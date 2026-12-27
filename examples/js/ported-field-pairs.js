// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "pairfields", transport: "udp", ports: [32004],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"first","description":"first"},{"name":"second","description":"second"},{"name":"third","description":"third"},{"name":"count","description":"Field count"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 3 * 4) {
            return;
        }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("Pairs and length fields", 0, -1));
        do {
        {
            emit(0, readText(buf, 0, 4), 0, 4, t);
        }
        {
            emit(1, readText(buf, 4, 4), 4, 4, t);
        }
        {
            emit(2, readText(buf, 8, 4), 8, 4, t);
        }
        } while (false);
        emit(3, 3, -1, 0, t);
        meta.setColumn("protocol", "PAIRFIELDS");
    }
});

// Original Lua source (retained for review):
// -- UDP port 32004: three four-byte string fields.
// local p = Proto('pairfields', 'Pairs and length fields')
// local offsets = {first=0, second=4, third=8}
// local fields = {}
// for name, offset in pairs(offsets) do
//     fields[name] = ProtoField.string('pairfields.' .. name, name)
// end
// local names = {'first', 'second', 'third'}
// local count = ProtoField.uint8('pairfields.count', 'Field count')
// fields.count = count
// p.fields = fields
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < #names * 4 then return end
//     local t = tree:add(p, buf())
//     for name, offset in pairs(offsets) do
//         t:add(fields[name], buf(offset, 4))
//     end
//     t:add(count, #names)
//     pinfo.cols.protocol = 'PAIRFIELDS'
// end
// DissectorTable.get('udp.port'):add(32004, p)
// 
