// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "tablefields", transport: "udp", ports: [32005],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"first","description":"first"},{"name":"second","description":"second"},{"name":"third","description":"third"},{"name":"summary","description":"Sorted values"},{"name":"removed","description":"Removed value"}],
    decode(buf, emit, meta, tree) {
        function removeList(a,i) { if(!Number.isSafeInteger(i)||i<1||i>a.length) throw new RangeError("Invalid Lua list index"); return i===a.length?a.pop():a.splice(i-1,1)[0]; }
        function insertList(a,i,v) { if(!Number.isSafeInteger(i)||i<1||i>a.length+1) throw new RangeError("Invalid Lua list index"); a.splice(i-1,0,v); }
        if (buf.byteLength < 3 * 4) {
            return;
        }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("Table library example", 0, -1));
        const values = [];
        do {
        {
            let value = readText(buf, ((1 - 1) * 4), 4);
            emit(0, value, -1, 0, t);
            values.push(value);
        }
        {
            let value = readText(buf, ((2 - 1) * 4), 4);
            emit(1, value, -1, 0, t);
            values.push(value);
        }
        {
            let value = readText(buf, ((3 - 1) * 4), 4);
            emit(2, value, -1, 0, t);
            values.push(value);
        }
        } while (false);
        values.sort((l1, l2) => l1 > l2 ? -1 : l1 < l2 ? 1 : 0);
        emit(4, removeList(values, 2), -1, 0, t);
        emit(3, values.join(", "), -1, 0, t);
        meta.setColumn("protocol", "TABLEFIELDS");
    }
});

// Original Lua source (retained for review):
// -- UDP port 32005: table library example, three four-byte string fields.
// local p = Proto('tablefields', 'Table library example')
// local names = {'third', 'first'}
// table.insert(names, 2, 'second')
// table.sort(names)
// local fields = {}
// for i, name in ipairs(names) do
//     table.insert(fields, ProtoField.string('tablefields.' .. name, name))
// end
// local summary = ProtoField.string('tablefields.summary', 'Sorted values')
// local removed = ProtoField.string('tablefields.removed', 'Removed value')
// local registered = {}
// for i, field in ipairs(fields) do table.insert(registered, field) end
// table.insert(registered, summary)
// table.insert(registered, removed)
// p.fields = registered
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < #names * 4 then return end
//     local t = tree:add(p, buf())
//     local values = {}
//     for i, field in ipairs(fields) do
//         local value = buf((i-1)*4, 4):string()
//         t:add(field, value)
//         table.insert(values, value)
//     end
//     table.sort(values, function(a,b) return a > b end)
//     t:add(removed, table.remove(values, 2))
//     t:add(summary, table.concat(values, ', '))
//     pinfo.cols.protocol = 'TABLEFIELDS'
// end
// DissectorTable.get('udp.port'):add(32005, p)
// 
