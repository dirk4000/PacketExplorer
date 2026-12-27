// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
// Remove this guard ONLY after resolving all TODOs and testing.
throw new Error("Incomplete Lua migration: 11 unresolved issue(s)");
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "strdemo", transport: "udp", ports: [32006],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"seq","description":"Sequence"},{"name":"value","description":"Sensor value"},{"name":"name","description":"Sensor name"},{"name":"text","description":"Normalized text"},{"name":"summary","description":"Formatted summary"},{"name":"changes","description":"Whitespace replacements"}],
    decode(buf, emit, meta, tree) {
        if ((buf.byteLength < 7)) {
            return;
        }
        let lua_payload_1 = readText(buf, 0, -1); // payload
        // TODO Lua line 13: Multiple return values require review
        // local id, measurement, pos = string.unpack('>I2<f', payload)
        // TODO Lua line 14: Unsupported variable pos
        // local tail = string.sub(payload, pos)
        // TODO Lua line 15: Unsupported variable tail
        // local key, val = string.match(tail, '^(%a+)%s*=%s*(.+)$')
        // TODO Lua line 16: Unsupported variable key
        // if key == nil then return end
        // TODO Lua line 17: Unsupported variable val
        // local normalized, count = string.gsub(val, '%s+', '_')
        let lua_t_2 = (checkTextRange(buf, 0, -1), tree?.addSubtree("String library demo", 0, -1));
        // TODO Lua line 19: Unsupported variable id
        // t:add(seq, id)
        // TODO Lua line 20: Unsupported variable measurement
        // t:add(value, measurement)
        // TODO Lua line 21: Unsupported variable key
        // t:add(name, string.upper(key))
        // TODO Lua line 22: Unsupported variable normalized
        // t:add(text, string.lower(normalized))
        // TODO Lua line 23: Unsupported variable count
        // t:add(changes, count)
        // TODO Lua line 24: Unsupported variable id
        // t:add(summary, string.format('%04X: %.2f', id, measurement))
        meta.setColumn("protocol", "STRDEMO");
    }
});

// Original Lua source (retained for review):
// -- UDP port 32006: UInt16 BE + Float32 LE + ASCII name=value payload.
// local p = Proto('strdemo', 'String library demo')
// local seq = ProtoField.uint16('strdemo.seq', 'Sequence')
// local value = ProtoField.float('strdemo.value', 'Sensor value')
// local name = ProtoField.string('strdemo.name', 'Sensor name')
// local text = ProtoField.string('strdemo.text', 'Normalized text')
// local summary = ProtoField.string('strdemo.summary', 'Formatted summary')
// local changes = ProtoField.uint16('strdemo.changes', 'Whitespace replacements')
// p.fields = {seq, value, name, text, summary, changes}
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < 7 then return end
//     local payload = buf():string()
//     local id, measurement, pos = string.unpack('>I2<f', payload)
//     local tail = string.sub(payload, pos)
//     local key, val = string.match(tail, '^(%a+)%s*=%s*(.+)$')
//     if key == nil then return end
//     local normalized, count = string.gsub(val, '%s+', '_')
//     local t = tree:add(p, buf())
//     t:add(seq, id)
//     t:add(value, measurement)
//     t:add(name, string.upper(key))
//     t:add(text, string.lower(normalized))
//     t:add(changes, count)
//     t:add(summary, string.format('%04X: %.2f', id, measurement))
//     pinfo.cols.protocol = 'STRDEMO'
// end
// DissectorTable.get('udp.port'):add(32006, p)
// 
