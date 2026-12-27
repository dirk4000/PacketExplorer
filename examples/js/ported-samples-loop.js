// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
// Lua numeric for: evaluate bounds once and retain the migration loop limit.
function psPortValidLoop(first, last, step) {
    return Number.isSafeInteger(first) && Number.isSafeInteger(last)
        && Math.abs(last - first) / Math.abs(step) <= 65536;
}

function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "samples", transport: "udp", ports: [32001],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"count","description":"Sample count"},{"name":"sum","description":"Sum"},{"name":"mean","description":"Mean"},{"name":"short","description":"Short message"}],
    decode(buf, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("Sensor samples", 0, -1));
        if (buf.byteLength < 1) {
            ((l1) => { emit(3, l1, -1, 0, undefined, false); t?.addExpertInfo(l1, "MALFORMED", "WARN", 3); return t; })("Missing count");
            return;
        }
        let count = buf.getUint8(0);
        emit(0, buf.getUint8(0), 0, 1, t);
        if (buf.byteLength < 1 + count * 2) {
            ((l2) => { emit(3, l2, -1, 0, undefined, false); t?.addExpertInfo(l2, "MALFORMED", "WARN", 3); return t; })("Missing samples");
            return;
        }
        let sum = 0;
        if (!psPortValidLoop(0, count - 1, 1)) return false;
        for (let i = 0; i <= count - 1; i++) {
            let value = buf.getInt16(checkedOffset((1 + i * 2)), true);
            sum = sum + value;
        }
        emit(1, sum, -1, 0, t);
        if (count > 0) {
            emit(2, (sum / count), -1, 0, t);
        }
        meta.setColumn("protocol", "SAMPLES");
    }
});

// Original Lua source (retained for review):
// -- UDP port 32001: count (u8), followed by count signed int16 LE samples.
// local p = Proto('samples', 'Sensor samples')
// local f = {
//  count = ProtoField.uint8('samples.count', 'Sample count'),
//  sum = ProtoField.int32('samples.sum', 'Sum'),
//  mean = ProtoField.double('samples.mean', 'Mean')
// }
// local bad = ProtoExpert.new('samples.short', 'Short message', expert.group.MALFORMED, expert.severity.WARN)
// p.fields = f
// p.experts = {bad}
// function p.dissector(buf, pinfo, tree)
//  local t = tree:add(p, buf())
//  if buf:len() < 1 then t:add_proto_expert_info(bad, 'Missing count'); return end
//  local count = buf(0, 1):uint()
//  t:add(f.count, buf(0, 1))
//  if buf:len() < 1 + count * 2 then t:add_proto_expert_info(bad, 'Missing samples'); return end
//  local sum = 0
//  for i = 0, count - 1 do
//    local value = buf(1 + i * 2, 2):le_int()
//    sum = sum + value
//  end
//  t:add(f.sum, sum)
//  if count > 0 then t:add(f.mean, sum / count) end
//  pinfo.cols.protocol = 'SAMPLES'
// end
// DissectorTable.get('udp.port'):add(32001, p)
// 
