// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

const l1 = new Map([[0,"Idle"],[1,"Ready"]]);

const l4 = new Map([[0,"Idle"],[1,"Ready"]]);

register({
    id: "compatdemo", transport: "udp", ports: [17777],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"state","description":"State"},{"name":"state.label","description":"State label"},{"name":"counter","description":"Counter"}],
    decode(buf, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        if (buf.byteLength < 3) {
            return;
        }
        meta.setColumn("protocol", "COMPAT");
        meta.clearColumn("info");
        meta.appendColumn("info", "Decoded");
        let root = (checkTextRange(buf, 0, -1), tree?.addSubtree("Compatibility payload", 0, -1));
        let state = ((l2) => { const l3 = emit(0, l2, 0, 1, root); emit(1, l1.get(l2) ?? "Unknown", -1, 0, undefined, false); return l3; })(buf.getUint8(0));
        (state)?.appendText((String(" (") + String((String(((l4.get(buf.getUint8(0)) ?? null) ?? "Unknown")) + String(")")))));
        const l6 = 1;
        const l5 = buf.getUint16(checkedOffset(l6), true); const item = emit(2, l5, l6, 2, root);
        let counter = l5;
        let next_offset = l6 + 2;
        (item)?.setText((String("Counter = ") + String(counter)));
        (item)?.prependText("LE ");
        (checkTextRange(buf, 0, 3), root?.addSubtree((String("Payload ends at ") + String(next_offset)), 0, 3));
        meta.appendColumn("info", String(counter), ": ");
    }
});

// Original Lua source (retained for review):
// -- Independent example of ordinary Wireshark Lua API usage.
// compat_proto = Proto("compatdemo", "Compatibility demo")
// compat_names = {[0]="Idle", [1]="Ready"}
// compat_state = ProtoField.uint8("compatdemo.state", "State", base.DEC, compat_names)
// compat_counter = ProtoField.uint16("compatdemo.counter", "Counter", base.DEC)
// compat_proto.fields = {compat_state, compat_counter}
// function compat_proto.dissector(buf, pinfo, tree)
//     if buf:len() < 3 then return end
//     pinfo.cols.protocol:set("COMPAT")
//     pinfo.columns.info:clear()
//     pinfo.cols.info:append("Decoded")
//     local root = tree:add(compat_proto, buf(), "Compatibility payload")
//     local state = root:add(compat_state, buf(0,1))
//     state:append_text(" (" .. (compat_names[buf(0,1):uint()] or "Unknown") .. ")")
//     local item, counter, next_offset = root:add_packet_field(compat_counter, buf(1,2), ENC_LITTLE_ENDIAN)
//     item:set_text("Counter = " .. counter)
//     item:prepend_text("LE ")
//     root:add(buf(0,3), "Payload ends at " .. next_offset)
//     pinfo.cols.info:append(tostring(counter), ": ")
// end
// compat_udp = DissectorTable.get("udp.port")
// compat_udp:add(17777, compat_proto)
// 
