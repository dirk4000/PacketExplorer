// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

const l1 = new Map([[0,"Idle"],[1,"Running"],[255,"Fault"]]);

const l2 = new Map([[0,"Auto"],[2,"Manual"]]);

const l3 = new Map([[1,"Ready"],[2,"Not ready"]]);

const l4 = new Map([[-1,"Error"],[0,"OK"]]);

const l5 = new Map([[4660,"Configured"]]);

register({
    id: "enumdemo", transport: "udp", ports: [32008],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"state","description":"State"},{"name":"state.label","description":"State label"},{"name":"mode","description":"Mode"},{"name":"mode.label","description":"Mode label"},{"name":"ready","description":"Ready"},{"name":"ready.label","description":"Ready label"},{"name":"signed","description":"Signed status"},{"name":"signed.label","description":"Signed status label"},{"name":"code","description":"Code"},{"name":"code.label","description":"Code label"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 5) {
            return;
        }
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("Enum mapping demo", 0, -1));
        ((l6) => { const l7 = emit(0, l6, 0, 1, t); emit(1, l1.get(l6) ?? "Unknown", -1, 0, undefined, false); return l7; })(buf.getUint8(0));
        ((l8) => { const l9 = emit(2, l8, 1, 1, t); emit(3, l2.get(l8) ?? "Unknown", -1, 0, undefined, false); return l9; })((((buf.getUint8(1) & 48) >>> 4)));
        ((l10) => { const l11 = emit(4, l10, 1, 1, t); emit(5, l3.get((l10 ? 1 : 2)) ?? "Unknown", -1, 0, undefined, false); return l11; })(((((buf.getUint8(1) & 1) >>> 0)) !== 0));
        ((l12) => { const l13 = emit(6, l12, 2, 1, t); emit(7, l4.get(l12) ?? "Unknown", -1, 0, undefined, false); return l13; })(buf.getInt8(2));
        ((l14) => { const l15 = emit(8, l14, 3, 2, t); emit(9, l5.get(l14) ?? "Unknown", -1, 0, undefined, false); return l15; })(buf.getUint16(3, true));
    }
});

// Original Lua source (retained for review):
// local p = Proto('enumdemo', 'Enum mapping demo')
// local states = {[0] = 'Idle', [1] = 'Running', [0xff] = 'Fault'}
// local f_state = ProtoField.uint8('enumdemo.state', 'State', base.DEC, states)
// local f_mode = ProtoField.uint8('enumdemo.mode', 'Mode', base.HEX, {[0]='Auto',[2]='Manual'}, 0x30)
// local f_ready = ProtoField.bool('enumdemo.ready', 'Ready', 8, {'Ready','Not ready'}, 0x01)
// local f_signed = ProtoField.int8('enumdemo.signed', 'Signed status', base.DEC, {[-1]='Error',[0]='OK'})
// local f_code = ProtoField.uint16('enumdemo.code', 'Code', base.HEX, {[0x1234]='Configured'})
// p.fields = {f_state, f_mode, f_ready, f_signed, f_code}
// function p.dissector(buf, pinfo, tree)
//     if buf:len() < 5 then return end
//     local t = tree:add(p, buf())
//     t:add(f_state, buf(0,1))
//     t:add(f_mode, buf(1,1))
//     t:add(f_ready, buf(1,1))
//     t:add(f_signed, buf(2,1))
//     t:add_le(f_code, buf(3,2))
// end
// DissectorTable.get('udp.port'):add(32008, p)
// 
