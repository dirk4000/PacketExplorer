// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

const l1 = new Map([[1,"One"]]);

register({
    id: "widevalues", transport: "udp", ports: [32146],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"count","description":"Unsigned counter"},{"name":"signed","description":"Signed value"},{"name":"lecount","description":"Little-endian counter"},{"name":"lesigned","description":"Little-endian signed value"},{"name":"mirror","description":"Generated counter"},{"name":"enum","description":"Counter state"},{"name":"enum.label","description":"Counter state label"}],
    decode(tvb, emit, meta, tree) {
        if (tvb.byteLength < 32) {
            return;
        }
        let root = (checkTextRange(tvb, 0, -1), tree?.addSubtree("64-bit values", 0, -1));
        emit(0, tvb.getBigUint64(0, false), 0, 8, root);
        emit(1, tvb.getBigInt64(8, false), 8, 8, root);
        emit(2, tvb.getBigUint64(16, true), 16, 8, root);
        emit(3, tvb.getBigInt64(24, true), 24, 8, root);
        let value = tvb.getBigUint64(0, false);
        let message_item = emit(4, value, -1, 0, root);
        (message_item)?.setGenerated();
        ((l2) => { const l3 = emit(5, l2, 0, 8, root); emit(6, l1.get(Number(l2)) ?? "Unknown", -1, 0, undefined, false); return l3; })(tvb.getBigUint64(0, false));
        meta.setColumn("protocol", "WIDE");
        meta.setColumn("info", (String("Counter ") + String(String(value))));
    }
});

// Original Lua source (retained for review):
// -- Exact 64-bit counters, signed values, generated field and Info column.
// local p = Proto('widevalues','Wide values')
// local count = ProtoField.uint64('widevalues.count','Unsigned counter',base.DEC)
// local signed = ProtoField.int64('widevalues.signed','Signed value',base.DEC)
// local lecount = ProtoField.uint64('widevalues.lecount','Little-endian counter',base.HEX)
// local lesigned = ProtoField.int64('widevalues.lesigned','Little-endian signed value',base.DEC)
// local mirror = ProtoField.uint64('widevalues.mirror','Generated counter',base.DEC)
// local enum = ProtoField.uint64('widevalues.enum','Counter state',base.DEC,{[1]='One'})
// p.fields = {count,signed,lecount,lesigned,mirror,enum}
// function p.dissector(tvb,pinfo,tree)
//     if tvb:len()<32 then return end
//     local root = tree:add(p,tvb(),'64-bit values')
//     root:add(count,tvb(0,8))
//     root:add(signed,tvb(8,8))
//     root:add_le(lecount,tvb(16,8))
//     root:add_le(lesigned,tvb(24,8))
//     local value = tvb(0,8):uint64()
//     local message_item = root:add(mirror,nil,value)
//     message_item:set_generated()
//     root:add(enum,tvb(0,8))
//     pinfo.cols.protocol = 'WIDE'
//     pinfo.cols.info = 'Counter ' .. tostring(value)
// end
// DissectorTable.get('udp.port'):add(32146,p)
// 
