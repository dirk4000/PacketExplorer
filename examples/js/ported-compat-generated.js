// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "generateddemo", transport: "udp", ports: [32007],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"derived","description":"Derived"},{"name":"raw","description":"Raw"},{"name":"ok","description":"OK"}],
    decode(buf, emit, meta, tree) {
        let n = buf.getUint8(0);
        let r = (checkTextRange(buf, 0, -1), tree?.addSubtree("Generated demo", 0, -1));
        ((emit(0, (n * 2), -1, 0, r))?.setGenerated())?.appendText(" (calculated)");
        ((emit(1, buf.getUint8(0), 0, 1, r))?.setGenerated(true))?.setGenerated(false);
        (emit(2, false, -1, 0, r))?.setGenerated(null);
    }
});

// Original Lua source (retained for review):
// local p=Proto("generateddemo", "Generated demo")
// local f=ProtoField.uint16("generateddemo.derived", "Derived", base.DEC)
// local g=ProtoField.uint8("generateddemo.raw", "Raw", base.DEC)
// local h=ProtoField.bool("generateddemo.ok", "OK")
// p.fields={f,g,h}
// function p.dissector(buf,pinfo,tree)
//   local n = buf(0,1):uint()
//   local r=tree:add(p,buf())
//   r:add(f, nil, n*2):set_generated():append_text(" (calculated)")
//   r:add(g,buf(0,1)):set_generated(true):set_generated(false)
//   r:add(h,nil,false):set_generated(nil)
// end
// DissectorTable.get("udp.port"):add(32007,p)
// 
