// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
const l1 = new Map([[0,"Idle"],[1,"Running"]]);

register({
    id: "mapping", transport: "udp", ports: [32080],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"label","description":"Label"}],
    decode(buf, emit, meta, tree) {
        if (buf.byteLength < 1) {
            return;
        }
        let n = buf.getUint8(0);
        emit(0, ((l1.get(n) ?? null) ?? "Unknown"), -1, 0, tree);
    }
});

// Original Lua source (retained for review):
// local p=Proto('mapping','Dictionary')
// local names={[0]='Idle',[1]='Running'}
// local f=ProtoField.string('mapping.label','Label')
// p.fields={f}
// function p.dissector(buf,pinfo,tree)
//  if buf:len()<1 then return end
//  local n=buf(0,1):uint()
//  tree:add(f,nil,names[n] or 'Unknown')
// end
// DissectorTable.get('udp.port'):add(32080,p)
