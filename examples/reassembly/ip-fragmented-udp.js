// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "myproto", transport: "udp", ports: [32480],
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"field1","description":"Value"},{"name":"ready","description":"Ready"},{"name":"span","description":"Spanning field"}],
    decode(tvb, emit, meta, tree) {
        if (tvb.byteLength < 24 || tvb.getUint8(0) !== 170) {
            return false; // Lua return 0: reject this payload
        }
        meta.setColumn("protocol", "MYPROTO");
        let t = (checkTextRange(tvb, 0, -1), tree?.addSubtree("My Protocol", 0, -1));
        if (tvb.getUint8(1) === 255) {
            return tvb.byteLength !== 0;
        }
        emit(0, tvb.getUint8(1), 1, 1, t);
        emit(1, (tvb.getUint8(2) !== 0), 2, 1, t);
        let chunk = (checkTextRange(tvb, 6, 4), t?.addSubtree("Spanning chunk", 6, 4));
        emit(2, tvb.getUint32(6, false), 6, 4, chunk);
        return tvb.byteLength !== 0;
    }
});

// Original Lua source (retained for review):
// local p=Proto('myproto','My Protocol')
// local a=ProtoField.uint8('myproto.field1','Value')
// local b=ProtoField.bool('myproto.ready','Ready')
// local c=ProtoField.uint32('myproto.span','Spanning field')
// p.fields={a,b,c}
// function p.dissector(tvb,pinfo,tree)
//  if tvb:len()<24 or tvb(0,1):uint()~=170 then return 0 end
//  pinfo.cols.protocol='MYPROTO'
//  local t=tree:add(p,tvb())
//  if tvb(1,1):uint()==255 then return tvb:len() end
//  t:add(a,tvb(1,1))
//  t:add(b,tvb(2,1),tvb(2,1):uint()~=0)
//  local chunk=t:add(tvb(6,4),'Spanning chunk')
//  chunk:add(c,tvb(6,4))
//  return tvb:len()
// end
// DissectorTable.get('udp.port'):add(32480,p)
// 
