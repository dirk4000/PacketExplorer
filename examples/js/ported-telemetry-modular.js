// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

// PORT NOTE Lua line 1: Preference label uses its Lua default; JS API v1 has no editable preference UI
// local binary = require("lib.binary")

// PORT NOTE Lua line 1: Original mixed UDP/TCP decoder has no TCP reassembly wrapper; TCP is decoded per segment, matching the original Lua. Add framing separately if required.
// local binary = require("lib.binary")

register({
    id: "psdemo", transports: {"udp":[32000],"tcp":[32000]},
    workerSafe: true, // stateless decoder; review before enabling
    columns: true,
    fields: [{"name":"kind","description":"Message type"},{"name":"flags","description":"Flags"},{"name":"ready","description":"Ready"},{"name":"seq","description":"Sequence"},{"name":"value","description":"Value"},{"name":"short","description":"Short message"}],
    decode(buf, emit, meta, tree) {
        let t = (checkTextRange(buf, 0, -1), tree?.addSubtree("PacketExplorer telemetry example", 0, -1));
        if (buf.byteLength < 8) {
            ((l1) => { emit(5, l1, -1, 0, undefined, false); t?.addExpertInfo(l1, "MALFORMED", "WARN", 5); return t; })("Expected at least 8 bytes");
            return;
        }
        emit(0, buf.getUint8(0), 0, 1, t);
        emit(1, buf.getUint8(1), 1, 1, t);
        emit(2, ((((buf.getUint8(1) & 1) >>> 0)) !== 0), 1, 1, t);
        emit(3, buf.getUint16(2, false), 2, 2, t);
        emit(4, buf.getFloat32(4, true), 4, 4, t);
        meta.setColumn("protocol", "TELEMETRY");
        meta.setColumn("info", (String("Telemetry") + String((String(" sequence ") + String((() => { return buf.getUint16(2, false);
         })())))));
    }
});

// Original Lua source (retained for review):
// local binary = require("lib.binary")
// local same = require("lib.binary")
// -- Example: UDP or framed TCP telemetry, port 32000.
// -- Header: type (u8), flags (u8), sequence (u16 BE), value (float32 LE).
// local p=Proto('psdemo','PacketExplorer telemetry example')
// local f={kind=ProtoField.uint8('psdemo.kind','Message type',base.DEC),
//  flags=ProtoField.uint8('psdemo.flags','Flags',base.HEX),
//  ready=ProtoField.bool('psdemo.ready','Ready',8,nil,0x01),
//  seq=ProtoField.uint16('psdemo.seq','Sequence',base.DEC),
//  value=ProtoField.float('psdemo.value','Value')}
// local bad=ProtoExpert.new('psdemo.short','Short message',expert.group.MALFORMED,expert.severity.WARN)
// p.fields=f;p.experts={bad};p.prefs.label=Pref.string('Label','Telemetry','Info column prefix')
// function p.dissector(buf,pinfo,tree)
//  local t=tree:add(p,buf())
//  if buf:len()<8 then t:add_proto_expert_info(bad,'Expected at least 8 bytes');return end
//  t:add(f.kind,buf(0,1));t:add(f.flags,buf(1,1));t:add(f.ready,buf(1,1));t:add(f.seq,buf(2,2));t:add_le(f.value,buf(4,4))
//  pinfo.cols.protocol='TELEMETRY';pinfo.cols.info=p.prefs.label..' sequence '..binary.seq(buf)
// end
// DissectorTable.get('udp.port'):add(32000,p)
// DissectorTable.get('tcp.port'):add(32000,p)
// 

// Original Lua module: lib.binary.lua
// -- A local module: no filesystem access, loaded once by the compiler.
// local binary={}
// function binary.seq(buf)
//     return buf(2,2):uint()
// end
// return binary
// 
