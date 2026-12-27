// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function psPortSlice(view,o,n) { n=checkTextRange(view,o,n); return new DataView(view.buffer,view.byteOffset+o,n); }

function psPortConsumed(n,given) { if(!Number.isSafeInteger(n)||n<0||n>given) throw new RangeError("Invalid dissector consumed-byte count"); return n!==0; }

function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

// PORT NOTE Lua line 1: TCP segment mode preserved: no reassembly API is used by the source. Add native desegment properties or explicit framing only if complete reconstructed messages are required.
// -- Classic TCP segment dissector: no implicit message reassembly.

register({
    id: "classic_scope", transport: "tcp", ports: [32455],
    fields: [{"name":"magic","description":"Magic"},{"name":"first","description":"First"},{"name":"last","description":"Last"},{"name":"captured","description":"Captured lexical value"},{"name":"current","description":"Current lexical value"}],
    decode(tvb, emit, meta, tree) {
        if (tvb.byteLength < 6) {
            return false; // Lua return 0: reject this payload
        }
        if (tvb.getUint8(0) !== 165) {
            return false; // Lua return 0: reject this payload
        }
        let given = tvb.byteLength;
        let lua_tree_1 = (checkTextRange(tvb, 0, -1), tree?.addSubtree("Classic scope", 0, -1));
        let header = psPortSlice(tvb, 0, 2);
        emit(0, header.getUint16(0, false), (header.byteOffset - tvb.byteOffset + 0), header.byteLength, lua_tree_1);
        let lua_tvb_2 = psPortSlice(tvb, 2, -1); // Lua: tvb
        let value = psPortSlice(lua_tvb_2, 0, 2);
        // Local helper read_first (specialized at call sites).
        let lua_value_3 = psPortSlice(lua_tvb_2, 2, 2); // Lua: value
        let chunk = (checkTextRange(lua_tvb_2, 0, (lua_tvb_2.byteLength - 0)), lua_tree_1?.addSubtree("Payload", (lua_tvb_2.byteOffset - tvb.byteOffset + 0), (lua_tvb_2.byteLength - 0)));
        emit(1, (() => { return value.getUint16(0, false);
         })(), (lua_tvb_2.byteOffset - tvb.byteOffset + 0), 2, chunk);
        emit(2, lua_value_3.getUint16(0, false), (lua_value_3.byteOffset - tvb.byteOffset + 0), lua_value_3.byteLength, chunk);
        emit(3, (() => { return 7;
         })(), -1, 0, lua_tree_1);
        emit(4, 99, -1, 0, lua_tree_1);
        return psPortConsumed(given, tvb.byteLength);
    }
});

// Original Lua source (retained for review):
// -- Classic TCP segment dissector: no implicit message reassembly.
// local p = Proto("classic_scope", "Classic scope")
// local f = {
//     magic = ProtoField.uint16("classic_scope.magic", "Magic", base.HEX),
//     first = ProtoField.uint16("classic_scope.first", "First"),
//     last = ProtoField.uint16("classic_scope.last", "Last"),
//     captured = ProtoField.uint16("classic_scope.captured", "Captured lexical value"),
//     current = ProtoField.uint16("classic_scope.current", "Current lexical value")
// }
// p.fields = f
// local constant = 5
// local function read_original()
//     return constant
// end
// constant = 7
// local constant = 99 -- separate lexical binding, not assignment to the captured one
// function p.dissector(tvb, pinfo, tree)
//     if tvb:len() < 6 then return 0 end
//     if tvb(0, 1):uint() ~= 0xa5 then return 0 end
//     local given = tvb:len()
//     local tree = tree:add(p, tvb())
//     local header = tvb(0, 2)
//     tree:add(f.magic, header)
//     local tvb = tvb(2):tvb()
//     local value = tvb(0, 2)
//     local function read_first()
//         return value:uint()
//     end
//     local value = tvb(2, 2)
//     local chunk = tree:add(tvb(), "Payload")
//     chunk:add(f.first, tvb(0, 2), read_first())
//     chunk:add(f.last, value)
//     tree:add(f.captured, nil, read_original())
//     tree:add(f.current, nil, constant)
//     return given
// end
// DissectorTable.get("tcp.port"):add(32455, p)
// 
