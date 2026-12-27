// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "ascii_demo", transport: "udp", ports: [1234,1235],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"a","description":"A"},{"name":"b","description":"B"},{"name":"c","description":"C"},{"name":"d","description":"D"}],
    decode(tvb, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        if (tvb.byteLength < 8) {
            return;
        }
        // Local helper read_part (specialized at call sites).
        (() => {
            emit(0, readText(tvb, 0, 4), 0, 4, tree);
        })();
        emit(1, readText(tvb, 4, 4, true), 4, 4, tree);
        ((value) => {
            (emit(2, value, -1, 0, tree))?.setGenerated();
        })(((offset, delta) => {     let value = tvb.getUint8(checkedOffset(offset));
        if (value < 10) { return (value + delta);
         }
        return value;
         })(0, 1));
        emit(3, readText(tvb, 0, 4, true), -1, 0, tree);
    }
});

// Original Lua source (retained for review):
// myfunc = Proto('ascii_demo','ASCII test')
// a = ProtoField.string('ascii_demo.a','A',base.ASCII,'ASCII description')
// b = ProtoField.stringz('ascii_demo.b','B',base.ASCII)
// c = ProtoField.uint8('ascii_demo.c','C',base.DEC)
// d = ProtoField.new('D','ascii_demo.d',ftypes.STRING,nil,base.ASCII)
// abc = { a, b, c, d }
// myfunc.fields = abc
// function abc_helper(buf, offset, delta)
//     local value = buf(offset,1):uint()
//     if value < 10 then return value + delta end
//     return value
// end
// function emit_value(t, field, value)
//     t:add(field,nil,value):set_generated()
// end
// function main(tvb, pinfo, tree)
//     if tvb:len()<8 then return end
//     local function read_part(buf,t,f)
//         t:add(f,buf(0,4))
//     end
//     read_part(tvb,tree,a)
//     tree:add(b,tvb(4,4))
//     emit_value(tree,c,abc_helper(tvb,0,1))
//     tree:add(d,nil,tvb(0,4):stringz())
// end
// myfunc.dissector = main
// local udp_port = DissectorTable.get('udp.port')
// udp_port:add(1234,myfunc)
// udp_port:add(1235,Dissector.get('ascii_demo'))
// 
