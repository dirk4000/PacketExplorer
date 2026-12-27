// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
register({
    id: "helper", transport: "udp", ports: [32080],
    workerSafe: true, // stateless decoder; review before enabling
    fields: [{"name":"a","description":"a"},{"name":"b","description":"b"}],
    decode(buf, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        if (buf.byteLength < 4) {
            return;
        }
        // Local helper twice (specialized at call sites).
        // Local helper values (specialized at call sites).
        let [a, b] = (() => { return [buf.getUint16(0, false), buf.getUint16(2, false)];
         })();
        [a, b] = [b, a];
        emit(0, (((n) => { return (n * 2);
         })(((off) => {     let n = buf.getUint16(checkedOffset(off), false);
        if (n < 100) { return (n + 1);
         }
        return n;
         })(0)) + a), -1, 0, tree);
        emit(1, b, -1, 0, tree);
    }
});

// Original Lua source (retained for review):
// local function fieldname(s) return 'helper.' .. s end
// local p=Proto('helper','Helper example')
// local fields={}
// local names={'a','b'}
// if #names == 2 then
//  for i,name in ipairs(names) do fields[i]=ProtoField.uint16(fieldname(name),name) end
// end
// p.fields=fields
// local function sum(buf,off)
//  local n=buf(off,2):uint()
//  if n < 100 then return n+1 end
//  return n
// end
// function p.dissector(buf,pinfo,tree)
//  if buf:len()<4 then return end
//  local function twice(n) return n*2 end
//  local function values(buf) return buf(0,2):uint(),buf(2,2):uint() end
//  local a,b=values(buf)
//  a,b=b,a
//  tree:add(fields[1],nil,twice(sum(buf,0))+a)
//  tree:add(fields[2],nil,b)
// end
// DissectorTable.get('udp.port'):add(32080,p)
