// RC88 intentional manual extension: enable instead of original media decoder.
// PacketExplorer JS API v1 — automatically generated migration, review before enabling.
function psPortModulo(a,b) { if(b===0) throw new RangeError("Lua modulo by zero"); const r=a%b; return r===0?0:((r<0)!==(b<0)?r+b:r); }

// Lua numeric for: evaluate bounds once and retain the migration loop limit.
function psPortValidLoop(first, last, step) {
    return Number.isSafeInteger(first) && Number.isSafeInteger(last)
        && Math.abs(last - first) / Math.abs(step) <= 65536;
}

function checkTextRange(view,o,n) { if (n === -1) n=view.byteLength-o; if (!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o+n>view.byteLength) throw new RangeError("Invalid Lua range"); return n; }
function readText(view,o,n,z=false) { n=checkTextRange(view,o,n); if(n>4096) throw new RangeError("String limit"); const bytes=new Uint8Array(view.buffer,view.byteOffset+o,n); if(z){ const end=bytes.indexOf(0); if(end>=0) return String.fromCharCode(...bytes.subarray(0,end)); } return String.fromCharCode(...bytes); }

register({
    id: "media_tcp", transport: "tcp", ports: [32151],
    desegment: true,
    columns: true, comments: true, expert: true,
    fields: [{"name":"chunk.magic","description":"Chunk magic"},{"name":"chunk.length","description":"Chunk length"},{"name":"bmp.width","description":"BMP width"},{"name":"bmp.height","description":"BMP height"},{"name":"bmp.bits","description":"BMP bits"},{"name":"snd.rate","description":"Sample rate"},{"name":"snd.channels","description":"Channels"},{"name":"snd.bits","description":"PCM bits"},{"name":"snd.count","description":"Sample count"},{"name":"snd.sample","description":"PCM sample"},{"name":"chunk.count","description":"Chunk count"}],
    decode(tvb, emit, meta, tree) {
        function checkedOffset(n) { if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("Invalid Lua buffer offset"); return n; }
        let start = 0;
        meta.setColumn("protocol", "MEDIA");
        meta.clearColumn("info");
        { let l1 = 0; while (start < tvb.byteLength) { if (++l1 > 65536) throw new RangeError("Lua loop limit");
            let message_end = ((lua_start_2) => {     let pos = lua_start_2;
                for (let i = 1; i <= 256; i++) {
                    if (tvb.byteLength < pos + 8) {
                        return (pos + 8);
                        
                    }
                    let magic = tvb.getUint32(checkedOffset(pos), false);
                    let len = tvb.getUint32(checkedOffset((pos + 4)), false);
                    if (magic === 1162757120) {
                        if (len === 0) {
                            return (pos + 8);
                            
                        }
                        return (-1);
                        
                    }
                    if (magic !== 1112363008 && magic !== 1397638144) {
                        return (-1);
                        
                    }
                    let nextpos = pos + 8 + len;
                    if (nextpos - lua_start_2 > 4194304 || len === 0) {
                        return (-1);
                        
                    }
                    if (nextpos > tvb.byteLength) {
                        return nextpos;
                        
                    }
                    pos = nextpos;
                }
            return (-1);
             })(start);
            if (message_end < 0) {
                return 0;
            }
            if (message_end > tvb.byteLength) {
                if (meta.canDesegment > 0) {
                    meta.desegmentOffset = start;
                    meta.desegmentLen = 0x0fffffff;
                    return tvb.byteLength;
                }
                return 0;
            }
            let pos = start;
            let count = 0;
            let root = (checkTextRange(tvb, start, (message_end - start)), tree?.addProtocol("Media chunks", start, (message_end - start)));
            { let l3 = 0; while (pos < message_end) { if (++l3 > 65536) throw new RangeError("Lua loop limit");
                let magic = tvb.getUint32(checkedOffset(pos), false);
                let len = tvb.getUint32(checkedOffset((pos + 4)), false);
                let off = pos + 8;
                let name = "END";
                if (magic === 1112363008) {
                    name = "BMP";
                } else if (magic === 1397638144) {
                    name = "SND";
                }
                let chunk = (checkTextRange(tvb, pos, (8 + len)), root?.addSubtree((String(name) + String(" chunk")), pos, (8 + len)));
                emit(0, name, pos, 4, chunk);
                emit(1, tvb.getUint32(checkedOffset((pos + 4)), false), (pos + 4), 4, chunk);
                if (magic === 1162757120) {
                    break;
                }
                count = count + 1;
                if (magic === 1112363008) {
                    if (len < 54 || tvb.getUint16(checkedOffset(off), false) !== 16973 || tvb.getUint32(checkedOffset((off + 2)), true) !== len || tvb.getUint32(checkedOffset((off + 14)), true) !== 40) {
                        return 0;
                    }
                    let w = tvb.getInt32(checkedOffset((off + 18)), true);
                    let h = tvb.getInt32(checkedOffset((off + 22)), true);
                    emit(2, tvb.getInt32(checkedOffset((off + 18)), true), (off + 18), 4, chunk);
                    emit(3, tvb.getInt32(checkedOffset((off + 22)), true), (off + 22), 4, chunk);
                    emit(4, tvb.getUint16(checkedOffset((off + 28)), true), (off + 28), 2, chunk);
                    meta.appendColumn("info", (String("BMP ") + String((String(w) + String((String("x") + String(h)))))), " | ");
                } else {
                    if (len < 44 || tvb.getUint32(checkedOffset(off), false) !== 1380533830 || tvb.getUint32(checkedOffset((off + 8)), false) !== 1463899717 || tvb.getUint32(checkedOffset((off + 12)), false) !== 1718449184 || tvb.getUint32(checkedOffset((off + 16)), true) !== 16 || tvb.getUint16(checkedOffset((off + 20)), true) !== 1 || tvb.getUint16(checkedOffset((off + 22)), true) !== 1 || tvb.getUint16(checkedOffset((off + 34)), true) !== 16 || tvb.getUint32(checkedOffset((off + 36)), false) !== 1684108385) {
                        return 0;
                    }
                    let bytes = tvb.getUint32(checkedOffset((off + 40)), true);
                    if (bytes !== len - 44 || psPortModulo(bytes, 2) !== 0 || tvb.getUint32(checkedOffset((off + 4)), true) !== len - 8) {
                        return 0;
                    }
                    let n = bytes / 2;
                    let rate = tvb.getUint32(checkedOffset((off + 24)), true);
                    emit(5, tvb.getUint32(checkedOffset((off + 24)), true), (off + 24), 4, chunk);
                    emit(6, tvb.getUint16(checkedOffset((off + 22)), true), (off + 22), 2, chunk);
                    emit(7, tvb.getUint16(checkedOffset((off + 34)), true), (off + 34), 2, chunk);
                    emit(8, n, (off + 40), 4, chunk);
                    const i_end = Math.min(n, 32) - 1;
                    if (!psPortValidLoop(0, i_end, 1)) return false;
                    for (let i = 0; i <= i_end; i++) {
                        emit(9, tvb.getInt16(checkedOffset((off + 44 + 2 * i)), true), (off + 44 + 2 * i), 2, chunk);
                    }
                    meta.appendColumn("info", (String("SND ") + String((String(n) + String((String(" samples @ ") + String((String(rate) + String(" Hz")))))))), " | ");
                }
                pos = off + len;
            } }
            (emit(10, count, -1, 0, root))?.setGenerated();
            root?.addExpertInfo("Media message reviewed", "PROTOCOL", "NOTE");
            meta.addPacketComment("Decoded media message, " + count);
            start = message_end;
        } }
        return tvb.byteLength;
    }
});

// Original Lua source (retained for review):
// -- Native Wireshark TCP desegmentation example: media chunk protocol.
// -- No PacketExplorer-specific framing registration is required for this TCP dissector.
// local p = Proto('media_tcp', 'Media chunks')
// local f = {
//     magic = ProtoField.string('media_tcp.chunk.magic','Chunk magic'),
//     length = ProtoField.uint32('media_tcp.chunk.length','Chunk length',base.DEC),
//     width = ProtoField.int32('media_tcp.bmp.width','BMP width',base.DEC),
//     height = ProtoField.int32('media_tcp.bmp.height','BMP height',base.DEC),
//     bmpbits = ProtoField.uint16('media_tcp.bmp.bits','BMP bits',base.DEC),
//     rate = ProtoField.uint32('media_tcp.snd.rate','Sample rate',base.DEC),
//     channels = ProtoField.uint16('media_tcp.snd.channels','Channels',base.DEC),
//     sndbits = ProtoField.uint16('media_tcp.snd.bits','PCM bits',base.DEC),
//     samples = ProtoField.uint32('media_tcp.snd.count','Sample count',base.DEC),
//     sample = ProtoField.int16('media_tcp.snd.sample','PCM sample',base.DEC),
//     count = ProtoField.uint16('media_tcp.chunk.count','Chunk count',base.DEC)
// }
// p.fields = {f.magic,f.length,f.width,f.height,f.bmpbits,f.rate,f.channels,f.sndbits,f.samples,f.sample,f.count}
// 
// local function message_length(tvb,start)
//     local pos=start
//     for i=1,256 do
//         if tvb:len()<pos+8 then return pos+8 end
//         local magic=tvb(pos,4):uint()
//         local len=tvb(pos+4,4):uint()
//         if magic==0x454e4400 then
//             if len==0 then return pos+8 end
//             return -1
//         end
//         if magic~=0x424d5000 and magic~=0x534e4400 then return -1 end
//         local nextpos=pos+8+len
//         if nextpos-start>4194304 or len==0 then return -1 end
//         if nextpos>tvb:len() then return nextpos end
//         pos=nextpos
//     end
//     return -1
// end
// 
// function p.dissector(tvb,pinfo,tree)
//     local start=0
//     pinfo.cols.protocol='MEDIA'
//     pinfo.cols.info:clear()
//     while start<tvb:len() do
//         local message_end=message_length(tvb,start)
//         if message_end<0 then return 0 end
//         if message_end>tvb:len() then
//             if pinfo.can_desegment>0 then
//                 pinfo.desegment_offset=start
//                 -- The chunk stream has no total message length until END.
//                 -- Ask for a real subsequent TCP segment, not a guessed final size.
//                 pinfo.desegment_len=DESEGMENT_ONE_MORE_SEGMENT
//                 return tvb:len()
//             end
//             return 0
//         end
//         local pos=start
//         local count=0
//         local root=tree:add(p,tvb(start,message_end-start))
//         while pos<message_end do
//             local magic=tvb(pos,4):uint()
//             local len=tvb(pos+4,4):uint()
//             local off=pos+8
//             local name='END'
//             if magic==0x424d5000 then name='BMP'
//             elseif magic==0x534e4400 then name='SND' end
//             local chunk=root:add(tvb(pos,8+len),name..' chunk')
//             chunk:add(f.magic,tvb(pos,4),name)
//             chunk:add(f.length,tvb(pos+4,4))
//             if magic==0x454e4400 then break end
//             count=count+1
//             if magic==0x424d5000 then
//                 if len<54 or tvb(off,2):uint()~=0x424d or
//                     tvb(off+2,4):le_uint()~=len or tvb(off+14,4):le_uint()~=40 then return 0 end
//                 local w=tvb(off+18,4):le_int()
//                 local h=tvb(off+22,4):le_int()
//                 chunk:add_le(f.width,tvb(off+18,4))
//                 chunk:add_le(f.height,tvb(off+22,4))
//                 chunk:add_le(f.bmpbits,tvb(off+28,2))
//                 pinfo.cols.info:append('BMP '..w..'x'..h,' | ')
//             else
//                 if len<44 or tvb(off,4):uint()~=0x52494646 or
//                     tvb(off+8,4):uint()~=0x57415645 or tvb(off+12,4):uint()~=0x666d7420 or
//                     tvb(off+16,4):le_uint()~=16 or tvb(off+20,2):le_uint()~=1 or
//                     tvb(off+22,2):le_uint()~=1 or tvb(off+34,2):le_uint()~=16 or
//                     tvb(off+36,4):uint()~=0x64617461 then return 0 end
//                 local bytes=tvb(off+40,4):le_uint()
//                 if bytes~=len-44 or bytes%2~=0 or tvb(off+4,4):le_uint()~=len-8 then return 0 end
//                 local n=bytes/2
//                 local rate=tvb(off+24,4):le_uint()
//                 chunk:add_le(f.rate,tvb(off+24,4))
//                 chunk:add_le(f.channels,tvb(off+22,2))
//                 chunk:add_le(f.sndbits,tvb(off+34,2))
//                 chunk:add(f.samples,tvb(off+40,4),n)
//                 for i=0,math.min(n,32)-1 do
//                     chunk:add_le(f.sample,tvb(off+44+2*i,2))
//                 end
//                 pinfo.cols.info:append('SND '..n..' samples @ '..rate..' Hz',' | ')
//             end
//             pos=off+len
//         end
//         root:add(f.count,nil,count):set_generated()
//         start=message_end
//     end
//     return tvb:len()
// end
// 
// DissectorTable.get('tcp.port'):add(32151,p)
// 
