-- RC88 demo: enable instead of the original media decoder. Load matching media PCAP.
-- Native Wireshark TCP desegmentation example: media chunk protocol.
-- No PacketExplorer-specific framing registration is required for this TCP dissector.
local p = Proto('media_tcp', 'Media chunks')
local finding = ProtoExpert.new("media_tcp.review","Media review",expert.group.PROTOCOL,expert.severity.NOTE)
p.experts={finding}
local f = {
    magic = ProtoField.string('media_tcp.chunk.magic','Chunk magic'),
    length = ProtoField.uint32('media_tcp.chunk.length','Chunk length',base.DEC),
    width = ProtoField.int32('media_tcp.bmp.width','BMP width',base.DEC),
    height = ProtoField.int32('media_tcp.bmp.height','BMP height',base.DEC),
    bmpbits = ProtoField.uint16('media_tcp.bmp.bits','BMP bits',base.DEC),
    rate = ProtoField.uint32('media_tcp.snd.rate','Sample rate',base.DEC),
    channels = ProtoField.uint16('media_tcp.snd.channels','Channels',base.DEC),
    sndbits = ProtoField.uint16('media_tcp.snd.bits','PCM bits',base.DEC),
    samples = ProtoField.uint32('media_tcp.snd.count','Sample count',base.DEC),
    sample = ProtoField.int16('media_tcp.snd.sample','PCM sample',base.DEC),
    count = ProtoField.uint16('media_tcp.chunk.count','Chunk count',base.DEC)
}
p.fields = {f.magic,f.length,f.width,f.height,f.bmpbits,f.rate,f.channels,f.sndbits,f.samples,f.sample,f.count}

local function message_length(tvb,start)
    local pos=start
    for i=1,256 do
        if tvb:len()<pos+8 then return pos+8 end
        local magic=tvb(pos,4):uint()
        local len=tvb(pos+4,4):uint()
        if magic==0x454e4400 then
            if len==0 then return pos+8 end
            return -1
        end
        if magic~=0x424d5000 and magic~=0x534e4400 then return -1 end
        local nextpos=pos+8+len
        if nextpos-start>4194304 or len==0 then return -1 end
        if nextpos>tvb:len() then return nextpos end
        pos=nextpos
    end
    return -1
end

function p.dissector(tvb,pinfo,tree)
    local start=0
    pinfo.cols.protocol='MEDIA'
    pinfo.cols.info:clear()
    while start<tvb:len() do
        local message_end=message_length(tvb,start)
        if message_end<0 then return 0 end
        if message_end>tvb:len() then
            if pinfo.can_desegment>0 then
                pinfo.desegment_offset=start
                -- The chunk stream has no total message length until END.
                -- Ask for a real subsequent TCP segment, not a guessed final size.
                pinfo.desegment_len=DESEGMENT_ONE_MORE_SEGMENT
                return tvb:len()
            end
            return 0
        end
        local pos=start
        local count=0
        local root=tree:add(p,tvb(start,message_end-start))
        while pos<message_end do
            local magic=tvb(pos,4):uint()
            local len=tvb(pos+4,4):uint()
            local off=pos+8
            local name='END'
            if magic==0x424d5000 then name='BMP'
            elseif magic==0x534e4400 then name='SND' end
            local chunk=root:add(tvb(pos,8+len),name..' chunk')
            chunk:add(f.magic,tvb(pos,4),name)
            chunk:add(f.length,tvb(pos+4,4))
            if magic==0x454e4400 then break end
            count=count+1
            if magic==0x424d5000 then
                if len<54 or tvb(off,2):uint()~=0x424d or
                    tvb(off+2,4):le_uint()~=len or tvb(off+14,4):le_uint()~=40 then return 0 end
                local w=tvb(off+18,4):le_int()
                local h=tvb(off+22,4):le_int()
                chunk:add_le(f.width,tvb(off+18,4))
                chunk:add_le(f.height,tvb(off+22,4))
                chunk:add_le(f.bmpbits,tvb(off+28,2))
                pinfo.cols.info:append('BMP '..w..'x'..h,' | ')
            else
                if len<44 or tvb(off,4):uint()~=0x52494646 or
                    tvb(off+8,4):uint()~=0x57415645 or tvb(off+12,4):uint()~=0x666d7420 or
                    tvb(off+16,4):le_uint()~=16 or tvb(off+20,2):le_uint()~=1 or
                    tvb(off+22,2):le_uint()~=1 or tvb(off+34,2):le_uint()~=16 or
                    tvb(off+36,4):uint()~=0x64617461 then return 0 end
                local bytes=tvb(off+40,4):le_uint()
                if bytes~=len-44 or bytes%2~=0 or tvb(off+4,4):le_uint()~=len-8 then return 0 end
                local n=bytes/2
                local rate=tvb(off+24,4):le_uint()
                chunk:add_le(f.rate,tvb(off+24,4))
                chunk:add_le(f.channels,tvb(off+22,2))
                chunk:add_le(f.sndbits,tvb(off+34,2))
                chunk:add(f.samples,tvb(off+40,4),n)
                for i=0,math.min(n,32)-1 do
                    chunk:add_le(f.sample,tvb(off+44+2*i,2))
                end
                pinfo.cols.info:append('SND '..n..' samples @ '..rate..' Hz',' | ')
            end
            pos=off+len
        end
        root:add(f.count,nil,count):set_generated()
        root:add_proto_expert_info(finding,"Media message reviewed")
        pinfo:add_packet_comment("Decoded media message, "..count)
        start=message_end
    end
    return tvb:len()
end

DissectorTable.get('tcp.port'):add(32151,p)
