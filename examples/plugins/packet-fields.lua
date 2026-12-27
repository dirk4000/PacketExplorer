-- RC86 field types, typed return values and variable-length offsets.
local p=Proto('packetfields','Packet field compatibility demo')
local f={
 oid=ProtoField.oid('packetfields.oid','Object identifier'),
 relative=ProtoField.new('Relative OID','packetfields.relative',ftypes.REL_OID),
 eui=ProtoField.eui64('packetfields.eui','EUI64'),
 eui_le=ProtoField.eui64('packetfields.eui_le','Little endian EUI64'),
 data=ProtoField.new('Length-prefixed bytes','packetfields.data',ftypes.UINT_BYTES),
 data_le=ProtoField.uint_bytes('packetfields.data_le','Little endian length-prefixed bytes'),
 text=ProtoField.stringz('packetfields.text','Zero terminated text'),
 hex=ProtoField.bytes('packetfields.hex','Text-encoded hexadecimal'),
 raw=ProtoField.string('packetfields.raw','OID raw bytes'),
 textnext=ProtoField.uint16('packetfields.textnext','Offset after stringz'),
 relative_raw=ProtoField.string('packetfields.relative_raw','Relative raw bytes'),
 next=ProtoField.uint16('packetfields.next','Next offset'),
 value=ProtoField.string('packetfields.value','Decoded bytes'),
}
p.fields=f
function p.dissector(buf,pinfo,tree)
 local t=tree:add(p,buf())
 local item,oid,off=t:add_packet_field(f.oid,buf(0,7),ENC_BIG_ENDIAN,'ASN.1')
 t:add(f.raw,oid:tohex(true))
 local sub,relative,nextoff=t:add_packet_field(f.relative,buf(off,3),ENC_NA)
 t:add(f.relative_raw,relative:tohex(true))
 t:add(f.eui,buf(nextoff,8))
 t:add_le(f.eui_le,buf(nextoff,8))
 local child,data,after=t:add_packet_field(f.data,buf(18,2),ENC_BIG_ENDIAN)
 t:add(f.value,data:tohex(true))
 local child2,data2,after2=t:add_packet_field(f.data_le,buf(after,2),ENC_LITTLE_ENDIAN)
 local textitem,word,after3=t:add_packet_field(f.text,buf(after2,7),ENC_ASCII,'terminated')
 t:add(f.textnext,after3)
 local hexitem,decoded,last=t:add_packet_field(f.hex,buf(36,11),ENC_ASCII+ENC_STR_HEX+ENC_SEP_COLON)
 if decoded then t:add(f.next,last) end
end
DissectorTable.get('udp.port'):add(32094,p)
