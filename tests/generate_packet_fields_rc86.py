from pathlib import Path
import struct
payload=bytes.fromhex('2b06010401823781000300112233445566770003aabbcc02001234')+b'OK\0junk'+b'\0\0'+b'de:ad:be:ef'
assert len(payload)==47
def checksum(data):
    if len(data)%2:data+=b'\0'
    n=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while n>>16:n=(n&65535)+(n>>16)
    return ~n&65535
def frame(data,i):
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+8+len(data),i,0,64,17,0,b'\x0a\0\0\x01',b'\x0a\0\0\x02')
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    udp=struct.pack('!HHHH',12345,32094,8+len(data),0)
    return bytes.fromhex('0200000000020200000000010800')+ip+udp+data
out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,data in enumerate([payload,payload[:21],bytes([0x80])+payload[1:],payload[:-1]+b'z'],1):
    f=frame(data,i);out+=struct.pack('<IIII',1700000000,i*1000,len(f),len(f))+f
(Path(__file__).resolve().parents[1]/'examples/plugins/packet-fields.pcap').write_bytes(out)
