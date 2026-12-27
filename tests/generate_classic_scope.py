"""Deterministic TCP segment capture with three test payloads."""
from pathlib import Path
import struct
out=Path(__file__).resolve().parents[1]/'examples/classic-scope/classic-scope.pcap'
src,dst=b'\x0a\x2a\x01\x01',b'\x0a\x2a\x01\x02'
mac=bytes.fromhex('0200000000020200000000010800')
def checksum(d):
    if len(d)%2:d+=b'\0'
    n=sum(struct.unpack('!'+str(len(d)//2)+'H',d))
    while n>>16:n=(n&65535)+(n>>16)
    return ~n&65535
def frame(data,seq,ack,i,flags=0x18,rev=False):
    a,b=(dst,src) if rev else (src,dst)
    sp,dp=(32455,42000) if rev else (42000,32455)
    t=struct.pack('!HHIIBBHHH',sp,dp,seq,ack,0x50,flags,8192,0,0)+data
    t=t[:16]+struct.pack('!H',checksum(a+b+struct.pack('!BBH',0,6,len(t))+t))+t[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),i,0,64,6,0,a,b)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return (mac[6:12]+mac[:6]+mac[12:] if rev else mac)+ip+t
frames=[frame(b'',100,0,1,2),frame(b'',500,101,2,0x12,True),frame(b'',101,501,3,0x10)]
seq=101
for p in [bytes.fromhex('a5'),bytes.fromhex('001100220033'),bytes.fromhex('a51100220033')]:
    frames.append(frame(p,seq,501,len(frames)+1));seq+=len(p)
data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):data+=struct.pack('<IIII',1700000000,i*1000,len(f),len(f))+f
out.write_bytes(data)
