import struct
from pathlib import Path

def tcp(src,dst,sp,dp,seq,ack,flags,data=b'',options=b''):
    assert len(options)%4==0
    t=struct.pack('!HHIIBBHHH',sp,dp,seq,ack,(5+len(options)//4)<<4,flags,4096,0,0)+options+data
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),1,0,64,6,0,bytes(src),bytes(dst))
    return bytes.fromhex('0200000000020200000000010800')+ip+t
A=(10,0,0,1);B=(10,0,0,2)
host=b'example.test';sn=b'\x00'+struct.pack('!H',len(host))+host;ext=struct.pack('!HHH',0,len(sn)+2,len(sn))+sn
body=b'\x03\x03'+bytes(32)+b'\x00\x00\x02\x13\x01\x01\x00'+struct.pack('!H',len(ext))+ext
hello=b'\x01'+len(body).to_bytes(3,'big')+body
rec=lambda b:b'\x16\x03\x03'+struct.pack('!H',len(b))+b
chunks=[rec(hello[:12]),rec(hello[12:])]
ua_body=b'\x01\x00\x77\x02HelloUA'
def ua(c,seq,body):return b'MSG'+c+struct.pack('<IIIII',24+len(body),3,4,seq,77)+body
frames=[]
for port,dport,payloads in [(50000,443,chunks),(50001,4840,[ua(b'C',10,ua_body[:2]),ua(b'F',11,ua_body[2:])])]:
    frames.append(tcp(A,B,port,dport,100,0,2));seq=101
    for payload in payloads:
        frames.append(tcp(A,B,port,dport,seq,0,0x18,payload));seq+=len(payload)
# Separate test stream: observed gap with SACK blocks covering only second payload.
frames.extend([tcp(A,B,50002,5555,1000,0,2),tcp(B,A,5555,50002,2000,1001,0x12),tcp(A,B,50002,5555,1001,2001,0x10),tcp(A,B,50002,5555,1001,2001,0x18,b'abcdefghij'),tcp(A,B,50002,5555,1011,2001,0x18,b'klmnopqrst'),tcp(B,A,5555,50002,2001,1001,0x10,options=b'\x01\x01\x05\x0a'+struct.pack('!II',1011,1021))])
p=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):p+=struct.pack('<IIII',1700000050,i*1000,len(f),len(f))+f
(Path(__file__).resolve().parent/'fixtures'/'preview-app.pcap').write_bytes(p)
print(len(frames))
