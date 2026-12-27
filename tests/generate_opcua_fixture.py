import struct
from pathlib import Path

def tcp(src,dst,sp,dp,seq,ack,flags,data=b''):
    t=struct.pack('!HHIIBBHHH',sp,dp,seq,ack,80,flags,4096,0,0)+data
    return bytes.fromhex('0200000000020200000000010800')+struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),1,0,64,6,0,bytes(src),bytes(dst))+t
u=lambda *a:struct.pack('<'+'I'*len(a),*a)
node=lambda ns,id:struct.pack('<BBH',1,ns,id)
string=lambda s:struct.pack('<i',-1) if s is None else u(len(s))+s
ext=b'\0\0\0'; dt=bytes(8)
req=node(0,0)+dt+u(42,0)+string(None)+u(1000)+ext
res=dt+u(42,0)+b'\0'+u(0)+ext
service=lambda id,h,b:node(0,id)+h+b
policy=b'http://opcfoundation.org/UA/SecurityPolicy#None'
openreq=service(446,req,u(0,0,1)+string(None)+u(60000))
openres=service(449,res,u(0,1,2)+dt+u(60000)+string(None))
write=service(673,req,u(1)+b'\x03\x02\x00'+string(b'Temperature')+u(13)+string(None)+b'\x01\x0b'+struct.pack('<d',42.5))
writeres=service(676,res,u(1,0,0))
def chunk(t,c,ch,seq,rid,body):
    h=string(policy)+string(None)+string(None) if t==b'OPN' else u(2)
    tail=u(ch)+h+u(seq,rid)+body
    return t+c+u(8+len(tail))+tail
A=(10,0,0,1);B=(10,0,0,2);sp=50001;dp=4840
frames=[tcp(A,B,sp,dp,100,0,2),tcp(B,A,dp,sp,200,101,0x12)]; a=101;b=201
for dir,data in [(0,chunk(b'OPN',b'F',0,1,1,openreq)),(1,chunk(b'OPN',b'F',1,1,1,openres)),(0,chunk(b'MSG',b'C',1,2,2,write[:20])),(0,chunk(b'MSG',b'F',1,3,2,write[20:])),(1,chunk(b'MSG',b'F',1,2,2,writeres))]:
    # Split each UA chunk at a TCP segment boundary (including partial header).
    for x in [data[:5],data[5:]]:
        if dir==0:frames.append(tcp(A,B,sp,dp,a,b,0x18,x));a+=len(x)
        else:frames.append(tcp(B,A,dp,sp,b,a,0x18,x));b+=len(x)
p=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):p+=struct.pack('<IIII',1700000050,i*1000,len(f),len(f))+f
(Path(__file__).parent/'fixtures'/'opcua-services.pcap').write_bytes(p)
