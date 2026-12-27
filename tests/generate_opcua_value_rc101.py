"""One UA WriteRequest spanning two chunks and three TCP segments, then a short WriteRequest
whose ByteString length prefix supplies a raw-frame false positive."""
from pathlib import Path
import runpy,struct
root=Path(__file__).resolve().parents[1]
g=runpy.run_path(str(root/'tests/generate_opcua_fixture.py'))
tcp,chunk,service,req,u,string=[g[k] for k in ('tcp','chunk','service','req','u','string')]
A,B,sp,dp=[g[k] for k in ('A','B','sp','dp')]
def body(name,value):
    item=b'\x03\x02\x00'+string(name)+u(13)+string(None)+b'\x01\x0f'+u(len(value))+value
    return service(673,req,u(1)+item)
value=bytes([0xaa])*600+b'\x04\x00\x00\x02'+bytes([0xbb])*396
message=body(b'LargeBinary',value)
chunk1=chunk(b'MSG',b'C',1,21,99,message[:500])
chunk2=chunk(b'MSG',b'F',1,22,99,message[500:])
short=chunk(b'MSG',b'F',1,23,100,body(b'OnlyHeader',b'\x99'*4))
out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
seq=100000
for i,data in enumerate((chunk1[:190],chunk1[190:],chunk2,short)):
    frame=tcp(A,B,sp,dp,seq,500000,0x18,data);seq+=len(data)
    out+=struct.pack('<IIII',1700000052+i,0,len(frame),len(frame))+frame
folder=root/'tests/fixtures/rc101';folder.mkdir(exist_ok=True)
(folder/'opcua-values.pcap').write_bytes(out)
