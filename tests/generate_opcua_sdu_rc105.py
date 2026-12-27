"""SDU correlation fixture: false cross-entry hit, true hit, and two sibling messages."""
from pathlib import Path
import runpy,struct
root=Path(__file__).resolve().parents[1]
g=runpy.run_path(str(root/'tests/generate_opcua_fixture.py'))
tcp,chunk,service,req,u,string=[g[k] for k in ('tcp','chunk','service','req','u','string')]
A,B,sp,dp=[g[k] for k in ('A','B','sp','dp')]
def body(items):
    return service(673,req,u(len(items))+b''.join(b'\x03\x02\x00'+string(name.encode())+u(13)+string(None)+b'\x01\x0c'+u(len(value))+value for name,value in items))
msgs=[body([('ABC',b'99'),('DEF',b'01'),('GHI',b'03')]),body([('ABC',b'02'),('DEF',b'99')]),body([('ABC',b'99')]),body([('DEF',b'01')])]
chunks=[chunk(b'MSG',b'F',1,i+1,i+1,data) for i,data in enumerate(msgs)]
out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
seq=100000
for i,data in enumerate((chunks[0][:80],chunks[0][80:],chunks[1],chunks[2]+chunks[3])):
    frame=tcp(A,B,sp,dp,seq,500000,0x18,data);seq+=len(data)
    out+=struct.pack('<IIII',1700000052+i,0,len(frame),len(frame))+frame
folder=root/'tests/fixtures/rc105';folder.mkdir(exist_ok=True)
(folder/'opcua-sdus.pcap').write_bytes(out)
