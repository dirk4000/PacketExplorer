"""Two independent complete WriteRequests in one physical TCP frame, two WriteValues each."""
from pathlib import Path
import runpy, struct
root=Path(__file__).resolve().parents[1]
g=runpy.run_path(str(root/'tests/generate_opcua_fixture.py'))
tcp,chunk,service,req,u,string=[g[k] for k in ('tcp','chunk','service','req','u','string')]
A,B,sp,dp=[g[k] for k in ('A','B','sp','dp')]
def item(name,value):
    variant=(b'\x8b'+u(len(value))+struct.pack('<'+'d'*len(value),*value)) if isinstance(value,tuple) else b'\x0b'+struct.pack('<d',value)
    return b'\x03\x02\x00'+string(name.encode())+u(13)+string(None)+b'\x01'+variant
def batch(a,b):
    return service(673,req,u(2)+item(*a)+item(*b))
one=batch(('Temperature',(42.5,43.25)),('Pressure',(17.25,18.75)))
two=batch(('Speed',100.5),('Torque',-9.75))
data=chunk(b'MSG',b'F',1,21,99,one)+chunk(b'MSG',b'F',1,22,100,two)
frame=tcp(A,B,sp,dp,100000,500000,0x18,data)
out=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack('<IIII',1700000052,0,len(frame),len(frame))+frame
(root/'tests/fixtures/opcua-batch.pcap').write_bytes(out)
