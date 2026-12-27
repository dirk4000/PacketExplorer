"""Synthetic mid-session OPC UA capture, no SYN or OpenSecureChannel."""
from pathlib import Path
import runpy,struct
root=Path(__file__).resolve().parents[1]
g=runpy.run_path(str(root/'tests/generate_opcua_fixture.py'))
tcp,chunk,write,writeres=[g[k] for k in ('tcp','chunk','write','writeres')]
A,B,sp,dp=[g[k] for k in ('A','B','sp','dp')]
a,b=100000,500000
prefix=b'\x11\x22\x33MSGF'+struct.pack('<I',0xffffffff)+b'\x00\xaa'
req=chunk(b'MSG',b'F',1,21,99,write);res=chunk(b'MSG',b'F',1,22,99,writeres)
frames=[]
def emit(dir,data,gap=0):
 global a,b
 if dir==0:
  a+=gap;frames.append(tcp(A,B,sp,dp,a,b,0x18,data));a+=len(data)
 else:
  b+=gap;frames.append(tcp(B,A,dp,sp,b,a,0x18,data));b+=len(data)
emit(0,prefix+req[:5]);emit(0,req[5:])
emit(1,res)
# missing segment then a fresh complete chunk, not concatenated across gap
emit(0,chunk(b'MSG',b'F',1,25,100,write),gap=23)
out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):out+=struct.pack('<IIII',1700000051,i*1000,len(f),len(f))+f
for path in [root/'tests/fixtures/opcua-midstream.pcap',root/'examples/opcua-midstream.pcap']:path.write_bytes(out)
