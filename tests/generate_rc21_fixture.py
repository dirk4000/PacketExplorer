from pathlib import Path
import struct as S,runpy
root=Path(__file__).resolve().parents[1]
mrp=runpy.run_path(str(Path(__file__).with_name('generate_rc20_fixture.py')))['mrp']
mac=bytes.fromhex('0200000000020200000000010800')
def ip(proto,body,rev=False):
 a,b=b'\x0a\0\0\1',b'\x0a\0\0\2'
 if rev:a,b=b,a
 return mac+S.pack('!BBHHHBBH4s4s',0x45,0,20+len(body),1,0,64,proto,0,a,b)+body
def tcp(rev,seq,ack,flags,n=0):
 sp,dp=(80,1234) if rev else (1234,80)
 return ip(6,S.pack('!HHIIBBHHH',sp,dp,seq,ack,0x50,flags,4096,0,0)+b'x'*n,rev)
def pd(seq):
 body=S.pack('!IHHIIII',seq,0x100,0x5064,1001,0,0,0)+b'\0'*16
 return ip(17,S.pack('!HHHH',17224,17224,8+len(body),0)+body)
sup=bytes.fromhex('01154e00010000112233445588fb0001123414060011223344551e060011223344660000')
frames=[(0,tcp(0,100,0,2)),(10000,tcp(1,500,101,18)),(20000,tcp(0,101,501,16)),(30000,tcp(0,101,501,16,10)),(330000,tcp(0,101,501,16,10)),(350000,tcp(1,501,111,16)),(360000,tcp(0,101,501,16,10)),(1000000,tcp(0,110,501,16)),(1010000,tcp(1,501,111,16)),(2000000,tcp(0,900,0,2)),(2010000,sup),(3000000,mrp(1,1)),(3010000,pd(1)),(3020000,pd(2)),(3030000,mrp(2,2)),(3060000,pd(6)),(3070000,pd(7))]
out=S.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
for t,f in frames:out+=S.pack('<IIII',1700000000+t//1000000,t%1000000,len(f),len(f))+f
for p in [root/'tests/fixtures/communication-analysis.pcap',root/'examples/communication-analysis.pcap']:p.write_bytes(out)
