"""Generate deterministic, synthetic, passive S7 traffic (no PLC access)."""
from pathlib import Path
import struct as S
root=Path(__file__).resolve().parents[1]
def tpkt(p): return S.pack('!BBH',3,0,len(p)+4)+p
def dt(p,eot=True): return tpkt(bytes((2,240,128 if eot else 0))+p)
def s7(ref,ros,param,data=b'',err=(0,0)):
    return S.pack('!BBHHHH',0x32,ros,0,ref,len(param),len(data))+(bytes(err) if ros in (2,3) else b'')+param+data
def anyvar(db,addr,area=0x84,kind=4,count=1):
    return bytes((0x12,10,0x10,kind))+S.pack('!HHB',count,db,area)+addr.to_bytes(3,'big')
def read(ref):return s7(ref,1,b'\x04\x02'+anyvar(100,16)+anyvar(0,3,0x83,1))
def response(ref):return s7(ref,3,b'\x04\x02',bytes.fromhex('ff0400101234ff03000101'))
def write(ref):return s7(ref,1,b'\x05\x01'+anyvar(100,32),bytes.fromhex('00040010abcd'))
def tcp(payload,seq,rev=False,sp=40000,port=102):
    src,dst=(b'\x0a\x00\x00\x02',b'\x0a\x00\x00\x01') if rev else (b'\x0a\x00\x00\x01',b'\x0a\x00\x00\x02')
    a,b=(port,sp) if rev else (sp,port)
    return bytes.fromhex('00112233445566778899aabb0800')+S.pack('!BBHHHBBH4s4s',0x45,0,40+len(payload),0,0,64,6,0,src,dst)+S.pack('!HHIIBBHHH',a,b,seq,0,0x50,0x18,1024,0,0)+payload
frames=[]; seq=[1000,2000]
def add(payload,rev=False):
    i=int(rev);frames.append(tcp(payload,seq[i],rev));seq[i]+=len(payload)
add(tpkt(bytes.fromhex('11e00000000100c1020100c2020102c0010a')))
add(tpkt(bytes.fromhex('11d00001000200c1020100c2020102c0010a')),True)
setup=bytes.fromhex('f0000001000101e0')
add(dt(s7(1,1,setup)))
add(dt(s7(1,3,setup)),True)
req=dt(read(2));add(req[:3]);add(req[3:12]);add(req[12:])
add(dt(response(2)),True)
w=dt(write(3));r=dt(read(4));add(w+r) # two TPKTs in one TCP segment
add(dt(s7(3,3,b'\x05\x01',b'\xff')),True)
ans=response(4);add(dt(ans[:9],False),True);add(dt(ans[9:]),True)
add(dt(s7(5,1,b'\x04\x01'+anyvar(100,0))))
add(dt(s7(5,3,b'',err=(0x81,4))),True)
add(dt(s7(6,1,b'\x04\x01'+anyvar(100,0))))
# unrelated connection later makes missing response a timeout
frames.append(tcp(dt(s7(7,3,b'\x05\x01',b'\x05')),9000,True,40001))
pcap=S.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
for i,f in enumerate(frames):
    micro=i*10000; sec=1700000000+(2 if i==len(frames)-1 else 0)
    pcap+=S.pack('<IIII',sec,micro,len(f),len(f))+f
for path in ('tests/fixtures/s7comm.pcap','examples/s7comm.pcap'):(root/path).write_bytes(pcap)
