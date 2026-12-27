"""Nanosecond PCAP with interleaved deterministic industrial timing observations."""
import struct as S
from pathlib import Path
P=Path(__file__).resolve().parent
MAC_A=bytes.fromhex('020000000001');MAC_B=bytes.fromhex('020000000002')
def eth(t,p,vlan=None):
    return MAC_B+MAC_A+(S.pack('!HHH',0x8100,vlan,t) if vlan is not None else S.pack('!H',t))+p
def pd(seq,com=1001):
    b=S.pack('!IHHIIII',seq,0x100,0x5064,com,0,0,0)+b'\0'*16
    u=S.pack('!HHHH',17224,17224,8+len(b),0)+b
    return eth(0x800,S.pack('!BBHHHBBH4s4s',0x45,0,20+len(u),1,0,64,17,0,bytes([10,1,1,1]),bytes([239,1,1,1]))+u)
def pn(cycle,vlan=100):
    return eth(0x8892,S.pack('!H',0xc001)+bytes(range(40))+S.pack('!HBB',cycle,0x35,0),vlan)
def ecat(idx,wkc,addr=0x1000):
    b=S.pack('<BBIHH',12,idx,addr,4,0)+bytes([1,2,3,4])+S.pack('<H',wkc)
    return eth(0x88a4,S.pack('<H',0x1000+len(b))+b)
events=[
 (0,pd(0xfffffffe)),(100_000,pn(65504)),(200_000,ecat(1,0)),
 (1_000_100,pd(0xffffffff)),(1_100_000,pn(0)),(1_200_200,ecat(2,3)),
 (2_000_000,pd(0)),(2_100_000,pn(32)),(2_200_000,ecat(3,3)),
 (4_000_000,pd(2)),(4_100_000,pn(96)),(4_200_000,ecat(4,0)),
 (4_050_000,pd(1)),(4_150_000,pn(64)),(4_250_000,ecat(5,3,0x2000)),
 (5_000_000,pd(3)),(5_100_000,pn(128)),(5_200_000,ecat(6,3)),
 (5_050_000,pd(3)),(6_100_000,pn(160)),(6_200_000,ecat(7,3)),
 (5_040_000,pd(4)), # timestamp regression on TRDP stream
 (7_100_000,pn(192,200)), # different VLAN
 (7_200_000,pd(1,1002)), # different ComID
]
out=bytearray(S.pack('<IHHIIII',0xa1b23c4d,2,4,0,0,65535,1))
for ns,data in events:out+=S.pack('<IIII',1780000000,ns,len(data),len(data))+data
for f in [P/'fixtures'/'industrial-timing.pcap',P.parent/'examples'/'industrial-timing.pcap']:f.write_bytes(out)
print(len(events),'nanosecond capture frames')
