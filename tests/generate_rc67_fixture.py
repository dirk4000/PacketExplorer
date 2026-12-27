"""Generate passive, synthetic Ethernet captures. No network operations."""
import struct
from pathlib import Path
P=Path(__file__).resolve().parent
A=bytes.fromhex('020000000001');B=bytes.fromhex('020000000002')
def eth(t,p,src=A,dst=B,vlan=False):
    return dst+src+(struct.pack('!HHH',0x8100,0xa064,t) if vlan else struct.pack('!H',t))+p
def rt(frame,cycle,status,transfer,vlan=False):
    return eth(0x8892,struct.pack('!H',frame)+bytes(range(40))+struct.pack('!HBB',cycle,status,transfer),vlan=vlan)
def block(opt,sub,data):
    return struct.pack('!BBH',opt,sub,len(data))+data+(b'\0' if len(data)%2 else b'')
def dcp(fid,s,t,xid,blocks,src=A,dst=B):
    return eth(0x8892,struct.pack('!HBBIHH',fid,s,t,xid,0,len(blocks))+blocks,src,dst)
def dg(cmd,idx,addr,data,wkc,more=False,circ=False,irq=0):
    return struct.pack('<BBIHH',cmd,idx,addr,len(data)|(0x8000 if more else 0)|(0x4000 if circ else 0),irq)+data+struct.pack('<H',wkc)
def ec(datagrams,vlan=False,declared=None,typ=1,pad=b''):
    return eth(0x88a4,struct.pack('<H',(typ<<12)|(len(datagrams) if declared is None else declared))+datagrams+pad,vlan=vlan)
io=bytes.fromhex('000012340000')
frames=[
 rt(0xc001,65504,0x35,0),
 rt(0xc001,0,0x35,0),
 rt(0xc001,32,0x11,1,True),
 rt(0x8001,64,0x35,0),
 eth(0x8892,bytes.fromhex('fc01000102030405')),
 dcp(0xfefe,5,0,0x11223344,block(255,255,b''),dst=bytes.fromhex('010ecf000000')),
 dcp(0xfeff,5,1,0x11223344,block(2,2,b'\0\0io-node')+block(2,1,b'\0\0Demo IO')+block(2,3,b'\0\0'+struct.pack('!HH',0x1234,0xabcd))+block(2,4,b'\0\0\x01\0')+block(1,2,b'\0\0'+bytes([192,168,1,10,255,255,255,0,192,168,1,1])),B,A),
 dcp(0xfefd,3,0,0x12345678,bytes([2,2,1,2])),
 dcp(0xfefd,4,0,0x87654321,block(2,2,b'\0\x01new-node')),
 dcp(0xfefd,4,1,0x87654321,block(5,4,b'\x02\x02\x06'),B,A),
 dcp(0xfefc,6,0,0x12345679,block(2,2,b'\0\0io-node'),B,A),
 ec(dg(1,10,0x0130ffff,b'\x11\x22',0,True)+dg(12,11,0x12345678,io,0),pad=b'\0'*16),
 ec(dg(1,10,0x01300000,b'\x33\x44',1,True)+dg(12,11,0x12345678,io,3,circ=True,irq=0x1234),True),
 ec(dg(4,12,0x09100042,b'\xaa\xbb\xcc\xdd',1,True)+dg(0,13,0,b'',0)),
 ec(dg(12,14,1,b'\x01\x02',1),declared=100),
 ec(dg(12,15,2,b'\x01',1,True)), # chain says more but missing
 ec(dg(12,16,2,b'\x01',1)+dg(4,17,0,b'',0)), # chain ends early
 ec(b'\x01\x02\x03',typ=2),
 eth(0x8892,struct.pack('!HBBIHH',0xfeff,5,1,1,0,5)+b'\x02\x02\x00\x01\x00'), # missing odd pad
]
out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):
    out+=struct.pack('<IIII',1780000000,i*1000,len(f),len(f))+f
# Real snaplen truncation: original RT trailer unavailable.
f=frames[0];out+=struct.pack('<IIII',1780000000,len(frames)*1000,len(f)-3,len(f))+f[:-3]
for path in [P/'fixtures'/'industrial-rc67.pcap',P.parent/'examples'/'industrial-rc67.pcap']:
    path.write_bytes(out)
print(len(frames)+1,'frames')
