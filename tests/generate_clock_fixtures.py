import struct
from pathlib import Path
eth=lambda typ,p:bytes.fromhex('01005e000001020000000001')+struct.pack('!H',typ)+p
def ip(proto,p,src=b'\x0a\x00\x00\x01',dst=b'\x0a\x00\x00\x02'):
 return eth(0x800,struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(p),1,0,64,proto,0,src,dst)+p)
def udp(sp,dp,p):return ip(17,struct.pack('!HHHH',sp,dp,8+len(p),0)+p)
def ptp(i):
 a=bytearray(44);a[1]=2;struct.pack_into('!H',a,2,44);a[20:28]=b'CLOCK123';struct.pack_into('!HH',a,28,1,i);return bytes(a)
def ntp(i):
 a=bytearray(48);a[0]=0x23;a[2]=6;struct.pack_into('!II',a,40,0xdeadbeef+i,12345);return udp(45000,123,a)
def tp(offset,more,payload,session=3):
 a=struct.pack('!HHIHHBBBBI',0x1234,1,12+len(payload),2,session,1,1,0x20,0,offset|more)+payload
 return udp(30500,30500,a)
def tlv(t,p):return struct.pack('!H',(t<<9)|len(p))+p
dhcp=bytearray(240);dhcp[0:3]=bytes([1,1,6]);struct.pack_into('!I',dhcp,4,0x1234);dhcp[28:34]=b'abcdef';dhcp[236:240]=bytes.fromhex('63825363');dhcp.extend(bytes([53,1,1,255]));
frames=[]
for i in range(5):frames.extend([(i*2,ntp(i)),(i*2+0.25,eth(0x88f7,ptp(i))),(i*2+0.5,udp(319,319,ptp(i+10)))])
frames.extend([(11,tp(16,0,b'last')),(12,tp(0,1,bytes(range(16)))),(13,tp(0,1,bytes(range(16)),4)),(14,tp(32,0,b'missing',4)),(15,udp(68,67,dhcp)),(16,eth(0x88cc,tlv(1,b'\x04abcdef')+tlv(2,b'\x05eth0')+tlv(3,b'\x00x')+tlv(5,b'Demo device')+b'\x00\x00')),(17,ip(2,b'\x16\x00\x00\x00\xef\x01\x01\x01')),(18,ip(1,b'\x08\x00\x00\x00\x00\x07\x00\x09'))])
for name,shift in [('a',0),('b',.125)]:
 out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
 for t,f in frames:
  t+=shift;out+=struct.pack('<IIII',1700000000+int(t),round((t-int(t))*1000000),len(f),len(f))+f
 (Path(__file__).resolve().parent/'fixtures'/('preview-'+name+'.pcap')).write_bytes(out)
print(len(frames))
