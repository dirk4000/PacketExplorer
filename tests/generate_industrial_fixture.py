from pathlib import Path
import struct as S
root=Path(__file__).resolve().parents[1]
macs=bytes.fromhex('0180c2000000021122334455')
def eth(t,p):return macs+S.pack('!H',t)+p
def ip(p,proto,rev=False):
 a,b=(b'\x0a\0\0\1',b'\x0a\0\0\2') if not rev else (b'\x0a\0\0\2',b'\x0a\0\0\1')
 return eth(0x800,S.pack('!BBHHHBBH4s4s',0x45,0,20+len(p),1,0,64,proto,0,a,b)+p)
def udp(p,sp=40000,dp=161,rev=False):return ip(S.pack('!HHHH',sp,dp,8+len(p),0)+p,17,rev)
def tcp(p,seq,rev=False):return ip(S.pack('!HHIIBBHHH',502 if rev else 40000,40000 if rev else 502,seq,0,0x50,0x18,1024,0,0)+p,6,rev)
def tlv(t,p):return bytes((t,len(p)))+p
def integer(v):return tlv(2,bytes([v]))
def snmp(tag):
 vb=tlv(48,tlv(6,bytes.fromhex('2b06010201010300'))+(tlv(0x43,b'\x01\x02') if tag==0xa2 else tlv(5,b'')))
 return tlv(48,integer(1)+tlv(4,b'public')+tlv(tag,integer(7)+integer(0)+integer(0)+tlv(48,vb)))
def mod(p):return S.pack('!HHHB',7,0,len(p)+1,1)+p
bpdu=b'\x42\x42\x03'+S.pack('!HBBB',0,2,2,1)+S.pack('!H6sIH6sHHHHH',0x8001,bytes.fromhex('001122334455'),123,0x8002,bytes.fromhex('001122334466'),0x8003,256,5120,512,3840)+b'\0'
actor=S.pack('!H6sHHHB3x',1,bytes.fromhex('001122334455'),42,1,7,0x3d)
partner=S.pack('!H6sHHHB3x',1,bytes.fromhex('001122334466'),42,1,8,0x3d)
lacp=b'\x01\x01\x01\x14'+actor+b'\x02\x14'+partner+b'\x03\x10\0\x0a'+b'\0'*12+b'\0\0'
mrptest=S.pack('!H6sHHHI',0x8000,bytes.fromhex('001122334455'),1,2,3,100)
mrp=b'\0\1'+tlv(2,mrptest+b'\0\0')+tlv(1,S.pack('!H',77)+b'\xff'*16)+b'\0\0'
name=b'node-01';blk=S.pack('!BBH',2,2,len(name)+2)+b'\0\0'+name+b'\0';blk+=S.pack('!BBH',1,2,14)+b'\0\0'+bytes([10,1,2,3,255,255,255,0,10,1,2,1]);dcp=S.pack('!HBBIHH',0xfeff,5,1,0x1234,0,len(blk))+blk
plain=udp(b'hello world',40000,32000);hsr=plain[:12]+S.pack('!HHH',0x892f,(1<<12)|(len(plain)-14+6),123)+plain[12:];prp=plain+S.pack('!HHH',123,0xa000|(len(plain)-14+6),0x88fb)
ptp=bytearray(64);ptp[0]=11;ptp[1]=2;S.pack_into('!H',ptp,2,64);ptp[20:28]=b'abcdefgh';S.pack_into('!H',ptp,30,99);S.pack_into('!I',ptp,36,1234);S.pack_into('!I',ptp,40,5678);ptp[47]=128;ptp[48]=6;ptp[53:61]=b'ABCDEFGH';ptp[63]=0x20
req=mod(b'\x03\x00\x10\x00\x02');res=mod(b'\x03\x04\x00\x2a\x01\x00')
frames=[eth(len(bpdu),bpdu),eth(0x8809,lacp),eth(0x88e3,mrp),eth(0x8892,dcp),hsr,prp,udp(snmp(0xa0)),udp(snmp(0xa2),161,40000,True),tcp(req[:5],100),tcp(req[5:],105),tcp(res,200,True),eth(0x88f7,ptp),eth(0x88e3,b'\0\1\x02\xff')]
out=S.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
for i,f in enumerate(frames):out+=S.pack('<IIII',1700000000,i*10000,len(f),len(f))+f
for p in [root/'tests/fixtures/industrial.pcap',root/'examples/industrial.pcap']:p.write_bytes(out)
