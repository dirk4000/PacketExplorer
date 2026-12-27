from pathlib import Path
import struct as S
root=Path(__file__).resolve().parents[1]
def ck(data):
 if len(data)%2:data+=b'\0'
 v=sum(S.unpack('!'+str(len(data)//2)+'H',data))
 while v>>16:v=(v&65535)+(v>>16)
 return (~v)&65535
src=b'\x0a\x00\x00\x01';dst=b'\x0a\x00\x00\x02';eth=bytes.fromhex('01005e000001020102030405')
def udp(data,src=src,dst=dst,ipv6=False,zero=False):
 n=8+len(data);u=bytearray(S.pack('!HHHH',50000,514,n,0)+data)
 pseudo=src+dst+(S.pack('!I3xB',n,17) if ipv6 else S.pack('!BBH',0,17,n));S.pack_into('!H',u,6,0 if zero else ck(pseudo+u) or 65535);return bytes(u)
def ip4(data,pr=17,tag=False,src=src,dst=dst):
 h=bytearray(S.pack('!BBHHHBBH4s4s',0x45,0xbb,20+len(data),0x1234,0x4000,64,pr,0,src,dst));S.pack_into('!H',h,10,ck(h));return eth+(S.pack('!HHH',0x8100,0xb007,0x800) if tag else b'\x08\x00')+h+data
def tcp(flags=0xf8):
 data=b'abc';t=bytearray(S.pack('!HHIIBBHHH',40000,40001,0xfffffffe,123,0x51,flags,1024,0,7)+data);S.pack_into('!H',t,16,ck(src+dst+S.pack('!BBH',0,6,len(t))+t));return ip4(t,6)
def ip6(zero=False):
 s=bytes.fromhex('20010db8000000000000000000000001');d=bytes.fromhex('20010db8000000000000000000000002');u=udp(b'abc',s,d,True,zero);return eth+b'\x86\xdd'+S.pack('!IHBB',0x6ab12345,len(u),17,32)+s+d+u
p1=ip4(udp(b'abc'),tag=True);p2=ip4(udp(b'abc'));bad=bytearray(p2);bad[-1]^=1
frames=[p1,p2,bytes(bad),ip4(udp(b'abc',zero=True)),tcp(),ip6(),ip6(True),p2[:-1]]
def block(k,p):
 p+=b'\0'*(-len(p)%4);n=len(p)+12;return S.pack('<II',k,n)+p+S.pack('<I',n)
def section():return block(0x0a0d0d0a,S.pack('<IHHq',0x1a2b3c4d,1,0,-1))
def iface(name):
 b=name.encode();return block(1,S.pack('<HHIHH',1,0,65535,2,len(b))+b+b'\0'*(-len(b)%4)+b'\0'*4)
def packet(f,id,t,original=None):return block(6,S.pack('<IIIII',id,t>>32,t&0xffffffff,len(f),original or len(f))+f)
out=section()+iface('eth0')+iface('eth1');base=1700000000000000
for i,f in enumerate(frames):out+=packet(f,0 if i<5 else 1,base+i*10000,len(p2) if i==7 else None)
out+=section()+iface('second-section')+packet(p2,0,base+80000)
for target in [root/'tests/fixtures/standard-headers.pcapng',root/'examples/standard-headers.pcapng']:target.write_bytes(out)
