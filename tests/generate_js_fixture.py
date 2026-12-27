from pathlib import Path
import struct as s
root=Path(__file__).resolve().parents[1]
mac=bytes.fromhex('0200000000020200000000010800')
def ip(proto,b,rev=False):
 a,z=b'\x0a\0\0\1',b'\x0a\0\0\2'
 if rev:a,z=z,a
 return mac+s.pack('!BBHHHBBH4s4s',0x45,0,20+len(b),1,0,64,proto,0,a,z)+b
def udp(sp,dp,b,rev=False):return ip(17,s.pack('!HHHH',sp,dp,8+len(b),0)+b,rev)
def tcp(sp,dp,seq,b=b'',flags=0x18,rev=False):return ip(6,s.pack('!HHIIBBHHH',sp,dp,seq,0,0x50,flags,4096,0,0)+b,rev)
def tele(seq,speed,state,*samples):return s.pack('!IhBB',seq,speed,state,len(samples))+s.pack('<'+'h'*len(samples),*samples)
def ctrl(typ,rid,*values):return s.pack('!HBI',5+2*len(values),typ,rid)+s.pack('!'+'h'*len(values),*values)
a,b,c=ctrl(1,7,42,-7),ctrl(2,8,99),ctrl(0x81,7,0)
v=b'\xab\x01'+s.pack('!IH',123,3)+b'xyz'
frames=[udp(41000,32070,tele(1,423,1,123,-45)),udp(32070,41000,tele(2,-100,0,0),True),udp(41000,32070,b'x'),udp(41000,32073,b'x'),tcp(41001,32071,100,flags=2),tcp(41001,32071,101,a[:3]),tcp(41001,32071,104,a[3:]+b),tcp(32071,41001,500,flags=0x12,rev=True),tcp(32071,41001,501,c,rev=True),tcp(41002,32072,200,flags=2),tcp(41002,32072,201,v[:4]),tcp(41002,32072,205,v[4:])]
out=bytearray(s.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):out+=s.pack('<IIII',1700000000,i*1000,len(f),len(f))+f
(root/'examples/js/dissectors.pcap').write_bytes(out)
