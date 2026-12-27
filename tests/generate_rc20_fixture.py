from pathlib import Path
import struct as S
root=Path(__file__).resolve().parents[1]
macs=bytes.fromhex('0180c2000000021122334455')
def eth(t,p):return macs+S.pack('!H',t)+p
plain=eth(0x800,S.pack('!BBHHHBBH4s4s',0x45,0,39,1,0,64,17,0,b'\x0a\0\0\1',b'\x0a\0\0\2')+S.pack('!HHHH',40000,32000,19,0)+b'hello world')
def prp(seq,lane):return plain+S.pack('!HHH',seq,((10+lane)<<12)|(len(plain)-14+6),0x88fb)
def hsr(seq,lane):return plain[:12]+S.pack('!HHH',0x892f,((2*2+lane)<<12)|(len(plain)-14+6),seq)+plain[12:]
def ptp(t,seq,clock=b'abcdefgh',port=1,two=False,req=b'ABCDEFGH',reqport=2):
 p=bytearray(54 if t==9 else 44);p[0]=t;p[1]=2;p[4]=3;S.pack_into('!H',p,2,len(p));S.pack_into('!H',p,6,0x200 if two else 0);S.pack_into('!q',p,8,65536*10);p[20:28]=clock;S.pack_into('!HH',p,28,port,seq);S.pack_into('!II',p,36,1234,5678)
 if t==9:p[44:52]=req;S.pack_into('!H',p,52,reqport)
 return eth(0x88f7,p)
def tlv(t,p):return bytes((t,len(p)))+p
def mrp(ring,trans):return eth(0x88e3,b'\0\1'+tlv(2,S.pack('!H6sHHHI',0x8000,bytes.fromhex('001122334455'),1,ring,trans,100)+b'\0\0')+tlv(1,S.pack('!H',77)+b'\xff'*16)+b'\0\0')
def lldp(ttl):
 def l(t,p):return S.pack('!H',(t<<9)|len(p))+p
 return eth(0x88cc,l(1,b'\x04\x00\x11\x22\x33\x44\x55')+l(2,b'\x05eth1')+l(3,S.pack('!H',ttl))+l(5,b'switch-01')+b'\0\0')
frames=[(0,prp(65535,0)),(1000,prp(65535,1)),(200000,prp(0,0)),(201000,prp(0,1)),(400000,prp(1,0)),(600000,prp(3,0)),(602000,prp(3,1)),(610000,prp(3,1)),(700000,hsr(20,0)),(701000,hsr(20,1)),(710000,ptp(0,12,two=True)),(715000,ptp(8,12)),(720000,ptp(1,20,b'ABCDEFGH',2)),(730000,ptp(9,20)),(740000,ptp(0,13)),(750000,mrp(1,1)),(760000,mrp(1,1)),(770000,mrp(2,2)),(780000,lldp(120)),(790000,lldp(0))]
out=S.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
for t,f in frames:out+=S.pack('<IIII',1700000000+t//1000000,t%1000000,len(f),len(f))+f
for p in [root/'tests/fixtures/industrial-analysis.pcap',root/'examples/industrial-analysis.pcap']:p.write_bytes(out)
