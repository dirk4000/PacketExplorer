"""Deterministic basic network protocol fixture (no external packages)."""
from pathlib import Path
import struct as s, ipaddress as ip
out=Path(__file__).parent/'fixtures'/'basic-network.pcap'
be=lambda fmt,*v:s.pack('!'+fmt,*v)
ip4=lambda a:ip.IPv4Address(a).packed
ip6=lambda a:ip.IPv6Address(a).packed
eth=lambda p,t=0x0800:bytes.fromhex('01005e000001020000000001')+be('H',t)+p
v4=lambda p,proto=17,reverse=False:eth(be('BBHHHBBH',0x45,0,len(p)+20,1,0,64,proto,0)+ip4('10.0.0.2' if reverse else '10.0.0.1')+ip4('10.0.0.1' if reverse else '10.0.0.2')+p)
v6=lambda p,proto=17:eth(be('IHBB',0x60000000,len(p),proto,64)+ip6('fe80::1')+ip6('ff02::1')+p,0x86dd)
udp=lambda p,src,dst:be('HHHH',src,dst,len(p)+8,0)+p
tcp=lambda p,seq:be('HHIIBBHHH',53,40000,seq,1,0x50,0x18,4096,0,0)+p
name=b'\x06server\x05local\0';question=name+be('HH',1,1)
rr=lambda t,v,ttl: b'\xc0\x0c'+be('HHIH',t,1,ttl,len(v))+v
dns=be('HHHHHH',0x1234,0x8180,1,3,0,0)+question+rr(1,ip4('192.168.1.10'),300)+rr(1,ip4('192.168.1.11'),600)+rr(28,ip6('2001:db8::1'),300)
query=be('HHHHHH',0x1234,0x0100,1,0,0,0)+question
mdns=be('HHHHHH',0,0x8400,1,1,0,0)+question+rr(12,b'\xc0\x0c',120)
boot=bytearray(240);boot[0:4]=bytes([2,1,6,0]);boot[4:8]=be('I',0x10203040);boot[16:20]=ip4('10.0.0.100');boot[28:34]=bytes.fromhex('020000000001');boot[236:240]=bytes.fromhex('63825363')
opt=lambda k,v:bytes([k,len(v)])+v
dhcp=bytes(boot)+opt(53,b'\x05')+opt(1,ip4('255.255.255.0'))+opt(3,ip4('10.0.0.254'))+opt(6,ip4('1.1.1.1')+ip4('8.8.8.8'))+opt(12,b'sensor')+opt(51,be('I',3600))+opt(200,b'\x12\x34')+b'\xff'
opt6=lambda k,v:be('HH',k,len(v))+v
dhcp6=b'\x07\x01\x02\x03'+opt6(23,ip6('2001:db8::53'))+opt6(3,be('III',42,60,90)+opt6(5,ip6('2001:db8::100')+be('II',120,240)))
arp=lambda src,dst:eth(be('HHBBH',1,0x800,6,4,1)+bytes.fromhex('020000000001')+ip4(src)+bytes(6)+ip4(dst),0x806)
igmp_rec=lambda t,g,ss:be('BBH',t,0,len(ss))+ip4(g)+b''.join(map(ip4,ss))
igmp=be('BBHHH',0x22,0,0,0,2)+igmp_rec(1,'239.1.1.1',['10.0.0.1'])+igmp_rec(2,'239.1.1.2',['10.0.0.2'])
igmp_q=be('BBH',0x11,100,0)+ip4('239.1.1.1')+be('BBH',2,125,1)+ip4('10.0.0.1')
nd=be('BBHI',135,0,0,0)+ip6('2001:db8::100')+bytes.fromhex('0101020000000001')
mld=be('BBHHH',143,0,0,0,1)+be('BBH',1,0,1)+ip6('ff3e::1234')+ip6('2001:db8::1')
tlv=lambda k,v:be('H',(k<<9)|len(v))+v
lldp=tlv(1,b'\x04'+bytes.fromhex('020000000001'))+tlv(2,b'\x05eth0')+tlv(3,be('H',120))+tlv(5,b'switch')+tlv(7,be('HH',0x14,0x14))+tlv(8,b'\x05\x01'+ip4('10.0.0.254')+b'\x02'+be('I',1)+b'\x00')+tlv(0,b'')
wire=be('H',len(dns))+dns
frames=[v4(udp(query,40000,53)),v4(udp(dns,53,40000),reverse=True),v4(udp(mdns,5353,5353)),v4(udp(dhcp,67,68)),v6(udp(dhcp6,547,546)),arp('0.0.0.0','10.0.0.100'),arp('10.0.0.100','10.0.0.100'),v4(igmp,2),v4(igmp_q,2),v6(nd,58),v6(mld,58),eth(lldp,0x88cc),v4(tcp(wire[:20],100),6),v4(tcp(wire[20:],120),6),v4(udp(dns[:-2],53,40000)),v4(udp(dhcp[:-3],67,68)),v4(udp(query,5355,40000))]
with out.open('wb') as f:
 f.write(s.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
 for i,p in enumerate(frames):f.write(s.pack('<IIII',1700000000,i*1000,len(p),len(p))+p)
print(out,len(frames))

# Separate opt-in syslog fixture.
with out.with_name('basic-syslog.pcap').open('wb') as f:
 f.write(s.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
 for i,msg in enumerate([b'<11>Dec 14 20:01:00 host app[12]: ERROR test',b'<134>1 2026-12-14T20:00:00Z host app 12 ID47 - ready',b'not syslog']):
  p=v4(udp(msg,40000,514));f.write(s.pack('<IIII',1700000000,i*1000,len(p),len(p))+p)
