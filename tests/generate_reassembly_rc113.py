"""Late fragment, then identical and conflicting TCP retransmissions.
Uses the independent RC112 application byte oracle.
"""
import json, struct
from pathlib import Path
base=Path(__file__).parent/'fixtures'
src=(base/'rc112/combined-ipv4.pcap').read_bytes()
frames=[];at=24
while at<len(src):
    n=struct.unpack_from('<I',src,at+8)[0];frames.append(src[at+16:at+16+n]);at+=16+n
def checksum(data):
    data+=b'\0'*(len(data)%2)
    s=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while s>>16:s=(s&65535)+(s>>16)
    return ~s&65535
# Fourth frame is ordinary TCP. Change one payload byte and repair checksum.
normal=frames[3]
bad=bytearray(normal)
ip=18;tcp=ip+(bad[ip]&15)*4;payload=tcp+(bad[tcp+12]>>4)*4
bad[payload]^=0x40
bad[tcp+16:tcp+18]=b'\0\0'
tcp_len=struct.unpack_from('!H',bad,ip+2)[0]-(tcp-ip)
pseudo=bytes(bad[ip+12:ip+20])+struct.pack('!BBH',0,6,tcp_len)
bad[tcp+16:tcp+18]=struct.pack('!H',checksum(pseudo+bytes(bad[tcp:tcp+tcp_len])))
# Missing middle fragment completes after a later TCP segment has arrived.
ordered=[frames[i-1] for i in [1,2,3,4,5,6,8,7,9]]+[normal,bytes(bad)]
out=bytearray(src[:24])
for i,f in enumerate(ordered):out+=struct.pack('<IIII',1700000052,i*1000,len(f),len(f))+f
d=base/'rc113';d.mkdir(exist_ok=True)
(d/'late-reassembly.pcap').write_bytes(out)
oracle=json.loads((base/'rc112/expected.json').read_text())['4']['messages']
(d/'expected.json').write_text(json.dumps(dict(prefix=[4,7,8,9,10,11],messages=oracle,conflictFrame=11,duplicateFrame=10,lateFragmentFrame=8),indent=2)+'\n')
# Two independent interfaces with identical VLAN/IP/port tuples and fragment IDs.
# In addition, two partial groups use one ID but are split across interfaces.
def block(typ,data):
    data+=b'\0'*((-len(data))%4);n=len(data)+12
    return struct.pack('<II',typ,n)+data+struct.pack('<I',n)
ng=bytearray(block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1)))
for _ in range(2):ng+=block(1,struct.pack('<HHI',1,0,65535))
def epb(interface,f,i):
    ts=1700000052000000+i*1000
    return block(6,struct.pack('<IIIII',interface,ts>>32,ts&0xffffffff,len(f),len(f))+f)
for i,f in enumerate(ordered[:8]):
    for interface in (0,1):ng+=epb(interface,f,i*2+interface)
def newid(f):
    b=bytearray(f);struct.pack_into('!H',b,22,333);b[28:30]=b'\0\0'
    struct.pack_into('!H',b,28,checksum(bytes(b[18:38])));return bytes(b)
ng+=epb(0,newid(frames[0]),16)
ng+=epb(0,newid(frames[1]),17)
ng+=epb(1,newid(frames[2]),18)
(d/'isolated-interfaces.pcapng').write_bytes(ng)
