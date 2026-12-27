"""Combined tagged IPv4/IPv6 fragmentation + TCP + OPC UA SDUs.
The existing RC105 fixture is the independent application byte oracle.
"""
import ipaddress, json, struct
from pathlib import Path
base=Path(__file__).parent/'fixtures'
src=(base/'rc105/opcua-sdus.pcap').read_bytes()
outdir=base/'rc112';outdir.mkdir(exist_ok=True)
segments=[]
at=24
while at<len(src):
    n=struct.unpack_from('<I',src,at+8)[0]
    f=src[at+16:at+16+n]
    ihl=(f[14]&15)*4
    segments.append(f[14+ihl:14+struct.unpack_from('!H',f,16)[0]])
    at+=16+n
def checksum(data):
    data+=b'\0'*(len(data)%2)
    s=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while s>>16:s=(s&65535)+(s>>16)
    return ~s&65535
def fix_tcp(tcp,src,dst,ver):
    tcp=tcp[:16]+b'\0\0'+tcp[18:]
    pseudo=src+dst+(struct.pack('!BBH',0,6,len(tcp)) if ver==4 else struct.pack('!I3xB',len(tcp),6))
    return tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
def make(ver):
    frames=[];groups=[]
    src,dst=(bytes([10,1,1,1]),bytes([10,1,1,2])) if ver==4 else (ipaddress.IPv6Address('2001:db8::1').packed,ipaddress.IPv6Address('2001:db8::2').packed)
    eth=bytes.fromhex('0200000000020200000000018100002a')+struct.pack('!H',0x800 if ver==4 else 0x86dd)
    def frame(data,ident,off=0,more=False,frag=False):
        if ver==4:
            h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(data),ident,off//8|(0x2000 if more else 0),64,6,0,src,dst)
            h=h[:10]+struct.pack('!H',checksum(h))+h[12:]
        else:
            # Fragmentable destination-options header before TCP in fragmented IPv6.
            if frag:data=struct.pack('!BBHI',60,0,off|int(more),ident)+data
            h=struct.pack('!IHBB16s16s',6<<28,len(data),44 if frag else 6,64,src,dst)
        frames.append(eth+h+data);return len(frames)
    for i,raw in enumerate(segments):
        tcp=fix_tcp(raw,src,dst,ver)
        if i in (0,2):
            data=(b'\x06\0'+b'\0'*6 if ver==6 else b'')+tcp
            # Last fragment arrives first. IPv4 identical overlap before completion.
            chunks=[(48,len(data),False),(0,32,True),(24 if ver==4 else 32,48,True)]
            ids=[frame(data[a:b],100+i,a,m,True) for a,b,m in chunks]
            groups.append(dict(ids=ids,ident=100+i))
        else:frame(tcp,100+i)
    # Loss: a different source port, first fragment only, must not produce a TCP flow.
    tcp=fix_tcp(struct.pack('!H',45555)+segments[0][2:],src,dst,ver)
    data=(b'\x06\0'+b'\0'*6 if ver==6 else b'')+tcp
    missing=frame(data[:32],200,0,True,True)
    pcap=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,f in enumerate(frames):pcap+=struct.pack('<IIII',1700000052,i*1000,len(f),len(f))+f
    (outdir/f'combined-ipv{ver}.pcap').write_bytes(pcap)
    # Payload is known from original complete TCP packets, not reconstructed decoder output.
    stream=b''.join(t[(t[12]>>4)*4:] for t in segments)
    messages=[];at=0
    while at<len(stream):
        n=struct.unpack_from('<I',stream,at+4)[0]
        messages.append(dict(pdu=stream[at:at+n].hex(),body=stream[at+24:at+n].hex()))
        at+=n
    return dict(frames=len(frames),groups=groups,missing=missing,messages=messages)
(outdir/'expected.json').write_text(json.dumps({str(v):make(v) for v in (4,6)},indent=2)+'\n')
