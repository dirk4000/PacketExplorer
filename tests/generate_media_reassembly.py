"""Generate real Ethernet/IPv4 UDP and TCP PCAPs with actual BMP and WAV chunks."""
from pathlib import Path
import struct as s, wave, io, json
out=Path(__file__).resolve().parents[1]/'examples/reassembly'
src,dst=bytes([10,42,1,1]),bytes([10,42,1,2])
mac=bytes.fromhex('0200000000020200000000010800')
def checksum(d):
    if len(d)%2:d+=b'\0'
    n=sum(s.unpack('!'+str(len(d)//2)+'H',d))
    while n>>16:n=(n&65535)+(n>>16)
    return ~n&65535
def ip(transport,proto,ident,rev=False):
    a,b=(dst,src) if rev else (src,dst)
    h=s.pack('!BBHHHBBH4s4s',0x45,0,20+len(transport),ident,0,64,proto,0,a,b)
    h=h[:10]+s.pack('!H',checksum(h))+h[12:]
    eth=mac[6:12]+mac[:6]+mac[12:] if rev else mac
    return eth+h+transport
def udp(p,ident):
    h=s.pack('!HHHH',42000,32150,8+len(p),0)+p
    c=checksum(src+dst+s.pack('!BBH',0,17,len(h))+h)
    return ip(h[:6]+s.pack('!H',c or 65535)+h[8:],17,ident)
def tcp(p,seq,ack,ident,flags=0x18,rev=False):
    a,b=(dst,src) if rev else (src,dst)
    sp,dp=(32151,42001) if rev else (42001,32151)
    h=s.pack('!HHIIBBHHH',sp,dp,seq,ack,0x50,flags,8192,0,0)+p
    c=checksum(a+b+s.pack('!BBH',0,6,len(h))+h)
    return ip(h[:16]+s.pack('!H',c)+h[18:],6,ident,rev)
def pcap(name,frames):
    b=bytearray(s.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,f in enumerate(frames):b+=s.pack('<IIII',1700000000,i*1000,len(f),len(f))+f
    (out/name).write_bytes(b)
def bmp(w,h):
    stride=(w*3+3)&~3
    pixels=b''.join((bytes([0,0,255,0,255,0,255,0,0])[:w*3]+b'\0'*(stride-w*3)) for _ in range(h))
    return s.pack('<2sIHHI',b'BM',54+len(pixels),0,0,54)+s.pack('<IiiHHIIiiII',40,w,h,1,24,0,len(pixels),2835,2835,0,0)+pixels
def wav(samples,rate=8000):
    b=io.BytesIO()
    with wave.open(b,'wb') as w:w.setparams((1,2,rate,len(samples),'NONE','not compressed'));w.writeframes(s.pack('<'+'h'*len(samples),*samples))
    return b.getvalue()
def chunk(m,b):return m+b'\0'+s.pack('!I',len(b))+b
def message(w,h,samples):return chunk(b'BMP',bmp(w,h))+chunk(b'SND',wav(samples))+chunk(b'END',b'')
a=message(2,2,[0,1000,-1000,250,0]);b=message(3,1,[1,-2,3])
(out/'image.bmp').write_bytes(bmp(2,2));(out/'sound.wav').write_bytes(wav([0,1000,-1000,250,0]))
# UDP interleaved two messages, split magic and payload, out-of-order, duplicate, missing, conflict.
frames=[]
def frag(mid,off,data):frames.append(udp(s.pack('!II',mid,off)+data,len(frames)+1))
frag(101,0,a[:3]);frag(102,40,b[40:]);frag(101,3,a[3:40]);frag(101,85,a[85:]);frag(101,3,a[3:40]);frag(102,0,b[:40]);frag(101,40,a[40:85])
frag(103,0,a[:20]);frag(103,30,a[30:]) # intentional loss
frag(104,0,a[:50]);frag(104,30,bytes([a[30]^1])+a[31:]) # conflicting overlap
pcap('media-udp.pcap',frames)
# TCP handshake, split first magic, incomplete body; third segment completes A and all of B.
frames=[]
def t(p,seq,ack,flags=0x18,rev=False):frames.append(tcp(p,seq,ack,len(frames)+1,flags,rev))
t(b'',100,0,2);t(b'',500,101,0x12,True);t(b'',101,501,0x10)
t(a[:3],101,501);t(a[3:40],104,501);t(a[40:]+b,141,501)
t(a[40:]+b,141,501) # retransmission
t(a[:20],101+len(a)+len(b),501) # incomplete tail
pcap('media-tcp.pcap',frames)
(out/'expected.json').write_text(json.dumps({'udp':[{'id':102,'frames':[2,6],'frame':6,'hex':b.hex(),'width':3,'samples':[1,-2,3]},{'id':101,'frames':[1,3,4,7],'frame':7,'hex':a.hex(),'width':2,'samples':[0,1000,-1000,250,0]}],'tcp':[{'frames':[4,5,6],'frame':6,'hex':a.hex(),'width':2,'samples':[0,1000,-1000,250,0]},{'frames':[6],'frame':6,'hex':b.hex(),'width':3,'samples':[1,-2,3]}]},indent=2)+'\n')
print(f'UDP: 11 frames; TCP: 8 frames; message lengths {len(a)}, {len(b)}')
