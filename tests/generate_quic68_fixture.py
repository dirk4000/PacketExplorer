"""Independent synthetic QUIC v1 packet producer using Python cryptography.
Not a live QUIC/TLS handshake; fixture secrets and TLS messages are test data.
"""
import hashlib,hmac,struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
P=Path(__file__).resolve().parent
salt=bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a')
odcid=bytes.fromhex('8394c8f03e515708')
ccid=bytes.fromhex('1122334455667788');scid=bytes.fromhex('99aabbccddeeff00')
random=bytes(range(32));server_random=bytes(range(32,64))
secrets={k:hashlib.sha256(k.encode()).digest() for k in ('CLIENT_HANDSHAKE_TRAFFIC_SECRET','SERVER_HANDSHAKE_TRAFFIC_SECRET','CLIENT_TRAFFIC_SECRET_0','SERVER_TRAFFIC_SECRET_0')}
def expand(secret,label,n):
    name=b'tls13 '+label.encode()
    return hmac.digest(secret,struct.pack('!HB',n,len(name))+name+b'\0\1','sha256')[:n]
def initial(role):return expand(hmac.digest(salt,odcid,'sha256'),role.lower()+' in',32)
def v(n):
    if n<64:return bytes([n])
    if n<16384:return struct.pack('!H',n|0x4000)
    if n<2**30:return struct.pack('!I',n|0x80000000)
    return struct.pack('!Q',n|0xc000000000000000)
def packet(role,epoch,pn,plain,dcid=None,sc=None,pnlen=2):
    if dcid is None:dcid=scid if role=='CLIENT' else ccid
    if sc is None:sc=ccid if role=='CLIENT' else scid
    if epoch=='Initial':secret=initial(role)
    else:secret=secrets[role+('_HANDSHAKE_TRAFFIC_SECRET' if epoch=='Handshake' else '_TRAFFIC_SECRET_0')]
    key=expand(secret,'quic key',16);iv=expand(secret,'quic iv',12);hp=expand(secret,'quic hp',16)
    if epoch=='1-RTT':header=bytes([0x40|pnlen-1])+dcid
    else:
        header=bytes([0xc0|(0x20 if epoch=='Handshake' else 0)|pnlen-1])+struct.pack('!I',1)+bytes([len(dcid)])+dcid+bytes([len(sc)])+sc
        if epoch=='Initial':header+=v(0)
        header+=v(pnlen+len(plain)+16)
    at=len(header)
    header+=int(pn%(1<<(8*pnlen))).to_bytes(pnlen,'big')
    nonce=bytes(a^b for a,b in zip(iv,pn.to_bytes(12,'big')))
    data=bytearray(header+AESGCM(key).encrypt(nonce,plain,header))
    sample=bytes(data[at+4:at+20]);assert len(sample)==16
    mask=Cipher(algorithms.AES(hp),modes.ECB()).encryptor().update(sample)
    data[0]^=mask[0]&(0x0f if epoch!='1-RTT' else 0x1f)
    for i in range(pnlen):data[at+i]^=mask[i+1]
    return bytes(data)
def ext(t,b):return struct.pack('!HH',t,len(b))+b
def exts(*x):b=b''.join(x);return struct.pack('!H',len(b))+b
def hs(t,b):return bytes([t])+len(b).to_bytes(3,'big')+b
alpn=ext(16,b'\0\3\2h3')
sni=b'example.test'
ch=hs(1,b'\3\3'+random+b'\0\0\2\x13\1\1\0'+exts(ext(43,b'\2\3\4'),ext(0,struct.pack('!H',len(sni)+3)+b'\0'+struct.pack('!H',len(sni))+sni),alpn))
sh=hs(2,b'\3\3'+server_random+b'\0\x13\1\0'+exts(ext(43,b'\3\4')))
ee=hs(8,exts(alpn))
def crypto(off,b):return v(6)+v(off)+v(len(b))+b
def stream(sid,off,b,fin=False):return v(0x0e|fin)+v(sid)+v(off)+v(len(b))+b
def h3(t,b):return v(t)+v(len(b))+b
def qliteral(idx,b):assert idx<15 and len(b)<127;return bytes([0x50|idx,len(b)])+b
def qreq(path,method=17):return b'\0\0'+bytes([0xc0|method,0xd7])+qliteral(1,path)+qliteral(0,b'example.test')
req0=h3(1,qreq(b'/alpha'));req4=h3(1,qreq(b'/beta',20))+h3(0,b'UPLOAD')
resp0=h3(1,b'\0\0\xd9')+h3(0,b'HELLO')+h3(0,b'WORLD')
resp4=h3(1,b'\0\0\xd9')+h3(0,b'BETA')
# Dynamic prefix intentionally not decodable.
dynamic=h3(1,b'\x02\0\x80')
datagrams=[]
def add(role,epoch,pn,plain,**kw):
    d=packet(role,epoch,pn,plain,**kw);datagrams.append((role,d));return d
add('CLIENT','Initial',0,crypto(0,ch[:32])+b'\0'*1150,dcid=odcid)
add('CLIENT','Initial',1,crypto(32,ch[32:])+b'\0'*1150,dcid=odcid)
server_initial=packet('SERVER','Initial',0,crypto(0,sh)+b'\0'*25)
server_hs=packet('SERVER','Handshake',0,crypto(0,ee)+b'\0'*16)
datagrams.append(('SERVER',server_initial+server_hs))
add('CLIENT','Handshake',0,b'\x01'+b'\0'*20)
add('CLIENT','1-RTT',0,stream(2,0,b'\0'+h3(4,v(1)+v(0)))+stream(0,0,req0[:7]))
add('CLIENT','1-RTT',1,stream(4,0,req4,True)+stream(0,7,req0[7:],True))
add('SERVER','1-RTT',0,stream(3,0,b'\0'+h3(4,v(1)+v(0)))+stream(0,9,resp0[9:],True))
add('SERVER','1-RTT',1,stream(4,0,resp4,True)+stream(0,0,resp0[:9]))
add('CLIENT','1-RTT',2,stream(8,0,dynamic,True))
bad=bytearray(packet('SERVER','1-RTT',2,stream(12,0,h3(0,b'BAD'),True)+b'\0'*20));bad[-1]^=1;datagrams.append(('SERVER',bad))
# packet-number wrap around 1 byte: use explicit initial largest test in JS; fixture uses 2 byte PN.
def ip_checksum(data):
    s=sum(struct.unpack('!%dH'%(len(data)//2),data));s=(s&65535)+(s>>16);s=(s&65535)+(s>>16);return (~s)&65535
def ether_udp(role,b,i):
    client=role=='CLIENT';a=bytes([192,0,2,1]);z=bytes([192,0,2,2]);src,dst=(a,z) if client else (z,a);sp,dp=(50555,443) if client else (443,50555)
    u=struct.pack('!HHHH',sp,dp,8+len(b),0)+b
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(u),i,0,64,17,0,src,dst);h=h[:10]+struct.pack('!H',ip_checksum(h))+h[12:]
    return bytes.fromhex('0200000000020200000000010800')+h+u
out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,(role,b) in enumerate(datagrams):
    f=ether_udp(role,b,i);out+=struct.pack('<IIII',1780000000,1000*i,len(f),len(f))+f
keys='\n'.join(k+' '+random.hex()+' '+v.hex() for k,v in secrets.items())+'\n'
for folder in [P/'fixtures',P.parent/'examples']:
    (folder/'quic68.pcap').write_bytes(out);(folder/'quic68-test.keys').write_text(keys)
print(len(datagrams),'synthetic UDP frames')
