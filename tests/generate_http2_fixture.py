"""Generate cleartext and encrypted H2 example, HPACK blocks from libnghttp2.
Local OpenSSL MemoryBIO only; all keys are synthetic fixture secrets.
"""
from pathlib import Path
import ctypes as C, ctypes.util, struct as S, tempfile, subprocess, ssl, json
root=Path(__file__).resolve().parents[1]
lib=C.CDLL(ctypes.util.find_library('nghttp2'))
class NV(C.Structure):
    _fields_=[('name',C.c_char_p),('value',C.c_char_p),('namelen',C.c_size_t),('valuelen',C.c_size_t),('flags',C.c_uint8)]
lib.nghttp2_hd_deflate_new.argtypes=[C.POINTER(C.c_void_p),C.c_size_t];lib.nghttp2_hd_deflate_new.restype=C.c_int
lib.nghttp2_hd_deflate_hd.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(NV),C.c_size_t];lib.nghttp2_hd_deflate_hd.restype=C.c_ssize_t
lib.nghttp2_hd_deflate_del.argtypes=[C.c_void_p]
class Encoder:
    def __init__(self):self.obj=C.c_void_p();assert lib.nghttp2_hd_deflate_new(C.byref(self.obj),4096)==0
    def encode(self,headers):
        values=[(k.encode(),v.encode()) for k,v in headers];a=(NV*len(values))(*(NV(k,v,len(k),len(v),0) for k,v in values));b=C.create_string_buffer(65536);n=lib.nghttp2_hd_deflate_hd(self.obj,b,len(b),a,len(a));assert n>=0;return b.raw[:n]
    def close(self):lib.nghttp2_hd_deflate_del(self.obj)
def f(t,flags,sid,data=b''):return len(data).to_bytes(3,'big')+bytes((t,flags))+S.pack('!I',sid)+data
preface=b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
c=Encoder();s=Encoder();blocks=[]
def hdr(enc,sid,fields,flags=4,split=False):
    data=enc.encode(fields);blocks.append(dict(hex=data.hex(),headers=fields,dir='client' if enc is c else 'server'))
    if split:return f(1,flags&~4,sid,data[:3])+f(9,4,sid,data[3:])
    return f(1,flags,sid,data)
def req(path,method='GET'):
    return [(':method',method),(':scheme','https'),(':authority','packetexplorer.test'),(':path',path),('user-agent','PacketExplorer fixture'),('x-demo','shared hpack dictionary value')]
def res(status,ln):
    return [(':status',str(status)),('content-type','text/plain'),('content-length',str(ln)),('x-demo','shared hpack dictionary value')]
# Interleaved directions, concurrent streams, several frames in one TLS/TCP chunk.
events=[
(0,preface+f(4,0,0,S.pack('!HI',1,4096))),
(1,f(4,0,0,S.pack('!HI',5,16384))),
(0,f(4,1,0)+hdr(c,1,req('/alpha'),5,True)+hdr(c,3,req('/beta','POST'),4)),
(1,f(4,1,0)+hdr(s,3,[(':status','103'),('link','</style.css>; rel=preload')])+hdr(s,1,res(200,10),4,True)),
(0,f(0,1,3,b'upload')),
(1,hdr(s,3,res(201,4))+f(0,0,1,b'HELLO')+f(0,9,3,b'\x02BETA\0\0')),
(1,f(0,0,1,b'WORLD')+hdr(s,1,[('x-trailer','done')],5)),
(0,hdr(c,5,req('/reset'),5)),
(1,f(3,0,5,S.pack('!I',8))+f(6,0,0,b'12345678')),
(0,f(6,1,0,b'12345678')+f(8,0,0,S.pack('!I',65535))),
(1,f(7,0,0,S.pack('!II',5,0)))
]
c.close();s.close()
frames=[]
def frame(data,seq,clientport,serverport,rev):
    src,dst=(b'\x0a\0\0\2',b'\x0a\0\0\1') if rev else (b'\x0a\0\0\1',b'\x0a\0\0\2')
    sp,dp=(serverport,clientport) if rev else (clientport,serverport)
    return bytes.fromhex('00112233445566778899aabb0800')+S.pack('!BBHHHBBH4s4s',0x45,0,40+len(data),0,0,64,6,0,src,dst)+S.pack('!HHIIBBHHH',sp,dp,seq,0,0x50,0x18,65535,0,0)+data
def send(data,rev,seq,cp,sp):
    # Split wire data inside headers, including the 24-byte preface and TLS header.
    for p in (data[:3],data[3:11],data[11:]):
        if not p:continue
        frames.append(frame(p,seq[rev],cp,sp,rev));seq[rev]+=len(p)
seq=[1000,2000]
for rev,data in events:send(data,rev,seq,40660,8080)
with tempfile.TemporaryDirectory() as td:
    d=Path(td);cert=d/'cert.pem';key=d/'key.pem';keylog=d/'keylog.txt'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','365','-subj','/CN=packetexplorer.test','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    cctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);cctx.check_hostname=False;cctx.verify_mode=ssl.CERT_NONE;cctx.minimum_version=cctx.maximum_version=ssl.TLSVersion.TLSv1_3;cctx.set_alpn_protocols(['h2']);cctx.keylog_filename=str(keylog)
    sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sctx.minimum_version=sctx.maximum_version=ssl.TLSVersion.TLSv1_3;sctx.load_cert_chain(cert,key);sctx.set_alpn_protocols(['h2']);sctx.num_tickets=0
    cin,cout,sin,sout=[ssl.MemoryBIO() for _ in range(4)]
    client=cctx.wrap_bio(cin,cout,server_hostname='packetexplorer.test');server=sctx.wrap_bio(sin,sout,server_side=True)
    seq=[3000,4000]
    def flush(out,inp,rev):
        data=out.read()
        if data:inp.write(data);send(data,rev,seq,40661,443)
    done=[False,False]
    for _ in range(30):
        for i,(sock,out,inp) in enumerate([(client,cout,sin),(server,sout,cin)]):
            if not done[i]:
                try:sock.do_handshake();done[i]=True
                except ssl.SSLWantReadError:pass
            flush(out,inp,i)
        if all(done):break
    assert all(done) and client.selected_alpn_protocol()=='h2'
    for rev,data in events:
        # Split H2 frames across two authenticated TLS records; validate receiving bytes.
        for part in (data[:5],data[5:]):
            if not part:continue
            if rev:server.write(part);flush(sout,cin,1);assert client.read()==part
            else:client.write(part);flush(cout,sin,0);assert server.read()==part
    keys='\n'.join(line for line in keylog.read_text(encoding='utf-8').splitlines() if line.startswith(('CLIENT_HANDSHAKE_TRAFFIC_SECRET ','SERVER_HANDSHAKE_TRAFFIC_SECRET ','CLIENT_TRAFFIC_SECRET_0 ','SERVER_TRAFFIC_SECRET_0 ')))+'\n'
    for name in ['tests/fixtures/http2-test.keys','examples/http2-test.keys']:(root/name).write_text('# TEST-ONLY keys for http2.pcap\n'+keys)
pcap=S.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
for i,p in enumerate(frames):pcap+=S.pack('<IIII',1700000000+(i//1000),i%1000*1000,len(p),len(p))+p
for name in ['tests/fixtures/http2.pcap','examples/http2.pcap']:(root/name).write_bytes(pcap)
(root/'tests/fixtures/http2-headers.json').write_text(json.dumps(blocks,indent=2))
print(len(frames),'frames and',len(blocks),'HPACK blocks')
