"""Generate local TLS 1.2/1.3 handshakes via Python/OpenSSL MemoryBIO.
No network, no real user keys. The included key log belongs only to this fixture.
"""
from pathlib import Path
import tempfile, subprocess, ssl, struct
root=Path(__file__).resolve().parents[1]
frames=[]
def frame(data,seq,clientport,reverse):
    src,dst=(b'\x0a\0\0\2',b'\x0a\0\0\1') if reverse else (b'\x0a\0\0\1',b'\x0a\0\0\2')
    sp,dp=(443,clientport) if reverse else (clientport,443)
    return bytes.fromhex('00112233445566778899aabb0800')+struct.pack('!BBHHHBBH4s4s',0x45,0,40+len(data),0,0,64,6,0,src,dst)+struct.pack('!HHIIBBHHH',sp,dp,seq,0,0x50,0x18,65535,0,0)+data
with tempfile.TemporaryDirectory() as td:
    d=Path(td);cert=d/'cert.pem';key=d/'key.pem';keylog=d/'keylog.txt'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','365','-subj','/CN=packetexplorer.test/O=PacketExplorer Demo','-addext','subjectAltName=DNS:packetexplorer.test,DNS:demo.local','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for version,port in [(ssl.TLSVersion.TLSv1_2,40412),(ssl.TLSVersion.TLSv1_3,40413)]:
        cctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);cctx.check_hostname=False;cctx.verify_mode=ssl.CERT_NONE;cctx.minimum_version=cctx.maximum_version=version;cctx.set_alpn_protocols(['h2','http/1.1']);cctx.keylog_filename=str(keylog)
        sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sctx.minimum_version=sctx.maximum_version=version;sctx.load_cert_chain(cert,key);sctx.set_alpn_protocols(['http/1.1']);sctx.num_tickets=0
        cin,cout,sin,sout=[ssl.MemoryBIO() for _ in range(4)]
        c=cctx.wrap_bio(cin,cout,server_hostname='packetexplorer.test');s=sctx.wrap_bio(sin,sout,server_side=True)
        seq=[1000,2000]
        def flush(out,inp,rev):
            data=out.read();inp.write(data) if data else None
            if data:
                cuts=[data[:3],data[3:]] if len(data)>6 else [data]
                for part in cuts:
                    frames.append(frame(part,seq[rev],port,rev));seq[rev]+=len(part)
        done=[False,False]
        for _ in range(30):
            for i,(sock,out,inp) in enumerate([(c,cout,sin),(s,sout,cin)]):
                if not done[i]:
                    try:sock.do_handshake();done[i]=True
                    except ssl.SSLWantReadError:pass
                flush(out,inp,i)
            if all(done):break
        assert all(done)
        c.write(b'GET /demo HTTP/1.1\r\nHost: packetexplorer.test\r\n\r\n');flush(cout,sin,0);assert s.read().startswith(b'GET /demo')
        s.write(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO');flush(sout,cin,1);assert c.read().endswith(b'HELLO')
        if version==ssl.TLSVersion.TLSv1_3:
            try:s.unwrap()
            except ssl.SSLWantReadError:pass
            flush(sout,cin,1)
    keys='\n'.join(line for line in keylog.read_text(encoding='utf-8').splitlines() if line.startswith(('CLIENT_RANDOM ','CLIENT_HANDSHAKE_TRAFFIC_SECRET ','SERVER_HANDSHAKE_TRAFFIC_SECRET ','CLIENT_TRAFFIC_SECRET_0 ','SERVER_TRAFFIC_SECRET_0 ')))+'\n'
    for dest in ['tests/fixtures/tls65-test.keys','examples/tls65-test.keys']:(root/dest).write_text('# TEST-ONLY keys for tls65.pcap, never real user sessions\n'+keys)
pcap=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
for i,f in enumerate(frames):pcap+=struct.pack('<IIII',1700000000,i*1000,len(f),len(f))+f
for dest in ['tests/fixtures/tls65.pcap','examples/tls65.pcap']:(root/dest).write_bytes(pcap)
print(len(frames),'frames')
