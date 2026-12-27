from pathlib import Path
import struct
A=bytes([10,0,0,1]);B=bytes([10,0,0,2]);eth=bytes.fromhex('0200000000020200000000010800')
def ip(src,dst,proto,p):return eth+struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(p),1,0,64,proto,0,src,dst)+p
def tcp(src,dst,sp,dp,seq,ack,flags,p=b''):return ip(src,dst,6,struct.pack('!HHIIBBHHH',sp,dp,seq,ack,80,flags,4096,0,0)+p)
frames=[]
def flow(port,req,res,client_tail=b''):
    frames.extend([tcp(A,B,port,80,100,0,2),tcp(B,A,80,port,200,101,0x12),tcp(A,B,port,80,101,201,0x10)])
    for src,dst,sp,dp,seq,ack,data in [(A,B,port,80,101,201,req),(B,A,80,port,201,101+len(req),res)]:
        for chunk in (data[:19],data[19:]):
            if chunk:frames.append(tcp(src,dst,sp,dp,seq,ack,0x18,chunk));seq+=len(chunk)
    if client_tail:
        seq=101+len(req)
        for chunk in (client_tail[:4],client_tail[4:]):
            if chunk:frames.append(tcp(A,B,port,80,seq,201+len(res),0x18,chunk));seq+=len(chunk)
flow(50000,b'HEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n',b'HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Foo: bar\r\n\r\n')
def ws(op,p,fin=True,mask=True):
    key=b'\x01\x02\x03\x04';return bytes([(128 if fin else 0)|op,(128 if mask else 0)|len(p)])+(key+bytes(v^key[i%4] for i,v in enumerate(p)) if mask else p)
flow(50001,b'GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n',b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n'+ws(2,b'\x00\x01',mask=False),ws(1,b'Hel',False)+ws(9,b'?')+ws(0,b'lo'))
report=bytes.fromhex('2200000000000002')+struct.pack('!BBH4s4s',1,0,1,bytes([239,1,1,1]),A)+struct.pack('!BBH4s4s',4,0,1,bytes([239,1,1,2]),B)
frames.append(ip(B,bytes([224,0,0,22]),2,report))
p=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):p+=struct.pack('<IIII',1700000060,i*1000,len(f),len(f))+f
(Path(__file__).resolve().parent/'fixtures'/'preview-http.pcap').write_bytes(p)
print(len(frames))
