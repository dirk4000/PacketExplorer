"""Generate reproducible UDP capture for TVB bytes and Proto metadata."""
from pathlib import Path
import struct
out=Path(__file__).resolve().parents[1]/'examples/tvb-bytes/tvb-bytes.pcap'
src,dst=bytes([10,42,1,1]),bytes([10,42,1,2])
mac=bytes.fromhex('0200000000020200000000010800')
def checksum(d):
    if len(d)%2:d+=b'\0'
    n=sum(struct.unpack('!'+str(len(d)//2)+'H',d))
    while n>>16:n=(n&65535)+(n>>16)
    return ~n&65535
cases=[bytes.fromhex('00abff12'),bytes.fromhex('ff007f'),bytes.fromhex('aa55deadbeef'),bytes.fromhex('01')]
data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,payload in enumerate(cases,1):
    udp=struct.pack('!HHHH',42000,32456,8+len(payload),0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),i,0,64,17,0,src,dst)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    frame=mac+ip+udp
    data+=struct.pack('<IIII',1700000000,i*1000,len(frame),len(frame))+frame
out.write_bytes(data)
