"""Generate reproducible UDP capture for the screenshot loop example."""
from pathlib import Path
import struct
out=Path(__file__).resolve().parents[1]/'examples/readable-loop/readable-loop.pcap'
src,dst=bytes([10,42,1,1]),bytes([10,42,1,2])
mac=bytes.fromhex('0200000000020200000000010800')
def checksum(d):
    if len(d)%2:d+=b'\0'
    n=sum(struct.unpack('!'+str(len(d)//2)+'H',d))
    while n>>16:n=(n&65535)+(n>>16)
    return ~n&65535
cases=[(0,32),(1,44),(4,55),(4,56),(2,128),(12,128),(8,2)]
data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,(count,length) in enumerate(cases,1):
    payload=struct.pack('!H',count)+bytes(length-2)
    udp=struct.pack('!HHHH',42000,32455,8+length,0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),i,0,64,17,0,src,dst)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    frame=mac+ip+udp
    data+=struct.pack('<IIII',1700000000,i*1000,len(frame),len(frame))+frame
out.write_bytes(data)
