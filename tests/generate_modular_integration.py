from pathlib import Path
import struct
root=Path(__file__).resolve().parents[1]
p=(root/'examples/plugins/telemetry.pcap').read_bytes()
assert p[:4]==b'\xd4\xc3\xb2\xa1'
out=bytearray(p);i=24;seq=1000;number=0
while i<len(p):
 ts,us,n,orig=struct.unpack_from('<IIII',p,i);frame=p[i+16:i+16+n];i+=16+n;number+=1
 eth=frame[:14];ip=bytearray(frame[14:34]);udp=frame[34:42];data=frame[42:]
 ip[9]=6;ip[2:4]=struct.pack('!H',40+len(data));ip[10:12]=b'\0\0'
 if number%2==0:ip[12:16],ip[16:20]=ip[16:20],ip[12:16];sp,dp=32000,50001
 else:sp,dp=50001,32000
 tcp=struct.pack('!HHIIBBHHH',sp,dp,seq,1,0x50,0x18,8192,0,0);seq+=len(data)
 f=eth+ip+tcp+data;out+=struct.pack('<IIII',ts+1,us,len(f),len(f))+f
(root/'examples/integration/telemetry-modular.pcap').write_bytes(out)
