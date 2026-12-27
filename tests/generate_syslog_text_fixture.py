"""Generate reproducible synthetic UDP/9999 packets, with both directions and varied text."""
from pathlib import Path
import struct
payloads=[
 b"INFO\tdevice= motor  ; temp= 42 ; state= ready\r\n",
 b"\tname= pump; empty=; pressure=\t10\t; state=OK",
 b"ERROR\r\ncode=E42; note=  a=b  ",
 b"no attributes\t\t\r\n",
 b"key=\xff\x80; value= x\x00y ",
 b"note="+b"x"*145+b"; last=end",
 b" repeated=A; repeated=B; repeated=C ",
 b"",
]
def checksum(data):
 if len(data)%2: data+=b'\0'
 s=sum(struct.unpack("!%dH"%(len(data)//2),data))
 while s>>16:s=(s&65535)+(s>>16)
 return (~s)&65535
def frame(i,payload):
 src,dst=(b'\x0a\0\0\1',b'\x0a\0\0\2') if i%2==0 else (b'\x0a\0\0\2',b'\x0a\0\0\1')
 sp,dp=(42000,9999) if i%2==0 else (9999,42000)
 udp=struct.pack('!HHHH',sp,dp,8+len(payload),0)+payload
 ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),i+1,0,64,17,0,src,dst)
 ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
 return bytes.fromhex("0200000000020200000000010800")+ip+udp
def main():
 output=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
 for i,payload in enumerate(payloads):
  f=frame(i,payload);output+=struct.pack('<IIII',1700000050+i,0,len(f),len(f))+f
 path=Path(__file__).resolve().parents[1]/'examples/integration/syslog-text.pcap';path.write_bytes(output);print(f"{len(payloads)} packets: {path.name}")
if __name__=='__main__':main()
