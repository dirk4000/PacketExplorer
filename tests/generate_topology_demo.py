"""Deterministic synthetic industrial topology demo; no live capture or external traffic."""
from pathlib import Path
import ipaddress, struct, math
root=Path(__file__).resolve().parents[1]
# Private example addresses and a single multicast group. These are fictitious devices.
addresses={'PLC-A':'10.77.0.10','PLC-B':'10.77.0.11','Remote I/O':'10.77.0.20','HMI':'10.77.0.30','Historian':'10.77.0.40','Syslog':'10.77.0.50','Time server':'10.77.0.60','Engineering':'10.77.0.70','Process data':'239.77.0.1'}
macs={k:bytes([2,0,0,0,0,i+1]) for i,k in enumerate(addresses)};macs['Process data']=bytes.fromhex('01005e4d0001')
def ip(k):return ipaddress.IPv4Address(addresses[k]).packed
def checksum(b):
    n=sum(struct.unpack('!'+str(len(b)//2)+'H',b));n=(n&65535)+(n>>16);n=(n&65535)+(n>>16);return (~n)&65535
frames=[]
def udp(t,a,b,sport,dport,payload):
    u=struct.pack('!HHHH',sport,dport,len(payload)+8,0)+payload
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,len(u)+20,len(frames)%65536,0,64,17,0,ip(a),ip(b));h=h[:10]+struct.pack('!H',checksum(h))+h[12:]
    frame=macs[b]+macs[a]+b'\x08\x00'+h+u;frames.append((t,frame))
def pd(t,a,b,seq,comid):
    data=struct.pack('!IIII',seq,round(1000+100*math.sin(seq/10)),42,0)
    # Same supported TRDP PD wire fields as the shipped synthetic timing fixture.
    header=struct.pack('!IHHIIIIIII',seq,0x100,0x5064,comid,0,0,len(data),0,0,0)+b'\0'*4
    assert len(header)==40
    udp(t,a,b,17224,17224,header+data)
for i in range(120):
    t=i*10000
    pd(t,'PLC-A','Process data',i,1001)
    pd(t+700,'Remote I/O','PLC-A',i,2001)
    if i%2==0:
        pd(t+1500,'PLC-A','PLC-B',i//2,1002)
        pd(t+1800,'PLC-B','PLC-A',i//2,1003)
    if i%5==0:
        pd(t+2400,'PLC-A','HMI',i//5,3001)
        pd(t+2800,'PLC-A','Historian',i//5,3002)
    if i%15==0:
        udp(t+3000,'PLC-A','Syslog',40000,514,b'<134>1 2026-12-20T05:00:00Z plc-a process 1 READY - Demo state healthy')
        udp(t+3100,'PLC-B','Syslog',40001,514,b'<134>1 2026-12-20T05:00:00Z plc-b process 1 READY - Demo state healthy')
        pd(t+4200,'Engineering','PLC-A',i//15,4001)
    if i%30==0:
        # NTP client request and illustrative server response, valid 48 byte framing.
        stamp=struct.pack('!II',4000000000+t//1000000,int((t%1000000)*4294967296//1000000))
        udp(t+5000,'PLC-A','Time server',40002,123,b'\x23'+b'\0'*39+stamp)
        udp(t+5500,'Time server','PLC-A',123,40002,b'\x24\x01\x04\xec'+b'\0'*20+stamp+stamp+stamp)
frames.sort(key=lambda x:x[0]);out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for t,frame in frames:out+=struct.pack('<IIII',1797742800+t//1000000,t%1000000,len(frame),len(frame))+frame
path=root/'examples'/'topology-demo.pcap';path.write_bytes(out);print(path.name,len(frames),'frames',len(out),'bytes')
