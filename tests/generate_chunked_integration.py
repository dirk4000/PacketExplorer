"""Deterministic TCP capture for the end-to-end migration test; no third-party deps."""
from pathlib import Path
import struct as s, json
out=Path(__file__).resolve().parents[1]/'examples/integration'
PORT=32142
frames=[]
def tcp(sp,dp,seq,ack,payload=b'',flags=0x18,reverse=False):
    src,dst=bytes([10,42,0,1]),bytes([10,42,0,2])
    smac,dmac=bytes.fromhex('020000000001'),bytes.fromhex('020000000002')
    if reverse: src,dst=dst,src;smac,dmac=dmac,smac
    def csum(data):
        if len(data)%2:data+=b'\0'
        v=sum(s.unpack('!'+str(len(data)//2)+'H',data));v=(v&65535)+(v>>16);v=(v&65535)+(v>>16);return (~v)&65535
    t=s.pack('!HHIIBBHHH',sp,dp,seq&0xffffffff,ack&0xffffffff,0x50,flags,8192,0,0)+payload
    t=t[:16]+s.pack('!H',csum(src+dst+s.pack('!BBH',0,6,len(t))+t))+t[18:]
    h=s.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),len(frames)+1,0,64,6,0,src,dst)
    h=h[:10]+s.pack('!H',csum(h))+h[12:]
    frames.append(dmac+smac+b'\x08\x00'+h+t);return len(frames)
def chunk(kind,data):return s.pack('!BH',kind,len(data))+data
def samples(*values):return chunk(1,bytes([len(values)])+b''.join(s.pack('<Bh',k,v) for k,v in values))
def pdu(tx,kind,*chunks):
    b=s.pack('!BBIH',1,kind,tx,len(chunks))+b''.join(chunks);return s.pack('!H',len(b))+b
a=pdu(1001,1,samples((7,40),(8,-12)),chunk(2,b'Motor-A'),samples((9,100)),chunk(99,b'\x01\x02'))
b=pdu(1002,1,chunk(2,b'Pump-B'),samples((3,8)))
c=pdu(1001,2,chunk(2,b'OK'),samples((7,44),(8,-16)))
d=pdu(1003,1,chunk(1,b'\x02\x01\x00\x00')) # declares 2 samples, carries only 1
f=pdu(1004,1,samples((4,400)),chunk(2,b'Wrap'))
incomplete=pdu(9999,1,chunk(2,b'Incomplete'))
sp=42000
# SYN, SYN/ACK, ACK. Split both the length header and the body, combine two PDUs in frame 6.
tcp(sp,PORT,100,0,flags=2);tcp(PORT,sp,500,101,flags=0x12,reverse=True);tcp(sp,PORT,101,501,flags=0x10)
tcp(sp,PORT,101,501,a[:1]);tcp(sp,PORT,102,501,a[1:12]);tcp(sp,PORT,113,501,a[12:]+b)
# exact retransmit must not produce another PDU
tcp(sp,PORT,113,501,a[12:]+b)
seq=101+len(a)+len(b)
tcp(PORT,sp,501,seq,c[:7],reverse=True);tcp(PORT,sp,508,seq,c[7:],reverse=True)
tcp(sp,PORT,seq,501+len(c),d+incomplete[:5])
# independent flow with out-of-order data and sequence wraparound
sp=42001;base=0xfffffff8
tcp(sp,PORT,base-1,0,flags=2);tcp(PORT,sp,700,base,flags=0x12,reverse=True);tcp(sp,PORT,base,701,flags=0x10)
tcp(sp,PORT,base+9,701,f[9:]);tcp(sp,PORT,base,701,f[:9])
buf=bytearray(s.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
for i,frame in enumerate(frames):buf+=s.pack('<IIII',1700000000,i*1000,len(frame),len(frame))+frame
(out/'chunked-telemetry.pcap').write_bytes(buf)
# Golden values are intentionally specified independently of either decoder.
expected=[{'txid':1001,'kind':1,'frames':[4,5,6],'length':len(a),'chunk.type':[1,2,1,99],'chunk.index':[0,1,2,3],'sample.sensor':[7,8,9],'sample.raw':[40,-12,100],'sample.value':[10,-3,25],'chunk.label':'Motor-A','valid':True},
 {'txid':1002,'kind':1,'frames':[6],'length':len(b),'sample.raw':8,'sample.value':2,'chunk.label':'Pump-B','valid':True},
 {'txid':1001,'kind':2,'frames':[8,9],'length':len(c),'sample.raw':[44,-16],'sample.value':[11,-4],'chunk.label':'OK','valid':True},
 {'txid':1003,'kind':1,'frames':[10],'length':len(d),'malformed':'Invalid sample count'},
 {'txid':1004,'kind':1,'frames':[14,15],'length':len(f),'sample.raw':400,'sample.value':100,'chunk.label':'Wrap','valid':True}]
for row, raw in zip(expected,[a,b,c,d,f]): row['pdu_hex']=raw.hex()
(out/'expected.json').write_text(json.dumps(expected,indent=2)+'\n')
print(f'{len(frames)} Ethernet frames, {len(expected)} complete PDUs, {len(buf)} bytes')
