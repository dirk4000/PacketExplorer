"""Generate a deterministic PCAP, no Scapy or network needed."""
import argparse, struct, json
from pathlib import Path

def generate(path, count, sdus=4, ratio=2, repeat=False):
    if not (1 <= count <= 1000000 and 2 <= sdus <= 64 and ratio >= 1):
        raise ValueError('frames 1..1000000, SDUs 2..64, ratio >=1')
    active=0
    payload=bytearray(4+sdus*2)
    header=bytearray(42)
    header[12:14]=b'\x08\x00';header[14]=0x45;header[22:24]=b'\x40\x11'
    header[26:34]=bytes([10,1,1,1,10,1,1,2])
    struct.pack_into('!H',header,34,40000)
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(count):
            plugin=i%ratio==0
            if plugin:
                active+=1
                struct.pack_into('!I',payload,0,active%8 if repeat else i)
                for j in range(sdus):
                    payload[4+2*j]=j+1
                    payload[5+2*j]=1 if j or active%8==0 else 99
            body=payload if plugin else b''
            struct.pack_into('!H',header,16,28+len(body))
            struct.pack_into('!H',header,18,i%65536)
            struct.pack_into('!H',header,24,0)
            total=sum(struct.unpack('!10H',header[14:34]))
            total=(total&65535)+(total>>16);total=(total&65535)+(total>>16)
            struct.pack_into('!H',header,24,(~total)&65535)
            struct.pack_into('!HHH',header,36,32109 if plugin else 9999,8+len(body),0)
            n=42+len(body);f.write(struct.pack('<IIII',1780000000+i//10000,i%10000*100,n,n));f.write(header);f.write(body)
    return dict(frames=count,plugin_frames=active,sdus=active*sdus,correct_matches=active//8,legacy_matches=active,normal_matches=count-active,pcap_bytes=path.stat().st_size)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output',type=Path);p.add_argument('--frames',type=int,default=300000);p.add_argument('--sdus',type=int,default=4);p.add_argument('--ratio',type=int,default=2);p.add_argument('--repeat',action='store_true');a=p.parse_args()
    print(json.dumps(generate(a.output,a.frames,a.sdus,a.ratio,a.repeat),indent=2))
