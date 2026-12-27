"""Deterministic independent wire fixture, no third-party packages."""
import ipaddress
import json
import struct
from pathlib import Path

OUT = Path(__file__).parent / "fixtures"
OUT.mkdir(exist_ok=True)
frames = []
eth = bytes.fromhex("020000000002020000000001")

def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack("!%dH" % (len(data)//2), data))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return ~s & 65535

src4, dst4 = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
src6 = ipaddress.IPv6Address("2001:db8::1").packed
dst6 = ipaddress.IPv6Address("2001:db8::2").packed

def ipv4(payload, proto, ident=1, off=0, more=False):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(payload), ident,
                    off//8 | (0x2000 if more else 0), 64, proto, 0, src4, dst4)
    h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
    frames.append(eth + b"\x08\x00" + h + payload)
    return len(frames)

def tcp(port, seq, data=b"", flags=0x18):
    h = struct.pack("!HHIIBBHHH", port, 32080, seq & 0xffffffff, 0, 0x50, flags, 4096, 0, 0)
    pseudo = src4+dst4+struct.pack("!BBH", 0, 6, len(h)+len(data))
    h = h[:16]+struct.pack("!H", checksum(pseudo+h+data))+h[18:]
    return ipv4(h+data, 6, len(frames)+1)

payload = bytes(range(24))
start = 0xfffffff8
tcp(40000, start-1, flags=2)
late = tcp(40000, start+12, payload[12:])
first = tcp(40000, start, payload[:7])
partial = tcp(40000, start+5, payload[5:15])
tcp(40000, start, payload[:7])
tcp(40001, 100, flags=2)
gapfirst = tcp(40001, 101, b"ABCDEFGH")
tcp(40001, 110, b"IJKLMNOP")
tcp(40002, 200, flags=2)
tcp(40002, 201, b"ABCDEFGH")
tcp(40002, 201, b"ABCXEFGH")

def fragment(version, ident, off, data, more):
    if version == 4:
        return ipv4(data, 17, ident, off, more)
    fh = struct.pack("!BBHI", 17, 0, off | int(more), ident)
    h = struct.pack("!IHBB16s16s", 6<<28, len(fh)+len(data), 44, 64, src6, dst6)
    frames.append(eth+b"\x86\xdd"+h+fh+data)
    return len(frames)

ip_cases = []
for version in (4, 6):
    body = bytes(range(32))
    udp = struct.pack("!HHHH", 40100, 32081, 8+len(body), 0)+body
    pseudo = (src4+dst4+struct.pack("!BBH",0,17,len(udp)) if version==4
              else src6+dst6+struct.pack("!I3xB",len(udp),17))
    udp = udp[:6]+struct.pack("!H",checksum(pseudo+udp) or 65535)+udp[8:]
    for ident, status, chunks in [
        (101, "Complete", [(24,40,False),(0,16,True),(16,24,True)]),
        (102, "Incomplete", [(0,16,True),(24,40,False)]),
        (103, "Complete" if version==4 else "IPv6 overlap", [(0,16,True),(8,24,True),(24,40,False)]),
        (104, "Conflicting overlap", [(0,16,True),(8,24,True),(24,40,False)]),
        (105, "Invalid", [(0,15,True)]),
    ]:
        ids = []
        for off,end,more in chunks:
            data = udp[off:end]
            if ident == 104 and off == 8: data = bytes([data[0]^255])+data[1:]
            ids.append(fragment(version, ident, off, data, more))
        ip_cases.append(dict(version=version, ident=ident, status=status, frames=ids, hex=udp.hex(),
                             missing=8 if ident==102 else 0, overlap=8 if ident in (103,104) else 0))
    if version==6: atomic=fragment(6,106,0,udp,False)

pcap=bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
for i,f in enumerate(frames):
    pcap+=struct.pack("<IIII",1700000000,i*1000,len(f),len(f))+f
(OUT/"reassembly-rc111.pcap").write_bytes(pcap)
(OUT/"reassembly-rc111.json").write_text(json.dumps(dict(
    frames=len(frames), tcp=dict(hex=payload.hex(), first=first, partial=partial, late=late, gapfirst=gapfirst),
    ip=ip_cases, atomic=atomic),indent=2)+"\n")
