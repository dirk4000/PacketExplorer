"""Deterministic TCP/UA replay plus native DNS transaction controls.

The UA fixture begins midstream without OPN. Its candidate service bodies
must never be treated as verified transactions with default settings.
"""
from pathlib import Path
import struct
ROOT = Path(__file__).resolve().parents[1]

def checksum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data)//2), data))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return ~s & 65535

def record(frame, i, late=False):
    sec = 1700000000 + i // 1000 + (2 if late else 0)
    return struct.pack('<IIII', sec, i % 1000 * 1000, len(frame), len(frame)) + frame

def tcp_frame(frame, port, conflict=False):
    f = bytearray(frame)
    struct.pack_into('!H', f, 34, port)
    if conflict:
        f[54] ^= 0x40
    f[50:52] = b'\0\0'
    tcp = f[34:]
    pseudo = bytes(f[26:34]) + struct.pack('!BBH', 0, 6, len(tcp))
    struct.pack_into('!H', f, 50, checksum(pseudo + tcp))
    return f

def dns_frame(port, xid, response=False):
    # A query and a valid negative/empty-answer response with the same question.
    client, server = bytes([10, 5, 0, 1]), bytes([10, 5, 0, 2])
    src, dst = (server, client) if response else (client, server)
    sp, dp = (53, port) if response else (port, 53)
    dns = struct.pack('!6H', xid, 0x8180 if response else 0x0100, 1, 0, 0, 0)
    dns += b'\x04test\x07example\x00' + struct.pack('!HH', 1, 1)
    udp = struct.pack('!4H', sp, dp, 8 + len(dns), 0) + dns
    ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(udp), xid, 0, 64, 17, 0, src, dst))
    struct.pack_into('!H', ip, 10, checksum(ip))
    eth = bytes.fromhex('0200000000020200000000010800')
    return eth + ip + udp

def build(flows=64):
    assert 2 <= flows <= 256
    raw = (ROOT/'tests/fixtures/rc105/opcua-sdus.pcap').read_bytes()
    frames, at = [], 24
    while at < len(raw):
        n = struct.unpack_from('<I', raw, at+8)[0]
        frames.append(raw[at+16:at+16+n])
        at += 16+n
    assert len(frames) == 4
    initial = bytearray(raw[:24])
    for i in range(flows):
        for j, f in enumerate(frames):
            initial += record(tcp_frame(f, 40000+i), i*5+j)
        initial += record(dns_frame(41000+i, 100+i), i*5+4)
    # A duplicate TCP segment and a late DNS answer in the same live update.
    # Late response remains eligible for matching even after its timeout.
    duplicate = record(tcp_frame(frames[0], 40000), flows*5)
    duplicate += record(dns_frame(41000, 100, True), flows*5+1, late=True)
    conflict = record(tcp_frame(frames[0], 40000, True), flows*5+2, late=True)
    return bytes(initial), duplicate, conflict

if __name__ == '__main__':
    dest = ROOT/'tests/fixtures/rc126'
    dest.mkdir(exist_ok=True)
    initial, duplicate, conflict = build(64)
    for name, raw in [('initial', initial), ('duplicate', initial+duplicate), ('conflict', initial+duplicate+conflict)]:
        (dest/(name+'.pcap')).write_bytes(raw)
