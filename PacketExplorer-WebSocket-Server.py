#!/usr/bin/env python3
"""Serve a raw PCAP/PCAPNG byte stream over WebSocket; local demo only.

Install: python -m pip install "websockets>=15,<17"
Replay: python websocket_capture_server.py capture.pcap
Live (one connection): tcpdump -i eth0 -U -w - | python websocket_capture_server.py -
The browser receives binary messages, with no custom framing.
"""
import argparse
import os
import select
import sys
import threading
import time
from pathlib import Path
from websockets.sync.server import serve
from websockets.exceptions import ConnectionClosed
from websockets.protocol import State

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', help='Capture file or - for stdin (single consumer)')
parser.add_argument('--host', default='127.0.0.1', help='Bind address; default loopback')
parser.add_argument('--port', type=int, default=8765)
parser.add_argument('--chunk', type=int, default=65536)
parser.add_argument('--pause', type=float, default=0, help='Seconds between chunks (file replay demo)')
args = parser.parse_args()
if not 1 <= args.chunk <= 1024*1024 or args.pause < 0:
    parser.error('Invalid chunk size or pause')
if args.source != '-' and not Path(args.source).is_file():
    parser.error('Capture file not found')
stdin_lock = threading.Lock()
stdin_used = False

def send_stream(ws, stream):
    read = getattr(stream, 'read1', stream.read)
    while True:
        data = read(args.chunk)
        if not data:
            break
        ws.send(data)
        if args.pause:
            time.sleep(args.pause)

def send_stdin(ws):
    # POSIX pipes: wake regularly even when tcpdump emits nothing, so a
    # disconnected client cannot leave the single-consumer server blocked.
    if os.name != 'posix':
        send_stream(ws, sys.stdin.buffer)
        return
    fd = sys.stdin.fileno()
    while ws.state is State.OPEN:
        ready, _, _ = select.select([fd], [], [], 0.25)
        if not ready:
            continue
        data = os.read(fd, args.chunk)
        if not data:
            break
        ws.send(data)
        if args.pause:
            time.sleep(args.pause)


def handler(ws):
    global stdin_used
    owns_stdin = False
    try:
        if args.source == '-':
            with stdin_lock:
                if stdin_used:
                    ws.close(1008, 'stdin source already consumed; restart server')
                    return
                stdin_used = True
                owns_stdin = True
            send_stdin(ws)
        else:
            with open(args.source, 'rb') as f:
                send_stream(ws, f)
    except ConnectionClosed:
        pass
    finally:
        if owns_stdin:
            server.shutdown()

print(f'Listening on ws://{args.host}:{args.port}/capture', file=sys.stderr, flush=True)
if args.host not in ('127.0.0.1', '::1', 'localhost'):
    print('WARNING: no authentication or TLS; use only on a trusted isolated network.', file=sys.stderr)
with serve(handler, args.host, args.port, compression=None) as server:
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
