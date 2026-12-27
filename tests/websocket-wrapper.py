"""A disconnected client must not leave the POSIX stdin pipe wrapper hanging."""
from pathlib import Path
from websockets.sync.client import connect
import os, socket, subprocess, sys, time
root=Path(__file__).resolve().parents[1]
if os.name!='posix':print('SKIP POSIX pipe test');sys.exit(0)
with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
proc=subprocess.Popen([sys.executable,str(root/'PacketExplorer-WebSocket-Server.py'),'-','--port',str(port)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
try:
 assert b'Listening' in proc.stderr.readline()
 for _ in range(30):
  try:ws=connect(f'ws://127.0.0.1:{port}/capture',open_timeout=1);break
  except OSError:time.sleep(.1)
 else:raise AssertionError('No server')
 raw=(root/'tests/fixtures/preview-http.pcap').read_bytes();proc.stdin.write(raw);proc.stdin.flush();received=b''
 while len(received)<len(raw):received+=ws.recv(timeout=3)
 assert received==raw
 ws.close();assert proc.wait(timeout=5)==0
 print('PASS raw stdin replay; idle pipe remains open, client disconnect terminates wrapper')
finally:
 if proc.poll() is None:proc.kill();proc.wait()
 proc.stdin.close()
