"""Cross-check RC46 JS results with real Lua 5.4 and PacketExplorer's embedded compatibility shim."""
from pathlib import Path
import ctypes as C, ctypes.util, json, re, struct
root=Path(__file__).resolve().parents[1]
html=(root/'index.html').read_text(encoding='utf-8')
shim=json.loads(re.search(r'await lua\.doString\(("(?:[^"\\]|\\.)*")\);(?:stage=[^;]+;)?const project=m\.debugEntries\?\?m\.projectEntries',html).group(1))
lib=C.CDLL(ctypes.util.find_library('lua5.4') or 'liblua5.4.so.0');P=C.c_void_p
for name,args,ret in [('luaL_newstate',[],P),('luaL_openlibs',[P],None),('luaL_loadstring',[P,C.c_char_p],C.c_int),('lua_pcallk',[P,C.c_int,C.c_int,C.c_int,C.c_longlong,P],C.c_int),('lua_tolstring',[P,C.c_int,P],C.c_char_p),('lua_close',[P],None)]:
 f=getattr(lib,name);f.argtypes=args;f.restype=ret
L=lib.luaL_newstate();lib.luaL_openlibs(L)
def run(s):
 if lib.luaL_loadstring(L,s.encode()) or lib.lua_pcallk(L,0,0,0,0,None):raise AssertionError(lib.lua_tolstring(L,-1,None).decode())
def literal(v):
 if isinstance(v,str):return '"'+''.join('\\%03d'%ord(c) for c in v)+'"'
 if isinstance(v,list):return literal(v[-1])
 return str(v)
try:
 run('function __field(k,v) end; function __port(p,n) end')
 run(shim);run((root/'examples/integration/syslog-text.lua').read_text(encoding='utf-8'))
 pcap=(root/'examples/integration/syslog-text.pcap').read_bytes()
 rows=json.loads((root/'tests/results/rc46-syslog-text.json').read_text(encoding='utf-8'))['pcap']
 pos=24
 for i,expected in enumerate(rows):
  size=struct.unpack_from('<I',pcap,pos+8)[0];frame=pcap[pos+16:pos+16+size];sp,dp=struct.unpack_from('!HH',frame,34)
  entries=','.join('['+literal(k)+']='+literal(v) for k,v in expected.items())
  run('local actual=__dispatch("udp",%d,%d,"%s",%d,"a","b",0,"packet"); local expected={%s}; for k,v in pairs(expected) do assert(actual[k]==v,"frame %d "..k) end; for k,v in pairs(actual) do assert(expected[k]==v,"unexpected frame %d "..k) end'%(sp,dp,frame[42:].hex(),i+1,entries,i+1,i+1))
  pos+=16+size
 assert pos==len(pcap)
 print('PASS native Lua 5.4 + compatibility shim: 8 PCAP packets agreed with generated JavaScript (last-value indexing)')
finally:lib.lua_close(L)
