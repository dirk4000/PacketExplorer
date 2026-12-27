"""Run the exact embedded compatibility layer with native Lua 5.4 (not Wasmoon)."""
from pathlib import Path
import ctypes as C, ctypes.util, json, re
root=Path(__file__).resolve().parents[1]
s=(root/'index.html').read_text(encoding='utf-8'); shim=json.loads(re.search(r'await lua\.doString\(("(?:[^"\\]|\\.)*")\);(?:stage=[^;]+;)?const project=m\.debugEntries\?\?m\.projectEntries',s).group(1))
lib=C.CDLL(ctypes.util.find_library('lua5.4') or 'liblua5.4.so.0');P=C.c_void_p
for name,args,ret in [('luaL_newstate',[],P),('luaL_openlibs',[P],None),('luaL_loadstring',[P,C.c_char_p],C.c_int),('lua_pcallk',[P,C.c_int,C.c_int,C.c_int,C.c_longlong,P],C.c_int),('lua_tolstring',[P,C.c_int,P],C.c_char_p),('lua_close',[P],None)]:
 f=getattr(lib,name);f.argtypes=args;f.restype=ret
L=lib.luaL_newstate();lib.luaL_openlibs(L)
def run(s):
 if lib.luaL_loadstring(L,s.encode()) or lib.lua_pcallk(L,0,0,0,0,None):raise AssertionError(lib.lua_tolstring(L,-1,None).decode())
try:
 run('fields={}; ports={}; function __field(k,v) fields[k]=v end; function __port(p,n) ports[p..n]=true end')
 run(shim);run((root/'examples/plugins/telemetry.lua').read_text(encoding='utf-8'))
 run('''
 local r=__dispatch('udp',1,32000,'0101002a00002041',7,'a','b',1.25,'packet')
 assert(r['psdemo.seq']==42 and r['psdemo.ready']==true and r['psdemo.value']==10 and r.protocol=='TELEMETRY' and r.info=='Telemetry sequence 42')
 assert(__dispatch('udp',32000,1,'00')['psdemo.short']=='Expected at least 8 bytes')
 assert(next(__dispatch('udp',123,456,'00'))==nil)
 local a=ByteArray.new('FF:00:12');assert(a:len()==3 and a:tohex(true,':')=='ff:00:12' and a:get_index(2)==18);a:set_index(1,255);assert(a:subset(0,2):tohex()=='FFFF');assert(a:tvb()(0,2):int()==-1);assert(a:tvb()(0,1):bitfield(0,4)==15)
 assert(not pcall(function()a:tvb()(2,2)end)); assert(tostring(ByteArray.new('FFFFFFFFFFFFFFFF'):tvb()():uint64())=='18446744073709551615')
 assert(tostring(ByteArray.new('0000000000000080'):tvb()():le_int64())=='-9223372036854775808')
 local outer=Proto('outer','Outer');local inner=Proto('inner','Inner');local x=ProtoField.uint64('inner.wide','Wide');local y=ProtoField.uint8('outer.mask','Mask',base.HEX,nil,0x70);local z=ProtoField.string('inner.stage','Stage');outer.prefs.flag=Pref.bool('Flag',false,'test');assert(outer.prefs.flag==false)
 function inner.dissector(b,i,t)t:add(x,b());t:add(z,i.packetscope_stage);assert(i.number==99 and i.src==Address.ip('192.0.2.1') and tostring(i.src)=='192.0.2.1')end
 local dt=DissectorTable.new('outer.kind');dt:add(1,inner)
 function outer.dissector(b,i,t)t:add(y,b(0,1));dt:try(1,b(1):tvb(),i,t);Dissector.get('inner'):call(b(1):tvb(),i,t)end
 DissectorTable.get('tcp.port'):add(555,outer)
 local q=__dispatch('tcp',1,555,'70FFFFFFFFFFFFFFFF',99,'192.0.2.1','192.0.2.2',0,'pdu');assert(q['outer.mask']==7 and q['inner.wide']=='18446744073709551615' and q['inner.stage']=='pdu')
 register_field('old.value','Legacy');register_dissector('udp',12,function(bytes,sp,dp)return {['old.value']=bytes:byte()}end);assert(__dispatch('udp',12,9,'ab')['old.value']==171)
 assert(fields['psdemo.seq'] and ports['udp32000'] and ports['tcp555']);print('Lua 5.4: telemetry, bounds, endian, masks, lossless uint64, nested call, preferences, experts, legacy PASS')
 ''')
 run((root/'examples/classic-scope/classic-scope.lua').read_text(encoding='utf-8'))
 run("""
 assert(next(__dispatch('tcp',42000,32455,'a5'))==nil)
 assert(next(__dispatch('tcp',42000,32455,'001100220033'))==nil)
 local r=__dispatch('tcp',42000,32455,'a51100220033',6,'a','b',0,'packet')
 assert(r['classic_scope.magic']==0xa511 and r['classic_scope.first']==0x22 and r['classic_scope.last']==0x33)
 assert(r['classic_scope.captured']==7 and r['classic_scope.current']==99)
 print('Lua 5.4: classic TCP, TVB and TreeItem aliases, shadowing, captured local binding and return-0 rejection PASS')
 """)
 run((root/'examples/readable-loop/readable-loop.lua').read_text(encoding='utf-8'))
 run("""
 for _,count in ipairs({0,1,2,4,8,12}) do
   for _,length in ipairs({2,32,44,55,56,128}) do
     local data=string.format('%04x',count)..string.rep('00',length-2)
     local r=__dispatch('udp',42000,32455,data)
     local expected=32+12*math.min(count,math.max(0,math.floor((length-32)/12)))
     assert(r['readable_loop.offset']==expected)
   end
 end
 print('Lua 5.4: 36 screenshot-loop payloads, chunk bounds and break semantics PASS')
 """)
 run((root/'examples/tvb-bytes/tvb-bytes.lua').read_text(encoding='utf-8'))
 run("""
 local r=__dispatch('udp',42000,32456,'00abff12')
 assert(r.protocol=='TVBHEX' and r['tvbhex.all']=='00ABFF12' and r['tvbhex.alias']=='00ABFF12')
 assert(r['tvbhex.slice']=='ABx%FF' and r['tvbhex.lower']=='ab:ff' and r['tvbhex.text']=='ABFF')
 assert(r['tvbhex.name']=='TVBHEX' and r['tvbhex.description']=='TVB hex example' and r['tvbhex.length']==4)
 assert(r['tvbhex.raw']==string.char(171,255))
 local p=Proto('meta_test','Metadata test');assert(p.name=='META_TEST' and p.description=='Metadata test')
 assert(not pcall(function()p.name='other'end))
 local tvb=ByteArray.new('00 AB FF 12'):tvb()
 assert(tvb:bytes(nil,nil):tohex()=='00ABFF12' and tvb:bytes(1,-1):toHex(true,'x%')=='abx%ffx%12')
 assert(tvb(0,0):bytes():tohex()=='')
 assert(not pcall(function()tvb:bytes(10,1)end))
 print('Lua 5.4: TVB bytes, native tohex + alias, slices, literal separators, Proto name and description PASS')
 """)
 # Re-run the exact shim with the three host hooks present, using native Lua functions as the bridge.
 run("""
 saved_print=print; printed={}; print_enabled=true; dropped=0
 function __ps_print_enabled()return print_enabled end
 function __ps_print_drop()if print_enabled then dropped=dropped+1 end end
 function __ps_print(s)printed[#printed+1]=s end
 """)
 run(shim)
 run((root/'examples/debug-print/debug-print.lua').read_text(encoding='utf-8'))
 run("""
 assert(printed[1]=='Registered\tDEBUG_PRINT')
 local r=__dispatch('udp',42000,32457,'ab12',7,'a','b',0,'packet')
 assert(printed[2]=='Frame\t7\tLength\t2' and printed[3]=='offset=0xAB12')
 assert(r['debug_print.offset']==0xab12)
 __dispatch('udp',42000,32457,'01',8,'a','b',0,'packet')
 assert(printed[5]=='Not enough bytes')
 print(nil,true,false,42)
 assert(printed[6]=='nil\ttrue\tfalse\t42')
 print_enabled=false;print('ignored');assert(#printed==6 and dropped==0)
 saved_print('Lua 5.4 actual shim print hook: initialization, selected frame, format, early return, nil/boolean and disabled state PASS')
 """)
finally:lib.lua_close(L)
