-- Run with Lua 5.3/5.4 (or luatex --luaonly) from repository root.
local fields, protocols={},{}
function __field(k,d) fields[k]=d end
function __port() end
function __ps_protocol(k) protocols[k]=true end
dofile('shim.lua')
local p=Proto('myproto','My protocol')
local a=ProtoField.uint8('myproto.field1','Value')
local b=ProtoField.bool('myproto.ready','Ready')
p.fields={a,b}
function p.dissector(tvb,pinfo,tree)
 if tvb:len()<2 then return 0 end
 if tvb(0,1):uint()~=170 then tree:add(a,tvb(1,1));return 0 end
 local t=tree:add(p,tvb())
 if tvb(1,1):uint()==255 then return tvb:len() end
 t:add(a,tvb(1,1));t:add(b,tvb(1,1),false)
 return tvb:len()
end
DissectorTable.get('udp.port'):add(32480,p)
assert(protocols.myproto and fields['myproto.field1'])
local function decode(h) return __dispatch('udp',40000,32480,h,1,'10.0.0.1','10.0.0.2',0) end
local r=decode('aa00');assert(r.myproto==true and r['myproto.field1']==0 and r['myproto.ready']==false)
r=decode('aaff');assert(r.myproto==true and r['myproto.field1']==nil)
assert(next(decode('00'))==nil)
assert(next(decode('0001'))==nil)
print('PASS legacy Lua shim: registered name, accepted zero/false, tree-only acceptance and return-0 rejection')
local positions={}
function __ps_tree_item(text,depth,off,len,key,value,generated,hidden)
 positions[#positions+1]={text=text,depth=depth,off=off,len=len,key=key,value=value,generated=generated,hidden=hidden}
end
local s=Proto('spanproto','Spanning protocol')
local f=ProtoField.uint32('spanproto.span','Spanning field')
local g=ProtoField.uint8('spanproto.generated','Generated')
s.fields={f,g}
function s.dissector(tvb,pinfo,tree)
 if tvb:len()<10 then return 0 end
 local root=tree:add(s,tvb())
 local chunk=root:add(tvb(6,4),'Spanning chunk')
 chunk:add(f,tvb(6,4):tvb()(0,4)):append_text(' (detail)')
 root:add(g,42):set_generated()
 root:add(g,99):set_hidden()
 if tvb(0,1):uint()~=170 then pinfo.cols.protocol='rejected';return 0 end
 return tvb:len()
end
DissectorTable.get('udp.port'):add(32481,s)
local function span(h,detail)positions={};return __dispatch('udp',40000,32481,h,2,'a','b',0,'datagram',detail)end
local v=span('aa000000000011223344',true)
assert(v['spanproto.span']==0x11223344 and v.spanproto)
assert(#positions==5 and positions[1].depth==0 and positions[2].depth==1 and positions[3].depth==2)
assert(positions[3].off==6 and positions[3].len==4 and positions[3].key=='spanproto.span' and positions[3].value==0x11223344)
assert(positions[3].text=='Spanning field (detail)' and positions[4].generated and positions[4].off==-1 and positions[5].hidden)
assert(next(span('00000000000011223344',true))==nil and #positions==0)
assert(span('aa000000000011223344',false)['spanproto.span']==0x11223344 and #positions==0)
print('PASS legacy structured detail: nested tree, original Tvb offset through sub-Tvb, generated/hidden, rejection and details-only callbacks')
