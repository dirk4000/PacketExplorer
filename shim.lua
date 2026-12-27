-- PacketExplorer Lua subset; only registered transport payloads, not Wireshark's full runtime.
local callbacks={udp={},tcp={}};local framedTcp={};local activeInfo=nil
DESEGMENT_ONE_MORE_SEGMENT=0x0fffffff;DESEGMENT_UNTIL_FIN=0x0ffffffe
local protos, tables, protoNames={},{},{}
local function checkint(n) assert(math.type(n)=='integer','integer required'); return n end
local function unhex(s) s=s:gsub('[%s:]',''); assert(#s%2==0 and not s:find('[^%x]'),'invalid hex'); return (s:gsub('..',function(x)return string.char(tonumber(x,16))end)) end
local function hex(s) return (s:gsub('.',function(x)return string.format('%02x',x:byte())end)) end
local function slice(s,o,n) o=checkint(o or 0); n=checkint(n or (#s-o)); if n==-1 then n=#s-o end; assert(o>=0 and n>=0 and o<=#s and n<=#s-o,'Tvb bounds'); return s:sub(o+1,o+n) end
local wideMT={__ps_wide64=true};wideMT.__index=wideMT
local function isWide(v)return getmetatable(v)==wideMT end
local function wide(v,unsigned)return setmetatable({_bits=v,_unsigned=unsigned},wideMT)end
local function rawWide(v)
 if isWide(v) then return v._bits end
 assert(type(v)=='number' and math.tointeger(v) and (math.type(v)=='integer' or math.abs(v)<=9007199254740991),'64-bit operand requires exact integer or Int64/UInt64')
 return math.tointeger(v)
end
local function parseWide(v,u)
 assert(#v<=21 and v:match('^%-?%d+$'),'Invalid 64-bit decimal')
 local neg=v:sub(1,1)=='-';local d=neg and v:sub(2) or v;d=d:gsub('^0+','');if d=='' then d='0'end
 local max=neg and '9223372036854775808' or u and '18446744073709551615' or '9223372036854775807'
 assert(#d<#max or #d==#max and d<=max,'64-bit decimal out of range')
 local x=0;for i=1,#d do x=x*10+tonumber(d:sub(i,i)) end;return neg and -x or x
end
local function newWide(u,v,hi,...)
 assert(select('#',...)==0,'64-bit constructor argument count');if v==nil then v=0 end
 if hi~=nil then local lo=math.tointeger(v);hi=math.tointeger(hi);assert(lo and hi and lo>=0 and lo<=0xffffffff and hi>=-0x80000000 and hi<=0xffffffff,'64-bit high/low word out of range');return wide(lo|(hi<<32),u) end
 return wide(type(v)=='string' and parseWide(v,u) or rawWide(v),u)
end
wideMT.__tostring=function(a)return a._unsigned and string.format('%u',a._bits) or tostring(a._bits)end
function wideMT:tonumber()return tonumber(tostring(self))+0.0 end
function wideMT:higher()local h=self._bits>>32;return self._unsigned and h or (h>=0x80000000 and h-0x100000000 or h)end
function wideMT:lower()return self._bits&0xffffffff end
function wideMT:tohex(n)n=n or 16;assert(math.tointeger(n) and n~=0 and math.abs(n)<=16,'64-bit hex width must be 1..16');local s=string.format('%016x',self._bits):sub(-math.abs(n));return n<0 and s:upper() or s end
local function endian(v)assert(v==nil or type(v)=='boolean','64-bit endian must be boolean');return v==false and '>' or '<'end
function wideMT:encode(le)return string.pack(endian(le)..'i8',self._bits)end
function wideMT:bswap()return wide((string.unpack('>i8',self:encode(true))),self._unsigned)end
function wideMT:bnot()return wide(~self._bits,self._unsigned)end
for _,k in ipairs({'band','bor','bxor'})do wideMT[k]=function(o,...)local x=o._bits;for i=1,select('#',...) do local b=rawWide(select(i,...));if k=='band' then x=x&b elseif k=='bor' then x=x|b else x=x~b end end;return wide(x,o._unsigned)end end
local function shift(o,k,n)
 assert(type(n)=='number' and math.tointeger(n) and n>=0 and n<=63,'64-bit shift count must be 0..63');n=math.tointeger(n)
 local x=o._bits;local z
 if k=='lshift' then z=x<<n elseif k=='rshift' then z=x>>n elseif k=='arshift' then z=x>>n;if x<0 and n>0 then z=z|(-1<<(64-n))end
 elseif k=='rol' then z=(x<<n)|(x>>(64-n))else z=(x>>n)|(x<<(64-n))end
 return wide(z,o._unsigned)
end
for _,k in ipairs({'lshift','rshift','arshift','rol','ror'})do wideMT[k]=function(o,n)return shift(o,k,n)end end
local function argsWide(a,b,mixed)
 local w=isWide(a) and a or b;assert(isWide(w),'64-bit operand required')
 assert(mixed or not (isWide(a) and isWide(b)) or a._unsigned==b._unsigned,'Mixed Int64/UInt64 requires explicit conversion')
 return rawWide(a),rawWide(b),w._unsigned
end
local function udiv(a,b)
 assert(b~=0,'64-bit division by zero');if a>=0 and b>0 then return a//b,a%b end
 if math.ult(a,b) then return 0,a end
 local q,r=0,0
 for i=63,0,-1 do local carry=r<0;r=(r<<1)|((a>>i)&1);if carry or not math.ult(r,b) then r=r-b;q=q|(1<<i)end end
 return q,r
end
local function sdiv(a,b)
 assert(b~=0,'64-bit division by zero')
 local q,r=a//b,a%b;if r~=0 and (a<0)~=(b<0) then q=q+1;r=r-b end;return q,r
end
wideMT.__unm=function(a)return wide(a._unsigned and a._bits or -a._bits,a._unsigned)end
wideMT.__bnot=wideMT.bnot
wideMT.__eq=function(a,b)return isWide(a) and isWide(b) and a._unsigned==b._unsigned and a._bits==b._bits end
wideMT.__lt=function(a,b)local x,y,u=argsWide(a,b);return u and math.ult(x,y) or not u and x<y end
wideMT.__le=function(a,b)local x,y,u=argsWide(a,b);return x==y or (u and math.ult(x,y) or not u and x<y)end
for _,k in ipairs({'add','sub','mul','div','idiv','mod','band','bor','bxor'})do
 wideMT['__'..k]=function(a,b)local x,y,u=argsWide(a,b,k=='band' or k=='bor' or k=='bxor');local z
  if k=='add' then z=x+y elseif k=='sub' then z=x-y elseif k=='mul' then z=x*y
  elseif k=='band' then z=x&y elseif k=='bor' then z=x|y elseif k=='bxor' then z=x~y
  else local q,r;if u then q,r=udiv(x,y)else q,r=sdiv(x,y)end;if k=='mod' then z=r elseif k=='idiv' and not u and r~=0 and (x<0)~=(y<0) then z=q-1 else z=q end end
  return wide(z,u)
 end
end
wideMT.__pow=function(a,b)
 local x,y,u=argsWide(a,b);if not u and y<0 then assert(x~=0,'64-bit zero to negative power');return wide(x==1 and 1 or x==-1 and (y&1~=0 and -1 or 1) or 0,u)end
 local r=1;while y~=0 do if y&1~=0 then r=r*x end;x=x*x;y=y>>1 end;return wide(r,u)
end
wideMT.__shl=function(a,b)assert(isWide(a),'64-bit shift requires left operand');return shift(a,'lshift',b)end
wideMT.__shr=function(a,b)assert(isWide(a),'64-bit shift requires left operand');return shift(a,'rshift',b)end
local function wideClass(u)
 local c={}
 c.new=function(...)return newWide(u,...)end
 c.min=function()return wide(u and 0 or math.mininteger,u)end
 c.max=function()return wide(u and -1 or math.maxinteger,u)end
 c.fromhex=function(h)assert(type(h)=='string' and #h>=1 and #h<=16 and h:match('^%x+$'),'Invalid 64-bit hex');return wide(tonumber(h,16),u)end
 c.decode=function(s,le)if type(s)~='string' or #s~=8 then return nil end;return wide((string.unpack(endian(le)..'i8',s)),u)end
 return setmetatable(c,{__call=function(_,...)return newWide(u,...)end})
end
UInt64=wideClass(true);Int64=wideClass(false)
local nsMT={__ps_nstime=true}
local function isNS(v)return getmetatable(v)==nsMT end
local function nsInt(v) assert(type(v)=='number' and math.tointeger(v) and v>=-9007199254740991 and v<=9007199254740991,'NSTime requires exact integer');return math.tointeger(v)end
local function norm(s,n)
 s=s+n//1000000000;n=n%1000000000
 if s<0 and n>0 then s=s+1;n=n-1000000000 end
 assert(s>=-9007199254740991 and s<=9007199254740991,'NSTime seconds exceed exact range')
 return s,n
end
local function ns(s,n,...) assert(select('#',...)==0,'NSTime argument count');s,n=norm(nsInt(s==nil and 0 or s),nsInt(n==nil and 0 or n));return setmetatable({_secs=s,_nsecs=n},nsMT)end
nsMT.__index=function(t,k) if k=='secs' then return t._secs elseif k=='nsecs' then return t._nsecs elseif k=='tonumber' then return function(a)return a.secs+a.nsecs/1000000000 end end end
nsMT.__newindex=function(t,k,v) assert(k=='secs' or k=='nsecs','Unsupported NSTime property');local s,n=norm(k=='secs' and nsInt(v) or t.secs,k=='nsecs' and nsInt(v) or t.nsecs);rawset(t,'_secs',s);rawset(t,'_nsecs',n)end
nsMT.__tostring=function(t)return (t.secs<0 or t.nsecs<0) and string.format('-%d.%09d',math.abs(t.secs),math.abs(t.nsecs)) or string.format('%d.%09d',t.secs,t.nsecs)end
nsMT.__add=function(a,b)assert(isNS(a) and isNS(b),'NSTime requires two time operands');local s,n=norm(a.secs+b.secs,a.nsecs+b.nsecs);return ns(s,n)end
nsMT.__sub=function(a,b)assert(isNS(a) and isNS(b),'NSTime requires two time operands');local s,n=norm(a.secs-b.secs,a.nsecs-b.nsecs);return ns(s,n)end
nsMT.__unm=function(a)return ns(-a.secs,-a.nsecs)end
nsMT.__eq=function(a,b)return isNS(a) and isNS(b) and a.secs==b.secs and a.nsecs==b.nsecs end
nsMT.__lt=function(a,b)assert(isNS(a) and isNS(b),'NSTime requires two time operands');return a.secs<b.secs or a.secs==b.secs and a.nsecs<b.nsecs end
nsMT.__le=function(a,b)return a==b or a<b end
NSTime=setmetatable({new=ns},{__call=function(_,...)return ns(...)end})
local rangeMT, tvbMT, baMT={},{},{}; rangeMT.__index=rangeMT; tvbMT.__index=tvbMT; baMT.__index=baMT
local function range(s,offset,source,parent,at)return setmetatable({data=s,physicalOffset=offset,source=source,parent=parent or s,at=at or 0},rangeMT)end
local function tvb(s,offset,source)return setmetatable({data=s,physicalOffset=offset,source=source,parent=s,at=0},tvbMT)end
local function ba(s)return setmetatable({data=s},baMT)end
for _,mt in ipairs({rangeMT,tvbMT,baMT}) do
 function mt:len()return #self.data end
 function mt:raw(o,n)return slice(self.data,o,n)end
 mt.__len=mt.len
end
function tvbMT:range(o,n)return range(slice(self.data,o,n),self.source and (self.physicalOffset+(o or 0)) or nil,self.source,self.parent,self.at+(o or 0))end
tvbMT.__call=tvbMT.range
rangeMT.range=tvbMT.range;rangeMT.__call=rangeMT.range
function rangeMT:offset()return self.at end
function rangeMT:tvb()return tvb(self.data,self.physicalOffset,self.source)end
function rangeMT:bytes(...)assert(select('#',...)==0,'Unsupported TvbRange bytes encoding');return ba(self.data)end
for _,mt in ipairs({rangeMT,tvbMT}) do
 function mt:reported_len()return #self.data end
 function mt:captured_len()return #self.data end
 function mt:reported_length_remaining(o)o=checkint(o or 0);assert(o>=0 and o<=#self.data,'Tvb bounds');return #self.data-o end
end
function tvbMT:bytes(o,n)return ba(slice(self.data,o,n))end
function rangeMT:string()return self.data end
function rangeMT:stringz()return self.data:match('^[^%z]*')end
local function integer(s,le,signed,large)
 assert(#s>=1 and #s<=(large and 8 or 4),'invalid integer width')
 local v=string.unpack((le and '<' or '>')..(signed and 'i' or 'I')..#s,s)
 return large and wide(v,not signed) or v
end
for _,le in ipairs({false,true})do
 local pre=le and 'le_' or ''
 rangeMT[pre..'uint']=function(a)return integer(a.data,le,false,false)end
 rangeMT[pre..'int']=function(a)return integer(a.data,le,true,false)end
 rangeMT[pre..'uint64']=function(a)return integer(a.data,le,false,true)end
 rangeMT[pre..'int64']=function(a)return integer(a.data,le,true,true)end
 rangeMT[pre..'float']=function(a)assert(#a.data==4 or #a.data==8,'float width');return (string.unpack((le and '<' or '>')..(#a.data==4 and 'f' or 'd'),a.data))end
end
local function wireTime(r,le)
 assert(#r.data==4 or #r.data==8,'NSTime width must be 4 or 8')
 local s=string.unpack((le and '<' or '>')..'I4',r.data);local n=#r.data==8 and string.unpack((le and '<' or '>')..'I4',r.data,5) or 0
 assert(n<1000000000,'NSTime nanoseconds out of range');return ns(s,n)
end
ENC_BIG_ENDIAN=0;ENC_LITTLE_ENDIAN=0x80000000;ENC_ASCII=0;ENC_NA=0;ENC_UTF_8=2;ENC_STR_HEX=0x02000000;ENC_SEP_NONE=0x10000;ENC_SEP_COLON=0x20000;ENC_SEP_DASH=0x40000;ENC_SEP_DOT=0x80000;ENC_SEP_SPACE=0x100000
function rangeMT:nstime(enc)assert(enc==nil or enc==0 or enc==0x80000000,'Unsupported NSTime encoding');return wireTime(self,enc==0x80000000),#self.data end
function rangeMT:le_nstime()return wireTime(self,true)end
function rangeMT:bitfield(pos,len) pos=checkint(pos);len=checkint(len or 1);assert(pos>=0 and len>=1 and len<=32 and pos+len<=#self.data*8,'bitfield bounds');local v=0;for i=pos,pos+len-1 do v=(v<<1)|((self.data:byte(i//8+1)>>(7-i%8))&1)end;return v end
local addrMT={__ps_address=true}
local function isAddr(v)return getmetatable(v)==addrMT end
local function addr(kind,raw)
 local t=kind=='ether' and 1 or kind=='ipv4' and 2 or kind=='ipv6' and 3 or 0
 assert(#raw==({[0]=0,6,4,16})[t],'Address width')
 local text=''
 if t==2 then text=table.concat({raw:byte(1,4)},'.') elseif t==1 then text=raw:gsub('.',function(c)return string.format('%02x:',c:byte())end):sub(1,-2)
 elseif t==3 then
  local w={};for i=1,16,2 do w[#w+1]=string.unpack('>I2',raw,i) end
  local best,len,i=0,1,1
  while i<=8 do if w[i]~=0 then i=i+1 else local j=i;while j<=8 and w[j]==0 do j=j+1 end;if j-i>len then best,len=i,j-i end;i=j end end
  for k=1,8 do w[k]=string.format('%x',w[k]) end
  text=best==0 and table.concat(w,':') or table.concat(w,':',1,best-1)..'::'..table.concat(w,':',best+len,8)
 end
 return setmetatable({_kind=kind,_raw=raw,_text=text,_type=t},addrMT)
end
addrMT.__index=function(a,k) if k=='type' then return a._type elseif k=='type_name' then return ({[0]='AT_NONE','AT_ETHER','AT_IPv4','AT_IPv6'})[a._type] elseif k=='length' then return #a._raw end end
addrMT.__newindex=function()error('Address properties are read-only')end
addrMT.__tostring=function(a)return a._text end
addrMT.__eq=function(a,b)return isAddr(a) and isAddr(b) and a._type==b._type and a._raw==b._raw end
addrMT.__lt=function(a,b)assert(isAddr(a) and isAddr(b),'Address comparison requires two addresses');return a._type<b._type or a._type==b._type and a._raw<b._raw end
addrMT.__le=function(a,b)return a==b or a<b end
local function ipv4raw(s)
 assert(type(s)=='string','Invalid IPv4 literal')
 local a,b,c,d=s:match('^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$')
 assert(a and tonumber(a)<=255 and tonumber(b)<=255 and tonumber(c)<=255 and tonumber(d)<=255,'Invalid IPv4 literal')
 return string.char(tonumber(a),tonumber(b),tonumber(c),tonumber(d))
end
local function ip6raw(s)
 assert(type(s)=='string' and #s<=64,'Invalid IPv6 literal')
 if s:find('.',1,true) then local prefix,tail=s:match('^(.*:)([^:]+)$');assert(prefix,'Invalid IPv6 literal');local a,b,c,d=ipv4raw(tail):byte(1,4);s=prefix..string.format('%x:%x',a*256+b,c*256+d) end
 local pos=s:find('::',1,true)
 local function parts(x)
  local out={};if #x==0 then return out end
  assert(x:sub(1,1)~=':' and x:sub(-1)~=':' and not x:find('::',1,true),'Invalid IPv6 literal')
  for v in x:gmatch('[^:]+') do assert(#v<=4 and v:match('^%x+$'),'Invalid IPv6 literal');out[#out+1]=string.pack('>I2',tonumber(v,16)) end
  return out
 end
 local a=parts(pos and s:sub(1,pos-1) or s);local b=pos and parts(s:sub(pos+2)) or {}
 if pos then assert(#a+#b<8,'Invalid IPv6 literal');return table.concat(a)..string.rep(string.char(0),2*(8-#a-#b))..table.concat(b) end
 assert(#a==8,'Invalid IPv6 literal');return table.concat(a)
end
local function etherraw(s)
 assert(type(s)=='string' and #s==17 and s:match('^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$'),'Invalid Ethernet literal');return unhex(s)
end
Address={ip=function(s)return addr('ipv4',ipv4raw(s))end,ipv6=function(s)return addr('ipv6',ip6raw(s))end,ether=function(s)return addr('ether',etherraw(s))end}
local function inputAddr(value,kind)
 if type(value)~='string' or value=='' then return addr('none','') end
 local f=kind=='ether' and Address.ether or kind=='ipv4' and Address.ip or kind=='ipv6' and Address.ipv6 or (value:find(':',1,true) and Address.ipv6 or Address.ip)
 local ok,v=pcall(f,value);return ok and v or addr('none','')
end
local function typedFieldAddress(name,v)
 local k,part=name:match('^(%w+)%.(%a+)$')
 if type(v)=='string' and (part=='src' or part=='dst' or part=='addr') and (k=='ip' or k=='ipv6' or k=='eth') then return inputAddr(v,k=='ip' and 'ipv4' or k=='eth' and 'ether' or 'ipv6') end
 return v
end
function rangeMT:ipv4()return addr('ipv4',self.data)end
function rangeMT:le_ipv4()return addr('ipv4',self.data:reverse())end
function rangeMT:ipv6()return addr('ipv6',self.data)end
function rangeMT:ether()return addr('ether',self.data)end
ByteArray={new=function(s,raw)return ba(raw and s or unhex(s or ''))end}
setmetatable(ByteArray,{__call=function(_,...)return ByteArray.new(...)end})
function baMT:tohex(lower,sep)
 if sep==nil then sep='' end;assert(type(sep)=='string' and #sep<=16 and #self.data*(2+#sep)<=8192,'ByteArray hex limit')
 local h=hex(self.data);if not lower then h=h:upper()end
 if sep~='' then local parts={};for i=1,#h,2 do parts[#parts+1]=h:sub(i,i+1)end;return table.concat(parts,sep) end;return h
end
baMT.toHex=baMT.tohex
baMT.__tostring=function(a)return a:tohex()end
function baMT:get_index(i)return slice(self.data,i,1):byte()end
function baMT:set_index(i,v) slice(self.data,i,1);self.data=self.data:sub(1,i)..string.char(v)..self.data:sub(i+2)end
function baMT:subset(o,n)return ba(slice(self.data,o,n))end
function baMT:append(a)self.data=self.data..a.data end
function baMT:prepend(a)self.data=a.data..self.data end
function baMT:tvb()return tvb(self.data)end
baMT.__concat=function(a,b)return ba(a.data..b.data)end
base={NONE=0,DEC=10,HEX=16,OCT=8,DEC_HEX=100,HEX_DEC=101,ASCII=0,DOT=0,DASH=0,COLON=0,SPACE=0,LOCAL='local',UTC='utc',DOY_UTC='doy_utc'}
ProtoField={};ftypes={}
local fieldMT={}
local fieldInfoMT={__call=function(f)return f.value end,__tostring=function(f)return tostring(f.value)end}
local function newExtractor(name)
 assert(__ps_register_extractor and __ps_register_extractor(name),'Unsupported Field.new field or callback-time registration')
 return setmetatable({name=name,display=name},{__tostring=function(f)return f.name end,__call=function(f)
  assert(__ps_field_count and __ps_field_count(name)>=0,'Field extractor requires packet callback')
  local values={};for i=1,__ps_field_count(name) do local v=typedFieldAddress(name,__ps_field_value(name,i));values[i]=setmetatable({name=name,value=v,label=tostring(v),display=tostring(v)},fieldInfoMT) end
  return table.unpack(values)
 end})
end
Field=setmetatable({new=newExtractor},{__call=function(_,name)return newExtractor(name)end})
local function field(kind,k,label,mask) if kind=='oid' or kind=='rel_oid' or kind=='eui64' or kind=='uint_bytes' then assert(mask==nil or mask==0,'Unsupported field mask')end;assert(type(k)=='string','field abbreviation required');__field(k,label or k);if mask~=nil and (kind=='uint64' or kind=='int64') then if type(mask)=='string' then if mask:sub(1,2):lower()=='0x' then mask=UInt64.fromhex(mask:sub(3))._bits else mask=parseWide(mask,true)end else mask=rawWide(mask)end else assert(mask==nil or (math.type(mask)=='integer' and mask>=0 and mask<=0xffffffff),'unsupported bitmask')end;return setmetatable({key=k,kind=kind,mask=mask,label=label or k},fieldMT)end
for _,kind in ipairs({'uint8','uint16','uint24','uint32','uint64','int8','int16','int24','int32','int64','float','double','string','stringz','bytes','ipv4','ipv6','ether','guid','bool','oid','rel_oid','eui64','uint_bytes'})do
 ftypes[kind:upper()]=kind
 ProtoField[kind]=function(k,label,baseOrWidth,values,mask) return field(kind,k,label,mask)end
end
ftypes.ABSOLUTE_TIME='absolute_time';ftypes.RELATIVE_TIME='relative_time'
ProtoField.absolute_time=function(k,label,display,description)assert(display==nil or display==base.LOCAL or display==base.UTC or display==base.DOY_UTC,'Invalid ProtoField time options');return field('absolute_time',k,label)end
ProtoField.relative_time=function(k,label,description)return field('relative_time',k,label)end
ftypes.BOOLEAN='bool';ftypes.IPv4='ipv4';ftypes.IPv6='ipv6';ftypes.CHAR='uint8';ProtoField.char=ProtoField.uint8
frametype={NONE=0,REQUEST=1,RESPONSE=2,ACK=3,DUP_ACK=4};ftypes.FRAMENUM='framenum'
ProtoField.framenum=function(k,label,base,relation,mask)assert((base==nil or base==0) and (relation==nil or math.type(relation)=='integer' and relation>=0 and relation<=4) and (mask==nil or mask==0),'Invalid ProtoField.framenum options');local f=field('uint32',k,label);f.frameNumber=true;return f end
ProtoField.new=function(label,k,kind,values,display,mask,description) assert(type(kind)=='string' and ProtoField[kind] and kind~='new','unsupported ProtoField type');if kind=='framenum' then return ProtoField.framenum(k,label,display,values,mask) end;if kind=='absolute_time' or kind=='relative_time' then assert(values==nil and (mask==nil or mask==0),'Invalid ProtoField time options');if kind=='absolute_time' then return ProtoField.absolute_time(k,label,display,description) end;assert(display==nil or display==0,'Invalid ProtoField time options');return ProtoField.relative_time(k,label,description) end;assert(values==nil,'ProtoField.new valuestring unsupported in Wasmoon');return field(kind,k,label,mask) end
expert={group={CHECKSUM=1,SEQUENCE=2,REASSEMBLE=3,MALFORMED=4,PROTOCOL=5,UNDECODED=6,REQUEST_CODE=7,RESPONSE_CODE=8,SECURITY=9,DEBUG=10},severity={CHAT=1,NOTE=2,WARN=3,ERROR=4}}
ProtoExpert={new=function(k,label,g,s)local f=field('expert',k,label);for name,n in pairs(expert.group) do if n==g then f.group=name end end;for name,n in pairs(expert.severity) do if n==s then f.severity=name end end;return f end}
Pref={};local prefMT={};for _,kind in ipairs({'bool','uint','string','enum'})do Pref[kind]=function(label,default,description)return setmetatable({default=default},prefMT)end end
function Proto(name,label)
 assert(not protos[name],'duplicate Proto '..name)
 local prefs=setmetatable({},{__newindex=function(t,k,v)if getmetatable(v)==prefMT then rawset(t,k,v.default) else rawset(t,k,v) end end})
 local metadata={name=name:upper(),description=label or name}
 local p=setmetatable({fields={},experts={},prefs=prefs},{__index=metadata,__newindex=function(t,k,value)assert(k~='name' and k~='description','Proto metadata is read-only');rawset(t,k,value)end});protos[name]=p;protoNames[p]=name;if __ps_protocol then __ps_protocol(name) end;return p
end
local createProto=Proto;Proto=setmetatable({new=createProto},{__call=function(_,...)return createProto(...)end})
local function valueOf(v)
 local mt=getmetatable(v);if mt==wideMT or mt==nsMT or mt==addrMT then return tostring(v) elseif mt==baMT then return hex(v.data) end
 if type(v)=='number' and math.type(v)=='integer' and (v>9007199254740991 or v< -9007199254740991) then return tostring(v) end
 assert(type(v)=='number' or type(v)=='boolean' or type(v)=='string','unsupported field value');return v
end
local function oidText(data,relative)
 assert(#data>0 and #data<=1024,'OID length')
 local arcs,x,continued={},0,false
 for i=1,#data do local b=data:byte(i);assert(continued or b~=128,'Malformed OID arc');assert(x<=(9007199254740991-(b&127))//128,'OID arc overflow');x=x*128+(b&127);continued=b&128~=0;if not continued then arcs[#arcs+1]=x;x=0 end end
 assert(not continued,'Truncated OID arc');if not relative then local first=table.remove(arcs,1);local root=first<40 and 0 or first<80 and 1 or 2;table.insert(arcs,1,first-root*40);table.insert(arcs,1,root)end;return table.concat(arcs,'.')
end
local function uintBytesRange(r,le)
 assert(#r.data>=1 and #r.data<=4,'UINT_BYTES length prefix width');local n=integer(r.data,le,false,false);assert(n<=2048,'UINT_BYTES length limit');assert(r.at+#r.data+n<=#r.parent,'UINT_BYTES truncated payload');return range(slice(r.parent,r.at+#r.data,n),r.physicalOffset and r.physicalOffset+#r.data or nil,r.source,r.parent,r.at+#r.data)
end
local function fieldSpan(f,r,le)if f.kind~='uint_bytes' then return r end;local body=uintBytesRange(r,le);return range(r.data..body.data,r.physicalOffset,r.source,r.parent,r.at)end
local function hexPacketRange(r,enc)
 assert((enc&~0x021f0002)==0 and (enc&0x02000000)~=0,'Unsupported hexadecimal encoding');local allowed=enc&0x001f0000;assert(allowed~=0,'Missing hexadecimal separator encoding');assert(#r.data<=4096,'Hexadecimal input limit')
 local separators={[':']=0x20000,['-']=0x40000,['.']=0x80000,[' ']=0x100000};local out,i={},1
 while i<=#r.data do local pair=r.data:sub(i,i+1);if not pair:match('^%x%x$')then return nil end;out[#out+1]=string.char(tonumber(pair,16));i=i+2;if i>#r.data then break end;local sep=separators[r.data:sub(i,i)];if sep then if allowed&sep==0 then return nil end;i=i+1;if i>#r.data then return nil end elseif allowed&0x10000==0 then return nil end end
 return ba(table.concat(out))
end
local function extract(f,r,le)
 local k=f.kind;if f.frameNumber then assert(#r.data==4,'ProtoField width mismatch')end;local pre=le and 'le_' or '';local v
 if k=='ipv4' and le then return r:le_ipv4()end
 if k=='string' or k=='stringz' or k=='ipv4' or k=='ipv6' or k=='ether' then return r[k](r) end
 if k=='bytes' then return r:bytes() end
 if k=='uint_bytes' then return uintBytesRange(r,le):bytes() end
 if k=='oid' or k=='rel_oid' then return oidText(r.data,k=='rel_oid') end
 if k=='eui64' then assert(#r.data==8,'EUI64 width');local raw=le and r.data:reverse() or r.data;return (raw:gsub('.',function(c)return string.format('%02x:',c:byte())end)):sub(1,-2) end
 if k=='absolute_time' or k=='relative_time' then return wireTime(r,le)end
 if k=='guid' then
  assert(#r.data==16,'GUID width');local a,b,c=string.unpack((le and '<' or '>')..'I4I2I2',r.data);local tail=hex(r.data:sub(9));return string.format('%08x-%04x-%04x-%s-%s',a,b,c,tail:sub(1,4),tail:sub(5))
 end
 if k=='float' or k=='double' then return r[pre..'float'](r)end
 if k=='expert' then return true end
 if k=='uint64' or k=='int64' then
  assert(#r.data==8,'ProtoField width mismatch');local w=r[pre..k](r)
  if f.mask and f.mask~=0 then local m=f.mask;local x=w._bits&m;while m&1==0 do m=m>>1;x=x>>1 end;if k=='int64' then local bits=0;while m~=0 do bits=bits+1;m=m>>1 end;if bits<64 and x&(1<<(bits-1))~=0 then x=x-(1<<bits)end end;return wide(x,k=='uint64')end
  return w
 end
 if k=='bool' or k:sub(1,4)=='uint' or (f.mask and f.mask~=0) then v=r[pre..'uint'](r) else v=r[pre..'int'](r)end
 if f.mask and f.mask~=0 then local m=f.mask;v=v&m;while m&1==0 do m=m>>1;v=v>>1 end;if k:sub(1,3)=='int' then local bits=0;while m>0 do bits=bits+1;m=m>>1 end;if v&(1<<(bits-1))~=0 then v=v-(1<<bits)end end end
 if k=='bool' then return v~=0 end;return v
end
local treeMT={};treeMT.__index=treeMT
local function tree(result,presence,details,depth,source,item,experts,repeated)
 return setmetatable({result=result,presence=presence,details=details,depth=depth or -1,source=source,item=item,experts=experts,repeated=repeated},treeMT)
end
local function treeChild(t,text,r,key,value)
 if not t.details then return t end
 assert(#t.details<1024,'Tree detail item limit');text=tostring(text or '');assert(#text<=4096,'Tree text limit')
 local off,len=-1,0
 if type(r)=='table' and t.source and r.source==t.source and (getmetatable(r)==rangeMT or getmetatable(r)==tvbMT) then off=r.physicalOffset;len=#r.data end
 local item={text=text,depth=t.depth+1,off=off,len=len,key=key,value=value}
 t.details[#t.details+1]=item;return tree(t.result,t.presence,t.details,item.depth,t.source,item,t.experts,t.repeated)
end
local function writeField(t,key,v)
 if not t.repeated then t.result[key]=v;return end
 t.repeated.writes=t.repeated.writes+1;assert(t.repeated.writes<=4096,'PDU output limit: 4096 values');local old=t.result[key];if old==nil then t.result[key]=v elseif type(old)=='table' then old[#old+1]=v else t.result[key]={old,v} end
end
local function add(t,f,r,v,le)
 if getmetatable(f)==fieldMT then
  if v==nil then if getmetatable(r)==rangeMT then v=extract(f,r,le);if f.kind=='uint_bytes' then r=fieldSpan(f,r,le)end else v=r end end
  if f.kind=='absolute_time' or f.kind=='relative_time' then assert(isNS(v),'NSTime field requires NSTime value')end
  if f.kind=='ipv4' or f.kind=='ipv6' or f.kind=='ether' then
   if not isAddr(v) then v=f.kind=='ipv4' and Address.ip(v) or f.kind=='ipv6' and Address.ipv6(v) or Address.ether(v) end
   assert(v._kind==f.kind,'Address field type mismatch')
  elseif isAddr(v) then assert(f.kind=='string' or f.kind=='stringz','Address requires address or string field')end
  if isWide(v) then assert(f.kind=='uint64' or f.kind=='int64' or f.kind=='string' or f.kind=='stringz','64-bit object requires wide or string field');if f.kind=='uint64' or f.kind=='int64' then v=wide(v._bits,f.kind=='uint64')end end
  if getmetatable(v)==baMT and (f.kind=='oid' or f.kind=='rel_oid')then v=oidText(v.data,f.kind=='rel_oid')end;v=valueOf(v);writeField(t,f.key,v);return treeChild(t,f.label,r,f.key,v)
 elseif protoNames[f] then
  if t.presence then t.presence[protoNames[f]]=true end
  local child=treeChild(t, type(r)=='string' and r or v or f.description or protoNames[f],r);if child~=t and child.item then child.item.protocolRoot=true end;return child
 elseif getmetatable(f)==rangeMT or getmetatable(f)==tvbMT then return treeChild(t,r or '',f)
 elseif type(f)=='string' then return treeChild(t,f)
 end
 return tree(t.result,t.presence,t.details,t.depth,t.source,nil,t.experts,t.repeated)
end
function treeMT:add(f,r,v)return add(self,f,r,v,false)end
function treeMT:add_le(f,r,v)return add(self,f,r,v,true)end
function treeMT:add_packet_field(f,r,enc,...)
 assert(getmetatable(f)==fieldMT and f.kind~='expert' and getmetatable(r)==rangeMT,'Invalid add_packet_field');assert(math.type(enc)=='integer' and enc>=0 and enc<=0xffffffff,'Unsupported add_packet_field encoding')
 local labels={...};for i=1,#labels do labels[i]=tostring(labels[i])end;local label=f.label..(#labels>0 and ' '..table.concat(labels,' ') or '');assert(#label<=4096,'Tree text limit')
 local v,display,span
 if enc&0x02000000~=0 then
  assert(f.kind=='bytes','Hexadecimal encoding requires bytes field');v=hexPacketRange(r,enc);if not v then return treeChild(self,label..' (invalid hexadecimal bytes)',r),nil,nil end;display=v;span=r
 else
  assert(enc==0 or enc==0x80000000,'Unsupported add_packet_field encoding');local le=enc==0x80000000
  local widths={uint8=1,int8=1,uint16=2,int16=2,uint24=3,int24=3,uint32=4,int32=4,uint64=8,int64=8,float=4,double=8,ipv4=4,ipv6=16,ether=6,guid=16,eui64=8};assert(not widths[f.kind] or #r.data==widths[f.kind],'ProtoField width mismatch')
  span=fieldSpan(f,r,le);if f.kind=='stringz' then local z=r.data:find('%z');assert(z,'Unterminated stringz');span=range(r.data:sub(1,z),r.physicalOffset,r.source,r.parent,r.at)end
  display=extract(f,f.kind=='stringz' and span or r,le)
  if f.kind=='uint_bytes' then v=uintBytesRange(r,le):bytes() elseif f.kind=='bytes' or f.kind=='oid' or f.kind=='rel_oid' then v=r:bytes() else v=display end
 end
 local stored=valueOf(display);writeField(self,f.key,stored);return treeChild(self,label,span,f.key,stored),v,span.at+#span.data
end
function treeMT:add_proto_expert_info(f,msg)
 assert(getmetatable(f)==fieldMT and f.kind=='expert','ProtoExpert expected');self.result[f.key]=msg or true
 if self.experts and #self.experts<16 then local message=tostring(msg or f.label);local duplicate=false;for _,e in ipairs(self.experts) do if e.key==f.key and e.message==message and e.group==(f.group or '') and e.severity==(f.severity or '') then duplicate=true;break end end;if not duplicate then self.experts[#self.experts+1]={key=f.key,message=message,group=f.group or '',severity=f.severity or ''} end end
 if self.details then local n=treeChild(self,msg or f.label,nil,f.key,msg or true);if n.item then n.item.expert={group=f.group,severity=f.severity} end end;return self
end
local function textEdit(t,v,mode)
 if t.item then v=tostring(v);local text=mode=='append' and (t.item.text..v) or mode=='prepend' and (v..t.item.text) or v;assert(#text<=4096,'Tree text limit');t.item.text=text end
 return t
end
function treeMT:set_text(v)return textEdit(self,v,'set')end
function treeMT:append_text(v)return textEdit(self,v,'append')end
function treeMT:prepend_text(v)return textEdit(self,v,'prepend')end
function treeMT:set_generated(v)if self.item then self.item.generated=v==nil or v end;return self end
function treeMT:set_hidden(v)if self.item then self.item.hidden=v==nil or v end;return self end
local colMT={};colMT.__index=colMT
function colMT:set(v) self.result[self.key]=tostring(v) end
function colMT:append(v) self:set((self.result[self.key] or '')..tostring(v))end
function colMT:prepend(v) self:set(tostring(v)..(self.result[self.key] or ''))end
function colMT:clear()self:set('')end
colMT.__tostring=function(c)return c.result[c.key] or '' end
local function columns(result) return setmetatable({},{__index=function(_,k)if k=='protocol' or k=='info' then return setmetatable({result=result,key=k},colMT)end end,__newindex=function(_,k,v)if k=='protocol' or k=='info' then result[k]=tostring(v)end end}) end
function register_field(name,description)__field(name,description or name)end
function register_dissector(proto,port,fn)
 assert(callbacks[proto] and type(fn)=='function' and math.type(port)=='integer' and port>=0 and port<=65535,'invalid dissector')
 local a=callbacks[proto][port] or {};a[#a+1]=fn;callbacks[proto][port]=a;__port(proto,port)
end
function dissect_tcp_pdus(buf,root,minHeader,getLen,decodePdu)
 local i=activeInfo;assert(i and i.can_desegment>0,'dissect_tcp_pdus requires TCP desegment route');assert(math.type(minHeader)=='integer' and minHeader>0 and minHeader<=65536 and type(getLen)=='function' and type(decodePdu)=='function','Invalid dissect_tcp_pdus arguments')
 local pos,n,count=0,buf:len(),0
 while pos<n do
  count=count+1;assert(count<=20000,'PDU count limit');local remain=n-pos
  if remain<minHeader then i.desegment_offset=pos;i.desegment_len=DESEGMENT_ONE_MORE_SEGMENT;return end
  local size=getLen(buf,i,pos);assert(math.type(size)=='integer','Invalid PDU length')
  if size==0 then i.desegment_offset=pos;i.desegment_len=DESEGMENT_ONE_MORE_SEGMENT;return end
  if size<minHeader or size>32*1024*1024 then i.__ps_rejected=true;return end
  if size>remain then i.desegment_offset=pos;i.desegment_len=size-remain;return end
  local used=decodePdu(buf(pos,size):tvb(),i,root);if used==0 then i.__ps_rejected=true;return end
  pos=pos+size
 end
end
local function callProto(p,b,i,t)
 assert(type(p.dissector)=='function','missing dissector')
 if not __ps_protocol then return p.dissector(b,i,t) end
 local beforeProtocol,beforeInfo=t.result.protocol,t.result.info
 local scope=tree({},{},t.details and {} or nil,t.depth,t.source,nil,t.experts and {} or nil,t.repeated and {writes=0} or nil);local beforeComments=#(i.__ps_comments or {});local savedInfo=activeInfo;activeInfo=i;local consumed=p.dissector(b,i,scope);activeInfo=savedInfo;if i.__ps_rejected then consumed=0 end
 if consumed~=0 then
  local accepted=next(scope.presence) or next(scope.result) or t.result.protocol~=beforeProtocol or t.result.info~=beforeInfo or type(consumed)=='number' and consumed>0
  for k,v in pairs(scope.result) do if t.repeated and type(v)=='table' then for _,x in ipairs(v)do writeField(t,k,x)end elseif t.repeated and k~='protocol' and k~='info' then writeField(t,k,v)else t.result[k]=v end end
  if t.experts then for _,e in ipairs(scope.experts) do if #t.experts>=16 then break end;t.experts[#t.experts+1]=e end end
  if t.details then for _,item in ipairs(scope.details) do assert(#t.details<1024,'Tree detail item limit');t.details[#t.details+1]=item end end
  if accepted then
   scope.presence[protoNames[p]]=true
   for name in pairs(scope.presence) do if name~='info' and name~='protocol' and t.result[name]==nil then t.result[name]=true end end
  end
 else
  t.result.protocol,t.result.info=beforeProtocol,beforeInfo; if i.__ps_comments then for j=#i.__ps_comments,beforeComments+1,-1 do i.__ps_comments[j]=nil end end
 end
 return consumed
end
local function handle(p)return {call=function(_,b,i,t)return callProto(p,b,i,t)end}end
Dissector={get=function(name)local p=protos[name];assert(p,'unknown Lua dissector: '..tostring(name));return handle(p)end}
local getup=debug and debug.getupvalue
local dump=string.dump
local function detectsFraming(p)
 if p.packetscope_desegment~=nil then assert(type(p.packetscope_desegment)=='boolean','Invalid packetscope_desegment');return p.packetscope_desegment end
 local seen,remaining,entries={},128,2048
 local function scan(x,depth)
  if remaining<=0 or depth>8 or seen[x] then return false end;seen[x]=true;remaining=remaining-1
  if type(x)=='function' then
   local ok,b=pcall(dump,x,true);if ok and (#b<=262144) and (b:find('desegment_len',1,true) or b:find('desegment_offset',1,true) or b:find('dissect_tcp_pdus',1,true)) then return true end
   if getup then for j=1,64 do local name,value=getup(x,j);if not name then break end;if name~='_ENV' and (type(value)=='function' or type(value)=='table') and scan(value,depth+1) then return true end end end
  elseif type(x)=='table' then for _,v in next,x do entries=entries-1;if remaining<=0 or entries<0 then break end;if (type(v)=='function' or type(v)=='table') and scan(v,depth+1) then return true end end end
  return false
 end
 return scan(p.dissector,0)
end
local tableMT={};tableMT.__index=tableMT
function tableMT:add(key,p)
 assert(type(p)=='table' and type(p.dissector)=='function','Lua Proto expected');assert(math.type(key)=='integer','integer selector required');self.entries[key]=p
 if self.transport=='tcp' then local framed=detectsFraming(p);framedTcp[key]=framed and protoNames[p] or nil;if __ps_tcp_framing then __ps_tcp_framing(key,framed and protoNames[p] or '')end end
 if self.transport and not self.registered[key] then self.registered[key]=true;register_dissector(self.transport,key,function(bytes,sp,dp,i,t)local selected=self.entries[key];if selected then i.__ps_consumed=callProto(selected,tvb(bytes,t.source and 0 or nil,t.source),i,t)end end)end
end
function tableMT:get_dissector(key)local p=self.entries[key];return p and handle(p) or nil end
function tableMT:try(key,b,i,t)local p=self.entries[key];if not p then return 0 end;return callProto(p,b,i,t) or b:len()end
local function newTable(name,transport)local t=setmetatable({entries={},registered={},transport=transport},tableMT);tables[name]=t;return t end
newTable('udp.port','udp');newTable('tcp.port','tcp')
DissectorTable={get=function(name)assert(tables[name],'unsupported dissector table '..tostring(name));return tables[name]end,new=function(name)assert(not tables[name],'duplicate dissector table');return newTable(name)end}
function __dispatch(proto,sp,dp,h,number,src,dst,ts,stage,detail,dlSrc,dlDst,probe,reconstructed)
 local port=callbacks[proto] and (callbacks[proto][dp] and dp or sp); local a=port and callbacks[proto][port];if not a then return {} end
 local framed=proto=='tcp' and framedTcp[port]~=nil;if framed and stage~='pdu' then return {} end
 local bytes=unhex(h);local result={};local sourceAddr,destAddr=inputAddr(src),inputAddr(dst);local i={number=number,src=sourceAddr,dst=destAddr,net_src=sourceAddr,net_dst=destAddr,dl_src=inputAddr(dlSrc,'ether'),dl_dst=inputAddr(dlDst,'ether'),src_port=sp,dst_port=dp,abs_ts=ts,visited=false,packetscope_stage=stage or 'packet',cols=columns(result),private={},can_desegment=framed and 2 or 0,saved_can_desegment=framed and 2 or 0,desegment_len=0,desegment_offset=0};activeInfo=nil;local comments={};i.__ps_comments=comments;local collectEvents=not probe and (stage==nil or stage=='packet' or reconstructed==true and (stage=='pdu' or stage=='message' or stage=='datagram'))
 function i:add_packet_comment(v)
  if not collectEvents then return end
  assert(type(v)=='string','Packet comment must be a string');assert(#v<=2048,'Packet comment length limit')
  if not v:match('%S') then return end
  for _,c in ipairs(comments) do if c==v then return end end
  assert(#comments<8 and #table.concat(comments,'\n')+#v+1<=4096,'Packet comment limit');comments[#comments+1]=v
 end
 local details=(detail or probe) and {} or nil;local t=tree(result,nil,details,-1,details and {} or nil,nil,collectEvents and {} or nil,framed and {writes=0} or nil)
 for _,fn in ipairs(a)do for k,v in pairs(fn(bytes,sp,dp,i,t) or {})do result[k]=valueOf(v)end end
 if framed then local consumed=i.__ps_consumed;if consumed==nil then consumed=#bytes end;if probe then if __ps_desegment_request then __ps_desegment_request(i.desegment_len,i.desegment_offset,consumed)end;result={} elseif i.desegment_len~=0 or consumed~=#bytes then error('Incomplete or rejected final TCP PDU',0)end end
 if t.experts and __ps_expert then for _,e in ipairs(t.experts) do __ps_expert(e.key,e.message,e.group,e.severity) end end
 if #comments>0 then result['frame.plugin_comment.lua']=table.concat(comments,'\n') end
 if details and __ps_tree_item then for _,x in ipairs(details)do __ps_tree_item(x.text,x.depth,x.off,x.len,x.key or '',x.value,x.generated==true,x.hidden==true,x.expert and x.expert.group or '',x.expert and x.expert.severity or '',x.protocolRoot==true)end end
 return result
end

-- Wasmoon injects these hooks. Native Lua test harnesses without hooks keep their native print.
if __ps_print_enabled~=nil then
 local enabled,drop,write=__ps_print_enabled,__ps_print_drop,__ps_print
 function print(...)
  if not enabled() then drop();return end
  local parts,total={},0
  for i=1,math.min(select('#',...),100) do
   local value=tostring(select(i,...))
   local part=value:sub(1,math.max(0,2048-total))
   parts[#parts+1]=part;total=total+#part+1
   if total>=2048 then break end
  end
  write(table.concat(parts,'\t'))
 end
end
